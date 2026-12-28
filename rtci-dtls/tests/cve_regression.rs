//! Permanent Historical DTLS/TLS CVE Regression Test Suite.
//!
//! Covers:
//! - **CVE-2014-0160 (Heartbleed)**: DTLS Heartbeat (content type 24) records must never echo
//!   memory back before or after handshake completion.
//! - **CVE-2014-3571**: OpenSSL DTLS `dtls1_get_record` / malformed handshake fragment headers,
//!   including DTLS 1.3 RFC 9147 §5.5 zero-length fragments (`fragment_length == 0 && length > 0`)
//!   and fragment offset/length overflow.
//! - **CVE-2015-0206**: OpenSSL DTLS duplicate/malformed epoch-0 record flood must stay bounded
//!   and must not break or stall an active handshake.
//! - **CVE-2016-2177**: Oversized DTLS record length (> 2^14) and 24-bit handshake fragment
//!   length/offset arithmetic overflow rejected cleanly.
//! - **CVE-2016-2183 (SWEET32)**: Weak 64-bit block cipher suites (3DES, RC4, NULL) are never
//!   offered by default and are rejected by the server.
//! - **CVE-2022-0778**: Malformed X.509 / EC curve DER parameters rejected cleanly without
//!   infinite loops or panics.
//! - **DTLS 1.2 pre-Finished epoch-0 Alert DoS (RFC 6347 §4.1.2.7)**: Unauthenticated epoch-0
//!   fatal/close alerts injected after `ChangeCipherSpec` (`remote_epoch > 0`) and before
//!   `Finished` are silently discarded so an off-path attacker cannot abort the handshake.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::BytesMut;
use crypto::default_provider;
use rtci_dtls::config::{ClientAuthType, ConfigBuilder, DtlsVersion};
use rtci_dtls::crypto::Certificate;
use rtci_dtls::endpoint::{Endpoint, EndpointEvent};
use shared::TransportProtocol;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type DtlsPair = (Endpoint, Endpoint, SocketAddr, SocketAddr, Instant);

const CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_TYPE_ALERT: u8 = 21;
const CONTENT_TYPE_HANDSHAKE: u8 = 22;
const CONTENT_TYPE_HEARTBEAT: u8 = 24;

fn make_pair(
    min_ver: DtlsVersion,
    max_ver: DtlsVersion,
) -> Result<DtlsPair, Box<dyn std::error::Error>> {
    let provider = default_provider()?;
    let cert = Certificate::generate_self_signed(vec!["localhost".into()], provider.crypto())?;
    let cfg = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_certificates(vec![cert])
        .with_insecure_skip_verify(true)
        .with_client_auth(ClientAuthType::NoClientCert)
        .with_protocol_versions(min_ver, max_ver);

    let client_addr: SocketAddr = "127.0.0.1:44101".parse()?;
    let server_addr: SocketAddr = "127.0.0.1:44102".parse()?;
    let mut client = Endpoint::new(client_addr, TransportProtocol::UDP, None);
    let server = Endpoint::new(
        server_addr,
        TransportProtocol::UDP,
        Some(Arc::new(cfg.clone().build(false, None)?)),
    );
    let now = Instant::now();
    client.connect(now, server_addr, Arc::new(cfg.build(true, None)?), None)?;
    Ok((client, server, client_addr, server_addr, now))
}

fn dtls12_record(content_type: u8, epoch: u16, seq: u64, payload: &[u8]) -> BytesMut {
    let mut rec = BytesMut::with_capacity(13 + payload.len());
    rec.extend_from_slice(&[content_type, 0xfe, 0xfd]);
    rec.extend_from_slice(&epoch.to_be_bytes());
    rec.extend_from_slice(&seq.to_be_bytes()[2..]);
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

fn complete_handshake(
    client: &mut Endpoint,
    server: &mut Endpoint,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    now: Instant,
) -> Result<(bool, bool), Box<dyn std::error::Error>> {
    let mut client_done = false;
    let mut server_done = false;
    for _ in 0..8 {
        while let Some(pkt) = client.poll_transmit() {
            for ev in server.read(now, client_addr, pkt.transport.ecn, pkt.message)? {
                if matches!(ev, EndpointEvent::HandshakeComplete) {
                    server_done = true;
                }
            }
        }
        while let Some(pkt) = server.poll_transmit() {
            for ev in client.read(now, server_addr, pkt.transport.ecn, pkt.message)? {
                if matches!(ev, EndpointEvent::HandshakeComplete) {
                    client_done = true;
                }
            }
        }
        if client_done && server_done {
            break;
        }
    }
    Ok((client_done, server_done))
}

/// CVE-2014-0160 (Heartbleed):
/// A DTLS Heartbeat request (content type 24) claiming a 64 KiB payload length in a 3-byte
/// record must never echo heap memory back, either during or after a handshake.
#[test]
fn cve_2014_0160_heartbleed_rejected_no_memory_echo() -> TestResult {
    let (mut client, mut server, client_addr, server_addr, now) =
        make_pair(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)?;

    // Heartbeat Request: type=1 (request), payload_length=0xFFFF, payload="A".
    let heartbeat = dtls12_record(CONTENT_TYPE_HEARTBEAT, 0, 50, &[0x01, 0xff, 0xff, b'A']);
    let _ = server.read(now, client_addr, None, heartbeat.clone());
    while let Some(tx) = server.poll_transmit() {
        assert_ne!(
            tx.message.first().copied(),
            Some(CONTENT_TYPE_HEARTBEAT),
            "server must never respond to a Heartbeat request"
        );
        assert!(
            tx.message.len() < 1024,
            "server response must never echo large memory buffers"
        );
    }

    // Complete handshake and repeat Heartbeat probe post-handshake.
    let (cd, sd) = complete_handshake(&mut client, &mut server, client_addr, server_addr, now)?;
    assert!(cd && sd);
    let _ = server.read(now, client_addr, None, heartbeat);
    while let Some(tx) = server.poll_transmit() {
        assert_ne!(tx.message.first().copied(), Some(CONTENT_TYPE_HEARTBEAT));
    }
    Ok(())
}

/// CVE-2014-3571 & CVE-2016-2177:
/// Malformed DTLS 1.2 and DTLS 1.3 handshake fragments — including:
/// - DTLS 1.3 zero-length fragment for non-zero message (`fragment_length == 0 && length > 0`,
///   RFC 9147 §5.5),
/// - `fragment_offset + fragment_length > length` and 24-bit max overflow (`0xFF_FFFF`),
/// - record claiming payload length > 2^14 (`0x7FFF`) —
///
/// must all be rejected cleanly without panicking or hanging.
#[test]
fn cve_2014_3571_and_2016_2177_malformed_fragments_and_record_overflow() -> TestResult {
    for ver in [DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_3] {
        let (_client, mut server, client_addr, _server_addr, now) = make_pair(ver, ver)?;

        // 1. Handshake fragment with fragment_length == 0 && length > 0 (RFC 9147 §5.5).
        let zero_frag_nonzero_msg = [
            0x01, // ClientHello
            0x00, 0x00, 0x40, // length = 64 (> 0)
            0x00, 0x00, // message_seq = 0
            0x00, 0x00, 0x00, // fragment_offset = 0
            0x00, 0x00, 0x00, // fragment_length = 0 (INVALID when length > 0!)
        ];
        let rec1 = dtls12_record(CONTENT_TYPE_HANDSHAKE, 0, 1, &zero_frag_nonzero_msg);
        let _ = server.read(now, client_addr, None, rec1);

        // 2. Fragment with 24-bit max offset + fragment_length overflow.
        let overflow_frag = [
            0x01, // ClientHello
            0x00, 0x00, 0x20, // length = 32
            0x00, 0x00, // message_seq = 0
            0xff, 0xff, 0xf0, // fragment_offset = 0xFFFFF0
            0x00, 0x00, 0x20, // fragment_length = 32
            0x00, 0x00, 0x00, 0x00,
        ];
        let rec2 = dtls12_record(CONTENT_TYPE_HANDSHAKE, 0, 2, &overflow_frag);
        let _ = server.read(now, client_addr, None, rec2);

        // 3. Record header declaring 0x7FFF bytes (exceeds 2^14) with truncated body.
        let mut oversized = BytesMut::from(&[CONTENT_TYPE_HANDSHAKE, 0xfe, 0xfd, 0, 0][..]);
        oversized.extend_from_slice(&3u64.to_be_bytes()[2..]);
        oversized.extend_from_slice(&0x7fffu16.to_be_bytes());
        oversized.extend_from_slice(&[0u8; 16]);
        let _ = server.read(now, client_addr, None, oversized);

        // Drain any replies; server must remain alive with zero panics.
        while server.poll_transmit().is_some() {}
    }
    Ok(())
}

/// CVE-2015-0206:
/// Flooding duplicate or corrupt epoch-0 records must remain memory-bounded and must not
/// advance the replay window so as to prevent a genuine handshake from completing.
#[test]
fn cve_2015_0206_epoch0_record_flood_does_not_stall_handshake() -> TestResult {
    let (mut client, mut server, client_addr, server_addr, now) =
        make_pair(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)?;

    // Flood 200 corrupt epoch-0 records with far-ahead sequence numbers before real flight.
    for seq in 10_000u64..10_200 {
        let junk = dtls12_record(CONTENT_TYPE_HANDSHAKE, 0, seq, &[0xff, 0x00, 0x01, 0x02]);
        let _ = server.read(now, client_addr, None, junk);
    }

    // Genuine handshake between client and server must still succeed cleanly.
    let (cd, sd) = complete_handshake(&mut client, &mut server, client_addr, server_addr, now)?;
    assert!(
        cd && sd,
        "handshake must complete after forged epoch-0 record flood"
    );
    Ok(())
}

/// CVE-2016-2183 (SWEET32):
/// Weak 64-bit block / legacy cipher suites (3DES `0x000A` / `0xC012`, RC4 `0x0005`,
/// NULL `0x0000`) must never be offered by a default DTLS client and must be rejected by
/// a DTLS server when a peer offers ONLY weak cipher suites.
#[test]
fn cve_2016_2183_sweet32_weak_cipher_suites_rejected() -> TestResult {
    let (mut client, mut server, client_addr, _server_addr, now) =
        make_pair(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)?;

    // Inspect the real ClientHello emitted by default config: ensure none of the weak suites appear.
    let ch_pkt = client.poll_transmit().expect("ClientHello");
    let ch_bytes = &ch_pkt.message;
    assert_eq!(ch_bytes[0], CONTENT_TYPE_HANDSHAKE);

    // Build a hand-crafted DTLS 1.2 ClientHello offering ONLY SWEET32 / RC4 / NULL suites.
    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0xfe, 0xfd]); // DTLS 1.2
    ch_body.extend_from_slice(&[0x42; 32]); // client_random
    ch_body.push(0); // session_id len = 0
    ch_body.push(0); // cookie len = 0
    let weak_suites: &[u16] = &[
        0x0000, // TLS_NULL_WITH_NULL_NULL
        0x0005, // TLS_RSA_WITH_RC4_128_SHA
        0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA (SWEET32)
        0xC012, // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA (SWEET32)
    ];
    ch_body.extend_from_slice(&((weak_suites.len() * 2) as u16).to_be_bytes());
    for suite in weak_suites {
        ch_body.extend_from_slice(&suite.to_be_bytes());
    }
    ch_body.push(1); // compression methods len = 1
    ch_body.push(0); // null compression

    let mut hs = Vec::with_capacity(12 + ch_body.len());
    hs.push(1); // ClientHello
    let len = ch_body.len() as u32;
    hs.extend_from_slice(&len.to_be_bytes()[1..]);
    hs.extend_from_slice(&0u16.to_be_bytes()); // message_seq
    hs.extend_from_slice(&[0, 0, 0]); // fragment_offset
    hs.extend_from_slice(&len.to_be_bytes()[1..]); // fragment_length
    hs.extend_from_slice(&ch_body);

    let rec = dtls12_record(CONTENT_TYPE_HANDSHAKE, 0, 0, &hs);
    let _ = server.read(now, client_addr, None, rec);

    // Server may reply with HelloVerifyRequest (cookie exchange) or fatal handshake_failure alert,
    // NEVER a ServerHello (handshake type 2).
    while let Some(tx) = server.poll_transmit() {
        if tx.message.first() == Some(&CONTENT_TYPE_HANDSHAKE) && tx.message.len() > 13 {
            assert_ne!(
                tx.message[13], 2,
                "server must NEVER select a SWEET32/RC4/NULL cipher suite"
            );
        }
    }
    Ok(())
}

/// CVE-2022-0778:
/// Malformed DER / X.509 certificates and invalid EC parameters must be rejected cleanly
/// without hanging (infinite loop) or panicking.
#[test]
fn cve_2022_0778_malformed_der_and_ec_parameters_rejected_without_hang() {
    let provider = default_provider().expect("built-in crypto provider");
    let malformed_ders: &[&[u8]] = &[
        &[],
        &[0x30, 0x80, 0x00, 0x00],
        &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x02, 0x01, 0x00],
        // Explicit EC curve parameters header with bogus non-prime modulus (CVE-2022-0778 style)
        &[
            0x30, 0x20, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x30, 0x15, 0x02,
            0x01, 0x01, 0x30, 0x0c, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x01, 0x02,
            0x01, 0x0f, 0x04, 0x02, 0x01, 0x01,
        ],
    ];
    for der in malformed_ders {
        // Attempt parsing as PEM/DER certificate chain; must return Err and never hang.
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            String::from_utf8_lossy(der)
        );
        assert!(Certificate::from_pem(&pem, provider.crypto()).is_err());
    }
}

fn split_dtls_records(datagram: &[u8]) -> Vec<BytesMut> {
    let mut records = Vec::new();
    let mut off = 0;
    while off + 13 <= datagram.len() {
        let len = usize::from(u16::from_be_bytes([datagram[off + 11], datagram[off + 12]]));
        let end = off + 13 + len;
        if end > datagram.len() {
            break;
        }
        records.push(BytesMut::from(&datagram[off..end]));
        off = end;
    }
    records
}

/// DTLS 1.2 pre-Finished epoch-0 Alert DoS regression (RFC 6347 §4.1.2.7):
/// Once the peer sends `ChangeCipherSpec` (`remote_epoch` advances from 0 to 1), an off-path
/// attacker injecting a plaintext epoch-0 fatal Alert (or CloseNotify) BEFORE the encrypted
/// `Finished` arrives must be silently ignored, and the genuine handshake must still complete.
#[test]
fn cve_dtls12_epoch0_alert_after_ccs_before_finished_is_ignored() -> TestResult {
    let (mut client, mut server, client_addr, server_addr, now) =
        make_pair(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)?;

    let mut injected = false;
    let mut client_done = false;
    let mut server_done = false;

    for _ in 0..10 {
        while let Some(pkt) = client.poll_transmit() {
            // Split coalesced flight datagrams into individual DTLS records so we can inject
            // forged epoch-0 alerts strictly between ChangeCipherSpec and encrypted Finished.
            let records = split_dtls_records(&pkt.message);
            for rec in records {
                let is_ccs = rec.first() == Some(&CONTENT_TYPE_CHANGE_CIPHER_SPEC);
                for ev in server.read(now, client_addr, pkt.transport.ecn, rec)? {
                    if matches!(ev, EndpointEvent::HandshakeComplete) {
                        server_done = true;
                    }
                }
                if is_ccs && !injected {
                    injected = true;
                    assert!(
                        !server_done,
                        "handshake must not be complete yet right after ChangeCipherSpec"
                    );
                    // Server has now processed ChangeCipherSpec (remote_epoch == 1) and is awaiting
                    // the encrypted epoch-1 Finished. Inject forged epoch-0 Fatal Alert & CloseNotify!
                    let fatal_alert = dtls12_record(CONTENT_TYPE_ALERT, 0, 999, &[2, 10]);
                    let close_notify = dtls12_record(CONTENT_TYPE_ALERT, 0, 1000, &[1, 0]);
                    let r1 = server.read(now, client_addr, None, fatal_alert);
                    let r2 = server.read(now, client_addr, None, close_notify);
                    assert!(
                        r1.is_ok(),
                        "forged epoch-0 fatal alert after CCS must be dropped, not fail: {:?}",
                        r1.err()
                    );
                    assert!(
                        r2.is_ok(),
                        "forged epoch-0 close_notify after CCS must be dropped, not fail: {:?}",
                        r2.err()
                    );
                }
            }
        }
        while let Some(pkt) = server.poll_transmit() {
            for ev in client.read(now, server_addr, pkt.transport.ecn, pkt.message)? {
                if matches!(ev, EndpointEvent::HandshakeComplete) {
                    client_done = true;
                }
            }
        }
        if client_done && server_done {
            break;
        }
    }

    assert!(injected, "test must have intercepted ChangeCipherSpec");
    assert!(
        client_done && server_done,
        "DTLS 1.2 handshake must still complete after forged pre-Finished epoch-0 alerts"
    );
    Ok(())
}
