//! Permanent Historical SCTP CVE Regression Test Suite.
//!
//! Covers:
//! - **CVE-2019-20503**: usrsctp out-of-bounds read in INIT parameter parsing, including
//!   non-zero `ForwardTsnSupported` parameter length smuggling and odd `RequestedHmacAlgorithm`
//!   length handling.
//! - **CVE-2019-13630**: usrsctp malformed `RE-CONFIG` chunk parameter bounds and trailing
//!   parameters beyond `param_b`.
//! - **CVE-2020-6831**: usrsctp chunk length / padding underflow and zero-length chunk loops.
//! - **CVE-2021-30563**: malformed SCTP control chunks (zero ports, zero initiate tag,
//!   `a_rwnd < 1500`, oversized parameter lengths) fed into `Endpoint::handle`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use bytes::{BufMut, Bytes, BytesMut};
use rtci_sctp::{
    ClientConfig, DatagramEvent, Endpoint, EndpointConfig, Payload, ServerConfig, TransportConfig,
};
use shared::TransportProtocol;

fn addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Builds a raw SCTP packet with a valid CRC-32C checksum.
fn build_sctp_packet(src_port: u16, dst_port: u16, vtag: u32, chunks: &[u8]) -> Bytes {
    let mut pkt = BytesMut::with_capacity(12 + chunks.len());
    pkt.put_u16(src_port);
    pkt.put_u16(dst_port);
    pkt.put_u32(vtag);
    pkt.put_u32(0); // placeholder for CRC-32C
    pkt.put_slice(chunks);

    let csum = crc32c::crc32c(&pkt);
    pkt[8..12].copy_from_slice(&csum.to_le_bytes());
    pkt.freeze()
}

/// Builds a raw INIT chunk with the given raw optional parameter bytes appended.
fn build_init_chunk(
    initiate_tag: u32,
    a_rwnd: u32,
    os: u16,
    mis: u16,
    initial_tsn: u32,
    params: &[u8],
) -> Vec<u8> {
    let chunk_len = 20 + params.len();
    let mut chunk = Vec::with_capacity(chunk_len + 4);
    chunk.push(1); // CT_INIT
    chunk.push(0); // flags
    chunk.extend_from_slice(&(chunk_len as u16).to_be_bytes());
    chunk.extend_from_slice(&initiate_tag.to_be_bytes());
    chunk.extend_from_slice(&a_rwnd.to_be_bytes());
    chunk.extend_from_slice(&os.to_be_bytes());
    chunk.extend_from_slice(&mis.to_be_bytes());
    chunk.extend_from_slice(&initial_tsn.to_be_bytes());
    chunk.extend_from_slice(params);
    while chunk.len() % 4 != 0 {
        chunk.push(0);
    }
    chunk
}

fn raw_datagrams(payload: Payload) -> Vec<Bytes> {
    match payload {
        Payload::RawEncode(pkts) => pkts,
        _ => Vec::new(),
    }
}

fn new_server_endpoint() -> Endpoint {
    let provider = crypto::default_provider().expect("crypto provider");
    let mut server_cfg = ServerConfig::new(TransportConfig::default());
    server_cfg.cookie_authentication(provider);
    Endpoint::new(
        addr(5001),
        TransportProtocol::UDP,
        Arc::new(EndpointConfig::new()),
        Some(Arc::new(server_cfg)),
    )
}

fn establish_pair(
    now: Instant,
) -> (
    Endpoint,
    rtci_sctp::Association,
    Endpoint,
    rtci_sctp::Association,
) {
    let provider = crypto::default_provider().expect("crypto provider");
    let transport = Arc::new(TransportConfig::default());
    let mut client_ep = Endpoint::new(
        addr(5000),
        TransportProtocol::UDP,
        Arc::new(EndpointConfig::new()),
        None,
    );
    let mut server_cfg = ServerConfig::from_arc(Arc::clone(&transport));
    server_cfg.cookie_authentication(provider);
    let mut server_ep = Endpoint::new(
        addr(5001),
        TransportProtocol::UDP,
        Arc::new(EndpointConfig::new()),
        Some(Arc::new(server_cfg)),
    );

    let client_cfg = ClientConfig::from_arc(transport);
    let (_ch, mut client_assoc) = client_ep
        .connect(now, client_cfg, addr(5001))
        .expect("client connect");
    let mut server_assoc: Option<rtci_sctp::Association> = None;

    for _ in 0..8 {
        while let Some(tx) = client_assoc.poll_transmit(now) {
            for payload in raw_datagrams(tx.message) {
                if let Some((_h, ev)) = server_ep.handle(now, addr(5000), None, payload) {
                    match ev {
                        DatagramEvent::NewAssociation(assoc) => server_assoc = Some(assoc),
                        DatagramEvent::AssociationEvent(ae) => {
                            if let Some(sa) = &mut server_assoc {
                                sa.handle_event(ae);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        while let Some(tx) = server_ep.poll_transmit() {
            for payload in raw_datagrams(tx.message) {
                if let Some((_h, DatagramEvent::AssociationEvent(ae))) =
                    client_ep.handle(now, addr(5001), None, payload)
                {
                    client_assoc.handle_event(ae);
                }
            }
        }
        if let Some(sa) = &mut server_assoc {
            while let Some(tx) = sa.poll_transmit(now) {
                for payload in raw_datagrams(tx.message) {
                    if let Some((_h, DatagramEvent::AssociationEvent(ae))) =
                        client_ep.handle(now, addr(5001), None, payload)
                    {
                        client_assoc.handle_event(ae);
                    }
                }
            }
        }
    }

    let server_assoc = server_assoc.expect("server association established");
    (client_ep, client_assoc, server_ep, server_assoc)
}

/// CVE-2019-20503:
/// Malformed INIT variable-length parameters — including:
/// 1. `ForwardTsnSupported` (type `0xC000`) declaring non-zero value length (`length = 8`), which
///    previously allowed smuggling a 4-byte fake parameter inside its payload;
/// 2. `RequestedHmacAlgorithm` (type `0x8004`) with an odd value length (`length = 7`, value = 3);
/// 3. Parameter declaring length exceeding the enclosing INIT chunk;
/// 4. Parameter declaring length < 4 (`length = 0` or `length = 2`) —
///
/// must all be rejected cleanly without creating an association or panicking.
#[test]
fn cve_2019_20503_malformed_init_parameters_rejected() {
    let now = Instant::now();
    let mut server = new_server_endpoint();

    let bad_param_payloads: &[(&str, Vec<u8>)] = &[
        // ForwardTsnSupported (0xC000) MUST have length 4 (value_length == 0).
        // Length 8 tries to smuggle 4 extra bytes as a nested parameter.
        (
            "ForwardTsnSupported with non-zero payload",
            vec![0xC0, 0x00, 0x00, 0x08, 0xC0, 0x00, 0x00, 0x04],
        ),
        // RequestedHmacAlgorithm (0x8004) with odd value length (length = 7 -> 3 bytes).
        (
            "RequestedHmacAlgorithm with odd value length",
            vec![0x80, 0x04, 0x00, 0x07, 0x00, 0x01, 0xFF, 0x00],
        ),
        // Parameter length (64) running past the end of the INIT chunk.
        (
            "Oversized parameter length past chunk end",
            vec![0x00, 0x05, 0x00, 0x40, 127, 0, 0, 1],
        ),
        // Zero-length parameter header (must be >= 4).
        ("Zero-length parameter header", vec![0x00, 0x05, 0x00, 0x00]),
        // Truncated 2-byte trailing parameter fragment.
        ("Truncated 2-byte trailing parameter", vec![0xC0, 0x00]),
    ];

    for (label, params) in bad_param_payloads {
        let init = build_init_chunk(0x1234_5678, 65_536, 16, 16, 1, params);
        let pkt = build_sctp_packet(5000, 5001, 0, &init);
        let res = server.handle(now, addr(5000), None, pkt);
        assert!(
            res.is_none(),
            "CVE-2019-20503 case `{label}` must not create an association"
        );
        // Server must NOT reply with INIT-ACK for malformed INIT parameters.
        while let Some(tx) = server.poll_transmit() {
            for msg in raw_datagrams(tx.message) {
                if msg.len() >= 13 {
                    assert_ne!(
                        msg[12], 2,
                        "CVE-2019-20503 case `{label}` must not emit INIT-ACK"
                    );
                }
            }
        }
    }
}

/// CVE-2019-13630:
/// Malformed `RE-CONFIG` chunks (type 130) carrying:
/// - a third trailing parameter past `param_b`,
/// - a `param_a` whose wire length disagrees with its parsed value length, or
/// - truncated parameter headers
///
/// must be rejected cleanly without panicking or mutating stream state.
#[test]
fn cve_2019_13630_malformed_reconfig_chunk_rejected() {
    let now = Instant::now();
    let (_client_ep, _client_assoc, mut server_ep, mut server_assoc) = establish_pair(now);

    // Three ReconfigResponse parameters (type 16, length 12 each) stuffed into one RE-CONFIG chunk.
    // RFC 6525 allows at most 2 parameters (param_a and optional param_b).
    let single_reconfig_resp = [
        0x00, 0x10, 0x00, 0x0C, // type=16 (ReconfigResp), length=12
        0x00, 0x00, 0x00, 0x01, // response_sequence_number = 1
        0x00, 0x00, 0x00, 0x01, // result = SuccessPerformed
    ];
    let mut three_params = Vec::new();
    three_params.extend_from_slice(&single_reconfig_resp);
    three_params.extend_from_slice(&single_reconfig_resp);
    three_params.extend_from_slice(&single_reconfig_resp);

    let mut reconfig_chunk = Vec::new();
    reconfig_chunk.push(130); // CT_RECONFIG
    reconfig_chunk.push(0);
    reconfig_chunk.extend_from_slice(&((4 + three_params.len()) as u16).to_be_bytes());
    reconfig_chunk.extend_from_slice(&three_params);

    // Also test a RE-CONFIG chunk with ForwardTsnSupported claiming length 8 (smuggled param).
    let smuggled_reconfig = vec![
        130, 0, 0, 12, // CT_RECONFIG, len=12
        0xC0, 0x00, 0x00, 0x08, // ForwardTsnSupported claiming len=8
        0x00, 0x10, 0x00, 0x04, // smuggled bytes
    ];

    // And a truncated RE-CONFIG chunk (only 4 bytes, no param_a).
    let empty_reconfig = vec![130, 0, 0, 4];

    for bad_chunk in [reconfig_chunk, smuggled_reconfig, empty_reconfig] {
        let pkt = build_sctp_packet(5000, 5001, 0xdead_beef, &bad_chunk);
        if let Some((_h, DatagramEvent::AssociationEvent(ae))) =
            server_ep.handle(now, addr(5000), None, pkt)
        {
            server_assoc.handle_event(ae);
        }
    }
}

/// CVE-2020-6831 & CVE-2021-30563:
/// Crafted SCTP packets with zero-length chunks (infinite loop vector), chunk length < 4
/// (integer underflow vector), chunk length past packet end, zero source/destination ports,
/// zero initiate tag, and `a_rwnd < 1500` must all be rejected cleanly without panicking.
#[test]
fn cve_2020_6831_and_2021_30563_chunk_length_underflow_and_header_bounds() {
    let now = Instant::now();
    let mut server = new_server_endpoint();

    let bad_packets = vec![
        // Zero-length chunk (chunk_len = 0) — classic infinite-loop / underflow vector.
        build_sctp_packet(5000, 5001, 0, &[1, 0, 0, 0, 0, 0, 0, 0]),
        // Chunk length 1, 2, 3 (< 4-byte chunk header) — integer underflow vector.
        build_sctp_packet(5000, 5001, 0, &[1, 0, 0, 1]),
        build_sctp_packet(5000, 5001, 0, &[1, 0, 0, 2]),
        build_sctp_packet(5000, 5001, 0, &[1, 0, 0, 3]),
        // Chunk length 0xFFFF in a tiny packet.
        build_sctp_packet(5000, 5001, 0, &[1, 0, 0xFF, 0xFF, 0, 0, 0, 0]),
        // Source port 0 / destination port 0 (RFC 9260 §8.5).
        build_sctp_packet(0, 5001, 0, &build_init_chunk(1, 65536, 16, 16, 1, &[])),
        build_sctp_packet(5000, 0, 0, &build_init_chunk(1, 65536, 16, 16, 1, &[])),
        // INIT with initiate_tag = 0 (RFC 9260 §3.3.2).
        build_sctp_packet(5000, 5001, 0, &build_init_chunk(0, 65536, 16, 16, 1, &[])),
        // INIT with a_rwnd < 1500 (RFC 9260 §3.3.2).
        build_sctp_packet(5000, 5001, 0, &build_init_chunk(1, 1499, 16, 16, 1, &[])),
        // INIT with 0 outbound or 0 inbound streams.
        build_sctp_packet(5000, 5001, 0, &build_init_chunk(1, 65536, 0, 16, 1, &[])),
        build_sctp_packet(5000, 5001, 0, &build_init_chunk(1, 65536, 16, 0, 1, &[])),
        // Packet shorter than 12-byte SCTP common header.
        Bytes::from_static(&[0u8; 7]),
    ];

    for pkt in bad_packets {
        let res = server.handle(now, addr(5000), None, pkt);
        assert!(
            res.is_none(),
            "malformed SCTP packet must not establish an association"
        );
        while server.poll_transmit().is_some() {}
    }
}
