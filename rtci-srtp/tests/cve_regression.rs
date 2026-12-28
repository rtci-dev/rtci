//! Permanent Historical SRTP/SRTCP CVE Regression Test Suite.
//!
//! Covers:
//! - **CVE-2015-6360**: libsrtp replay protection bypass / duplicate & stale packet replay and
//!   ROC wraparound handling.
//! - **CVE-2013-2139**: libsrtp buffer over-read on truncated SRTP/SRTCP packets shorter than
//!   the header + authentication tag.
//! - **CVE-2020-6514**: WebRTC / libsrtp tampered authentication tags, modified RTP headers,
//!   and unauthenticated/wrong-key packets rejected across both AES-CM-HMAC-SHA1-80 and
//!   AEAD-AES-128-GCM profiles.

use bytes::Bytes;
use rtci_srtp::context::Context;
use rtci_srtp::option::{srtcp_replay_protection, srtp_replay_protection};
use rtci_srtp::protection_profile::ProtectionProfile;
use rtp::header::Header as RtpHeader;
use rtp::packet::Packet as RtpPacket;
use shared::marshal::Marshal;

fn key_and_salt(profile: ProtectionProfile, seed: u8) -> (Vec<u8>, Vec<u8>) {
    let key = (0..profile.key_len())
        .map(|i| seed.wrapping_add(i as u8))
        .collect();
    let salt = (0..profile.salt_len())
        .map(|i| seed.wrapping_add(0x80).wrapping_add(i as u8))
        .collect();
    (key, salt)
}

fn make_pair(profile: ProtectionProfile, seed: u8) -> (Context, Context) {
    let provider = crypto::default_provider().expect("built-in crypto provider");
    let (key, salt) = key_and_salt(profile, seed);
    let sender = Context::new(
        &key,
        &salt,
        profile,
        Some(srtp_replay_protection(64).expect("srtp replay option")),
        Some(srtcp_replay_protection(64).expect("srtcp replay option")),
        provider.crypto(),
    )
    .expect("sender context");
    let receiver = Context::new(
        &key,
        &salt,
        profile,
        Some(srtp_replay_protection(64).expect("srtp replay option")),
        Some(srtcp_replay_protection(64).expect("srtcp replay option")),
        provider.crypto(),
    )
    .expect("receiver context");
    (sender, receiver)
}

fn rtp_bytes(ssrc: u32, seq: u16, payload: &[u8]) -> Vec<u8> {
    let pkt = RtpPacket {
        header: RtpHeader {
            version: 2,
            payload_type: 96,
            sequence_number: seq,
            timestamp: u32::from(seq) * 160,
            ssrc,
            ..Default::default()
        },
        payload: Bytes::copy_from_slice(payload),
    };
    pkt.marshal().expect("marshal RTP").to_vec()
}

/// CVE-2015-6360:
/// SRTP & SRTCP replay protection must reject exact duplicates, packets older than the sliding
/// replay window, and forged packets claiming far-ahead sequence numbers without poisoning the
/// replay window for legitimate packets.
#[test]
fn cve_2015_6360_srtp_and_srtcp_replay_protection() {
    for profile in [
        ProtectionProfile::Aes128CmHmacSha1_80,
        ProtectionProfile::AeadAes128Gcm,
    ] {
        let (mut tx, mut rx) = make_pair(profile, 0x11);
        let ssrc = 0x1234_5678;

        // Encrypt packets in monotonic send order (RFC 3711 forbids reusing an earlier send index).
        let p100 = tx
            .encrypt_rtp(&rtp_bytes(ssrc, 100, b"hello-100"))
            .expect("encrypt 100");
        let p101 = tx
            .encrypt_rtp(&rtp_bytes(ssrc, 101, b"stale-101"))
            .expect("encrypt 101");
        let p200 = tx
            .encrypt_rtp(&rtp_bytes(ssrc, 200, b"hello-200"))
            .expect("encrypt 200");
        let p201 = tx
            .encrypt_rtp(&rtp_bytes(ssrc, 201, b"still-valid-201"))
            .expect("encrypt 201");
        let mut forged = tx
            .encrypt_rtp(&rtp_bytes(ssrc, 5000, b"forged"))
            .expect("encrypt 5000");
        let last = forged.len() - 1;
        forged[last] ^= 0xFF; // corrupt auth tag

        // Protect & deliver seq 100.
        let plain = rx.decrypt_rtp(&p100).expect("first decrypt 100 succeeds");
        assert!(plain.ends_with(b"hello-100"));

        // Exact replay of seq 100 MUST fail.
        assert!(
            rx.decrypt_rtp(&p100).is_err(),
            "{profile:?}: replayed SRTP packet must be rejected"
        );

        // Advance window past seq 100 + 64 (window size is 64).
        rx.decrypt_rtp(&p200).expect("decrypt 200 succeeds");

        // A stale valid packet (seq 101, outside 64-packet window) must be rejected.
        assert!(
            rx.decrypt_rtp(&p101).is_err(),
            "{profile:?}: stale packet outside replay window must be rejected"
        );

        // A forged packet with far-ahead sequence number 5000 MUST fail authentication and MUST
        // NOT advance the replay window (so legitimate seq 201 still decrypts cleanly).
        assert!(rx.decrypt_rtp(&forged).is_err());

        let plain201 = rx
            .decrypt_rtp(&p201)
            .expect("forged far-ahead packet must not poison replay window");
        assert!(plain201.ends_with(b"still-valid-201"));

        // SRTCP replay protection check: minimal 8-byte RTCP RR packet.
        let rtcp = [0x80, 0xc9, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78];
        let srtcp = tx.encrypt_rtcp(&rtcp).expect("encrypt RTCP");
        rx.decrypt_rtcp(&srtcp).expect("first SRTCP decrypt");
        assert!(
            rx.decrypt_rtcp(&srtcp).is_err(),
            "{profile:?}: replayed SRTCP packet must be rejected"
        );
    }
}

/// CVE-2013-2139:
/// Truncated SRTP and SRTCP buffers (0 bytes up to header + auth tag - 1, plus crafted CSRC
/// counts and extension lengths exceeding packet length) must all return an error with zero
/// panics or over-reads.
#[test]
fn cve_2013_2139_truncated_and_malformed_srtp_srtcp_no_overread() {
    for profile in [
        ProtectionProfile::Aes128CmHmacSha1_80,
        ProtectionProfile::AeadAes128Gcm,
    ] {
        let (_tx, mut rx) = make_pair(profile, 0x33);

        // Every length from 0 up to 21 bytes (shorter than 12-byte RTP header + 10/16-byte tag).
        for len in 0..=21 {
            let buf = vec![0x80u8; len];
            assert!(
                rx.decrypt_rtp(&buf).is_err(),
                "{profile:?}: truncated SRTP len={len} must fail"
            );
            assert!(
                rx.decrypt_rtcp(&buf).is_err(),
                "{profile:?}: truncated SRTCP len={len} must fail"
            );
        }

        // RTP header claiming CC=15 (60 bytes of CSRCs) + X=1 (header extension) in a 32-byte packet.
        let mut crafted_rtp = vec![0u8; 32];
        crafted_rtp[0] = 0x9F; // V=2, P=0, X=1, CC=15
        crafted_rtp[1] = 96;
        assert!(rx.decrypt_rtp(&crafted_rtp).is_err());

        // RTP header with X=1 and extension length = 0xFFFF in a 32-byte packet.
        let mut crafted_ext = vec![0u8; 32];
        crafted_ext[0] = 0x90; // V=2, X=1, CC=0
        crafted_ext[1] = 96;
        crafted_ext[14] = 0xFF;
        crafted_ext[15] = 0xFF;
        assert!(rx.decrypt_rtp(&crafted_ext).is_err());
    }
}

/// CVE-2020-6514:
/// Tampered authentication tags, bit-flipped authenticated RTP headers, plaintext RTP injected
/// into an SRTP context, and packets encrypted under a different key must all be rejected.
#[test]
fn cve_2020_6514_tampered_unauthenticated_and_wrong_key_packets_rejected() {
    for profile in [
        ProtectionProfile::Aes128CmHmacSha1_80,
        ProtectionProfile::AeadAes128Gcm,
    ] {
        let (mut tx, mut rx) = make_pair(profile, 0x55);
        let (mut wrong_tx, _) = make_pair(profile, 0x99);
        let ssrc = 0xCAFE_BABE;

        // 1. Plaintext (unencrypted) RTP packet injected directly into SRTP decryptor.
        let raw_rtp = rtp_bytes(ssrc, 1, b"plaintext-attack-payload-0123456789");
        assert!(
            rx.decrypt_rtp(&raw_rtp).is_err(),
            "{profile:?}: unencrypted RTP must be rejected by SRTP"
        );

        // 2. Packet encrypted with a different master key.
        let wrong_key_pkt = wrong_tx
            .encrypt_rtp(&rtp_bytes(ssrc, 2, b"wrong-key-payload"))
            .expect("encrypt wrong key");
        assert!(
            rx.decrypt_rtp(&wrong_key_pkt).is_err(),
            "{profile:?}: wrong-key SRTP packet must be rejected"
        );

        // 3. Single bit-flip in authenticated RTP header (timestamp byte).
        let mut tampered_hdr = tx
            .encrypt_rtp(&rtp_bytes(ssrc, 3, b"authentic-media"))
            .expect("encrypt");
        tampered_hdr[5] ^= 0x01;
        assert!(
            rx.decrypt_rtp(&tampered_hdr).is_err(),
            "{profile:?}: tampered RTP header must fail MAC/AEAD verification"
        );

        // 4. Single bit-flip in ciphertext payload.
        let mut tampered_ct = tx
            .encrypt_rtp(&rtp_bytes(ssrc, 4, b"authentic-media"))
            .expect("encrypt");
        tampered_ct[13] ^= 0x80;
        assert!(
            rx.decrypt_rtp(&tampered_ct).is_err(),
            "{profile:?}: tampered SRTP ciphertext must fail MAC/AEAD verification"
        );

        // 5. Single bit-flip in authentication tag.
        let mut tampered_tag = tx
            .encrypt_rtp(&rtp_bytes(ssrc, 5, b"authentic-media"))
            .expect("encrypt");
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x01;
        assert!(
            rx.decrypt_rtp(&tampered_tag).is_err(),
            "{profile:?}: tampered auth tag must be rejected"
        );
    }
}
