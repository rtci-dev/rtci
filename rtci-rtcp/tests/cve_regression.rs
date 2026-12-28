//! Permanent Historical RTCP / TWCC Parser CVE Regression Test Suite.
//!
//! Covers:
//! - **CVE-2022-2294 / TWCC OOM & loop bombs**: `TransportLayerCc` packets declaring
//!   `packet_status_count = 65_535` in a tiny packet, run-length chunks with `run_length = 0`,
//!   status vector overflows, and truncated recv-delta sections.
//! - **Compound RTCP / XR / REMB / SDES / NACK parser bounds**: zero/undersized lengths,
//!   padding larger than packet body, XR RLE block bombs, and oversized SDES item lengths
//!   rejected cleanly without OOM, infinite loops, or panics.

use bytes::Bytes;
use rtci_rtcp::packet;
use rtci_rtcp::transport_feedbacks::transport_layer_cc::TransportLayerCc;
use shared::marshal::Unmarshal;

/// CVE-2022-2294 & TWCC OOM / infinite-loop vectors:
/// Crafted Transport-Wide Congestion Control (TWCC, PT=205, FMT=15) packets with:
/// - `packet_status_count = 65_535` inside a 24-byte packet (OOM vector),
/// - Run-length chunk with `run_length == 0` (infinite loop vector),
/// - Status vector chunk claiming more symbols than remaining deltas,
/// - Truncated base sequence / reference time headers —
///
/// must all fail cleanly in bounded time and memory.
#[test]
fn cve_2022_2294_rtcp_twcc_oom_and_infinite_loop_guards() {
    // 1. TWCC claiming packet_status_count = 65_535 with only one 2-byte chunk.
    let twcc_oom = [
        0x8f, 0xcd, 0x00, 0x05, // V=2, FMT=15 (TWCC), PT=205, len=5 (24 bytes)
        0x11, 0x22, 0x33, 0x44, // sender SSRC
        0x55, 0x66, 0x77, 0x88, // media SSRC
        0x00, 0x01, // base_seq = 1
        0xff, 0xff, // packet_status_count = 65_535!
        0x00, 0x00, 0x01, 0x00, // ref_time + fb_pkt_count
        0x00, 0x01, 0x00, 0x00, // run-length=1 + padding
    ];
    let mut buf = Bytes::copy_from_slice(&twcc_oom);
    assert!(
        TransportLayerCc::unmarshal(&mut buf).is_err(),
        "TWCC with packet_status_count = 65535 in tiny buffer must be rejected"
    );

    // 2. TWCC with run-length chunk declaring run_length = 0 (infinite-loop vector).
    let twcc_zero_run = [
        0x8f, 0xcd, 0x00, 0x05, // V=2, FMT=15, PT=205, len=5
        0x11, 0x22, 0x33, 0x44, // sender SSRC
        0x55, 0x66, 0x77, 0x88, // media SSRC
        0x00, 0x01, // base_seq
        0x00, 0x0a, // packet_status_count = 10
        0x00, 0x00, 0x01, 0x00, // ref_time + fb_pkt_count
        0x00, 0x00, // run-length chunk: type=0, symbol=0, run_length=0!
        0x00, 0x00,
    ];
    let mut buf = Bytes::copy_from_slice(&twcc_zero_run);
    assert!(
        TransportLayerCc::unmarshal(&mut buf).is_err(),
        "TWCC with zero run-length chunk must fail without looping"
    );

    // 3. TWCC claiming 10 received packets (2-bit large deltas) with 0 delta bytes.
    let twcc_missing_deltas = [
        0x8f, 0xcd, 0x00, 0x05, // len=5
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x01, 0x00, 0x0a, // count=10
        0x00, 0x00, 0x01, 0x00, 0x40, 0x0a, // run-length=10, symbol=LargeDelta (2)
        0x00, 0x00, // only 2 bytes left, need 20 bytes of deltas!
    ];
    let mut buf = Bytes::copy_from_slice(&twcc_missing_deltas);
    assert!(TransportLayerCc::unmarshal(&mut buf).is_err());

    // 4. Truncated TWCC headers (every length 0..20).
    for len in 0..20 {
        let mut raw = vec![0x8f, 0xcd, 0x00, 0x03];
        raw.resize(len, 0);
        let mut slice = Bytes::from(raw);
        let _ = TransportLayerCc::unmarshal(&mut slice);
    }
}

/// Compound RTCP, XR (RFC 3611), REMB, SDES, and NACK malformed packet bounds:
/// Ensures padding > packet length, RTCP length > buffer, XR block length overflow, REMB
/// SSRC count overflow, and truncated SDES items never panic or allocate unbounded memory.
#[test]
fn cve_rtcp_compound_xr_remb_sdes_malformed_bounds() {
    let bad_datagrams: &[&[u8]] = &[
        // Empty and sub-header
        &[],
        &[0x80, 0xc8, 0x00],
        // P=1 with padding byte 0xFF larger than 8-byte packet
        &[0xa0, 0xc9, 0x00, 0x01, 0x00, 0x00, 0x00, 0xff],
        // P=1 with padding byte 0 (RFC 3550 invalid padding)
        &[0xa0, 0xc9, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00],
        // Declared RTCP length 0xFFFF in 8-byte buffer
        &[0x80, 0xc8, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00],
        // REMB (PT=206, FMT=15) claiming 255 SSRCs in a 20-byte packet
        &[
            0x8f, 0xce, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00, b'R', b'E',
            b'M', b'B', 0xff, 0x00, 0x00, 0x01,
        ],
        // SDES with item length 255 in a 12-byte packet
        &[
            0x81, 0xca, 0x00, 0x02, 0x11, 0x22, 0x33, 0x44, 0x01, 0xff, 0x41, 0x42,
        ],
        // XR (PT=207) with Loss RLE block declaring block_length = 0xFFFF
        &[
            0x80, 0xcf, 0x00, 0x03, 0x11, 0x22, 0x33, 0x44, 0x01, 0x00, 0xff, 0xff, 0x00, 0x00,
            0x00, 0x00,
        ],
        // NACK (PT=205, FMT=1) truncated mid-FCI
        &[
            0x81, 0xcd, 0x00, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        ],
    ];

    for raw in bad_datagrams {
        let mut buf = Bytes::copy_from_slice(raw);
        // Must never panic or OOM; malformed compound packets return Err (or ignore bad sub-blocks cleanly).
        let _ = packet::unmarshal(&mut buf);
    }
}
