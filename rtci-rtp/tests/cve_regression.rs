//! Permanent Historical RTP / Video Codec Depacketizer CVE Regression Test Suite.
//!
//! Covers:
//! - **CVE-2022-2294**: WebRTC H.264 / video depacketizer heap corruption — FU-A end fragment
//!   type confusion (`is_nal_unit_type`, mismatch with start fragment, `F=1` forbidden bit),
//!   STAP-A length overflow, and `MAX_FUA_NALU_SIZE` bound.
//! - **CVE-2021-30551 / CVE-2023-4863**: Media parser integer overflow & OOM bounds —
//!   AV1 `Av1Depacketizer` & `split_temporal_unit` huge LEB128 `obu_size = u32::MAX` overflow
//!   (32-bit/WASM32 safety), `MAX_AV1_OBU_SIZE` cap, VP9 `split_superframe` crafted 4-byte
//!   `u32::MAX` frame size overflow & 0-size frame rejection, and truncated RTP/VP8/VP9/H.265
//!   header extension bounds.

use bytes::Bytes;
use rtci_rtp::codec::av1::{Av1Depacketizer, split_temporal_unit};
use rtci_rtp::codec::h264::{H264Packet, MAX_FUA_NALU_SIZE};
use rtci_rtp::codec::h265::H265Packet;
use rtci_rtp::codec::vp8::Vp8Packet;
use rtci_rtp::codec::vp9::{Vp9Packet, split_superframe};
use rtci_rtp::packet::Packet as RtpPacket;
use rtci_rtp::packetizer::Depacketizer;
use shared::marshal::Unmarshal;

/// CVE-2022-2294:
/// H.264 FU-A depacketizer must validate that continuation and end fragments match the start
/// fragment's validated NAL unit type (1..=23) and have `forbidden_zero_bit == 0` (`F == 0`).
/// A mismatched NAL type, an invalid NAL type (e.g. nested FU-A type 28), or `F == 1` on any
/// fragment must drop the partial reassembly instead of emitting a corrupted/smuggled NAL unit.
#[test]
fn cve_2022_2294_h264_fua_end_fragment_type_and_forbidden_bit_validation() {
    // 1. Start fragment is IDR (type 5), end fragment claims nested FU-A (type 28).
    let mut dep = H264Packet::default();
    let start = Bytes::from_static(&[0x7c, 0x85, 0xaa, 0xbb]); // F=0, NRI=3, FU-A; S=1, type=5
    assert!(dep.depacketize(&start).unwrap().is_empty());
    let evil_end_type28 = Bytes::from_static(&[0x7c, 0x5c, 0xcc, 0xdd]); // S=0, E=1, type=28!
    let out = dep.depacketize(&evil_end_type28).unwrap();
    assert!(
        out.is_empty(),
        "FU-A end fragment with invalid NAL type 28 must be dropped"
    );

    // 2. Start fragment is IDR (type 5), end fragment switches type to SPS (type 7).
    let mut dep = H264Packet::default();
    assert!(dep.depacketize(&start).unwrap().is_empty());
    let mismatched_end = Bytes::from_static(&[0x7c, 0x47, 0xcc, 0xdd]); // S=0, E=1, type=7 != 5
    let out = dep.depacketize(&mismatched_end).unwrap();
    assert!(
        out.is_empty(),
        "FU-A end fragment disagreeing with start fragment NAL type must be dropped"
    );

    // 3. Start fragment has F=0, end fragment sets forbidden_zero_bit (F=1, 0xfc).
    let mut dep = H264Packet::default();
    assert!(dep.depacketize(&start).unwrap().is_empty());
    let forbidden_end = Bytes::from_static(&[0xfc, 0x45, 0xcc, 0xdd]); // F=1!
    let out = dep.depacketize(&forbidden_end).unwrap();
    assert!(
        out.is_empty(),
        "FU-A end fragment with F=1 must drop the corrupted NAL unit"
    );

    // 4. Start fragment itself sets F=1 (0xfc) -> must be ignored together with its end fragment.
    let mut dep = H264Packet::default();
    let forbidden_start = Bytes::from_static(&[0xfc, 0x85, 0xaa, 0xbb]);
    let clean_end = Bytes::from_static(&[0x7c, 0x45, 0xcc, 0xdd]);
    assert!(dep.depacketize(&forbidden_start).unwrap().is_empty());
    assert!(dep.depacketize(&clean_end).unwrap().is_empty());

    // 5. Genuine matching start + end fragments with F=0 still reassemble properly.
    let mut dep = H264Packet::default();
    assert!(dep.depacketize(&start).unwrap().is_empty());
    let out = dep.depacketize(&clean_end).unwrap();
    assert_eq!(&out[..], &[0, 0, 0, 1, 0x65, 0xaa, 0xbb, 0xcc, 0xdd]);

    // 6. Unbounded FU-A chain is capped at MAX_FUA_NALU_SIZE.
    let mut dep = H264Packet::default();
    let mut frag_start = vec![0x7c, 0x85];
    frag_start.extend_from_slice(&[0x11; 4096]);
    dep.depacketize(&Bytes::from(frag_start)).unwrap();
    let mut frag_mid = vec![0x7c, 0x05];
    frag_mid.extend_from_slice(&[0x22; 4096]);
    let frag_mid = Bytes::from(frag_mid);
    let mut capped = false;
    for _ in 0..(MAX_FUA_NALU_SIZE / 4096 + 4) {
        if dep.depacketize(&frag_mid).is_err() {
            capped = true;
            break;
        }
    }
    assert!(
        capped,
        "FU-A reassembly must be bounded at MAX_FUA_NALU_SIZE"
    );
}

/// CVE-2021-30551 / CVE-2023-4863:
/// AV1 depacketizer and temporal unit splitter must safely reject huge LEB128 sizes
/// (`u32::MAX` = `FF FF FF FF 0F`), truncated headers, and unbounded fragment chains without
/// integer overflow on 32-bit/64-bit targets or OOM.
#[test]
fn cve_2021_30551_av1_leb128_overflow_and_fragment_bounds() {
    // 1. AV1 OBU with has_size_field=1 and LEB128 obu_size = u32::MAX (0xFFFF_FFFF).
    let mut dep = Av1Depacketizer::new();
    let overflow_obu = Bytes::from_static(&[
        0x10, // Aggregation header: W=1
        0x32, // Frame OBU, no ext, has_size_field=1
        0xFF, 0xFF, 0xFF, 0xFF, 0x0F, // LEB128 = 0xFFFF_FFFF (u32::MAX)
        0x01, 0x02,
    ]);
    assert!(
        dep.depacketize(&overflow_obu).is_err(),
        "AV1 OBU with obu_size = u32::MAX must fail cleanly"
    );

    // 2. AV1 temporal unit splitter with obu_size = u32::MAX.
    let overflow_tu = Bytes::from_static(&[
        0x32, // Frame OBU, no ext, has_size_field=1
        0xFF, 0xFF, 0xFF, 0xFF, 0x0F, // LEB128 = u32::MAX
        0xAA,
    ]);
    assert!(
        split_temporal_unit(&overflow_tu).is_err(),
        "split_temporal_unit must reject u32::MAX OBU size without overflow"
    );

    // 3. Unbounded AV1 fragment chain hits the 4 MiB MAX_AV1_OBU_SIZE cap.
    const MAX_AV1_OBU_SIZE_CAP: usize = 4 * 1024 * 1024;
    let mut dep = Av1Depacketizer::new();
    let mut first = vec![0x50, 0x30];
    first.extend_from_slice(&[0xab; 4096]);
    dep.depacketize(&Bytes::from(first)).unwrap();
    let mut cont = vec![0xd0];
    cont.extend_from_slice(&[0xcd; 4096]);
    let cont = Bytes::from(cont);
    let mut capped = false;
    for _ in 0..(MAX_AV1_OBU_SIZE_CAP / 4096 + 4) {
        if dep.depacketize(&cont).is_err() {
            capped = true;
            break;
        }
    }
    assert!(capped, "AV1 reassembly must be bounded at MAX_AV1_OBU_SIZE");
}

/// CVE-2023-4863:
/// VP9 `split_superframe` must reject crafted superframe indices declaring 4-byte `u32::MAX`
/// frame sizes (which could wrap `offset + size` on 32-bit/WASM32), zero-sized frames, and
/// mismatched total lengths; VP8/VP9/H.265/RTP parsers must never panic on truncated inputs.
#[test]
fn cve_2023_4863_vp9_superframe_overflow_and_codec_parser_bounds() {
    // 1. VP9 superframe index with 2 frames, 4 bytes per size:
    //    marker = 0b110_11_001 = 0xD9 (bytes_per_size=4, frames=2)
    //    frame 0 size = 4, frame 1 size = 0xFFFF_FFFC (would wrap offset + size to 0 on 32-bit!)
    let mut crafted = vec![0x11, 0x22, 0x33, 0x44];
    crafted.push(0xD9); // opening marker
    crafted.extend_from_slice(&4u32.to_le_bytes());
    crafted.extend_from_slice(&0xFFFF_FFFCu32.to_le_bytes());
    crafted.push(0xD9); // closing marker
    assert!(
        split_superframe(&Bytes::from(crafted)).is_err(),
        "VP9 superframe with wrapping u32 frame size must be rejected"
    );

    // 2. VP9 superframe with 0-byte frame size.
    let zero_frame = Bytes::from_static(&[0xAA, 0xC1, 0x00, 0x01, 0xC1]);
    assert!(split_superframe(&zero_frame).is_err());

    // 3. Truncated / malformed payloads across RTP, VP8, VP9, and H.265 must never panic.
    let malformed: &[&[u8]] = &[
        &[],
        &[0x80],
        &[0xFF, 0xFF, 0xFF, 0xFF],
        &[
            0x90, 0x60, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1, 0xBE, 0xDE, 0xFF, 0xFF,
        ],
        &[0x18, 0x00, 0x00, 0x65], // H.264 STAP-A with 0-length entry
        &[0x60, 0x01, 0x00, 0x00, 0x26, 0x01], // H.265 AP with 0-length entry
        &[0x62, 0x01, 0x80, 0xFF], // H.265 FU truncated
    ];
    for raw in malformed {
        let mut slice = *raw;
        let _ = RtpPacket::unmarshal(&mut slice);
        let b = Bytes::copy_from_slice(raw);
        let _ = Vp8Packet::default().depacketize(&b);
        let _ = Vp9Packet::default().depacketize(&b);
        let _ = H265Packet::default().depacketize(&b);
        let _ = H264Packet::default().depacketize(&b);
    }
}
