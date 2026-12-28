//! Permanent CVE & security-audit regression tests for `rtci-sfu`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci_sfu::SfuError;
use rtci_sfu::cascade::CascadeControl;
use rtci_sfu::http::SfuHttp;
use rtci_sfu::sfu::{Sfu, SfuConfig};
use rtci_sfu::vp8::Vp8Ids;

fn make_offer(now: Instant) -> String {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs().unwrap();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(now)
        .unwrap();
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, None)
        .unwrap();
    pc.create_offer(None).unwrap().sdp
}

#[test]
fn sfu_session_ids_and_etags_are_unpredictable_128_bit_random() {
    let now = Instant::now();
    let offer = make_offer(now);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000);

    let mut sfu1 = Sfu::new(SfuConfig::new(addr));
    let mut sfu2 = Sfu::new(SfuConfig::new(addr));

    let c1 = sfu1.publish(now, &offer).unwrap();
    let c2 = sfu2.publish(now, &offer).unwrap();

    // Must not use predictable sequential "p1" / "p1-1" identifiers.
    assert_ne!(c1.id, "p1");
    assert_ne!(c1.id, c2.id);
    assert_ne!(c1.etag, c2.etag);
    assert!(
        c1.id.len() >= 34 && c1.id.starts_with("p-"),
        "expected 128-bit hex session id with `p-` prefix, got {:?}",
        c1.id
    );
    assert!(
        c1.etag.value().len() == 32 && !c1.etag.value().contains(&c1.id),
        "ETag must be an independent 128-bit random value, got {:?}",
        c1.etag
    );
}

#[test]
fn sfu_http_enforces_separate_publish_and_subscribe_tokens_in_constant_time() {
    let now = Instant::now();
    let offer = make_offer(now);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50001);
    let mut sfu = Sfu::new(SfuConfig::new(addr));

    let http = SfuHttp::with_tokens(
        vec![],
        Some("pub-secret-token-123".to_owned()),
        Some("sub-secret-token-456".to_owned()),
    );

    // Subscribe token must be rejected on /whip (401).
    let wrong_pub = Request::builder()
        .method(Method::POST)
        .uri("/whip")
        .header(header::CONTENT_TYPE, "application/sdp")
        .header(header::AUTHORIZATION, "Bearer sub-secret-token-456")
        .body(Bytes::from(offer.clone()))
        .unwrap();
    assert_eq!(
        http.handle(&mut sfu, now, &wrong_pub).status(),
        StatusCode::UNAUTHORIZED
    );

    // Valid publish token succeeds on /whip (201).
    let good_pub = Request::builder()
        .method(Method::POST)
        .uri("/whip")
        .header(header::CONTENT_TYPE, "application/sdp")
        .header(header::AUTHORIZATION, "Bearer pub-secret-token-123")
        .body(Bytes::from(offer.clone()))
        .unwrap();
    assert_eq!(
        http.handle(&mut sfu, now, &good_pub).status(),
        StatusCode::CREATED
    );

    // Publish token must be rejected on /whep (401).
    let wrong_sub = Request::builder()
        .method(Method::POST)
        .uri("/whep")
        .header(header::CONTENT_TYPE, "application/sdp")
        .header(header::AUTHORIZATION, "Bearer pub-secret-token-123")
        .body(Bytes::from(offer.clone()))
        .unwrap();
    assert_eq!(
        http.handle(&mut sfu, now, &wrong_sub).status(),
        StatusCode::UNAUTHORIZED
    );

    // Valid subscribe token passes auth on /whep (409 Not Live since publisher hasn't sent media yet).
    let good_sub = Request::builder()
        .method(Method::POST)
        .uri("/whep")
        .header(header::CONTENT_TYPE, "application/sdp")
        .header(header::AUTHORIZATION, "Bearer sub-secret-token-456")
        .body(Bytes::from(offer))
        .unwrap();
    assert_eq!(
        http.handle(&mut sfu, now, &good_sub).status(),
        StatusCode::CONFLICT
    );
}

#[test]
fn vp8_ids_write_on_short_slice_never_panics() {
    let full = [0x90u8, 0xe0, 0x80 | 0x12, 0x34, 0x56, 0x20, 0xaa];
    let ids = Vp8Ids::read(&full).unwrap();
    assert_eq!(ids.picture_id, Some((0x1234, true)));
    assert_eq!(ids.tl0_pic_idx, Some(0x56));

    // Calling write on empty or truncated slices must not panic.
    let mut empty: [u8; 0] = [];
    ids.write(&mut empty, 0x0001, 0x02);

    let mut short = [0x90u8, 0xe0, 0x80];
    ids.write(&mut short, 0x0001, 0x02);
    assert_eq!(short, [0x90, 0xe0, 0x80]);

    // 7-bit picture_id with truncated buffer.
    let short7_src = [0x90u8, 0x80, 0x05];
    let ids7 = Vp8Ids::read(&short7_src).unwrap();
    let mut tiny = [0x90u8];
    ids7.write(&mut tiny, 0x7F, 0x01);
    assert_eq!(tiny, [0x90]);
}

#[test]
fn cascade_control_rejects_tab_newline_and_nul_injection() {
    let evil_ann = CascadeControl::TrackAnnounce {
        track_id: "trk\t999\t96\tvideo".to_owned(),
        ssrc: 1,
        payload_type: 96,
        kind: "video\r\nPLI\t42".to_owned(),
    };
    assert!(matches!(
        evil_ann.try_encode(),
        Err(SfuError::InvalidCascadeControl(_))
    ));

    let evil_rem = CascadeControl::TrackRemove {
        track_id: "trk\nREM\tother".to_owned(),
    };
    assert!(matches!(
        evil_rem.try_encode(),
        Err(SfuError::InvalidCascadeControl(_))
    ));

    // Infallible encode() sanitizes delimiters so decode() sees exact field count.
    let sanitized = evil_ann.encode();
    assert!(!sanitized.contains(&b'\r'));
    assert!(!sanitized.contains(&b'\n'));
    assert_eq!(
        sanitized.iter().filter(|&&b| b == b'\t').count(),
        4,
        "ANN message must contain exactly 4 tab delimiters"
    );

    // Raw injected wire payloads with trailing fields or newlines are rejected by decode().
    assert!(CascadeControl::decode(b"REM\ttrack1\textra").is_none());
    assert!(CascadeControl::decode(b"PLI\t42\nREM\ttrack1").is_none());
}
