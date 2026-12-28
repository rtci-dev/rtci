//! Permanent CVE & security-audit regression tests for `rtci-whip`.

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use rtci_whip::client::Client;
use rtci_whip::link::{IceServer, Link};
use rtci_whip::sdpfrag::{MAX_SDPFRAG_BYTES, SdpFrag, SdpFragError};
use rtci_whip::server::Endpoint;
use rtci_whip::{
    APPLICATION_SDP, APPLICATION_TRICKLE_ICE_SDPFRAG, MAX_SDP_BYTES, Protocol, looks_like_sdp,
};
use url::Url;

const OFFER: &str = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:0\r\n";

#[test]
fn cve_2018_1000007_cross_origin_redirect_strips_bearer_token() {
    let client = Client::new(
        Protocol::Whip,
        Url::parse("https://origin.example.com/whip").unwrap(),
        Some("super-secret-bearer-token".to_owned()),
    );

    // Same-origin (including explicit default port 443) keeps the token.
    let same_origin =
        client.redirected(Url::parse("https://origin.example.com:443/whip/v2").unwrap());
    let same_req = same_origin.offer_request(OFFER).unwrap();
    assert_eq!(
        same_req.headers()[header::AUTHORIZATION],
        "Bearer super-secret-bearer-token"
    );

    // Cross-host, scheme downgrade, and port change MUST all strip the Bearer token.
    for cross_origin in [
        "https://attacker.example.net/whip",
        "http://origin.example.com/whip",
        "https://origin.example.com:8443/whip",
    ] {
        let redirected = client.redirected(Url::parse(cross_origin).unwrap());
        let req = redirected.offer_request(OFFER).unwrap();
        assert!(
            req.headers().get(header::AUTHORIZATION).is_none(),
            "Authorization header leaked across origin redirect to {cross_origin}"
        );
    }
}

#[test]
fn link_target_injection_is_rejected_and_stripped() {
    for evil in [
        "stun:a.example>; rel=\"evil\"",
        "stun:a.example;rel=evil",
        "stun:a.example, <https://evil.example>",
        "stun:a.example bad",
        "stun:a.example\r\nX-Injected: 1",
        "stun:a.example\x00null",
    ] {
        assert!(
            !Link::is_valid_target(evil),
            "Link::is_valid_target must reject {evil:?}"
        );
        let link = Link::new(evil, "ice-server");
        assert!(
            link.try_value().is_none(),
            "Link::try_value must reject {evil:?}"
        );
        let ice = IceServer::new(evil);
        assert!(ice.try_link_value().is_none());

        // Endpoint::created must omit injected Link headers entirely.
        let ep = Endpoint::new(Protocol::Whip, "/whip", "/whip/session/")
            .with_ice_servers(vec![ice])
            .with_extensions(vec![link.clone()]);
        let resp = ep.created("s1", OFFER, None);
        assert_eq!(resp.headers().get_all(header::LINK).iter().count(), 0);

        // Even direct Link::value() must never allow breaking out of `<...>`.
        let serialized = link.value();
        assert_eq!(serialized.matches('>').count(), 1);
        assert!(!serialized.contains('\r'));
        assert!(!serialized.contains('\n'));
    }
}

#[test]
fn sdp_and_sdpfrag_size_caps_reject_memory_bombs() {
    // SDP > 256 KiB rejected by looks_like_sdp and by Endpoint::parse with 413 Payload Too Large.
    let mut big_sdp = String::from(OFFER);
    big_sdp.push_str("a=pad:");
    big_sdp.push_str(&"X".repeat(MAX_SDP_BYTES + 1));
    big_sdp.push_str("\r\n");
    assert!(looks_like_sdp(big_sdp.as_bytes()).is_none());

    let ep = Endpoint::new(Protocol::Whip, "/whip", "/whip/session/");
    let post = Request::builder()
        .method(Method::POST)
        .uri("/whip")
        .header(header::CONTENT_TYPE, APPLICATION_SDP)
        .body(Bytes::from(big_sdp))
        .unwrap();
    let resp = ep.parse(&post).unwrap_err();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // SdpFrag > 64 KiB rejected by SdpFrag::parse with TooLarge and by Endpoint::parse with 413.
    let mut big_frag = String::from("m=audio 9 RTP/AVP 0\r\na=mid:0\r\na=pad:");
    big_frag.push_str(&"Y".repeat(MAX_SDPFRAG_BYTES + 1));
    big_frag.push_str("\r\n");
    assert!(matches!(
        SdpFrag::parse(big_frag.as_bytes()),
        Err(SdpFragError::TooLarge { .. })
    ));

    let patch = Request::builder()
        .method(Method::PATCH)
        .uri("/whip/session/s1")
        .header(header::CONTENT_TYPE, APPLICATION_TRICKLE_ICE_SDPFRAG)
        .body(Bytes::from(big_frag))
        .unwrap();
    let patch_resp = ep.parse(&patch).unwrap_err();
    assert_eq!(patch_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[test]
fn endpoint_problem_escapes_all_json_control_characters() {
    let ep = Endpoint::new(Protocol::Whip, "/whip", "/whip/session/");
    let tricky = "line1\nline2\r\t\x08\x0c\x00\x1f\"quoted\"\\slash";
    let resp = ep.bad_request(tricky);
    let body = std::str::from_utf8(resp.body()).unwrap();

    // No raw ASCII control characters (< 0x20) may appear in RFC 8259 JSON strings.
    assert!(
        !body.bytes().any(|b| b < 0x20),
        "raw control character leaked into problem+json body: {body:?}"
    );
    assert!(body.contains("\\n"));
    assert!(body.contains("\\r"));
    assert!(body.contains("\\t"));
    assert!(body.contains("\\b"));
    assert!(body.contains("\\f"));
    assert!(body.contains("\\u0000"));
    assert!(body.contains("\\u001f"));
    assert!(body.contains("\\\"quoted\\\""));
    assert!(body.contains("\\\\slash"));
}
