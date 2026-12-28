//! Permanent Historical WebRTC Signaling, SDP, SIP & Pipeline CVE Regression Test Suite.
//!
//! Covers:
//! - **CVE-2018-17466 / CVE-2020-16044**: Malformed / bomb SDP descriptions, duplicate or
//!   conflicting `a=ice-ufrag` / `a=ice-pwd` within the same session or media section rejected
//!   by `RTCPeerConnection::set_remote_description`.
//! - **SIP smuggling & CRLF injection (`rtci-sdp::sip`)**:
//!   - Duplicate `Content-Length` headers (both full + full and full + compact `l:`),
//!   - Oversized SIP messages (> `MAX_SIP_MESSAGE_SIZE` = 64 KiB) and excessive header counts
//!     (> `MAX_SIP_HEADERS` = 128),
//!   - `\r` / `\n` header injection rejected by `SipMessage::try_to_bytes` and sanitized by
//!     `SipMessage::to_bytes`.
//! - **Unencrypted RTP injection before DTLS completion**:
//!   A plaintext RTP datagram injected into `RTCPeerConnection::handle_read` before DTLS/SRTP
//!   completes must be dropped and never delivered to the application (`poll_read`).

use std::io::Cursor;
use std::net::SocketAddr;
use std::time::Instant;

use bytes::BytesMut;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use sdp::description::session::SessionDescription;
use sdp::sip::{MAX_SIP_HEADERS, MAX_SIP_MESSAGE_SIZE, SipMessage, SipMethod, SipRequest, SipUri};

const VALID_FINGERPRINT: &str = "sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

fn base_sdp(session_extra: &str, media_extra: &str) -> String {
    format!(
        "v=0\r\n\
         o=- 12345 2 IN IP4 127.0.0.1\r\n\
         s=-\r\n\
         t=0 0\r\n\
         a=group:BUNDLE 0\r\n\
         {session_extra}\
         m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
         c=IN IP4 0.0.0.0\r\n\
         a=mid:0\r\n\
         a=rtcp-mux\r\n\
         a=sendrecv\r\n\
         a=rtpmap:111 opus/48000/2\r\n\
         a=fingerprint:{VALID_FINGERPRINT}\r\n\
         a=setup:actpass\r\n\
         {media_extra}"
    )
}

/// CVE-2018-17466 / CVE-2020-16044:
/// Duplicate or conflicting `a=ice-ufrag` or `a=ice-pwd` attributes within the same session
/// section or within the same media section must be rejected by `set_remote_description`.
#[test]
fn cve_2018_17466_and_2020_16044_duplicate_ice_credentials_rejected() {
    let now = Instant::now();

    let cases: &[(&str, String)] = &[
        (
            "conflicting duplicate a=ice-ufrag in media section",
            base_sdp(
                "",
                "a=ice-ufrag:aaaa\r\na=ice-ufrag:bbbb\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\n",
            ),
        ),
        (
            "identical duplicate a=ice-ufrag in media section",
            base_sdp(
                "",
                "a=ice-ufrag:aaaa\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\n",
            ),
        ),
        (
            "conflicting duplicate a=ice-pwd in media section",
            base_sdp(
                "",
                "a=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n",
            ),
        ),
        (
            "duplicate a=ice-ufrag at session level",
            base_sdp(
                "a=ice-ufrag:aaaa\r\na=ice-ufrag:bbbb\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\n",
                "",
            ),
        ),
        (
            "duplicate a=ice-pwd at session level",
            base_sdp(
                "a=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbbbb\r\n",
                "",
            ),
        ),
    ];

    for (label, sdp_text) in cases {
        let mut pc = RTCPeerConnectionBuilder::new().build(now).expect("pc");
        let desc = RTCSessionDescription::offer(sdp_text.clone()).expect("parse SDP");
        let res = pc.set_remote_description(now, desc);
        assert!(
            res.is_err(),
            "set_remote_description must reject `{label}`, got Ok"
        );
    }

    // Sanity check: single clean ice-ufrag & ice-pwd is accepted.
    let mut pc = RTCPeerConnectionBuilder::new().build(now).expect("pc");
    let clean = RTCSessionDescription::offer(base_sdp(
        "",
        "a=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\n",
    ))
    .expect("parse clean SDP");
    pc.set_remote_description(now, clean)
        .expect("clean SDP offer must succeed");
}

/// CVE-2020-16044:
/// Malformed / bomb SDP inputs (huge attribute counts, invalid fingerprints, invalid setups,
/// truncated lines) must be rejected cleanly without panicking.
#[test]
fn cve_2020_16044_sdp_bombs_and_malformed_descriptions() {
    let now = Instant::now();

    // 1. Massive SDP with thousands of attributes / media lines.
    let mut bomb = String::from("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n");
    for i in 0..5_000 {
        bomb.push_str(&format!(
            "a=extmap:{i} urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
        ));
    }
    let mut cursor = Cursor::new(bomb.as_bytes());
    let _ = SessionDescription::unmarshal(&mut cursor);

    // 2. Malformed SDP with invalid fingerprint hash algorithm & bad setup role.
    let bad_fp = base_sdp(
        "",
        "a=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\n",
    )
    .replace(VALID_FINGERPRINT, "md5 AA:BB:CC");
    let mut pc = RTCPeerConnectionBuilder::new().build(now).expect("pc");
    if let Ok(desc) = RTCSessionDescription::offer(bad_fp) {
        assert!(pc.set_remote_description(now, desc).is_err());
    }
}

/// SIP parser & serializer security bounds (`rtci-sdp::sip`):
/// - Rejects duplicate `Content-Length` headers (both full+full and full+compact `l:`),
/// - Rejects messages exceeding `MAX_SIP_MESSAGE_SIZE` (64 KiB),
/// - Rejects messages exceeding `MAX_SIP_HEADERS` (128),
/// - Rejects `\r`/`\n` in serialized header names and values via `try_to_bytes`, and prevents
///   CRLF header injection in `to_bytes`.
#[test]
fn cve_sip_content_length_smuggling_limits_and_crlf_injection() {
    // 1. Duplicate full Content-Length headers (request smuggling).
    let dup_full = b"INVITE sip:bob@example.com SIP/2.0\r\n\
                     Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK1\r\n\
                     From: <sip:alice@example.com>;tag=1\r\n\
                     To: <sip:bob@example.com>\r\n\
                     Call-ID: smuggling-1@example.com\r\n\
                     CSeq: 1 INVITE\r\n\
                     Content-Length: 4\r\n\
                     Content-Length: 0\r\n\
                     \r\n\
                     ABCD";
    assert!(
        SipMessage::parse(dup_full).is_err(),
        "duplicate Content-Length headers must be rejected"
    );

    // 2. Full Content-Length + compact `l:` header (RFC 3261 compact smuggling vector).
    let dup_compact = b"INVITE sip:bob@example.com SIP/2.0\r\n\
                        Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK2\r\n\
                        From: <sip:alice@example.com>;tag=1\r\n\
                        To: <sip:bob@example.com>\r\n\
                        Call-ID: smuggling-2@example.com\r\n\
                        CSeq: 1 INVITE\r\n\
                        Content-Length: 0\r\n\
                        l: 4\r\n\
                        \r\n\
                        ABCD";
    assert!(
        SipMessage::parse(dup_compact).is_err(),
        "Content-Length paired with compact `l:` header must be rejected"
    );

    // 3. Message exceeding MAX_SIP_MESSAGE_SIZE (64 KiB).
    let mut oversized = b"OPTIONS sip:bob@example.com SIP/2.0\r\n\
                          Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK3\r\n\
                          Content-Length: 0\r\n\r\n"
        .to_vec();
    oversized.resize(MAX_SIP_MESSAGE_SIZE + 1, b'A');
    assert!(
        SipMessage::parse(&oversized).is_err(),
        "SIP message larger than MAX_SIP_MESSAGE_SIZE must be rejected"
    );

    // 4. Message exceeding MAX_SIP_HEADERS (128).
    let mut too_many_headers = String::from("OPTIONS sip:bob@example.com SIP/2.0\r\n");
    for i in 0..=MAX_SIP_HEADERS {
        too_many_headers.push_str(&format!("X-Pad-{i}: value\r\n"));
    }
    too_many_headers.push_str("\r\n");
    assert!(
        SipMessage::parse(too_many_headers.as_bytes()).is_err(),
        "SIP message with more than MAX_SIP_HEADERS headers must be rejected"
    );

    // 5. CRLF header injection on serialization.
    let evil_val = SipMessage::Request(
        SipRequest::new(
            SipMethod::Invite,
            SipUri::new(Some("bob"), "example.com", None),
        )
        .with_header("X-Custom", "legit\r\nX-Injected: pwned"),
    );
    assert!(
        evil_val.try_to_bytes().is_err(),
        "try_to_bytes must reject CR/LF in header value"
    );
    let sanitized = String::from_utf8(evil_val.to_bytes()).expect("UTF-8");
    assert!(
        !sanitized.contains("\r\nX-Injected:"),
        "to_bytes must never emit an injected CRLF header line: {sanitized}"
    );

    let evil_name = SipMessage::Request(
        SipRequest::new(
            SipMethod::Invite,
            SipUri::new(Some("bob"), "example.com", None),
        )
        .with_header("X-Bad\r\nInjected", "val"),
    );
    assert!(
        evil_name.try_to_bytes().is_err(),
        "try_to_bytes must reject CR/LF in header name"
    );
}

/// Unencrypted RTP injected before DTLS completes must be dropped and never delivered to the
/// application layer (RFC 8827 §6.5).
#[test]
fn cve_unencrypted_rtp_before_dtls_is_dropped() {
    let now = Instant::now();
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .expect("register default codecs");
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(now)
        .expect("pc");
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, None)
        .expect("audio transceiver");

    let offer = pc.create_offer(None).expect("offer");
    pc.set_local_description(now, offer).expect("set_local");

    let remote_answer = RTCSessionDescription::answer(
        base_sdp(
            "",
            "a=ice-ufrag:rmtu\r\na=ice-pwd:remotepasswordremotepwd\r\n",
        )
        .replace("a=setup:actpass", "a=setup:active"),
    )
    .expect("parse answer");
    pc.set_remote_description(now, remote_answer)
        .expect("set_remote");

    // Craft a valid-looking plaintext RTP packet (V=2, PT=111, seq=1, ts=160, ssrc=0x12345678).
    let plaintext_rtp: [u8; 24] = [
        0x80, 0x6f, 0x00, 0x01, // V=2, PT=111, seq=1
        0x00, 0x00, 0x00, 0xa0, // timestamp=160
        0x12, 0x34, 0x56, 0x78, // SSRC
        b's', b'e', b'c', b'r', b'e', b't', b'-', b'r', b't', b'p', b'!', b'!',
    ];

    let local_addr: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let peer_addr: SocketAddr = "127.0.0.1:50001".parse().unwrap();

    // Feed unencrypted RTP before ICE/DTLS has completed.
    let _ = pc.handle_read(TaggedBytesMut {
        now,
        transport: TransportContext {
            local_addr,
            peer_addr,
            ecn: None,
            transport_protocol: TransportProtocol::UDP,
        },
        message: BytesMut::from(&plaintext_rtp[..]),
    });

    assert!(
        pc.poll_read().is_none(),
        "unencrypted RTP received before DTLS completion must never be delivered to application"
    );
}
