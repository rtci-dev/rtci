#![warn(rust_2018_idioms)]
#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! WHIP and WHEP for any HTTP stack.
//!
//! WHIP, the WebRTC-HTTP Ingestion Protocol ([RFC 9725]), and WHEP, the WebRTC-HTTP Egress
//! Protocol ([draft-ietf-wish-whep-05]), carry a WebRTC offer/answer over HTTP: the client POSTs
//! an SDP offer to an *endpoint* and gets an SDP answer back with the URL of the *session*
//! (`Location`); it PATCHes that session with ICE candidates (trickle ICE) or new ICE
//! credentials (an ICE restart) in `application/trickle-ice-sdpfrag` bodies ([RFC 8840]),
//! guarded by entity-tags, and DELETEs it to hang up.
//!
//! This crate is the HTTP half and nothing else (`#![forbid(unsafe_code)]`, zero server/client
//! framework coupling, zero WebRTC engine coupling). Its types read an [`http::Request`] or
//! [`http::Response`] and build the other, so any server framework (`axum`, `hyper`, `actix`,
//! ...) or client (`hyper`, `reqwest`, ...) can carry them alongside [`rtci`](https://docs.rs/rtci)
//! or any other WebRTC stack.
//!
//! # Architecture & Modules
//!
//! * [`server::Endpoint`] — Reads what a WHIP / WHEP endpoint or session receives
//!   ([`server::ServerRequest`]), answers what it can answer alone (CORS preflight, `HEAD`
//!   discovery, `GET`, wrong methods, wrong media types, a missing or refused bearer token) and
//!   builds the responses the protocol defines (`201 Created` with `Location`, `ETag` and the ICE
//!   server `Link`s; `204` for trickle; `200` with a new `ETag` for an ICE restart; `406` with a
//!   WHEP counter-offer; `409` with `Retry-After`; `428` / `412` for the preconditions).
//! * [`client::Client`] and [`client::Session`] — Builds the requests a WHIP client or WHEP
//!   player sends and parses responses (the session URL, its entity-tag, ICE servers,
//!   extensions, counter-offers, and redirects).
//! * [`sdpfrag::SdpFrag`] — Parses and writes `application/trickle-ice-sdpfrag` bodies.
//! * [`link::IceServer`] — Parses and formats `Link: <stun:...>; rel="ice-server"` headers
//!   (RFC 9725 section 4.6).
//! * [`etag`] — Strong entity-tags and `If-Match` validation (RFC 9110 section 13.1.1).
//!
//! # Cargo Feature Flags
//!
//! This crate has no optional Cargo features; all server, client, `Link`, `ETag`, and
//! `sdpfrag` helpers are compiled unconditionally.
//!
//! # Quick Start
//!
//! Parse an incoming WHIP `POST` offer and build the RFC 9725 `201 Created` response:
//!
//! ```
//! use http::{Request, StatusCode, header};
//! use rtci_whip::etag::EntityTag;
//! use rtci_whip::server::{Endpoint, ServerRequest};
//! use rtci_whip::{APPLICATION_SDP, Protocol};
//!
//! let endpoint = Endpoint::new(Protocol::Whip, "/whip", "/whip/session/");
//! let req = Request::post("/whip")
//!     .header(header::CONTENT_TYPE, APPLICATION_SDP)
//!     .body("v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n")
//!     .unwrap();
//!
//! match endpoint.parse(&req) {
//!     Ok(ServerRequest::Offer { offer }) => {
//!         assert!(offer.starts_with("v=0"));
//!         let etag = EntityTag::new("rev-1").unwrap();
//!         let resp = endpoint.created("sess-42", "v=0\r\n", Some(&etag));
//!         assert_eq!(resp.status(), StatusCode::CREATED);
//!         assert_eq!(resp.headers()[header::LOCATION], "/whip/session/sess-42");
//!     }
//!     other => panic!("unexpected parse result: {other:?}"),
//! }
//! ```
//!
//! # See Also
//!
//! - [`rtci`](https://docs.rs/rtci) — Core sans-I/O WebRTC peer connection engine
//! - [`rtci-sfu`](https://docs.rs/rtci-sfu) — Sans-I/O SFU with built-in WHIP/WHEP adapter
//! - [rtci.dev](https://rtci.dev) — Documentation site and guides
//!
//! [RFC 9725]: https://www.rfc-editor.org/rfc/rfc9725
//! [draft-ietf-wish-whep-05]: https://datatracker.ietf.org/doc/draft-ietf-wish-whep/05/
//! [RFC 8840]: https://www.rfc-editor.org/rfc/rfc8840

pub mod client;
pub mod etag;
pub mod link;
pub mod sdpfrag;
pub mod server;

#[cfg(test)]
mod client_test;
#[cfg(test)]
mod etag_test;
#[cfg(test)]
mod link_test;
#[cfg(test)]
mod sdpfrag_test;
#[cfg(test)]
mod server_test;

/// The media type of an SDP offer or answer (RFC 9725 section 4.2).
pub const APPLICATION_SDP: &str = "application/sdp";
/// The media type of a trickle ICE or ICE restart body (RFC 8840 section 9, RFC 9725
/// section 4.3.1).
pub const APPLICATION_TRICKLE_ICE_SDPFRAG: &str = "application/trickle-ice-sdpfrag";
/// The URN a WHEP endpoint names in its `HEAD` response's `Link: <...>; rel="profile"`
/// (draft-ietf-wish-whep-05 section 4.2).
pub const WHEP_PROFILE_URN: &str = "urn:ietf:params:whep";
/// The `rel` of an ICE server `Link` (RFC 9725 sections 4.6 and 6.1).
pub const ICE_SERVER_REL: &str = "ice-server";

/// Which of the two protocols an endpoint or client speaks. They share the session model;
/// they differ in direction and in what WHEP adds (the `HEAD` discovery, the server
/// counter-offer, `409 Conflict` before the stream is live).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// Ingestion: the client sends media (RFC 9725).
    Whip,
    /// Egress: the client, a player, receives media (draft-ietf-wish-whep-05).
    Whep,
}

/// The media type of a `Content-Type` value, without parameters, in lower case.
pub fn media_type(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Whether the request or response headers say the body is of `expected` media type
/// (parameters ignored, case-insensitive: RFC 9110 section 8.3.1).
pub fn has_content_type(headers: &http::HeaderMap, expected: &str) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| media_type(v) == expected)
}

/// Maximum accepted SDP offer/answer body size in bytes (256 KiB).
pub const MAX_SDP_BYTES: usize = 256 * 1024;

/// A light check that `body` is an SDP description: UTF-8 (within [`MAX_SDP_BYTES`]) with a
/// `v=` line first and at least one `m=` line. What the engine's own parser refuses is still
/// the application's to answer with a 4xx (RFC 9725 section 4.2: "If ... the SDP is malformed,
/// the WHIP endpoint MUST reject the HTTP POST request with an appropriate 4xx error response").
pub fn looks_like_sdp(body: &[u8]) -> Option<&str> {
    if body.len() > MAX_SDP_BYTES {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    if !lines.next()?.starts_with("v=") {
        return None;
    }
    lines.any(|l| l.starts_with("m=")).then_some(text)
}
