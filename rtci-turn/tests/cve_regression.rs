//! Permanent Historical TURN/STUN CVE Regression Test Suite.
//!
//! Covers:
//! - **CVE-2020-26262**: coturn loopback / peer SSRF bypass (`0.0.0.0`, `127.0.0.1`, `[::1]`,
//!   `[::ffff:127.0.0.1]`, `64:ff9b::7f00:1`, `2002:7f00:1::1`, SIIT `::ffff:0:127.0.0.1`, and
//!   `[::ffff:own_v4]:port` loop-prevention bypass).
//! - **CVE-2020-6061**: coturn malformed STUN/TURN attribute lengths / heap over-read.
//! - **CVE-2020-6062**: coturn `ChannelData` length handling & `is_channel_data` > 64 KiB
//!   truncation bug.
//! - **CVE-2020-4067**: coturn cross-user / uninitialized response leakage (`Allocate`
//!   retransmission username check).
//! - **CVE-2018-4058 / CVE-2018-4059**: coturn default loopback, RFC 1918, and cloud metadata
//!   SSRF protection (`PeerPolicy::new()`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use crypto::RTCCryptoProvider;
use rtci_turn::proto::PROTO_UDP;
use rtci_turn::proto::chandata::ChannelData;
use rtci_turn::proto::channum::ChannelNumber;
use rtci_turn::proto::peeraddr::PeerAddress;
use rtci_turn::proto::reqfamily::REQUESTED_FAMILY_IPV6;
use rtci_turn::proto::reqtrans::RequestedTransport;
use rtci_turn::server::{
    Credentials, FiveTuple, Output, PeerPolicy, Server, ServerConfig, TransportProtocol,
};
use stun::attributes::ATTR_NONCE;
use stun::error_code::{CODE_ALLOC_MISMATCH, CODE_FORBIDDEN, ErrorCodeAttribute};
use stun::integrity::MessageIntegrity;
use stun::message::{
    CLASS_ERROR_RESPONSE, CLASS_REQUEST, CLASS_SUCCESS_RESPONSE, Getter, METHOD_ALLOCATE,
    METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, Message, MessageType, Setter, TransactionId,
};
use stun::textattrs::{Nonce, Realm, Username};

const REALM: &str = "cve-test.example";

fn provider() -> Arc<dyn RTCCryptoProvider> {
    crypto::default_provider().expect("built-in crypto provider")
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("valid socket addr")
}

fn make_server(config: ServerConfig, t0: Instant) -> Server {
    Server::new(config, provider(), t0, SystemTime::UNIX_EPOCH).expect("server")
}

fn build_auth_request(
    method: stun::message::Method,
    tid: TransactionId,
    username: &str,
    password: &str,
    realm: &str,
    nonce: &str,
    extra: Vec<Box<dyn Setter>>,
) -> Vec<u8> {
    let p = provider();
    let integrity = MessageIntegrity::new_long_term_integrity_with_provider(
        username.to_owned(),
        realm.to_owned(),
        password.to_owned(),
        p.crypto(),
    )
    .expect("long-term credentials");
    let mut setters: Vec<Box<dyn Setter>> = vec![
        Box::new(MessageType::new(method, CLASS_REQUEST)),
        Box::new(tid),
        Box::new(Username::new(
            stun::attributes::ATTR_USERNAME,
            username.to_owned(),
        )),
        Box::new(Realm::new(stun::attributes::ATTR_REALM, realm.to_owned())),
        Box::new(Nonce::new(ATTR_NONCE, nonce.to_owned())),
    ];
    setters.extend(extra);
    setters.push(Box::new(integrity));
    let mut msg = Message::new();
    msg.build(&setters).expect("build STUN request");
    msg.raw
}

fn fetch_nonce(server: &mut Server, now: Instant, tuple: FiveTuple) -> String {
    let mut req = Message::new();
    req.build(&[
        Box::new(MessageType::new(METHOD_ALLOCATE, CLASS_REQUEST)),
        Box::new(TransactionId::new()),
    ])
    .expect("build unauthenticated allocate");
    server.handle_client(now, tuple, &req.raw);
    while let Some(out) = server.poll_output() {
        if let Output::ToClient { data, .. } = out {
            let mut resp = Message::new();
            resp.raw = data;
            resp.decode().expect("decode 401");
            let mut nonce = Nonce::new(ATTR_NONCE, String::new());
            nonce.get_from(&resp).expect("nonce in 401");
            return nonce.text;
        }
    }
    panic!("server did not return a 401 challenge with nonce");
}

fn decode_client_responses(server: &mut Server) -> Vec<Message> {
    let mut msgs = Vec::new();
    while let Some(out) = server.poll_output() {
        if let Output::ToClient { data, .. } = out {
            let mut m = Message::new();
            m.raw = data;
            m.decode().expect("decode STUN response");
            msgs.push(m);
        }
    }
    msgs
}

/// CVE-2018-4058 / CVE-2018-4059 / CVE-2020-26262:
/// Default `PeerPolicy` must deny loopback (`0.0.0.0`, `127.0.0.1`, `::1`), RFC 1918 private
/// space, cloud metadata (`169.254.169.254`), and every IPv6 transition/translation wrapper
/// including IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), and
/// SIIT IPv4-translated (`::ffff:0:0:0/96`, RFC 2765 / RFC 6890).
#[test]
fn cve_2020_26262_and_2018_4058_default_policy_blocks_ssrf_and_siit() {
    let policy = PeerPolicy::new();
    let forbidden = [
        // Loopback & unspecified (CVE-2020-26262, CVE-2018-4058)
        "0.0.0.0",
        "0.0.0.1",
        "127.0.0.1",
        "127.255.255.254",
        "::",
        "::1",
        // RFC 1918 / RFC 6598 private networks (CVE-2018-4059)
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "fc00::1",
        "fe80::1",
        // Cloud instance metadata (SSRF)
        "169.254.169.254",
        // IPv4-mapped IPv6 bypass attempts (CVE-2020-26262)
        "::ffff:0.0.0.0",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        // NAT64 well-known prefix bypass attempts
        "64:ff9b::7f00:1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::a00:1",
        // 6to4 bypass attempts
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
        // RFC 2765 / RFC 6890 SIIT IPv4-translated prefix ::ffff:0:0:0/96
        "::ffff:0:0:0",
        "::ffff:0:7f00:1",
        "::ffff:0:a9fe:a9fe",
        "::ffff:0:ffff:ffff",
    ];
    for ip_str in forbidden {
        let ip: IpAddr = ip_str.parse().expect("valid IP");
        assert!(
            !policy.is_allowed(ip),
            "default PeerPolicy must deny SSRF/special-purpose address {ip_str}"
        );
    }
}

/// CVE-2020-26262 loop-prevention bypass:
/// Even when `PeerPolicy::permissive()` is configured, a client must NOT be able to bind a
/// channel or relay packets to `[::ffff:<own_v4>]:<port>` when `<own_v4>:<port>` is listed in
/// `ServerConfig::own_addresses`.
#[test]
fn cve_2020_26262_ipv4_mapped_own_address_cannot_bypass_loop_prevention() {
    let t0 = Instant::now();
    let own_v4 = addr("198.51.100.10:3478");
    let mapped_own = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(198, 51, 100, 10).to_ipv6_mapped()),
        3478,
    );

    let config = ServerConfig {
        realm: REALM.to_owned(),
        credentials: Credentials::new().with_user("alice", "secret-pass"),
        peer_policy: PeerPolicy::permissive(),
        relay_ipv4: true,
        relay_ipv6: true,
        own_addresses: vec![own_v4],
        ..Default::default()
    };

    let mut server = make_server(config, t0);
    let tuple = FiveTuple {
        client: addr("198.51.100.50:50000"),
        server: own_v4,
        protocol: TransportProtocol::UDP,
    };

    let nonce = fetch_nonce(&mut server, t0, tuple);
    let alloc_tid = TransactionId::new();
    let alloc_req = build_auth_request(
        METHOD_ALLOCATE,
        alloc_tid,
        "alice",
        "secret-pass",
        REALM,
        &nonce,
        vec![
            Box::new(RequestedTransport {
                protocol: PROTO_UDP,
            }),
            Box::new(REQUESTED_FAMILY_IPV6),
        ],
    );
    server.handle_client(t0, tuple, &alloc_req);

    // Open the requested IPv6 relay socket.
    let mut relay_id = None;
    while let Some(out) = server.poll_output() {
        if let Output::OpenRelay { relay, .. } = out {
            relay_id = Some(relay);
        }
    }
    let relay = relay_id.expect("server requested OpenRelay");
    server.relay_opened(
        t0,
        relay,
        Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            49152,
        )),
    );
    let responses = decode_client_responses(&mut server);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].typ.class, CLASS_SUCCESS_RESPONSE);

    // Attempt ChannelBind to [::ffff:198.51.100.10]:3478 (the server's own IPv4 listener!).
    let bind_req = build_auth_request(
        METHOD_CHANNEL_BIND,
        TransactionId::new(),
        "alice",
        "secret-pass",
        REALM,
        &nonce,
        vec![
            Box::new(ChannelNumber(0x4000)),
            Box::new(PeerAddress {
                ip: mapped_own.ip(),
                port: mapped_own.port(),
            }),
        ],
    );
    server.handle_client(t0, tuple, &bind_req);

    let responses = decode_client_responses(&mut server);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].typ.class, CLASS_ERROR_RESPONSE);
    let mut err_code = ErrorCodeAttribute::default();
    err_code.get_from(&responses[0]).expect("error code");
    assert_eq!(
        err_code.code, CODE_FORBIDDEN,
        "IPv4-mapped own_address must be rejected with 403 Forbidden"
    );
}

/// CVE-2020-4067 / RFC 8656 §7.2:
/// An `Allocate` request arriving on an existing 5-tuple with the same transaction ID as an
/// existing allocation, but authenticated as a DIFFERENT user, must NOT replay the first user's
/// `Allocate` success response — it must be rejected with `437 Allocation Mismatch`.
#[test]
fn cve_2020_4067_allocate_retransmission_checks_username() {
    let t0 = Instant::now();
    let listener = addr("198.51.100.10:3478");
    let config = ServerConfig {
        realm: REALM.to_owned(),
        credentials: Credentials::new()
            .with_user("alice", "alice-pass")
            .with_user("bob", "bob-pass"),
        relay_ipv4: true,
        ..Default::default()
    };

    let mut server = make_server(config, t0);
    let tuple = FiveTuple {
        client: addr("198.51.100.99:55555"),
        server: listener,
        protocol: TransportProtocol::UDP,
    };

    let nonce = fetch_nonce(&mut server, t0, tuple);
    let shared_tid = TransactionId::new();

    // Alice creates an allocation.
    let alice_alloc = build_auth_request(
        METHOD_ALLOCATE,
        shared_tid,
        "alice",
        "alice-pass",
        REALM,
        &nonce,
        vec![Box::new(RequestedTransport {
            protocol: PROTO_UDP,
        })],
    );
    server.handle_client(t0, tuple, &alice_alloc);
    let mut relay_id = None;
    while let Some(out) = server.poll_output() {
        if let Output::OpenRelay { relay, .. } = out {
            relay_id = Some(relay);
        }
    }
    server.relay_opened(t0, relay_id.unwrap(), Some(addr("198.51.100.10:50000")));
    let responses = decode_client_responses(&mut server);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].typ.class, CLASS_SUCCESS_RESPONSE);

    // Bob replays the exact same 5-tuple and TransactionId with Bob's own valid credentials.
    let bob_alloc = build_auth_request(
        METHOD_ALLOCATE,
        shared_tid,
        "bob",
        "bob-pass",
        REALM,
        &nonce,
        vec![Box::new(RequestedTransport {
            protocol: PROTO_UDP,
        })],
    );
    server.handle_client(t0, tuple, &bob_alloc);

    let responses = decode_client_responses(&mut server);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].typ.class, CLASS_ERROR_RESPONSE);
    let mut err_code = ErrorCodeAttribute::default();
    err_code.get_from(&responses[0]).expect("error code");
    assert_eq!(
        err_code.code, CODE_ALLOC_MISMATCH,
        "different user reusing existing allocation's TID must receive 437 Allocation Mismatch"
    );
}

/// CVE-2020-6061:
/// Malformed STUN/TURN requests with truncated headers, declared attribute lengths exceeding the
/// packet, or CreatePermission with truncated XOR-PEER-ADDRESS must be rejected safely without
/// panicking or over-reading.
#[test]
fn cve_2020_6061_malformed_stun_turn_attributes_never_panic_or_overread() {
    let t0 = Instant::now();
    let listener = addr("198.51.100.10:3478");
    let config = ServerConfig {
        realm: REALM.to_owned(),
        credentials: Credentials::new().with_user("alice", "secret"),
        ..Default::default()
    };
    let mut server = make_server(config, t0);
    let tuple = FiveTuple {
        client: addr("198.51.100.51:40000"),
        server: listener,
        protocol: TransportProtocol::UDP,
    };

    let crafted_packets: &[&[u8]] = &[
        // Truncated STUN header
        &[0x00, 0x03, 0x00, 0x08, 0x21, 0x12, 0xa4, 0x42],
        // STUN header claiming 0xFFFF bytes of attributes with only 4 trailing bytes
        &[
            0x00, 0x03, 0xff, 0xfc, 0x21, 0x12, 0xa4, 0x42, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
            0x00, 0x12, 0xff, 0xff,
        ],
        // Valid 20-byte header with 1 attribute declaring length 65000 inside a 24-byte packet
        &[
            0x00, 0x08, 0x00, 0x04, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
            0x00, 0x12, 0xfd, 0xe8,
        ],
        // CreatePermission with 1-byte truncated XOR-PEER-ADDRESS
        &[
            0x00, 0x08, 0x00, 0x08, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
            0x00, 0x12, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00,
        ],
    ];

    for pkt in crafted_packets {
        server.handle_client(t0, tuple, pkt);
        while server.poll_output().is_some() {}
    }

    // Also verify CreatePermission with forbidden loopback peer is refused even when well-formed.
    let nonce = fetch_nonce(&mut server, t0, tuple);
    let perm_req = build_auth_request(
        METHOD_CREATE_PERMISSION,
        TransactionId::new(),
        "alice",
        "secret",
        REALM,
        &nonce,
        vec![Box::new(PeerAddress {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
        })],
    );
    server.handle_client(t0, tuple, &perm_req);
    let responses = decode_client_responses(&mut server);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].typ.class, CLASS_ERROR_RESPONSE);
}

/// CVE-2020-6062:
/// `ChannelData::is_channel_data` and `ChannelData::decode` must handle truncated lengths,
/// invalid channel numbers (< 0x4000 / > 0x7FFF), and buffers larger than 65_539 bytes without
/// `u16` truncation bugs or panics.
#[test]
fn cve_2020_6062_channel_data_length_truncation_and_bounds() {
    // Buffers shorter than the 4-byte ChannelData header must be rejected.
    assert!(!ChannelData::is_channel_data(&[]));
    assert!(!ChannelData::is_channel_data(&[0x40, 0x00, 0x00]));

    // Claimed length larger than available payload must be rejected.
    let truncated = [0x40, 0x00, 0x00, 0x10, 0xaa, 0xbb];
    assert!(!ChannelData::is_channel_data(&truncated));
    let mut cd = ChannelData {
        raw: truncated.to_vec(),
        ..Default::default()
    };
    assert!(cd.decode().is_err());

    // Invalid channel numbers outside 0x4000..=0x7FFF must be rejected.
    assert!(!ChannelData::is_channel_data(&[0x3f, 0xff, 0x00, 0x00]));
    assert!(!ChannelData::is_channel_data(&[0x80, 0x00, 0x00, 0x00]));

    // Buffer > 65_539 bytes where `(buf.len() - 4) as u16` would wrap to 0:
    // Header claims length = 100 bytes; total buffer is 4 + 65_536 = 65_540 bytes.
    // Previously `100 > (65_536usize as u16 == 0)` falsely returned `false`!
    let mut big = vec![0u8; 4 + 65_536];
    big[0..2].copy_from_slice(&0x4000u16.to_be_bytes());
    big[2..4].copy_from_slice(&100u16.to_be_bytes());
    assert!(
        ChannelData::is_channel_data(&big),
        "is_channel_data must compare lengths as usize without u16 truncation"
    );
    let mut decoded = ChannelData {
        raw: big,
        ..Default::default()
    };
    decoded.decode().expect("decode valid large buffer");
    assert_eq!(decoded.number, ChannelNumber(0x4000));
    assert_eq!(decoded.data.len(), 100);
}
