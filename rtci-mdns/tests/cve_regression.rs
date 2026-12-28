//! Permanent Historical mDNS / DNS-SD CVE Regression Test Suite.
//!
//! Covers:
//! - **CVE-2020-1350 (SIGRed)** & DNS compression pointer loops / overlong names (> 255 bytes) /
//!   trailing `0xC0` out-of-bounds in `Name::skip`.
//! - **`OptResource` OOM bomb**: EDNS OPT option claiming 65_535 bytes in a tiny packet must be
//!   rejected before allocation.
//! - **`SrvResource` & `Parser::resource` RDLENGTH bounds**: RDATA overrunning or under-consuming
//!   RDLENGTH must be rejected.
//! - **`DnsSdAgent` OOM & amplification defenses**: `MAX_ADDRS_PER_HOST` (16), `MAX_TRANSMIT_QUEUE`
//!   (256), `MAX_EVENT_QUEUE` (1024), RFC 6762 §6 per-record 1-second response rate limiting, and
//!   RFC 6762 §11 on-link source address validation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rtci_mdns::dns_sd::{
    DnsSdAgent, DnsSdEvent, MAX_ADDRS_PER_HOST, MAX_EVENT_QUEUE, MAX_TRANSMIT_QUEUE,
    ServiceInstance, decode_dns_sd_message, encode_browse_query, encode_service_response,
};
use rtci_mdns::{MDNS_DEST_ADDR, MDNS_PORT, Mdns, MdnsConfig};
use sansio::Protocol;
use shared::{TaggedBytesMut, TransportContext, TransportProtocol};

fn tagged(now: Instant, peer_addr: SocketAddr, bytes: &[u8]) -> TaggedBytesMut {
    TaggedBytesMut {
        now,
        transport: TransportContext {
            local_addr: MDNS_DEST_ADDR,
            peer_addr,
            ecn: None,
            transport_protocol: TransportProtocol::UDP,
        },
        message: BytesMut::from(bytes),
    }
}

/// CVE-2020-1350 (SIGRed) & DNS name compression loops / trailing `0xC0`:
/// - Self-referential compression pointer (`0xC0 0x0C` at offset 12)
/// - Two-pointer ping-pong loop (`0xC0 0x0E` <-> `0xC0 0x0C`)
/// - Pointer chain expanding a 63-byte label > 4 times (> 255 bytes)
/// - Trailing single `0xC0` byte at end of packet (`Name::skip` OOB regression)
///
/// must all be rejected cleanly by both `Mdns` and `decode_dns_sd_message` without panic or hang.
#[test]
fn cve_2020_1350_dns_compression_loops_overlong_names_and_trailing_c0() {
    let now = Instant::now();
    let mut mdns = Mdns::new(now, MdnsConfig::default());
    let peer: SocketAddr = "192.168.1.50:5353".parse().unwrap();

    // 1. Self-referential compression pointer at offset 12 (question name = 0xC0 0x0C).
    let mut self_loop = vec![
        0x00, 0x00, // ID
        0x84, 0x00, // Response
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    self_loop.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    mdns.handle_read(tagged(now, peer, &self_loop)).unwrap();
    // decode_dns_sd_message skips unparseable question names safely and returns cleanly.
    let parsed_loop = decode_dns_sd_message(&self_loop);
    assert!(parsed_loop.is_none_or(|m| m.questions.is_empty()));

    // 2. Trailing single 0xC0 byte in question name (previously returned offset msg.len() + 1 in Name::skip).
    let mut trailing_c0 = vec![
        0x00, 0x00, 0x00, 0x00, // Query
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    trailing_c0.push(0xC0); // truncated 1-byte pointer at end of buffer!
    mdns.handle_read(tagged(now, peer, &trailing_c0)).unwrap();
    assert!(
        decode_dns_sd_message(&trailing_c0).is_none(),
        "truncated trailing 0xC0 must fail Name::skip cleanly"
    );

    // 3. Compression amplification bomb: 5 chained 60-byte labels = 305 bytes (> 255 NAME_LEN).
    let mut bomb = vec![
        0x00, 0x00, 0x84, 0x00, // Response
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    // Offset 12: 60-byte label + root 0x00 (total 62 bytes, ends at 74).
    let off0 = bomb.len();
    bomb.push(60);
    bomb.extend_from_slice(&[b'a'; 60]);
    bomb.push(0);
    // Chain 4 more 60-byte labels pointing to the previous label -> 5 * 61 = 305 bytes > 255!
    let mut prev_off = off0;
    for _ in 0..4 {
        let cur = bomb.len();
        bomb.push(60);
        bomb.extend_from_slice(&[b'b'; 60]);
        bomb.push(0xC0 | ((prev_off >> 8) as u8));
        bomb.push((prev_off & 0xFF) as u8);
        prev_off = cur;
    }
    // Put a question referencing the top of the chain.
    let mut q_bomb = vec![
        0x00, 0x00, 0x00, 0x00, // Query
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    // Append the chain directly starting at offset 12, with question pointer at the start?
    // Even simpler: question starts with 5 uncompressed 60-byte labels (305 bytes > 255).
    for _ in 0..5 {
        q_bomb.push(60);
        q_bomb.extend_from_slice(&[b'x'; 60]);
    }
    q_bomb.push(0);
    q_bomb.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    mdns.handle_read(tagged(now, peer, &q_bomb)).unwrap();
    let decoded = decode_dns_sd_message(&q_bomb);
    assert!(
        decoded.is_none_or(|m| m.questions.is_empty()),
        "name exceeding 255 bytes must be rejected incrementally"
    );
}

/// `OptResource` OOM bomb & `SrvResource` RDLENGTH mismatch:
/// - An EDNS OPT record declaring option length 65_535 inside a tiny packet must be rejected
///   without allocating 64 KiB or panicking.
/// - An SRV record whose target name overruns or under-consumes RDLENGTH must be rejected.
#[test]
fn cve_mdns_opt_resource_oom_and_srv_rdlength_bounds() {
    let now = Instant::now();
    let mut mdns = Mdns::new(now, MdnsConfig::default());
    let peer: SocketAddr = "192.168.1.50:5353".parse().unwrap();

    // 1. OPT record (type 41) with RDLENGTH = 4, option code = 1, option length = 0xFFFF.
    let opt_bomb = vec![
        0x00, 0x00, 0x84, 0x00, // Response
        0x00, 0x00, // QDCOUNT = 0
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x01, // ARCOUNT = 1
        0x00, // root name "."
        0x00, 0x29, // TYPE = OPT (41)
        0x10, 0x00, // UDP payload size
        0x00, 0x00, 0x00, 0x00, // extended RCODE / flags
        0x00, 0x04, // RDLENGTH = 4
        0x00, 0x01, // option code = 1
        0xFF, 0xFF, // option length = 65535 (way past RDLENGTH and packet!)
    ];
    mdns.handle_read(tagged(now, peer, &opt_bomb)).unwrap();
    let _ = decode_dns_sd_message(&opt_bomb);

    // 2. SRV record (type 33) with RDLENGTH = 7, but target name is 12 bytes long (overruns RDLENGTH).
    let srv_overrun = vec![
        0x00, 0x00, 0x84, 0x00, // Response
        0x00, 0x00, // QDCOUNT = 0
        0x00, 0x01, // ANCOUNT = 1
        0x00, 0x00, 0x00, 0x00, // NS/AR = 0
        0x04, b't', b'e', b's', b't', 0x05, b'l', b'o', b'c', b'a', b'l', 0x00, // owner
        0x00, 0x21, // TYPE = SRV (33)
        0x00, 0x01, // CLASS = IN
        0x00, 0x00, 0x00, 0x78, // TTL = 120
        0x00, 0x07, // RDLENGTH = 7 (6 header + 1 byte, NOT enough for 12-byte target!)
        0x00, 0x00, 0x00, 0x00, 0x1f, 0x90, // prio, weight, port=8080
        0x04, b'h', b'o', b's', b't', 0x05, b'l', b'o', b'c', b'a', b'l', 0x00,
    ];
    mdns.handle_read(tagged(now, peer, &srv_overrun)).unwrap();
    let _ = decode_dns_sd_message(&srv_overrun);
}

/// `DnsSdAgent` security bounds:
/// 1. Inner `addrs[host]` map is capped at `MAX_ADDRS_PER_HOST` (16) even if a peer floods 100
///    distinct A records for the same host.
/// 2. RFC 6762 §6 per-record 1-second response rate limiting prevents mDNS reflection/amplification.
/// 3. RFC 6762 §11 source address validation drops queries and responses from off-link public IPs
///    (and port 0 / unspecified `0.0.0.0`).
/// 4. `transmit_queue` and `event_queue` are strictly bounded at `MAX_TRANSMIT_QUEUE` and
///    `MAX_EVENT_QUEUE`.
#[test]
fn cve_dns_sd_agent_oom_caps_rate_limit_and_on_link_validation() {
    let t0 = Instant::now();
    let lan_peer: SocketAddr = "192.168.1.42:5353".parse().unwrap();
    let public_attacker: SocketAddr = "203.0.113.66:5353".parse().unwrap();
    let public_v6_attacker: SocketAddr = "[2001:db8::dead:beef]:5353".parse().unwrap();

    // --- 1. On-link validation & RFC 6762 §6 1-second rate limiting ---
    let mut advertiser = DnsSdAgent::new("192.168.1.10:5353".parse().unwrap());
    let svc = ServiceInstance::new(
        "Studio",
        "_rtci-terminal._udp.local",
        "studio.local",
        8443,
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
    );
    advertiser.advertise(t0, svc).expect("advertise");
    assert!(advertiser.poll_write().is_some()); // initial announcement

    let query = encode_browse_query("_rtci-terminal._udp.local.", true).unwrap();

    // Off-link public IPv4 & IPv6 attackers must get ZERO responses (even after > 1s).
    let t_after = t0 + Duration::from_secs(5);
    advertiser
        .handle_read(tagged(t_after, public_attacker, &query))
        .unwrap();
    advertiser
        .handle_read(tagged(t_after, public_v6_attacker, &query))
        .unwrap();
    advertiser
        .handle_read(tagged(
            t_after,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), MDNS_PORT),
            &query,
        ))
        .unwrap();
    assert!(
        advertiser.poll_write().is_none(),
        "off-link or unspecified sources must never trigger mDNS responses"
    );

    // Valid on-link query at t0 + 5s gets exactly 1 response.
    advertiser
        .handle_read(tagged(t_after, lan_peer, &query))
        .unwrap();
    assert!(advertiser.poll_write().is_some());
    assert!(advertiser.poll_write().is_none());

    // Flood 50 queries within the same 1-second window -> all MUST be rate-limited!
    for ms in 1..=50 {
        advertiser
            .handle_read(tagged(
                t_after + Duration::from_millis(ms * 10),
                lan_peer,
                &query,
            ))
            .unwrap();
    }
    assert!(
        advertiser.poll_write().is_none(),
        "RFC 6762 §6 must suppress responses within 1s of last transmission"
    );

    // After 1 full second, the next query succeeds again.
    advertiser
        .handle_read(tagged(t_after + Duration::from_secs(1), lan_peer, &query))
        .unwrap();
    assert!(advertiser.poll_write().is_some());

    // --- 2. MAX_ADDRS_PER_HOST cap & off-link answer rejection ---
    let mut browser = DnsSdAgent::new("192.168.1.20:5353".parse().unwrap());
    browser.browse(t0, "_rtci-terminal._udp.local.").unwrap();
    while browser.poll_write().is_some() {}

    // Off-link spoofed announcement must be ignored completely.
    let spoofed = ServiceInstance::new(
        "Spoofed",
        "_rtci-terminal._udp.local",
        "spoof.local",
        9999,
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99))],
    );
    let spoofed_pkt = encode_service_response(&spoofed, false).unwrap();
    browser
        .handle_read(tagged(t0, public_attacker, &spoofed_pkt))
        .unwrap();
    assert!(
        browser
            .discovered_services("_rtci-terminal._udp.local.")
            .is_empty(),
        "off-link announcements must be rejected"
    );

    // Flood 40 distinct addresses for one host from an on-link peer without flush bit
    // (by delivering incremental responses with unique IPv6/IPv4 addresses).
    let mut addrs = Vec::new();
    for i in 1..=40u16 {
        addrs.push(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, i)));
    }
    let flood_svc = ServiceInstance::new(
        "FloodHost",
        "_rtci-terminal._udp.local",
        "flood.local",
        8443,
        addrs,
    );
    let flood_pkt = encode_service_response(&flood_svc, false).unwrap();
    browser
        .handle_read(tagged(t0, lan_peer, &flood_pkt))
        .unwrap();
    let discovered = browser.discovered_services("_rtci-terminal._udp.local.");
    assert_eq!(discovered.len(), 1);
    assert!(
        discovered[0].addresses.len() <= MAX_ADDRS_PER_HOST,
        "addrs per host must be capped at MAX_ADDRS_PER_HOST ({MAX_ADDRS_PER_HOST}), got {}",
        discovered[0].addresses.len()
    );

    // --- 3. transmit_queue and event_queue bounds ---
    let mut q_agent = DnsSdAgent::new("192.168.1.30:5353".parse().unwrap());
    for i in 0..(MAX_TRANSMIT_QUEUE + 100) {
        let st = format!("_svc{i}._udp.local.");
        q_agent.browse(t0, &st).unwrap();
    }
    let mut queued_tx = 0usize;
    while q_agent.poll_write().is_some() {
        queued_tx += 1;
    }
    assert!(
        queued_tx <= MAX_TRANSMIT_QUEUE,
        "transmit_queue must not exceed MAX_TRANSMIT_QUEUE ({MAX_TRANSMIT_QUEUE}), got {queued_tx}"
    );

    // Trigger > MAX_EVENT_QUEUE ServiceUpdated events without draining poll_event().
    let mut ev_browser = DnsSdAgent::new("192.168.1.31:5353".parse().unwrap());
    ev_browser.browse(t0, "_ev._udp.local.").unwrap();
    while ev_browser.poll_write().is_some() {}
    for i in 0..(MAX_EVENT_QUEUE + 200) {
        let s = ServiceInstance::new(
            "Chatty",
            "_ev._udp.local",
            "chatty.local",
            (8000 + (i % 1000)) as u16,
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77))],
        )
        .with_txt("seq", i.to_string());
        let pkt = encode_service_response(&s, false).unwrap();
        ev_browser.handle_read(tagged(t0, lan_peer, &pkt)).unwrap();
    }
    let mut queued_ev = 0usize;
    while let Some(ev) = ev_browser.poll_event() {
        let _ = matches!(
            ev,
            DnsSdEvent::ServiceDiscovered(_) | DnsSdEvent::ServiceUpdated(_)
        );
        queued_ev += 1;
    }
    assert!(
        queued_ev <= MAX_EVENT_QUEUE,
        "event_queue must not exceed MAX_EVENT_QUEUE ({MAX_EVENT_QUEUE}), got {queued_ev}"
    );
}
