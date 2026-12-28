//! Permanent CVE & security-audit regression tests for `rtci-moq`.

use bytes::Bytes;
use rtci_moq::cache::GroupCacheConfig;
use rtci_moq::error::MoqError;
use rtci_moq::relay::{MoqRelay, RelayConfig, SessionId};
use rtci_moq::wire::{
    Announce, ClientSetup, ControlMessage, FullTrackName, MaxSubscribeId, MoqObject, Role,
    SetupVersion, Subscribe, TrackNamespace,
};

fn setup_session(relay: &mut MoqRelay, id: SessionId, role: Role) {
    relay.add_session(id).unwrap();
    relay
        .handle_control(
            id,
            ControlMessage::ClientSetup(ClientSetup::new(vec![SetupVersion::DRAFT_12], role)),
        )
        .unwrap();
    let _ = relay.poll_outbound_control(id);
}

#[test]
fn client_max_subscribe_id_cannot_raise_relay_enforced_inbound_cap() {
    let mut relay = MoqRelay::new(RelayConfig::new().with_default_max_subscribe_id(4)).unwrap();
    let pub_id = SessionId(1);
    let sub_id = SessionId(2);
    setup_session(&mut relay, pub_id, Role::Publisher);
    setup_session(&mut relay, sub_id, Role::Subscriber);

    let ns = TrackNamespace::from_parts(["live", "room"]).unwrap();
    relay
        .handle_control(pub_id, ControlMessage::Announce(Announce::new(ns.clone())))
        .unwrap();
    let track = FullTrackName::new(ns, b"video");

    // Malicious subscriber sends MAX_SUBSCRIBE_ID = 1_000_000 attempting to raise its own cap.
    relay
        .handle_control(
            sub_id,
            ControlMessage::MaxSubscribeId(MaxSubscribeId::new(1_000_000)),
        )
        .unwrap();

    // Peer-advertised credit is tracked separately; relay-enforced inbound cap stays 4.
    let sess = relay.session(sub_id).unwrap();
    assert_eq!(sess.max_subscribe_id(), 4);
    assert_eq!(sess.peer_max_subscribe_id(), 1_000_000);

    // Subscribe with id == 4 MUST still be rejected with SubscribeIdExceeded.
    let err = relay
        .handle_control(
            sub_id,
            ControlMessage::Subscribe(Subscribe::new(4, 1, track)),
        )
        .unwrap_err();
    assert_eq!(
        err,
        MoqError::SubscribeIdExceeded {
            subscribe_id: 4,
            max_subscribe_id: 4,
        }
    );
}

#[test]
fn relay_enforces_max_tracks_and_aggregate_cache_byte_cap_and_control_queue_cap() {
    let cfg = RelayConfig::new()
        .with_max_tracks(3)
        .with_max_total_cache_bytes(2048)
        .with_max_outbound_control(4)
        .with_cache_config(GroupCacheConfig::new().with_max_total_bytes(2048));
    let mut relay = MoqRelay::new(cfg).unwrap();

    let pub_id = SessionId(1);
    let sub_id = SessionId(2);
    setup_session(&mut relay, pub_id, Role::Publisher);
    setup_session(&mut relay, sub_id, Role::Subscriber);

    let ns = TrackNamespace::from_parts(["live"]).unwrap();
    relay
        .handle_control(pub_id, ControlMessage::Announce(Announce::new(ns.clone())))
        .unwrap();

    // 1. Publishing to 3 distinct tracks succeeds; 4th distinct track is blocked by max_tracks.
    for i in 0..3u8 {
        let track = FullTrackName::new(ns.clone(), [b't', i]);
        relay
            .publish_object(
                pub_id,
                &track,
                MoqObject::new(u64::from(i), 0, 0, 0, 16, Bytes::from(vec![i; 1024])),
            )
            .unwrap();
    }
    let track4 = FullTrackName::new(ns.clone(), b"t3");
    assert_eq!(
        relay.publish_object(
            pub_id,
            &track4,
            MoqObject::new(3, 0, 0, 0, 16, Bytes::from_static(b"overflow")),
        ),
        Err(MoqError::TrackLimitExceeded { max_tracks: 3 })
    );

    // 2. Aggregate cached bytes across all 3 tracks must not exceed 2048 bytes (3 x 1024B was trimmed).
    let total_cached: usize = (0..3u8)
        .filter_map(|i| {
            let t = FullTrackName::new(ns.clone(), [b't', i]);
            relay.track_cache(&t).map(|c| c.stats().bytes_stored)
        })
        .sum();
    assert!(
        total_cached <= 2048,
        "aggregate cache bytes {total_cached} exceeded cap 2048"
    );

    // 3. Outbound control queue per session stays bounded at max_outbound_control (4).
    let missing = FullTrackName::from_str_parts(["nonexistent"], b"v").unwrap();
    for sid in 0..20u64 {
        relay
            .handle_control(
                sub_id,
                ControlMessage::Subscribe(Subscribe::new(sid, sid, missing.clone())),
            )
            .unwrap();
    }
    assert!(
        relay.session(sub_id).unwrap().pending_control_count() <= 4,
        "outbound_control queue exceeded bound"
    );
}
