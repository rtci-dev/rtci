//! Permanent CVE & security-audit regression tests for `rtci-terminal`.

use std::time::Instant;

use rtci_terminal::{
    ActionIntent, ControlMessage, HandoffMode, HubConfig, InputCapability, LayoutHint, NodeId,
    RejectAllVerifier, RoomId, SemanticNode, Surface, SurfaceDomain, SurfaceId,
    TerminalCapabilities, TerminalError, TerminalFormFactor, TerminalHub, TerminalId, TrustTier,
};

fn caps(name: &str, room: &str) -> TerminalCapabilities {
    TerminalCapabilities {
        form_factor: TerminalFormFactor::Phone,
        room_id: RoomId::new(room),
        display_name: name.to_owned(),
        has_audio_in: true,
        has_audio_out: true,
        has_video_in: false,
        has_video_hud: true,
        has_webauthn: false,
        inputs: vec![InputCapability::Touch],
        supported_skins: vec!["minimal".to_owned()],
        active_skin: Some("minimal".to_owned()),
    }
}

fn sample_surface(id: &str) -> Surface {
    Surface {
        id: SurfaceId::new(id),
        title: "Sensitive Control".to_owned(),
        domain: SurfaceDomain::Home,
        layout: LayoutHint::Focus,
        revision: 1,
        root: SemanticNode::Button {
            id: NodeId::new("btn"),
            label: "Action".to_owned(),
            intent: ActionIntent::Primary,
            min_trust: TrustTier::Ambient,
        },
    }
}

#[test]
fn hello_terminal_id_spoofing_is_rejected() {
    let now = Instant::now();
    let mut hub = TerminalHub::new(HubConfig::default());
    let victim = TerminalId::new("victim-phone");
    let attacker = TerminalId::new("attacker-kiosk");
    let victim_binding = [0x11u8; 32];
    let attacker_binding = [0x99u8; 32];

    // Victim registers legitimately.
    hub.handle_control(
        now,
        &victim,
        ControlMessage::Hello {
            terminal_id: victim.clone(),
            capabilities: caps("Victim Phone", "office"),
        },
        Some(victim_binding),
        &RejectAllVerifier,
    )
    .unwrap();

    // Attacker (authenticated on transport as `attacker`) attempts to impersonate `victim` in Hello.
    let err = hub
        .handle_control(
            now,
            &attacker,
            ControlMessage::Hello {
                terminal_id: victim.clone(),
                capabilities: caps("Spoofed", "lobby"),
            },
            Some(attacker_binding),
            &RejectAllVerifier,
        )
        .unwrap_err();
    assert_eq!(err, TerminalError::InsufficientTrust);

    // Victim's session and DTLS channel binding must remain completely untouched.
    let session = hub.session(&victim).unwrap();
    assert_eq!(session.capabilities.display_name, "Victim Phone");
    assert_eq!(session.channel_binding, Some(victim_binding));
    assert!(hub.session(&attacker).is_none());
}

#[test]
fn unauthorized_handoff_request_from_non_owning_ambient_terminal_is_rejected() {
    let now = Instant::now();
    let mut hub = TerminalHub::new(HubConfig::default());
    let owner = TerminalId::new("owner-phone");
    let attacker = TerminalId::new("lobby-kiosk");

    for (tid, name) in [(&owner, "Owner"), (&attacker, "Kiosk")] {
        hub.handle_control(
            now,
            tid,
            ControlMessage::Hello {
                terminal_id: tid.clone(),
                capabilities: caps(name, "room-1"),
            },
            Some([0x42; 32]),
            &RejectAllVerifier,
        )
        .unwrap();
    }

    let surface = sample_surface("private-panel");
    let sid = surface.id.clone();
    hub.register_and_mount_surface(surface, &owner).unwrap();
    assert_eq!(hub.surfaces().mounted_terminals(&sid), vec![owner.clone()]);

    // Ambient attacker who does NOT mount `private-panel` cannot pull/hijack it via HandoffRequest.
    let err = hub
        .handle_control(
            now,
            &attacker,
            ControlMessage::HandoffRequest {
                surface_id: sid.clone(),
                to_terminal: attacker.clone(),
                mode: HandoffMode::Move,
            },
            Some([0x42; 32]),
            &RejectAllVerifier,
        )
        .unwrap_err();
    assert_eq!(err, TerminalError::InsufficientTrust);
    assert_eq!(
        hub.surfaces().mounted_terminals(&sid),
        vec![owner.clone()],
        "surface must remain mounted only on the legitimate owner"
    );

    // Legitimate owner (has the surface mounted) CAN hand it off.
    hub.handle_control(
        now,
        &owner,
        ControlMessage::HandoffRequest {
            surface_id: sid.clone(),
            to_terminal: attacker.clone(),
            mode: HandoffMode::Move,
        },
        Some([0x42; 32]),
        &RejectAllVerifier,
    )
    .unwrap();
    assert_eq!(hub.surfaces().mounted_terminals(&sid), vec![attacker]);
}
