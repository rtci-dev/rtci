//! Permanent CVE & security-audit regression tests for `rtci-ingest`.

use bytes::{BufMut, Bytes, BytesMut};
use rtci_ingest::error::IngestError;
use rtci_ingest::rtmp::{
    Amf0Value, HANDSHAKE_BLOCK_SIZE, RTMP_VERSION, RtmpIngest, decode_amf0, encode_amf0,
    write_rtmp_message,
};
use rtci_ingest::rtsp::{RtspClient, RtspDigestChallenge, RtspState};
use rtci_ingest::srt::{
    SRT_CMD_KMREQ, SRT_CTRL_DROPREQ, SRT_CTRL_HANDSHAKE, SRT_CTRL_NAK, SRT_CTRL_SHUTDOWN,
    SRT_HANDSHAKE_TYPE_CONCLUSION, SRT_HANDSHAKE_TYPE_INDUCTION, SrtControlPacket, SrtDataPacket,
    SrtHandshake, SrtHandshakeExtension, SrtIngest, SrtPacket, SrtState, encode_nak_loss_list,
};
use rtci_ingest::srt_crypto::{SrtCipherContext, SrtKeyLength};
use rtci_ingest::srt_sender::{SrtSender, SrtSenderConfig, SrtSenderState};
use rtci_ingest::{IngestCodec, IngestEvent};

fn srt_handshake_loopback(sender: &mut SrtSender, receiver: &mut SrtIngest, now_us: u64) {
    sender.start(now_us).unwrap();
    for _ in 0..8 {
        let mut moved = false;
        while let Some(s2r) = sender.poll_transmit() {
            moved = true;
            receiver.feed_datagram_at(&s2r, now_us).unwrap();
        }
        while let Some(r2s) = receiver.poll_transmit() {
            moved = true;
            sender.feed_datagram(&r2s, now_us).unwrap();
        }
        if !moved {
            break;
        }
    }
    assert_eq!(sender.state(), SrtSenderState::Connected);
    assert_eq!(receiver.state(), SrtState::Connected);
}

#[test]
fn srt_sender_generates_random_sek_and_salt_not_derived_from_public_fields() {
    let pass = "strong-srt-passphrase-2026";
    let cfg1 = SrtSenderConfig::new()
        .with_encryption(pass, SrtKeyLength::Aes128)
        .with_codecs(None, None);
    let cfg2 = SrtSenderConfig::new()
        .with_encryption(pass, SrtKeyLength::Aes128)
        .with_codecs(None, None);
    assert_ne!(
        cfg1.km_salt, cfg2.km_salt,
        "fresh SrtSenderConfig instances must not reuse a static hardcoded km_salt"
    );

    // Even if two senders are given identical salt and socket ID (without explicit km_sek),
    // their freshly generated CSPRNG SEKs must still differ.
    let shared_salt = [0x42u8; 16];
    let mut c_a = SrtSenderConfig::new()
        .with_encryption(pass, SrtKeyLength::Aes128)
        .with_codecs(None, None);
    c_a.km_salt = shared_salt;
    let mut c_b = c_a.clone();
    c_b.km_salt = shared_salt;

    let mut sender_a = SrtSender::new(c_a).unwrap();
    let mut sender_b = SrtSender::new(c_b).unwrap();
    let mut rx_a = SrtIngest::new().with_passphrase(pass, Some(SrtKeyLength::Aes128));
    let mut rx_b = SrtIngest::new().with_passphrase(pass, Some(SrtKeyLength::Aes128));

    srt_handshake_loopback(&mut sender_a, &mut rx_a, 1_000);
    srt_handshake_loopback(&mut sender_b, &mut rx_b, 1_000);

    let plaintext = vec![0x47u8; 188];
    sender_a.send_raw_payload(&plaintext, 2_000).unwrap();
    sender_b.send_raw_payload(&plaintext, 2_000).unwrap();

    let pkt_a = sender_a.poll_transmit().unwrap();
    let pkt_b = sender_b.poll_transmit().unwrap();
    let SrtPacket::Data(da) = SrtPacket::parse(&pkt_a).unwrap() else {
        panic!("expected data packet");
    };
    let SrtPacket::Data(db) = SrtPacket::parse(&pkt_b).unwrap() else {
        panic!("expected data packet");
    };
    assert_ne!(
        da.payload, db.payload,
        "ciphertexts under identical salt/seq/socket_id must differ because SEK is CSPRNG"
    );
}

#[test]
fn srt_syn_cookie_is_keyed_and_rejects_unkeyed_formula() {
    let caller_id = 0x1234_5678u32;
    let make_ind = || {
        SrtPacket::Control(SrtControlPacket {
            control_type: SRT_CTRL_HANDSHAKE,
            subtype: 0,
            type_specific_info: 0,
            timestamp: 100,
            dest_socket_id: 0,
            cif: SrtHandshake {
                version: 4,
                encryption_field: 0,
                extension_field: 0x0002,
                initial_packet_seq_num: 1,
                max_transmission_unit: 1500,
                max_flow_window_size: 8192,
                handshake_type: SRT_HANDSHAKE_TYPE_INDUCTION,
                srt_socket_id: caller_id,
                syn_cookie: 0,
                peer_ip: [0; 16],
                extensions: Vec::new(),
            }
            .serialize(),
        })
        .serialize()
    };

    let mut rx1 = SrtIngest::new();
    let mut rx2 = SrtIngest::new();
    rx1.feed_datagram(&make_ind()).unwrap();
    rx2.feed_datagram(&make_ind()).unwrap();

    let SrtPacket::Control(c1) = SrtPacket::parse(&rx1.poll_transmit().unwrap()).unwrap() else {
        panic!("expected induction response");
    };
    let SrtPacket::Control(c2) = SrtPacket::parse(&rx2.poll_transmit().unwrap()).unwrap() else {
        panic!("expected induction response");
    };
    let h1 = SrtHandshake::parse(&c1.cif).unwrap();
    let h2 = SrtHandshake::parse(&c2.cif).unwrap();

    let legacy_unkeyed = caller_id.wrapping_mul(0x9E37_79B1) ^ 0xA5A5_5A5A;
    assert_ne!(h1.syn_cookie, legacy_unkeyed);
    assert_ne!(
        h1.syn_cookie, h2.syn_cookie,
        "separate SrtIngest instances must use independent random cookie keys"
    );

    // Forged conclusion using the old predictable formula must be rejected.
    let forged = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_HANDSHAKE,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 200,
        dest_socket_id: rx1.local_socket_id(),
        cif: SrtHandshake {
            version: 5,
            encryption_field: 0,
            extension_field: 0x0001,
            initial_packet_seq_num: 1,
            max_transmission_unit: 1500,
            max_flow_window_size: 8192,
            handshake_type: SRT_HANDSHAKE_TYPE_CONCLUSION,
            srt_socket_id: caller_id,
            syn_cookie: legacy_unkeyed,
            peer_ip: [0; 16],
            extensions: Vec::new(),
        }
        .serialize(),
    });
    assert!(matches!(
        rx1.feed_datagram(&forged.serialize()),
        Err(IngestError::SrtHandshakeRejected { .. })
    ));
}

#[test]
fn srt_rejects_mismatched_dest_socket_id_and_caps_nak_amplification_and_loss_list() {
    let cfg = SrtSenderConfig::new().with_codecs(None, None);
    let mut sender = SrtSender::new(cfg).unwrap();
    let mut receiver = SrtIngest::new().with_nak_on_gap(true);
    srt_handshake_loopback(&mut sender, &mut receiver, 1_000);

    // Send 150 packets into sender's ARQ buffer.
    let mut seqs = Vec::new();
    for i in 0..150u32 {
        let s = sender
            .send_raw_payload(&[0x47, 0x00, 0x00, (i & 0xFF) as u8], 2_000 + u64::from(i))
            .unwrap();
        seqs.extend(s);
        let _ = sender.poll_transmit();
    }

    // 1. Spoofed SHUTDOWN with wrong dest_socket_id must be ignored by both sender and receiver.
    let spoofed_shutdown = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_SHUTDOWN,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 3_000,
        dest_socket_id: 0xDEAD_BEEF,
        cif: Bytes::new(),
    })
    .serialize();
    sender.feed_datagram(&spoofed_shutdown, 3_000).unwrap();
    receiver.feed_datagram_at(&spoofed_shutdown, 3_000).unwrap();
    assert_eq!(sender.state(), SrtSenderState::Connected);
    assert_eq!(receiver.state(), SrtState::Connected);

    // 2. Spoofed NAK with wrong dest_socket_id triggers 0 retransmissions.
    let spoofed_nak = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_NAK,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 3_100,
        dest_socket_id: 0xDEAD_BEEF,
        cif: encode_nak_loss_list(&seqs),
    })
    .serialize();
    sender.feed_datagram(&spoofed_nak, 3_100).unwrap();
    assert_eq!(sender.retransmitted_packets(), 0);
    assert!(sender.poll_transmit().is_none());

    // 3. Valid-dest NAK requesting 150 packets is capped at <= 64 retransmissions per call.
    let big_nak = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_NAK,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 3_200,
        dest_socket_id: 0x5352_5410, // SrtSenderConfig default local_socket_id
        cif: encode_nak_loss_list(&seqs),
    })
    .serialize();
    sender.feed_datagram(&big_nak, 3_200).unwrap();
    assert!(
        sender.retransmitted_packets() <= 64 && sender.retransmitted_packets() > 0,
        "expected capped NAK retransmits in 1..=64, got {}",
        sender.retransmitted_packets()
    );
    while sender.poll_transmit().is_some() {}

    // 4. Spoofed DROPREQ with wrong dest_socket_id must not advance receiver's next_expected_seq.
    let mut drop_cif = BytesMut::with_capacity(8);
    drop_cif.put_u32(1);
    drop_cif.put_u32(50);
    let spoofed_drop = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_DROPREQ,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 3_300,
        dest_socket_id: 0xBAD0_0000,
        cif: drop_cif.freeze(),
    })
    .serialize();
    receiver.feed_datagram_at(&spoofed_drop, 3_300).unwrap();
    assert_eq!(receiver.next_expected_seq(), 1);
    assert_eq!(receiver.dropped_too_late_packets(), 0);

    // 5. Flood receiver with large forward sequence jumps: loss_list must stay <= 8192 and
    // outbound NAK packets must fit within standard Ethernet MTU.
    for jump in 1..=20u32 {
        let pkt = SrtPacket::Data(SrtDataPacket {
            sequence_number: jump * 1000,
            position: 0b11,
            order: true,
            encryption: 0,
            retransmitted: false,
            message_number: jump,
            timestamp: 4_000 + jump,
            dest_socket_id: receiver.local_socket_id(),
            payload: Bytes::new(),
        });
        receiver.feed_datagram_at(&pkt.serialize(), 4_000).unwrap();
    }
    assert!(
        receiver.loss_list().len() <= 8192,
        "loss_list exceeded cap: {}",
        receiver.loss_list().len()
    );
    while let Some(nak_wire) = receiver.poll_transmit() {
        assert!(
            nak_wire.len() <= 1500,
            "outbound NAK exceeded 1500-byte MTU: {}",
            nak_wire.len()
        );
    }
}

#[test]
fn srt_dual_key_kmreq_decrypts_even_and_odd_packets_with_distinct_seks() {
    let pass = "dual-key-rotation-secret";
    let salt = [0x7Au8; 16];
    let even_sek = [0x11u8; 16];
    let odd_sek = [0x22u8; 16];
    let dual = SrtCipherContext::new_dual(salt, &even_sek, &odd_sek).unwrap();
    let km = dual.build_km_message(pass).unwrap();
    assert_eq!(
        km[3] & 0x03,
        0x03,
        "KMREQ must advertise KK=0x03 (both keys)"
    );

    let parsed = SrtCipherContext::from_km_message(&km, pass).unwrap();
    assert!(parsed.has_key_flag(1));
    assert!(parsed.has_key_flag(2));

    let mut ingest = SrtIngest::new().with_passphrase(pass, Some(SrtKeyLength::Aes128));
    let caller_id = 0xCAFE_1234;
    let ind = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_HANDSHAKE,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 1,
        dest_socket_id: 0,
        cif: SrtHandshake {
            version: 4,
            encryption_field: 0,
            extension_field: 0x0002,
            initial_packet_seq_num: 10,
            max_transmission_unit: 1500,
            max_flow_window_size: 8192,
            handshake_type: SRT_HANDSHAKE_TYPE_INDUCTION,
            srt_socket_id: caller_id,
            syn_cookie: 0,
            peer_ip: [0; 16],
            extensions: Vec::new(),
        }
        .serialize(),
    });
    ingest.feed_datagram(&ind.serialize()).unwrap();
    let SrtPacket::Control(ind_resp) = SrtPacket::parse(&ingest.poll_transmit().unwrap()).unwrap()
    else {
        panic!("expected induction response");
    };
    let ind_hs = SrtHandshake::parse(&ind_resp.cif).unwrap();

    let conc = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_HANDSHAKE,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 2,
        dest_socket_id: ingest.local_socket_id(),
        cif: SrtHandshake {
            version: 5,
            encryption_field: 2,
            extension_field: 0x0003,
            initial_packet_seq_num: 10,
            max_transmission_unit: 1500,
            max_flow_window_size: 8192,
            handshake_type: SRT_HANDSHAKE_TYPE_CONCLUSION,
            srt_socket_id: caller_id,
            syn_cookie: ind_hs.syn_cookie,
            peer_ip: [0; 16],
            extensions: vec![SrtHandshakeExtension {
                ext_type: SRT_CMD_KMREQ,
                data: km,
            }],
        }
        .serialize(),
    });
    ingest.feed_datagram(&conc.serialize()).unwrap();
    let _ = ingest.poll_transmit();
    assert!(ingest.is_encrypted());

    // Encrypt seq 10 with even key (flag 1) and seq 11 with odd key (flag 2).
    // Even if payloads are empty (0 bytes) or valid TS, key flag 3 must be rejected.
    let mut even_plain = vec![0x00u8; 16];
    let mut odd_plain = vec![0x00u8; 16];
    dual.apply_ctr_with_key_flag(1, 10, &mut even_plain)
        .unwrap();
    dual.apply_ctr_with_key_flag(2, 11, &mut odd_plain).unwrap();
    assert_ne!(even_plain, odd_plain);

    // Decrypting via `parsed` recovers exact original bytes for both slots.
    let mut even_dec = even_plain.clone();
    let mut odd_dec = odd_plain.clone();
    parsed
        .apply_ctr_with_key_flag(1, 10, &mut even_dec)
        .unwrap();
    parsed.apply_ctr_with_key_flag(2, 11, &mut odd_dec).unwrap();
    assert_eq!(even_dec, vec![0x00u8; 16]);
    assert_eq!(odd_dec, vec![0x00u8; 16]);

    // Invalid key flag 3 in a data packet must be rejected by SrtIngest.
    let bad_flag_pkt = SrtPacket::Data(SrtDataPacket {
        sequence_number: 10,
        position: 0b11,
        order: true,
        encryption: 3,
        retransmitted: false,
        message_number: 1,
        timestamp: 10,
        dest_socket_id: ingest.local_socket_id(),
        payload: Bytes::from(even_plain),
    });
    assert!(matches!(
        ingest.feed_datagram(&bad_flag_pkt.serialize()),
        Err(IngestError::SrtCrypto { .. })
    ));
}

#[test]
fn rtsp_no_pre_401_basic_crlf_rejection_header_cap_cseq_utf8_and_track_cap() {
    // 1. CRLF / NUL rejected in RTSP URL.
    assert!(matches!(
        RtspClient::new("rtsp://127.0.0.1:8554/live\r\nX-Injected: 1"),
        Err(IngestError::InvalidUrl { .. })
    ));
    assert!(matches!(
        RtspClient::new("rtsp://127.0.0.1:8554/live\0bad"),
        Err(IngestError::InvalidUrl { .. })
    ));

    // 2. CRLF / NUL rejected in Digest challenge parameters, while valid UTF-8 is preserved.
    assert!(matches!(
        RtspDigestChallenge::parse("Digest realm=\"ok\r\nevil\", nonce=\"abc\""),
        Err(IngestError::RtspDigestAuth { .. })
    ));
    let utf8_ch =
        RtspDigestChallenge::parse("Digest realm=\"Caméra ☕\", nonce=\"n1\", opaque=\"op\"")
            .unwrap();
    assert_eq!(utf8_ch.realm, "Caméra ☕");

    // 3. Basic credentials MUST NOT be transmitted before receiving a 401 challenge.
    let mut client = RtspClient::new("rtsp://127.0.0.1:8554/cam")
        .unwrap()
        .with_credentials("admin", "s3cr3t");
    client.start().unwrap();
    let req1 = String::from_utf8(client.poll_transmit().unwrap().to_vec()).unwrap();
    assert!(
        !req1.contains("Authorization:"),
        "Basic auth must never be sent before a 401 challenge"
    );

    // 4. Mismatched CSeq must be rejected.
    assert!(matches!(
        client.feed(b"RTSP/1.0 200 OK\r\nCSeq: 99\r\n\r\n"),
        Err(IngestError::RtspMalformedResponse { .. })
    ));

    // 5. MAX_HEADER_BYTES enforced even when `\r\n\r\n` is present in the same buffer.
    let mut header_bomb_client = RtspClient::new("rtsp://127.0.0.1:8554/cam").unwrap();
    header_bomb_client.start().unwrap();
    let _ = header_bomb_client.poll_transmit();
    let mut bomb = String::from("RTSP/1.0 200 OK\r\nCSeq: 1\r\nX-Pad: ");
    bomb.push_str(&"A".repeat(70 * 1024));
    bomb.push_str("\r\n\r\n");
    assert!(matches!(
        header_bomb_client.feed(bomb.as_bytes()),
        Err(IngestError::RtspMalformedResponse { .. })
    ));

    // 6. SDP track cap (MAX_RTSP_TRACKS = 32) prevents u8 wraparound.
    let mut track_client = RtspClient::new("rtsp://127.0.0.1:8554/cam").unwrap();
    track_client.start().unwrap();
    let _ = track_client.poll_transmit();
    track_client
        .feed(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n")
        .unwrap();
    let _ = track_client.poll_transmit();
    assert_eq!(track_client.state(), RtspState::DescribeSent);

    let mut huge_sdp = String::from("v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n");
    for i in 0..40 {
        huge_sdp.push_str(&format!(
            "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track{i}\r\n"
        ));
    }
    let resp = format!(
        "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{}",
        huge_sdp.len(),
        huge_sdp
    );
    assert!(matches!(
        track_client.feed(resp.as_bytes()),
        Err(IngestError::RtspMalformedResponse { .. })
    ));

    // Silence unused import warning for IngestCodec / IngestEvent.
    let _ = (IngestCodec::H264, IngestEvent::Closed);
}

#[test]
fn rtmp_caps_active_csids_and_guards_amf0_long_string_overflow() {
    // 1. AMF0 LongString with u32::MAX length must not overflow `5 + len`.
    let overflow_amf = [0x0C, 0xFF, 0xFF, 0xFF, 0xFF, b'a', b'b'];
    assert!(matches!(
        decode_amf0(&overflow_amf),
        Err(IngestError::RtmpAmfDecode { .. })
    ));

    // 2. RTMP server caps concurrent CSIDs at 64.
    let mut rtmp = RtmpIngest::new();
    let mut hs = BytesMut::with_capacity(1 + HANDSHAKE_BLOCK_SIZE);
    hs.put_u8(RTMP_VERSION);
    hs.put_bytes(0xAA, HANDSHAKE_BLOCK_SIZE);
    rtmp.feed(&hs).unwrap();
    let _s012 = rtmp.poll_transmit().unwrap();
    rtmp.feed(&vec![0xBBu8; HANDSHAKE_BLOCK_SIZE]).unwrap();

    // Send 64 distinct CSIDs (10..74) carrying small messages -> all 64 succeed.
    let mut body = BytesMut::new();
    encode_amf0(&Amf0Value::String("noop".into()), &mut body);
    for csid in 10u32..74u32 {
        let msg = write_rtmp_message(csid, 0, 20, 0, &body, 128);
        rtmp.feed(&msg).unwrap();
    }
    // 65th distinct CSID must be rejected.
    let overflow_csid = write_rtmp_message(74, 0, 20, 0, &body, 128);
    assert!(matches!(
        rtmp.feed(&overflow_csid),
        Err(IngestError::RtmpMalformedChunk { .. })
    ));
}
