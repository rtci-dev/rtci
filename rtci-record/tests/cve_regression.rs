//! Permanent CVE & security-audit regression tests for `rtci-record`.

use rtci_record::captions::{CaptionMessage, extract_cea_sei_h264};
use rtci_record::fmp4::Fmp4Config;
use rtci_record::hls::{
    HlsConfig, HlsVariant, LlHlsPackager, render_master_playlist, try_render_master_playlist,
};
use rtci_record::recorder::{
    ContainerFormat, CrashSafeFileSink, FileSegmentSink, RecordedSegment, RecorderConfig,
    StreamingRecorder,
};
use rtci_record::{AudioTrackConfig, RecordError, VideoCodec, VideoTrackConfig};

#[test]
fn caption_json_deep_nesting_does_not_stack_overflow() {
    // 10,000 levels of nested arrays inside an unknown field must fail cleanly with a depth error.
    let depth = 10_000usize;
    let mut json = String::with_capacity(depth * 2 + 128);
    json.push_str(
        "{\"seq\":1,\"start_ms\":0,\"end_ms\":100,\"lang\":\"en\",\"text\":\"hi\",\"is_final\":true,\"x\":",
    );
    for _ in 0..depth {
        json.push('[');
    }
    for _ in 0..depth {
        json.push(']');
    }
    json.push('}');

    let err = CaptionMessage::from_json(&json).unwrap_err();
    assert!(matches!(err, RecordError::InvalidCaptionFormat(_)));
}

#[test]
fn cea_sei_parser_handles_huge_payload_size_without_overflow() {
    // H.264 SEI NALU (0x06), payloadType = 4, payloadSize = 255 * 200 (far larger than slice).
    let mut nalu = vec![0x06, 0x04];
    nalu.extend(std::iter::repeat_n(0xFF, 200));
    nalu.push(0x01);
    let err = extract_cea_sei_h264(&nalu).unwrap_err();
    assert!(matches!(err, RecordError::InvalidCaptionFormat(_)));
}

#[test]
fn file_segment_sink_and_crash_safe_sink_reject_path_traversal_prefixes() {
    let dir =
        std::env::temp_dir().join(format!("rtci_record_cve_traversal_{}", std::process::id()));
    let seg = RecordedSegment {
        sequence: 0,
        start_ms: 0,
        duration_ms: 1000,
        format: ContainerFormat::Webm,
        data: vec![1, 2, 3],
        video_frames: 1,
        audio_frames: 0,
    };
    let rec_cfg = RecorderConfig::new(
        ContainerFormat::Webm,
        Some(VideoTrackConfig::new(VideoCodec::Vp8, 640, 360)),
        Some(AudioTrackConfig::opus(48_000, 2)),
    );

    for bad_prefix in [
        "",
        ".",
        "..",
        "../escape",
        "sub/dir",
        "sub\\dir",
        "/etc/passwd",
        "bad\0name",
    ] {
        let file_sink = FileSegmentSink::new(&dir, bad_prefix);
        assert!(
            file_sink.validate_prefix().is_err(),
            "FileSegmentSink must reject prefix {bad_prefix:?}"
        );
        assert!(
            file_sink.write_segment(&seg).is_err(),
            "FileSegmentSink::write_segment must reject prefix {bad_prefix:?}"
        );

        let crash_sink = CrashSafeFileSink::new(&dir, bad_prefix);
        assert!(
            crash_sink.validate_prefix().is_err(),
            "CrashSafeFileSink must reject prefix {bad_prefix:?}"
        );
        assert!(
            StreamingRecorder::new(rec_cfg.clone(), crash_sink).is_err(),
            "StreamingRecorder::new must reject prefix {bad_prefix:?}"
        );
    }
}

#[test]
fn hls_rejects_and_neutralizes_m3u8_injection_in_base_url_uri_and_codecs() {
    let fmp4 = Fmp4Config::new(
        Some(VideoTrackConfig::new(VideoCodec::H264, 1280, 720)),
        Some(AudioTrackConfig::opus(48_000, 2)),
    );

    for bad_base in [
        "https://cdn.example.com/live/\"\n#EXT-X-KEY:METHOD=AES-128,URI=\"https://evil.example/k",
        "https://cdn.example.com/live/\r\n#EXTINF:1.0,",
        "https://cdn.example.com/live/\0null/",
        "https://cdn.example.com/\"quote/",
    ] {
        let cfg = HlsConfig::new().with_base_url(bad_base);
        assert!(
            matches!(cfg.validate(), Err(RecordError::InvalidHlsConfig(_))),
            "HlsConfig::validate must reject base_url {bad_base:?}"
        );
        assert!(
            matches!(
                LlHlsPackager::new(fmp4.clone(), cfg),
                Err(RecordError::InvalidHlsConfig(_))
            ),
            "LlHlsPackager::new must reject base_url {bad_base:?}"
        );
    }

    let injected_variant = HlsVariant::new(
        2_000_000,
        "avc1.64001f\"\n#EXT-X-KEY:METHOD=NONE",
        "live.m3u8\r\n#EXT-X-ENDLIST",
    );
    assert!(matches!(
        injected_variant.validate(),
        Err(RecordError::InvalidHlsConfig(_))
    ));
    assert!(matches!(
        try_render_master_playlist(std::slice::from_ref(&injected_variant)),
        Err(RecordError::InvalidHlsConfig(_))
    ));

    // Even infallible render_master_playlist must never emit injected directive lines.
    let rendered = render_master_playlist(&[injected_variant]);
    assert!(!rendered.contains("\n#EXT-X-KEY"));
    assert!(!rendered.contains("\n#EXT-X-ENDLIST"));
}
