#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Device-independent, sans-I/O WebRTC audio pipeline for [`rtci`](https://docs.rs/rtci).
//!
//! All default modules are 100% pure Rust (`#![forbid(unsafe_code)]`) with zero C
//! dependencies and zero ambient wall-clock reads — callers supply every timestamp and drive
//! capture/playout on whatever runtime or audio thread they choose.
//!
//! # Architecture & Modules
//!
//! - [`frame`] — [`AudioFrame`] (mono 48 kHz `f32`/`i16` PCM) and multi-channel downmixing.
//! - [`source`] — [`AudioSource`] / [`AudioSink`] / [`DeviceInfo`] traits, plus synthetic
//!   `ToneSource`, `NullSink`, and simulated acoustic `SimRoom`.
//! - [`resample`] — Arbitrary sample-rate conversion to and from [`SAMPLE_RATE`] (48 kHz).
//! - [`processing`] — [`AudioProcessor`], [`Passthrough`], [`ProcessingConfig`], and opt-in
//!   pure-Rust WebRTC AEC3 / NS / AGC2 (`aec3` feature).
//! - [`duplex`] — Full-duplex call audio path (`AudioDuplex`, `PlayoutBuffer`, `DuplexStats`).
//! - [`neteq`] — NetEQ-class adaptive audio jitter buffer ([`NetEq`]) with packet-loss
//!   concealment and time-stretching.
//! - [`jitter`] — Lightweight sequence-ordered [`AudioJitterBuffer`] with ICE path-change
//!   rebasing (RFC 8445 §12.2).
//! - [`mixer`] & [`playout`] — Multi-participant [`AudioMixer`] with soft clipping and
//!   [`MultiRoomPlayoutAligner`] with room ducking.
//! - [`g711`], [`g722`], [`dtmf`], [`vad`] — ITU-T G.711 (μ-law / A-law), wideband G.722
//!   ([`G722Encoder`] / [`G722Decoder`]), RFC 4733 DTMF, and RFC 6464 dBov level /
//!   [`TurnTakingDetector`].
//! - [`gateway`] & [`ai_adapters`] — Voice AI pipeline ([`VoiceAgentPipeline`],
//!   [`MultimodalTimeline`]) and wire adapters for OpenAI Realtime, Gemini Live, Deepgram,
//!   and ElevenLabs.
//! - [`selftest`] — Synthetic echo-return-loss enhancement (ERLE) self-test harness.
//! - Opt-in modules: `opus` (pure-Rust Opus codec), `audio_io` (OS mic/speaker via `cpal`),
//!   and `engine` (`AudioSender` / `AudioReceiver` glue for `rtci`).
//!
//! # Cargo Feature Flags
//!
//! | Feature | Default | Description |
//! | --- | --- | --- |
//! | `engine` | No | Connects `AudioFrame` / `AudioJitterBuffer` directly to [`rtci`](https://docs.rs/rtci) senders and receivers |
//! | `opus` | No | Pure-Rust Opus encode and decode (`opus-rs`) |
//! | `aec3` | No | Pure-Rust WebRTC Audio Processing Module (AEC3, NS, AGC2 via `sonora`) |
//! | `audio-io` | No | OS microphone capture and speaker playback via `cpal` + lock-free `rtrb` |
//!
//! # Quick Start
//!
//! Encode and decode a 20 ms G.722 wideband audio frame (works with default pure-Rust features):
//!
//! ```
//! use rtci_audio::{G722Decoder, G722Encoder, G722_FRAME_20MS_BYTES, G722_FRAME_20MS_SAMPLES};
//!
//! let mut encoder = G722Encoder::new();
//! let mut decoder = G722Decoder::new();
//!
//! // 20 ms of 16 kHz mono PCM (320 samples) encodes to 160 bytes (64 kbit/s).
//! let pcm: Vec<i16> = (0..G722_FRAME_20MS_SAMPLES)
//!     .map(|i| ((i as f32 * 0.1).sin() * 8_000.0) as i16)
//!     .collect();
//! let encoded = encoder.encode(&pcm);
//! assert_eq!(encoded.len(), G722_FRAME_20MS_BYTES);
//!
//! let decoded = decoder.decode(&encoded);
//! assert_eq!(decoded.len(), G722_FRAME_20MS_SAMPLES);
//! ```
//!
//! # See Also
//!
//! - [`rtci`](https://docs.rs/rtci) — Core sans-I/O WebRTC peer connection engine
//! - [`rtci-video`](https://docs.rs/rtci-video) — Sans-I/O video receive/send pipeline & A/V lip-sync
//! - [`rtci-capture`](https://docs.rs/rtci-capture) — Camera, screen capture, and synthetic sources
//! - [rtci.dev](https://rtci.dev) — Documentation site and guides

pub mod ai_adapters;
#[cfg(feature = "audio-io")]
pub mod audio_io;
pub mod dtmf;
pub mod duplex;
#[cfg(feature = "engine")]
pub mod engine;
mod error;
pub mod frame;
pub mod g711;
pub mod g722;
pub mod gateway;
pub mod jitter;
pub mod mixer;
pub mod neteq;
#[cfg(feature = "opus")]
pub mod opus;
pub mod playout;
pub mod processing;
pub mod resample;
pub mod selftest;
pub mod source;
pub mod vad;

pub use ai_adapters::{
    AdapterError, DeepgramAdapter, DeepgramConfig, DeepgramEvent, ElevenLabsAdapter,
    ElevenLabsConfig, ElevenLabsEvent, GeminiAudioChunk, GeminiLiveAdapter, GeminiLiveSetupConfig,
    GeminiServerEvent, GeminiToolCall, OpenAiRealtimeAdapter, OpenAiServerEvent,
    OpenAiSessionConfig,
};
pub use error::MediaError;
pub use frame::AudioFrame;
pub use g722::{
    G722_FRAME_20MS_BYTES, G722_FRAME_20MS_SAMPLES, G722_PAYLOAD_TYPE, G722_RTP_CLOCK_RATE,
    G722_SAMPLE_RATE, G722Decoder, G722Encoder,
};
pub use gateway::{
    AgentAudioEvent, AgentControlMessage, AgentTurnState, GatewayError, MultimodalTimeline,
    TimedAgentAudioEvent, TimelineEntry, TimelineEventKind, TranscriptRole, VoiceAgentConfig,
    VoiceAgentPipeline, ms_to_ntp64, ntp64_diff_ms,
};
pub use jitter::AudioJitterBuffer;
pub use mixer::{AudioMixer, AudioMixerConfig, MixedFrame, soft_clip_sample};
pub use neteq::{NetEq, NetEqConfig, NetEqStats, PlayoutDecision};
pub use playout::{
    MultiRoomPlayoutAligner, PlayoutSyncConfig, RoomDuckState, RoomPlayoutSchedule, db_to_linear,
};
pub use processing::{AudioProcessor, Passthrough, ProcessingConfig};
pub use source::{AudioSink, AudioSource, DeviceInfo};
pub use vad::{TurnEvent, TurnFrameMetrics, TurnTakingConfig, TurnTakingDetector};

/// Standard WebRTC / Opus audio sample rate (48 kHz).
pub const SAMPLE_RATE: u32 = 48_000;
/// Samples per 10 ms frame at [`SAMPLE_RATE`] (what AEC3 / audio processing expects).
pub const FRAME_10MS: usize = 480;
/// Samples per 20 ms frame at [`SAMPLE_RATE`] (standard Opus packetization duration).
pub const FRAME_20MS: usize = 960;
