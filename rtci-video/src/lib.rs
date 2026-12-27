//! A sans-I/O video pipeline for the [`rtci`](https://docs.rs/rtci) WebRTC engine.
//!
//! The receive side is codec-agnostic: RTP packets in, frames that a decoder can decode out,
//! in decode order, at the time they are due, with key-frame requests (PLI) when the reference
//! chain breaks and the W3C `RTCInboundRtpStreamStats` video members measured on the way.
//!
//! ```text
//!  RTP packets ─▶ assembly::PacketBuffer ─▶ reference::ReferenceFinder ─▶ buffer::FrameBuffer
//!   (per SSRC)     frames from packets        frame ids and references      decodability
//!                                                                              │
//!            keyframe::KeyFramePolicy ◀── receive::ReceivePipeline ◀── timing::Timing
//!             PLI when the chain broke       poll_frame / on_decoded      render time, jitter
//!                                                    │
//!                                          decoder::VideoDecoder (the application's)
//!                                                    │
//!                                          render::RenderStats (freezes, pauses)
//! ```
//!
//! The send side ([`send::SendPipeline`]): pictures in, RTP packets out, following the
//! engine's congestion signals (`SimulcastRateAllocator`, `SvcRateAllocator`,
//! `EncoderBitrateAdjuster`, `QualityScaler`, `CadenceAdapter`, `OveruseFrameDetector`, and
//! [`sync`] A/V lip-sync).
//!
//! ```text
//!  picture ─▶ pause? ─▶ frame-rate step ─▶ scale (resolution step) ─▶ encoder::VideoEncoder ─▶ payloader ─▶ RTP
//!               ▲ target 0      ▲ degradation preference                ▲ rate, key frames
//!               └──── set_target_bitrate (RTCRtpSender::target_bitrates) │
//!                                       request_key_frame (PLI, FIR, OnPacerDiscard; RFC 5104 3.5.1 limit)
//! ```
//!
//! `engine::VideoReceiver` and `engine::VideoSender` connect the two pipelines to the `rtci`
//! peer connection (feature `engine`, enabled by default).
//!
//! Like the engine, nothing here reads a clock, opens a device or starts a thread: the caller
//! passes the time in. Decoding is the application's: the pipeline hands out
//! [`receive::DecodeRequest`]s and takes the outcome back, so a decoder runs wherever the
//! application wants it.
//!
//! # Cargo Feature Flags
//!
//! | Feature | Default | Description |
//! | --- | --- | --- |
//! | `engine` | **Yes** | `engine::VideoReceiver` / `VideoSender` glue over [`rtci`](https://docs.rs/rtci) |
//! | `vp8` | No | Pure-Rust VP8 software encoder and decoder (`vp8-encoder`, `vp8-decoder`) |
//! | `av1-encode` | No | Pure-Rust AV1 software encoder (`rav1e`) |
//! | `av1` | No | Pure-Rust AV1 software encode + decode (`rav1e` + `rav1d`; implies `av1-encode`) |
//! | `isolation` | No | Out-of-process codec sandboxing harness |
//! | `libvpx` | No | Runtime-loaded `libvpx` VP8/VP9 codec via `libloading` |
//! | `dav1d` | No | Runtime-loaded `libdav1d` AV1 decoder via `libloading` |
//! | `openh264` | No | Runtime-loaded Cisco OpenH264 binary (SHA-256 verified) via `libloading` |
//! | `videotoolbox` | No | macOS / iOS VideoToolbox hardware acceleration (runtime-loaded) |
//! | `vaapi` | No | Linux VA-API hardware acceleration (runtime-loaded) |
//! | `nvcodec` | No | NVIDIA NVENC / NVDEC hardware acceleration (runtime-loaded) |
//! | `mediafoundation` | No | Windows Media Foundation hardware acceleration (runtime-loaded) |
//!
//! # Quick Start
//!
//! Construct a receive pipeline using the Chrome playout profile:
//!
//! ```
//! use rtci_video::{Codec, ReceiveConfig, ReceivePipeline};
//! use std::time::Instant;
//!
//! let now = Instant::now();
//! let mut pipeline = ReceivePipeline::new(Codec::Vp8, now, ReceiveConfig::chrome());
//! assert!(pipeline.poll_frame(now).is_none());
//! assert!(pipeline.poll_key_frame_request().is_none());
//! ```
//!
//! # See Also
//!
//! - [`rtci`](https://docs.rs/rtci) — Core sans-I/O WebRTC peer connection engine
//! - [`rtci-capture`](https://docs.rs/rtci-capture) — Camera, screen capture, and synthetic sources
//! - [`rtci-audio`](https://docs.rs/rtci-audio) — Sans-I/O WebRTC audio pipeline
//! - `docs/video-pipeline.md` in the repository and [rtci.dev](https://rtci.dev)

#![warn(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
// The only `unsafe` code is the calls into C APIs: rav1d's (`codec::av1`), and libdav1d's,
// libvpx's and hardware codec libraries loaded at run time (`codec::dav1d`, `codec::libvpx`,
// `codec::hw`).
#![deny(unsafe_code)]

pub mod adaptation;
pub mod assembly;
pub mod buffer;
pub mod codec;
pub mod decoder;
pub mod encoder;
#[cfg(feature = "engine")]
pub mod engine;
#[cfg(feature = "engine")]
mod engine_send;
pub mod frame;
/// Entry points for stateful fuzz targets. Gated behind `cfg(fuzzing)`; not part of the
/// supported API.
#[cfg(fuzzing)]
pub mod fuzzing;
pub mod keyframe;
pub mod payload;
pub mod picture;
pub mod receive;
pub mod reference;
pub mod render;
pub mod send;
pub mod seq;
pub mod simulcast;
pub mod stats;
pub mod sync;
pub mod timing;

#[cfg(test)]
#[path = "test_util_test.rs"]
mod test_util;

pub use frame::{Codec, EncodedFrame};
pub use receive::{DecodeOutcome, DecodeRequest, DecodedPicture, ReceiveConfig, ReceivePipeline};
pub use send::{SendConfig, SendPipeline};

/// The RTP clock rate of every video payload format WebRTC uses.
pub const VIDEO_CLOCK_RATE: u32 = 90_000;
