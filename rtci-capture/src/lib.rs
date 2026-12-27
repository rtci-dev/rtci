#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

//! Device-independent video, camera, and screen capture for [`rtci`](https://docs.rs/rtci).
//!
//! The default build (`synthetic`) is 100% pure Rust with zero OS dependencies and zero
//! `unsafe` code, making capture pipelines deterministic and testable in headless CI.
//! Pixel-format conversion, SIMD scaling, webcam capture, and native cross-platform screen
//! capture are opt-in Cargo features.
//!
//! # Architecture & Modules
//!
//! - [`frame`] — [`I420Frame`] and [`VideoFrame`] raw frame containers (plus pixel conversion
//!   helpers under the `convert` feature).
//! - [`source`] — [`VideoSource`] trait, [`VideoFormat`] presets (`P360`, `P720`),
//!   [`DeviceInfo`], lock-free latest-frame [`LatestSlot`], and synthetic `PatternSource`.
//! - [`screen`] — Cross-platform screen/window capture abstractions ([`CaptureConfig`],
//!   [`CaptureSession`], [`FrameSink`], [`AudioSink`], [`DisplayInfo`], [`WindowInfo`]) and
//!   headless `SyntheticScreen`.
//! - Opt-in modules: `pattern` (`synthetic` feature), `scale` (`scale` feature: reusable
//!   SIMD BGRA crop/resize `Scaler`), and `camera` (`camera` feature: OS webcams).
//!
//! # Cargo Feature Flags
//!
//! | Feature | Default | Description |
//! | --- | --- | --- |
//! | `synthetic` | **Yes** | Pure-Rust moving test patterns (`PatternSource`) and headless `SyntheticScreen` |
//! | `convert` | No | Pure-Rust `NV12` / `YUYV` / `RGB` / `BGRA` / `RGBA` / `MJPEG` <-> `I420` conversion (`yuv`, `zune-jpeg`) |
//! | `scale` | No | Pure-Rust SIMD BGRA crop & resize `Scaler` (`fast_image_resize`) |
//! | `camera` | No | OS webcam capture via `nokhwa` (AVFoundation, Media Foundation, V4L2); implies `convert` |
//! | `screen` | No | OS screen & desktop audio capture (macOS ScreenCaptureKit, Linux X11/Mutter/Wayland PipeWire, Windows GDI/WASAPI) |
//!
//! # Quick Start
//!
//! Pull a deterministic synthetic video frame without any camera or display server:
//!
//! ```
//! # #[cfg(feature = "synthetic")]
//! # {
//! use rtci_capture::{PatternSource, VideoFormat, VideoFrame, VideoSource};
//! use std::time::Duration;
//!
//! let mut source = PatternSource::new(VideoFormat::P360).with_pacing(false);
//! let frame = source
//!     .next_frame(Duration::from_millis(100))
//!     .unwrap()
//!     .expect("synthetic frame");
//! match frame {
//!     VideoFrame::I420(i420) => {
//!         assert_eq!(i420.width, 640);
//!         assert_eq!(i420.height, 360);
//!     }
//!     other => panic!("expected I420 frame, got {other:?}"),
//! }
//! # }
//! ```
//!
//! # See Also
//!
//! - [`rtci`](https://docs.rs/rtci) — Core sans-I/O WebRTC peer connection engine
//! - [`rtci-video`](https://docs.rs/rtci-video) — Encoding, rate adaptation, and RTP video pipeline
//! - [`rtci-audio`](https://docs.rs/rtci-audio) — Sans-I/O WebRTC audio pipeline
//! - [rtci.dev](https://rtci.dev) — Documentation site and guides

#[cfg(feature = "camera")]
pub mod camera;
mod error;
pub mod frame;
#[cfg(feature = "synthetic")]
pub mod pattern;
#[cfg(feature = "scale")]
pub mod scale;
pub mod screen;
pub mod source;

pub use error::{CaptureError, MediaError};
pub use frame::{I420Frame, VideoFrame};
#[cfg(feature = "scale")]
pub use scale::{CropRect, Scaler};
#[cfg(feature = "synthetic")]
pub use screen::SyntheticScreen;
pub use screen::{
    AudioSink, CaptureConfig, CaptureHandle, CaptureSession, CaptureSource, DisplayInfo, Frame,
    FrameSink, MonitorRect, PixelFormat, TimestampClock, WindowInfo, list_displays, list_windows,
    primary_monitor_rect, start_audio_capture, start_capture, start_window_capture,
};
pub use source::{DeviceInfo, LatestSlot, VideoFormat, VideoSource};
#[cfg(feature = "synthetic")]
pub use source::{PatternPixel, PatternSource};
