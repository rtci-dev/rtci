#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Sans-I/O Selective Forwarding Unit (SFU) on [`rtci`](https://docs.rs/rtci).
//!
//! `rtci-sfu` provides multi-room media routing, simulcast RID and single-SSRC SVC layer
//! switching, codec descriptor rewriting, active-speaker detection, priority-weighted
//! bandwidth allocation, SDP-less `DirectApi` cascading, and multi-region federation in pure
//! Rust (`#![forbid(unsafe_code)]`).
//!
//! # Architecture & Modules
//!
//! Core modules (always available, zero async or HTTP dependencies):
//!
//! * [`room`] — Multi-room, multi-publisher routing (`RoomManager`, `Room`, selective
//!   subscriptions, Last-N video caps, Dynacast pause/resume, graceful node drain, and
//!   active-speaker / BWE integration).
//! * [`layers`] — Unified simulcast RID (`SubscriberLayers`) and single-SSRC SVC
//!   (`SvcLayerRouter`) layer selection with immediate downgrade and hysteresis-gated upgrade.
//! * [`rewrite`] — Continuous RTP sequence number, timestamp, VP8 PictureID/TL0PICIDX, VP9
//!   PictureID/TL0PICIDX, and AV1 Dependency Descriptor `frame_number` rewriting across
//!   layer switches and skipped SVC frames.
//! * [`vp8`], [`vp9`], [`dd`] — Codec payload and RTP header-extension descriptor helpers.
//! * [`speaker`] — RFC 6464 `AudioLevelExtension` active-speaker detector.
//! * [`bwe`] — Priority-weighted multi-track GCC bandwidth allocator.
//! * [`cascade`] — Zero-SDP encrypted SFU-to-SFU cross-node cascading built on
//!   `RTCPeerConnection::direct_api()`.
//! * [`federation`] — Pure sans-I/O multi-region SFU federation router ([`FederationRouter`])
//!   with health-weighted Dijkstra routing, demand-driven cascading, active-speaker pinning,
//!   and automatic failover.
//! * [`multiroom`] — Multi-room audio routing and floor ducking ([`MultiRoomAudioRouter`]).
//!
//! # Cargo Feature Flags
//!
//! | Feature | Default | Description |
//! | --- | --- | --- |
//! | `whip` | **Yes** | Single-room WHIP/WHEP `sfu::Sfu` engine and framework-free `http::SfuHttp` adapter over [`rtci-whip`](https://docs.rs/rtci-whip) |
//! | `driver` | No | `driver::SfuDriver` over any `rtci_stream_driver::runtime::Runtime` (implies `whip`) |
//! | `shard` | No | Multi-core `shard::ShardSfuHost` over `rtci_stream_driver::shard::ShardPool` with shared-port `UfragMux` (implies `whip`) |
//! | `virtual-time` | No | Enables `rtci/deterministic` and `rtci-stream-driver/runtime-mock` for deterministic virtual-time tests |
//!
//! # Quick Start
//!
//! Create a [`room::RoomManager`] with Last-N video capping and obtain a room (works with
//! default features, zero I/O required):
//!
//! ```
//! use rtci_sfu::room::{RoomConfig, RoomManager};
//!
//! let mut manager = RoomManager::new(RoomConfig::default())
//!     .with_default_max_forwarded_video_tracks(Some(9));
//!
//! let room = manager.room_mut("standup-room");
//! assert_eq!(room.id(), "standup-room");
//! assert!(manager.room("standup-room").is_some());
//! ```
//!
//! # See Also
//!
//! - [`rtci`](https://docs.rs/rtci) — Core sans-I/O WebRTC peer connection engine
//! - [`rtci-whip`](https://docs.rs/rtci-whip) — Framework-free WHIP / WHEP signaling
//! - [`rtci-stream-driver`](https://docs.rs/rtci-stream-driver) — Shared-port `UfragMux` & `ShardPool`
//! - [`rtci-rtp`](https://docs.rs/rtci-rtp) — RTP packet types and SVC descriptors
//! - [rtci.dev](https://rtci.dev) — Documentation site and SFU architecture guide

pub mod bwe;
pub mod cascade;
pub mod dd;
#[cfg(all(feature = "whip", feature = "driver"))]
pub mod driver;
pub mod error;
pub mod federation;
#[cfg(feature = "whip")]
pub mod http;
pub mod layers;
#[cfg(test)]
mod lean_oracle_test;
pub mod multiroom;
pub mod rewrite;
pub mod room;
#[cfg(feature = "whip")]
pub mod sfu;
#[cfg(feature = "shard")]
pub mod shard;
pub mod speaker;
pub mod vp8;
pub mod vp9;

pub use error::SfuError;
pub use federation::{
    FederatedTrackId, FederationAction, FederationConfig, FederationRouter, FederationStats,
    FederationTopology, HealthConfig, HopPath, LinkHealth, LinkMetricsSample, NodeId,
    RegionHealthState, RegionId, RegionLink, RouteEntry,
};
pub use multiroom::{
    FloorDuckingConfig, MultiRoomAudioDirective, MultiRoomAudioRouter, RoomAudioEndpoint,
};
