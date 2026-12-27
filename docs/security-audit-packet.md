# External Security Audit Packet (`rtci-dev/rtci`, Issue `#114`)

> **Target baseline:** `rtci v1.5.2` (commit `37115816a`, `edition = "2024"`, MSRV `1.89`, `MIT OR Apache-2.0`)
> **Tracking issue:** [`rtci-dev/rtci#114`](https://github.com/rtci-dev/rtci/issues/114) — *Independent security audit of DTLS, the hybrid key exchange, SRTP and SCTP*
> **Companion documents:** [docs/security-audit-scope.md](security-audit-scope.md) (threat model & reviewer checklist) · [docs/security-review-brief.md](security-review-brief.md) (deep implementation notes) · [docs/key-erasure.md](key-erasure.md) (heap/stack zeroization evidence) · [docs/cnsa-2.0.md](cnsa-2.0.md) (FIPS 140-3 & post-quantum policy) · [docs/memory-safety.md](memory-safety.md) (sanitizers & Miri)

This packet is a self-contained, repository-verified handoff for an independent third-party
security audit of `rtci`. Every crate count, `unsafe` count, fuzz target, Lean 4 theorem count,
Kani harness, file path, and verification command below was checked directly against `master`
(`v1.5.2`). All prior assurance work in this repository is maintainer-executed; treat the tables
and commands below as a reproducible map of claims to independently challenge and verify.

---

## 1. Scope & Architecture

### 1.1 Workspace Footprint (31 Published Library Crates)

`rtci` ships **31 published library crates** under a single SemVer 2.0.0 release line (`1.5.2`):
the root `rtci` crate, **29** `rtci-*` workspace crates, and `rtci-stream-driver`
(`examples/stream-driver/`).

- **`#![forbid(unsafe_code)]` on 24 / 31 library crates:** Every pure-Rust protocol crate —
  `rtci` (root `RTCPeerConnection` & RFC 7983 demuxer), `rtci-stun`, `rtci-ice`, `rtci-turn`,
  `rtci-dtls`, `rtci-srtp`, `rtci-sctp`, `rtci-datachannel`, `rtci-sdp`, `rtci-rtp`, `rtci-rtcp`,
  `rtci-interceptor`, `rtci-interceptor-derive`, `rtci-mdns`, `rtci-media`, `rtci-sframe`,
  `rtci-sfu`, `rtci-whip`, `rtci-moq`, `rtci-record`, `rtci-ingest`, `rtci-terminal`,
  `rtci-audio`, and `rtci-simnet` — contains **0** `unsafe` sites in `src/` and carries
  `#![forbid(unsafe_code)]` in `src/lib.rs`, enforced in CI by `scripts/check-unsafe.py`.
- **Isolated `unsafe` crates (7 / 31 library crates):** All **559** library `unsafe` sites live in
  explicitly bounded FFI, kernel ABI, hardware codec, OS capture, key-erasure, or socket-batching
  crates (`rtci-c`, `rtci-turn-ebpf`, `rtci-video`, `rtci-capture`, `rtci-crypto`, `rtci-shared`,
  `rtci-stream-driver`). Each enforces `#![deny(unsafe_op_in_unsafe_fn)]` and a mandatory
  `// SAFETY:` (or `# Safety` doc section) justification checked on every PR by
  `scripts/check-unsafe.py`.

### 1.2 Sans-I/O & Deterministic-Time Boundary

Core protocol crates open no sockets, spawn no threads, and read no ambient wall clock. Untrusted
network bytes enter exclusively through `sansio::Protocol::handle_read` (or the crate's sans-I/O
parser/input handler), and timers advance exclusively via caller-supplied `std::time::Instant`
values (`handle_timeout`).

- **Automated gate:** `python3 scripts/check-sans-io-deterministic-time.py` scans the entire
  workspace for `Instant::now()` / `SystemTime::now()` calls inside library crates. On `v1.5.2`:
  ```text
  Sans-I/O deterministic-time boundary holds: 5 allow-listed reads, no new ones.
  ```
  The allow-list is audited in [docs/sans-io-deterministic-time-allowlist.txt](sans-io-deterministic-time-allowlist.txt)
  (and explained in [docs/sans-io-deterministic-time.md](sans-io-deterministic-time.md)).

### 1.3 Pluggable Cryptographic Boundary (`rtci-crypto`)

All symmetric ciphers, AEADs, HMACs, key exchanges (`X25519`, `P-256`, `P-384`, `X25519MLKEM768`,
`SecP384r1MLKEM1024`), signatures (`ECDSA`, `Ed25519`, `RSA`, `ML-DSA-87`), and CSPRNG calls flow
through the provider-neutral `RTCCryptoProvider` / `RTCCrypto` / `RTCRandom` traits in
`rtci-crypto/src/traits.rs`.

- **Built-in backends:** `crypto-ring` (default; `rtci-ring 0.17.14` fork with RSA heap-limb
  erasure + RustCrypto `ml-kem`/`aes`/`ctr`/`ccm`/`sha1`/`sha2`/`md-5`), `crypto-aws-lc-rs`
  (`aws-lc-rs 1.20.0`), `crypto-aws-lc-fips` (AWS-LC CMVP FIPS 140-3 module via `aws-lc-fips-sys`),
  and arbitrary caller-supplied HSM/custom providers (`--no-default-features`).
- **Automated gate:** `python3 scripts/check-crypto-boundary.py` verifies zero cryptographic
  primitive dependencies exist outside `rtci-crypto` (except explicitly audited X.509/TLS
  certificate format crates: `rcgen`, `rustls`, `rustls-webpki`, `x509-parser`, `der-parser`,
  `pem`). On `v1.5.2`:
  ```text
  Crypto boundary holds: no crypto implementation outside rtci-crypto.
  ```

---

## 2. Untrusted Network Entry-Point Matrix

Every externally reachable parser, wire decoder, and protocol boundary in `v1.5.2` is mapped below
to its exact source file(s), libFuzzer / OSS-Fuzz target name(s), and Lean 4 formal verification
module (where applicable). All **21 fuzz crates / 184 targets** are verified by
`scripts/check-fuzz-registry.py` and built by `oss-fuzz/build.sh`.

| Protocol / Attack Surface | Crate | Exact Source File(s) | Fuzz Target(s) (`<crate>/fuzz/` or `fuzz/`) | Lean 4 Module (`formal/lean/RtciFormal/`) |
|---|---|---|---|---|
| **RFC 7983 Demux & PeerConnection** | `rtci` | `src/peer_connection/handler/demuxer.rs`, `src/peer_connection/mod.rs` | `peer_connection_handle_read`, `sdp_set_remote_description`, `data_channel_handle_dcep`, `interceptor_inbound`, `lean_oracle_diff` | `Jsep.lean`, `TraceMonitor.lean` |
| **STUN (RFC 8489)** | `rtci-stun` | `rtci-stun/src/message.rs`, `rtci-stun/src/attributes.rs`, `rtci-stun/src/integrity.rs`, `rtci-stun/src/validated.rs` | `message_unmarshal_binary`, `message_attributes`, `message_roundtrip`, `server_handle_datagram` | *(covered via `Ice.lean` & `TurnSecurity.lean`; 3 Kani harnesses)* |
| **TURN UDP / TCP / TLS / Proxy / WS / Mobility (RFC 8656, 6062, 6455, 8016)** | `rtci-turn` | `rtci-turn/src/server/mod.rs`, `rtci-turn/src/server/framing.rs`, `rtci-turn/src/server/policy.rs`, `rtci-turn/src/server/tls.rs`, `rtci-turn/src/client/mod.rs`, `rtci-turn/src/client/proxy.rs`, `rtci-turn/src/proto/mobility_ticket.rs`, `rtci-turn/src/proto/ws_tunnel.rs`, `rtci-turn/src/proto/chandata.rs` | `client_handle_inbound`, `proto_attributes` *(incl. RFC 8016 `MobilityTicket`)*, `data_connection_handle_read`, `server_handle_inputs`, `proxy_parse`, `ws_tunnel_parse` | `TurnSecurity.lean` |
| **ICE-TCP & TURN Stream Framing** | `rtci-shared` | `rtci-shared/src/stream/mod.rs`, `rtci-shared/src/replay_detector/mod.rs` | `tcp_frame_decoder`, `turn_stream_decoder`, `replay_detector` | *(replay bounds checked via `Srtp.lean`, `Dtls.lean`, `Sframe.lean`)* |
| **ICE (RFC 8445, 7675, Renomination)** | `rtci-ice` | `rtci-ice/src/agent/mod.rs`, `rtci-ice/src/agent/agent_selector.rs`, `rtci-ice/src/candidate/mod.rs`, `rtci-ice/src/candidate/candidate_pair.rs` | `agent_handle_inbound`, `agent_mdns_and_tcp`, `candidate_unmarshal` | `Ice.lean`, `IcePacing.lean`, `TraceMonitor.lean` |
| **DTLS 1.2 & 1.3 + Hybrid PQ & `ML-DSA-87` (RFC 6347, 9147, 10024, 9881)** | `rtci-dtls` | `rtci-dtls/src/endpoint.rs`, `rtci-dtls/src/cookie.rs`, `rtci-dtls/src/conn/mod.rs`, `rtci-dtls/src/flight/`, `rtci-dtls/src/fragment_buffer/mod.rs`, `rtci-dtls/src/record_layer/`, `rtci-dtls/src/dtls13/{record,handshake,hello,conn,key_schedule,certificate_checks,psk}.rs` | **35 targets:** `conn_handle_records`, `dtls13_record_parse`, `dtls13_handshake_parse`, `dtls13_conn_handle_datagrams`, `handshake_roundtrip`, `record_roundtrip`, `state_unmarshal_binary`, plus 28 message/extension/record unmarshal targets | `Dtls.lean`, `DtlsFlight.lean`, `TraceMonitor.lean` |
| **SRTP / SRTCP & Cryptex (RFC 3711, 6904, 7714, 9335)** | `rtci-srtp` | `rtci-srtp/src/context/{mod,srtp,srtcp}.rs`, `rtci-srtp/src/cryptex.rs`, `rtci-srtp/src/header_extension.rs`, `rtci-srtp/src/key_derivation.rs` | `context_decrypt`, `context_decrypt_cryptex` | `Srtp.lean`, `TraceMonitor.lean` *(+ 5 Kani harnesses)* |
| **SCTP (RFC 9260, 6525, 8260)** | `rtci-sctp` | `rtci-sctp/src/packet.rs`, `rtci-sctp/src/cookie.rs`, `rtci-sctp/src/endpoint/mod.rs`, `rtci-sctp/src/association/mod.rs`, `rtci-sctp/src/chunk/`, `rtci-sctp/src/param/`, `rtci-sctp/src/queue/` | **43 targets:** `packet_unmarshal`, `packet_unmarshal_fixed_checksum`, `packet_partial_decode_unmarshal`, `endpoint_handle_datagrams`, `association_handle_chunks`, `association_handle_chunks_interleaved`, `packet_roundtrip`, `chunks_roundtrip`, plus 35 chunk/param targets | `Sctp.lean` *(+ 5 Kani harnesses)* |
| **DCEP DataChannels (RFC 8831, 8832)** | `rtci-datachannel` | `rtci-datachannel/src/message/`, `rtci-datachannel/src/data_channel/mod.rs` | `message_unmarshal`, `data_channel_handle_read` *(+ `rtci`: `data_channel_handle_dcep`)* | — |
| **SDP, SDES & SIP (RFC 8866, 4568, 3261)** | `rtci-sdp` | `rtci-sdp/src/description/session.rs`, `rtci-sdp/src/attribute/`, `rtci-sdp/src/extmap/mod.rs`, `rtci-sdp/src/sdes.rs`, `rtci-sdp/src/sip.rs` | `description_session_unmarshal`, `extmap_mod_unmarshal`, `description_roundtrip`, `attribute_parse`, `sdes_parse`, `sip_parse` | `Jsep.lean` *(signaling state machine)* |
| **RTP, Depacketizers & FEC (RFC 3550, 8285, 8627)** | `rtci-rtp`, `rtci` | `rtci-rtp/src/header/mod.rs`, `rtci-rtp/src/packet.rs`, `rtci-rtp/src/codec/`, `src/peer_connection/interceptor/fec/` | **11 `rtci-rtp` targets:** `parse_packet`, `depacketize_sequence`, `header_extensions`, `payloaders`, `smpte336m_depacketize`, `dependency_descriptor`, `telephone_event`, `layer_filters`, `comfort_noise`, `red`, `header_roundtrip` *(+ 5 `rtci` FEC targets: `flexfec_header_parse`, `ulpfec_packet`, `flexfec_decoders`, `flexfec_receive`, `ulpfec_receive`)* | `RtpSync.lean` *(32-bit clock & 16-bit seq wrap)* *(+ 4 Kani harnesses)* |
| **RTCP & Congestion Feedback (RFC 3550, 4585, 8888)** | `rtci-rtcp` | `rtci-rtcp/src/packet.rs`, `rtci-rtcp/src/compound_packet/`, `rtci-rtcp/src/payload_feedbacks/`, `rtci-rtcp/src/transport_feedbacks/`, `rtci-rtcp/src/extended_report/` | **40 targets:** `packet_unmarshal`, `packet_unmarshal_lenient`, `packet_roundtrip`, `compound_packet_validate`, plus 36 packet/feedback/XR unmarshal targets | — |
| **mDNS & DNS-SD (RFC 6762, 6763)** | `rtci-mdns` | `rtci-mdns/src/message/parser.rs`, `rtci-mdns/src/proto/{wire,responder,resolver}.rs`, `rtci-mdns/src/dns_sd.rs` | `mdns_handle_inbound` | — |
| **SFrame E2EE (RFC 9605)** | `rtci-sframe` | `rtci-sframe/src/header.rs`, `rtci-sframe/src/replay.rs`, `rtci-sframe/src/context.rs`, `rtci-sframe/src/kdf.rs` | `header_decode`, `context_decrypt` | `Sframe.lean`, `SframeSender.lean`, `TraceMonitor.lean` |
| **WHIP / WHEP Signaling (RFC 9725)** | `rtci-whip` | `rtci-whip/src/server.rs`, `rtci-whip/src/client.rs`, `rtci-whip/src/sdpfrag.rs`, `rtci-whip/src/link.rs`, `rtci-whip/src/etag.rs` | *(pure-Rust sans-I/O HTTP/SDP-fragment parser; covered under Miri `protocols` & ASan+LSan)* | — |
| **Media over QUIC Transport (`MoQT`)** | `rtci-moq` | `rtci-moq/src/varint.rs`, `rtci-moq/src/wire.rs`, `rtci-moq/src/relay.rs`, `rtci-moq/src/cache.rs`, `rtci-moq/src/bridge.rs` | `moq_wire` | `Moq.lean` |
| **Broadcast Ingest (RTMP, SRT, RTSP, MPEG-TS)** | `rtci-ingest` | `rtci-ingest/src/rtmp.rs`, `rtci-ingest/src/rtmp_client.rs`, `rtci-ingest/src/srt.rs`, `rtci-ingest/src/srt_crypto.rs`, `rtci-ingest/src/srt_sender.rs`, `rtci-ingest/src/rtsp.rs`, `rtci-ingest/src/mpegts.rs` | `rtmp_ingest`, `srt_ingest`, `rtsp_client`, `mpegts_demux` | — |
| **Captions & LL-HLS (WebVTT, CEA-608/708 `GA94`, CMAF)** | `rtci-record` | `rtci-record/src/captions.rs`, `rtci-record/src/hls.rs`, `rtci-record/src/recorder.rs`, `rtci-record/src/compliance.rs`, `rtci-record/src/sync.rs` | `captions_parse`, `hls_packager` | `RtpSync.lean` |
| **Media Container Readers & Video Frame Assembly** | `rtci-media`, `rtci-video` | `rtci-media/src/io/`, `rtci-video/src/receive.rs` | `ogg_reader`, `ivf_reader`, `h26x_reader`, `h26x_sample_reader`, `sample_builder` (`rtci-media`); `frame_assembly` (`rtci-video`) | — |
| **Terminal Fabric & Robotics Telemetry (MAVLink v2, ROS 2 CDR, TrustGate)** | `rtci-terminal` | `rtci-terminal/src/telemetry.rs`, `rtci-terminal/src/protocol.rs`, `rtci-terminal/src/trust.rs`, `rtci-terminal/src/surface_manager.rs` | `telemetry_parse` | `Terminal.lean` |
| **SFU Routing, Isolation & Federation** | `rtci-sfu` | `rtci-sfu/src/room.rs`, `rtci-sfu/src/federation.rs`, `rtci-sfu/src/layers.rs` | *(driven by 5,000-op deterministic invariant tests & 1,000-cycle churn soak + ASan/TSan)* | `SfuIsolation.lean`, `SfuFederation.lean` |
| **FlightRecorder Binary Trace (`RTCIFLT1`)** | `rtci` | `src/observability/flight_recorder.rs` | `flight_recorder_decode` | — |
| **Linux eBPF XDP / TC TURN Offload (IPv4 & IPv6)** | `rtci-turn-ebpf` | `rtci-turn-ebpf/bpf/turn_offload.c`, `rtci-turn-ebpf/src/rewrite.rs`, `rtci-turn-ebpf/src/abi.rs`, `rtci-turn-ebpf/src/linux.rs` | `rewrite_v4_v6` | `TurnEbpf.lean` |
| **C11 / C++17 Foreign Function Interface** | `rtci-c` | `rtci-c/src/lib.rs`, `rtci-c/include/rtci.h` | *(covered by ASan+LSan unit tests, `catch_unwind` at every entry point, & `scripts/check-c-header.sh`)* | — |

---

## 3. Complete `unsafe` Site Inventory by Risk Tier

Running `python3 scripts/check-unsafe.py --inventory` on `v1.5.2` accounts for all **740**
documented `unsafe` sites across the entire repository: **559** inside the 7 library crates that
use `unsafe` and **181** inside tests, benchmarks, and examples (never compiled into published
libraries). Every single site has a CI-enforced `// SAFETY:` comment or `# Safety` doc section.

### Risk Tier 1 — External C11 FFI & Linux Kernel ABI (144 library sites)

Highest audit priority for spatial/temporal soundness because inputs cross an untyped C ABI or
Linux BPF map boundary directly.

| Crate | Library `unsafe` | Exact File(s) & Site Counts | Purpose & Mitigations |
|---|---:|---|---|
| `rtci-c` | **138** | `rtci-c/src/lib.rs` (138) | `#[unsafe(no_mangle)] extern "C"` entry points, opaque handle `Box::from_raw`/`into_raw`, raw slice/CStr marshaling. Every entry point validates NULL pointers & lengths, wraps bodies in `std::panic::catch_unwind`, enforces `#![deny(unsafe_op_in_unsafe_fn)]`, checks header parity via `scripts/check-c-header.sh`, and runs under ASan+LSan. |
| `rtci-turn-ebpf` | **6** | `rtci-turn-ebpf/src/linux.rs` (6) | `unsafe impl aya::Pod` for explicitly padded, zero-initialized `#[repr(C)]` BPF map structs (`ClientToPeerKey/Val`, `PeerToClientKey/Val`, `OffloadStats`) + `libc::clock_gettime(CLOCK_MONOTONIC)` for kernel expiry sync. Compiled on `#[cfg(target_os = "linux")]` only; `rtci-turn` remains `#![forbid(unsafe_code)]`. Covered by ASan+LSan, Miri `protocols` (ABI/rewrite math), and Linux kernel BPF verifier (`bpftool prog loadall`). |

### Risk Tier 2 — Opt-In Hardware Codec `dlopen`/FFI & OS Capture FFI (338 library sites)

Compiled only when the application explicitly opts into hardware codec or OS capture crates/features;
not pulled into default `rtci` protocol builds.

| Crate | Library `unsafe` | Exact File(s) & Site Counts | Purpose & Mitigations |
|---|---:|---|---|
| `rtci-video` | **254** | `codec/mediafoundation.rs` (86), `codec/videotoolbox.rs` (46), `codec/libvpx.rs` (42), `codec/nvcodec.rs` (33), `codec/dav1d.rs` (21), `codec/vaapi.rs` (13), `codec/av1.rs` (12), `codec/hw.rs` (1) | Runtime `dlopen`/COM bindings for Media Foundation, Apple VideoToolbox, `libvpx`, NVENC/NVDEC, `libdav1d`, VA-API, and `rav1d` C-ABI. Gated behind opt-in features; pure-Rust engine + dynamically loaded bindings tested under ASan+LSan (`--features engine,vp8,libvpx,dav1d,vaapi,nvcodec`). |
| `rtci-capture` | **84** | `screen/mac.rs` (56), `screen/windows.rs` (23), `screen/linux.rs` (3), `screen/x11_session.rs` (2) | Native OS screen/window capture and audio loopback bindings (macOS ScreenCaptureKit/CoreGraphics, Windows Win32/DXGI/WASAPI, Linux X11/PipeWire). Gated behind opt-in features; pure-Rust `synthetic,convert,scale` paths tested under ASan+LSan. |

### Risk Tier 3 — Key Erasure, OS Network Interface FFI & Batched Socket Helpers (77 library sites)

Tightly scoped, platform-level helpers with explicit safety invariants.

| Crate | Library `unsafe` | Exact File(s) & Site Counts | Purpose & Mitigations |
|---|---:|---|---|
| `rtci-crypto` | **16** | `secret.rs` (8), `providers/ring.rs` (5), `common.rs` (3) | Volatile memory overwrites (`ErasedOnDrop<T>` for `ring` key objects, `AesCtr` drop zeroization of `aes` union padding, `scrub_stack` / `on_erased_stack` dead-frame scrub). Verified by heap quarantine + mapped-stack key-residue tests across x86-64 Linux, AArch64 macOS, Windows x86-64, and QEMU portable paths ([docs/key-erasure.md](key-erasure.md)). |
| `rtci-shared` | **22** | `ifaces/ffi/windows/mod.rs` (16), `ifaces/ffi/unix/mod.rs` (6) | OS network interface enumeration (`GetAdaptersAddresses` on Windows; Apple `SIOCGIFAFLAG_IN6` ioctl beside `nix::ifaddrs::getifaddrs` on Unix). |
| `rtci-stream-driver` | **39** | `examples/stream-driver/src/udp_batch.rs` (29), `examples/stream-driver/src/runtime/mod.rs` (10) | Batched UDP syscalls and socket options unavailable in `std` (`recvmsg`/`recvmmsg`/`sendmmsg`, Linux `UDP_GRO`/`UDP_SEGMENT`, `DONT-FRAGMENT` `setsockopt`, `if_nametoindex`). Covered by both ASan+LSan and TSan (`-Zbuild-std`). |

### Non-Library `unsafe` — Tests, Benchmarks & Examples (181 sites; never shipped in libraries)

| Category | Sites | Exact Crate / Package Breakdown | Purpose |
|---|---:|---|---|
| **Security & Residue Test Harnesses** | **114** | `rtci-srtp` (45), `rtci` root (25), `rtci-crypto` (21), `rtci-dtls` (11), `rtci-ice` (6), `rtci-sframe` (6) | Custom `GlobalAlloc` freed-block scanners for key erasure tests, `mmap`-owned worker stacks for dead-frame key-residue measurement, allocation-budget counters, Linux `setns(2)` testenv helper. |
| **eBPF & Ecosystem Benchmarks** | **67** | `benchmarks/ecosystem` (30), `rtci-turn-ebpf/examples/ebpf_bench.rs` (18), `benchmarks/compare/common` (10), `benchmarks/ecosystem/wasm-footprint` (7), `benchmarks/hw-video` (2) | C-FFI benchmark driver, `sendmmsg`/`recvmmsg` load generator, benchmark allocation/proc counters, WASM footprint exports, macOS IOKit GPU telemetry. |

**Total verified across all tiers:** `144 (Tier 1) + 338 (Tier 2) + 77 (Tier 3) = 559` library sites + `181` non-library sites = **`740` sites**.

### Commands to Audit Every `unsafe` Site & `// SAFETY:` Comment

```bash
# 1. Verify all 740 sites have SAFETY:/# Safety docs and all 24 unsafe-free crates forbid unsafe_code
python3 scripts/check-unsafe.py --check

# 2. Print the live per-crate inventory table
python3 scripts/check-unsafe.py --inventory

# 3. Inspect every SAFETY comment in Tier 1 & Tier 3 library crates directly
grep -rn -B 4 -A 4 'SAFETY:' \
  rtci-c/src/ rtci-turn-ebpf/src/ rtci-crypto/src/ rtci-shared/src/ examples/stream-driver/src/

# 4. Inspect every SAFETY comment in Tier 2 opt-in codec/capture crates
grep -rn -B 4 -A 4 'SAFETY:' rtci-video/src/ rtci-capture/src/
```

---

## 4. Cryptographic & Memory-Safety Guarantees

### 4.1 Post-Quantum Hybrid KEX, `ML-DSA-87`, CNSA 2.0 & FIPS 140-3

- **DTLS 1.3 (RFC 9147) with Post-Quantum Hybrid KEX by Default:**
  - `X25519MLKEM768` (`0x11EC`, KEM-first share & secret order) and `SecP384r1MLKEM1024` (`0x11ED`,
    RFC 10024 ECDH-first order) implemented across both `crypto-ring` and `crypto-aws-lc-rs` /
    `crypto-aws-lc-fips` for DTLS 1.3 and `turns:` TURN-over-TLS (`rustls`).
  - Verified against NIST ACVP FIPS 203 `ML-KEM-1024` KATs (`rtci-crypto/tests/ring_p384_mlkem1024_kat.rs`)
    and live Chromium/Firefox interop ([docs/interop.md](interop.md)).
- **FIPS 204 `ML-DSA-87` (`0x0906`) & CNSA 2.0 Policy ([docs/cnsa-2.0.md](cnsa-2.0.md)):**
  - Strict DTLS 1.3-only authentication (`0x0906`, RFC 9881 OID `2.16.840.1.101.3.4.3.19`, strictly
    rejecting non-absent SPKI `AlgorithmIdentifier.parameters` with `bad_certificate`).
  - `Cnsa20Policy::{strict, transitional}` hard-fails with `Error::Cnsa20PolicyViolation` on any
    weak provider, disabled fingerprint check, DTLS 1.2 peer, classical-only KEX, AES-128 DTLS/SRTP
    downgrade, or SHA-256/SHA-1 SDP fingerprint (`tests/cnsa_2_0_compliance_rtc2rtc.rs`).
- **FIPS 140-3 Module Boundary (`crypto-aws-lc-fips`):**
  - Additive Cargo feature wired across `rtci-crypto`, `rtci-dtls`, `rtci-srtp`, `rtci-sframe`,
    `rtci-stun`, `rtci-ice`, `rtci-turn`, `rtci`, and `rtci-c`.
  - Routes **all** symmetric/AEAD/HMAC/KEX/signature/DRBG operations (including SRTP AES-ECB KDF,
    AES-CTR, DTLS 1.2 AES-CBC, and HMAC-SHA1) inside `aws-lc-fips-sys` when
    `rtci::crypto::providers::is_fips_mode()` is true.

### 4.2 Heap & Stack Secret-Key Erasure ([docs/key-erasure.md](key-erasure.md))

- **Heap zeroization:** All secrets use `SecretVec` / `Zeroizing` allocated at full final capacity
  (preventing `Vec` growth from leaving secret prefixes in freed slabs). Under `crypto-ring`,
  `ErasedOnDrop<T>` (`rtci-crypto/src/providers/ring.rs`) wraps `ring`'s `LessSafeKey`,
  `HeaderProtectionKey`, `hmac::Key`, `EphemeralPrivateKey`, and Ed25519/P-256 signing key pairs
  to volatile-overwrite their bytes before deallocation; `rtci-ring 0.17.14` additionally erases
  RSA private heap limbs.
- **Stack zeroization:** Context setup, key derivation, and rekeying run under
  `rtci_crypto::on_erased_stack` (32 KiB optimised / 128 KiB unoptimised dead-frame scrub); record
  operations whose underlying C/portable primitives spill key material onto stack frames run under
  measured per-record overwrites (`set_record_stack_erasure`, on by default).
- **Automated proof tests:** Heap quarantine and mapped-stack dead-frame scans run across x86-64
  Linux, AArch64 macOS, Windows x86-64, and QEMU-emulated portable CPUs (`Nehalem`, `qemu64`) via
  `scripts/key-residue-report.sh`. Known residual limits (CPU registers, signal frames, application
  public `String` ICE/TURN passwords, rustls TURN-over-TLS session keys) are documented transparently
  in [docs/key-erasure.md](key-erasure.md) and [docs/security-review-brief.md](security-review-brief.md).

### 4.3 Protocol Hardening Invariants

- **`ContextDirection` Unidirectional SRTP Guard (RFC 3711 §3.2):** Added in `v1.5.1` (`#235`) in
  `rtci-srtp/src/context/mod.rs`. A `Context` starts `Unassigned` and binds permanently to `Encrypt`
  or `Decrypt` on first packet use; attempting mixed-direction calls on the same `Context` returns
  `Error::ContextDirectionMismatch`, structurally preventing `SrtpSsrcState::index` corruption and
  potential nonce reuse.
- **`TurnSecurity` SSRF & Anti-Amplification (`rtci-turn`, proved in `TurnSecurity.lean`):**
  - Default `PeerPolicy` denies loopback, RFC 1918, CGNAT (`100.64/10`), link-local / cloud
    metadata (`169.254/16`, `fe80::/10`), multicast, broadcast, and special-purpose IPv6 ranges —
    and unwraps IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`), and 6to4 (`2002::/16`)
    addresses before checking IPv4 rules (`ssrf_all_three_embeddings_blocked`).
  - Unauthenticated UDP TURN challenges are rate-limited per IPv4 `/32` and IPv6 `/64` prefix
    (`prefixKeyOf_v6_ignores_host64`, `unauth_amplification_bounded`), closing ~6× UDP 401
    amplification.
  - Stateless HMAC-SHA256 nonces bound to the client 5-tuple; `draining` mode rejects new
    allocations (`draining_never_creates_allocation`) with `300 ALTERNATE-SERVER` / `503` while
    preserving active relays.
- **9 State-Machine & Wire-Parser Bugs Eliminated in `v1.5.1` (`#231`, `#233`, `#234`):**
  1. **`B1` (`rtci-record`):** `Recorder` / `StreamingRecorder` / `MultiTrackRecorder` /
     `LlHlsPackager` refactored to phase enums (`RecorderPhase`, `MultiTrackPhase`, `StreamState`);
     `Finalized` is strictly absorbing so post-`finish()` `pause_redaction()` / `resume_redaction()`
     cannot mutate state or append entries after `RecordingFinalized` in the SHA-256
     `ComplianceAuditLog`, and `maybe_rotate()` allocates the next muxer before swapping segments.
  2. **`B2` (`rtci-sdp` SIP):** `SipCallSession` refactored into role-specific `UacPhase` /
     `UasPhase` enums; `ConfirmedDialog` requires non-empty `To;tag=`, `Terminated` is strictly
     absorbing, and UAS `ACK` requires `AcceptedAwaitingAck` (cannot jump to `Established` before
     `accept_invite()`).
  3. **`B3` (`rtci-ingest` RTMP):** `RtmpIngest` moves `app`, `stream_key`, and `FlvMediaState`
     inside `RtmpPhase::Publishing`, blocking pre-publish `MSG_VIDEO` / `MSG_AUDIO` injection.
  4. **`B4` (`rtci-ingest` SRT):** `SrtIngest` / `SrtSender` parse Conclusion extensions
     (`SRT_CMD_SID`, `SRT_CMD_KMREQ`) transactionally into locals before committing `stream_id`,
     `Connected`, or `StreamPublished`.
  5. **`B5` (`rtci-moq`):** `MoqSession` enforces `GOAWAY` / `Draining` via `SessionPhase`,
     rejecting new `Subscribe`/`Announce`/`Fetch`/`publish_object` while allowing teardown/drain.
  6. **`B6` (`rtci-sfu`):** `Subscription` refactored to mutually exclusive `RoutingMode` and
     `ForwardingState`/`PauseReasons` (preventing stuck `paused_by_bwe` black-screen lockouts and
     audio SVC corruption), `RoomManager::drain_status()` reconciled against live peer counts, and
     `FederationRouter` duplicate `(room_id, track_id)` origin eviction fixed.
  7. **`B7` (`rtci-ingest` RTSP):** Interleaved `$` RTP/RTCP framing gated strictly to `Playing`
     and `401 stale=true` Digest retries capped at `MAX_STALE_DIGEST_RETRIES = 3`.
  8. **`B8` (`rtci` `FlightRecorder`):** Cached encoded sizes strictly enforce
     `used_bytes() <= config.max_bytes` across both pinned (including `SessionHeader`) and rolling
     records.
  9. **`rtci-turn-ebpf` IPv4 `u16` Underflow (`#231`):** Caught during the first 60-second run of
     the new `rewrite_v4_v6` libFuzzer target (`ip_tot_len = 0, udp_len = 12, cd_len = 0`
     underflowed `ip_tot_len - 4`); fixed by validating `ip_tot_len == IP_LEN + udp_len` in both
     `rewrite_client_to_peer` and `rewrite_peer_to_client` (`rtci-turn-ebpf/src/rewrite.rs`).

---

## 5. Turnkey Verification Playbook for Auditors

All commands below run from the repository root on `v1.5.2` with zero external network access
required.

### 5.1 Policy, Hygiene & Supply-Chain Gates (seconds, no Rust build required)

```bash
# 1. All 740 unsafe sites documented + 24/31 library crates #![forbid(unsafe_code)]
python3 scripts/check-unsafe.py --check

# 2. Zero cryptographic primitives outside rtci-crypto
python3 scripts/check-crypto-boundary.py

# 3. Zero unapproved ambient clock reads in sans-I/O library crates
python3 scripts/check-sans-io-deterministic-time.py

# 4. All 21 fuzz crates / 184 targets registered in OSS-Fuzz, fuzz.yml, and regression tests
python3 scripts/check-fuzz-registry.py

# 5. C11/C++17 header ABI parity, provider pins, workflow SHA pins, and advisory/license audit
./scripts/check-c-header.sh
python3 scripts/check-provider-versions.py
python3 scripts/check-workflow-pins.py
cargo deny --workspace --config .github/deny-library.toml check advisories licenses bans sources
```

### 5.2 Lean 4 Formal Verification & Executable Differential Oracle (~15s cold build)

Requires [elan](https://github.com/leanprover/elan) (`formal/lean/lean-toolchain` pins
`leanprover/lean4:v4.20.0`, pure Lean 4 core — zero Mathlib).

```bash
# 1. Build all 17 Lean 4 modules + rtci-oracle binary + audit all 193 theorems (0 sorry, 0 custom axioms)
./formal/lean/verify.sh

# 2. Run Rust differential oracle suites across all 12 crates (17/17 Lean modules, 150k+ randomized ops)
RTCI_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/rtci-oracle" \
  cargo test -p rtci-dtls -p rtci-sframe -p rtci-srtp -p rtci-sctp -p rtci-ice \
             -p rtci-turn -p rtci-turn-ebpf -p rtci-record -p rtci-sfu -p rtci-moq -p rtci-terminal \
             --lib lean_oracle

RTCI_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/rtci-oracle" \
  cargo test -p rtci --lib peer_connection::state::lean_oracle

# 3. End-to-end RTCPeerConnection <-> RTCPeerConnection session trace conformance + 6 adversarial negatives
RTCI_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/rtci-oracle" \
  cargo test -p rtci --test lean_trace_conformance_rtc2rtc
```

### 5.3 Sanitizers & Miri (`scripts/memory-safety.sh`)

Requires a nightly toolchain with `miri` and `rust-src` components (`cargo-nextest` for Miri).
ASan+LSan and TSan target `x86_64-unknown-linux-gnu`.

```bash
# AddressSanitizer + LeakSanitizer across all 30 runtime library crates (100% of unsafe crates)
RUSTUP_TOOLCHAIN=nightly scripts/memory-safety.sh asan

# ThreadSanitizer (-Zbuild-std) across rtci-stream-driver (incl. ShardPool), rtci-turn (TLS), rtci-sfu, rtci-audio
RUSTUP_TOOLCHAIN=nightly scripts/memory-safety.sh tsan

# Miri undefined-behavior verification across pure-Rust protocol & codec crates
RUSTUP_TOOLCHAIN=nightly scripts/memory-safety.sh miri codecs
RUSTUP_TOOLCHAIN=nightly scripts/memory-safety.sh miri media
RUSTUP_TOOLCHAIN=nightly scripts/memory-safety.sh miri rtp
RUSTUP_TOOLCHAIN=nightly scripts/memory-safety.sh miri chunks
RUSTUP_TOOLCHAIN=nightly scripts/memory-safety.sh miri protocols
```

### 5.4 Fuzzing (21 Fuzz Crates, 184 Targets) & OSS-Fuzz Build

```bash
# Run any target locally under libFuzzer + ASan + debug assertions (example: DTLS 1.3 & eBPF rewriter)
(cd rtci-dtls/fuzz && cargo +nightly fuzz run dtls13_conn_handle_datagrams -- -max_total_time=60)
(cd rtci-turn-ebpf/fuzz && cargo +nightly fuzz run rewrite_v4_v6 -- -max_total_time=60)

# Run differential libFuzzer target with live Lean 4 rtci-oracle cross-checking
RTCI_LEAN_ORACLE="$PWD/formal/lean/.lake/build/bin/rtci-oracle" \
  (cd fuzz && cargo +nightly fuzz run lean_oracle_diff -- -max_total_time=60)

# Verify the full OSS-Fuzz build script (builds all 21 crates / 184 targets + seed corpora into $OUT)
# Inside an OSS-Fuzz base-builder-rust container:
SRC=/src OUT=/out bash oss-fuzz/build.sh
```

### 5.5 Kani Bounded Model Checking (17 Proof Harnesses)

Requires `cargo install --locked kani-verifier && cargo kani setup`.

```bash
# Verify all 17 #[kani::proof] harnesses across rtci-srtp (5), rtci-sctp (5), rtci-stun (3), rtci-rtp (4)
./scripts/run-kani.sh

# Or run a single crate
./scripts/run-kani.sh rtci-srtp
```

### 5.6 Cryptographic Vectors, FIPS 140-3, CNSA 2.0 & Key-Residue Verification

```bash
# Full workspace unit & integration suites across both built-in crypto providers
cargo test --workspace --no-fail-fast
cargo test --workspace --no-default-features --features crypto-aws-lc-rs --no-fail-fast

# FIPS 140-3 + CNSA 2.0 strict/transitional downgrade-refusal & ML-DSA-87 compliance suites
cargo test --no-default-features --features crypto-aws-lc-fips \
  --test cnsa_2_0_compliance_rtc2rtc --test dtls_mldsa87_certificate_rtc2rtc

# Wycheproof (~4.7 MB) & NIST ACVP ML-KEM-1024 KATs
cargo test -p rtci-crypto --test wycheproof --test ring_p384_mlkem1024_kat

# Heap & dead-stack key-residue verification (Linux / macOS; debug and release builds)
./scripts/key-residue-report.sh                         # SRTP (ring)
./scripts/key-residue-report.sh dtls crypto-aws-lc-rs   # DTLS 1.2/1.3 (aws-lc-rs)
PROFILE=release ./scripts/key-residue-report.sh         # Optimised build
```

---

## 6. Vulnerability Disclosure & Audit Contact

Security findings during or outside a formal engagement should be reported privately via GitHub
Private Vulnerability Reporting (`https://github.com/rtci-dev/rtci/security/advisories/new`) per
[SECURITY.md](../SECURITY.md).
