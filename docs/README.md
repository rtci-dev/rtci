# `rtci` Documentation Index

Master index of all in-repository documentation for **`rtci`**.

- **Documentation site:** [rtci.dev](https://rtci.dev)
- **API reference:** [docs.rs/rtci](https://docs.rs/rtci) (and `https://docs.rs/rtci-<crate>` for every companion crate)
- **Project overview & quick start:** [README.md](../README.md) · [Examples](../examples/README.md) · [Benchmarks](../BENCHMARK.md)

---

## Architecture, Engine & Behaviour

| Document | Description |
| --- | --- |
| [behaviour-profiles.md](behaviour-profiles.md) | Complete table of `BehaviourProfile` (`Rfc`, `Chrome`, `StrictRfc`, `Performance`) settings, RFC clauses, and libwebrtc sources |
| [streams.md](streams.md) | The sans-I/O stream transport interface (`rtci_shared::stream`): ICE-TCP, TURN/STUN over TCP and TLS, DNS resolution, and server socket options |
| [sans-io-deterministic-time.md](sans-io-deterministic-time.md) | The deterministic virtual-time boundary (`Instant` injection, zero ambient clocks) and [allowlist](sans-io-deterministic-time-allowlist.txt) |
| [observability.md](observability.md) | Opt-in `tracing` spans/events, binary event logs (`poll_event_log`), and plaintext pcapng capture for Wireshark |
| [platforms.md](platforms.md) | Supported operating systems, CPU targets, and CI build/test platform matrix |

## Media, Audio, Video & Congestion Control

| Document | Description |
| --- | --- |
| [media.md](media.md) | Frame-level media API (`rtci::frame`): codec payloaders, simulcast RIDs, SVC descriptors, and frame assembly |
| [video-pipeline.md](video-pipeline.md) | Design of `rtci-video`: receive packet/frame buffers, playout timing, send adaptation, lip-sync, and SW/HW codec backends |
| [audio-neteq.md](audio-neteq.md) | NetEQ-class adaptive audio jitter buffer design and PLC/time-stretching (`rtci_audio::neteq`) |
| [congestion-control.md](congestion-control.md) | GCC congestion control (OLS Trendline delay filter, loss-based estimator, L4S Prague ECN-CE, pacer) and libwebrtc mapping |
| [circuit-breaker.md](circuit-breaker.md) | RTP circuit breaker (RFC 8083) thresholds, triggers, and recovery |
| [capacity-collapse.md](capacity-collapse.md) | Backlog and pacing behaviour when path capacity collapses |
| [capacity-instrument.md](capacity-instrument.md) | User-visible call quality measurements during path capacity collapse |
| [gcc-capacity-recovery.md](gcc-capacity-recovery.md) | Congestion-control recovery measurements after a bandwidth cap lifts |
| [gcc-reordering.md](gcc-reordering.md) | Congestion-control behaviour on paths with packet reordering |
| [receiver-gap-policy.md](receiver-gap-policy.md) | Video receiver NACK wait window and packet-gap policy |
| [video-repair-latency.md](video-repair-latency.md) | Per-packet trace analysis of lost video packet repair latency |

## Server Infrastructure (SFU & TURN)

| Document | Description |
| --- | --- |
| [sfu.md](sfu.md) | Building a Selective Forwarding Unit on `rtci-sfu`: shared-port `UfragMux`, layer switching, WHIP/WHEP, and federation |
| [turn-server.md](turn-server.md) | Operating `rtci-turn` (`examples/turn-server`): hardening defaults, `coturn` option mapping, TLS `:5349`, and REST credentials |
| [turn-reallocation.md](turn-reallocation.md) | Releasing TURN allocations cleanly and re-allocating on the same 5-tuple without 437 collisions |

## Security, Cryptography & Formal Verification

| Document | Description |
| --- | --- |
| [cnsa-2.0.md](cnsa-2.0.md) | CNSA 2.0 compliance profile (pure `ML-KEM-1024` / hybrid `SecP384r1MLKEM1024`, `TLS_AES_256_GCM_SHA384`), FIPS 140-3 (`crypto-aws-lc-fips`), and FIPS 204 `ML-DSA-87` |
| [federal-compliance.md](federal-compliance.md) | US federal & defense compliance guide: fail-closed FIPS 140-3, air-gapped SCIF vendored builds, CycloneDX 1.6 CBOM, NIST SP 800-53 mapping, and `rtci-gov` |
| [key-erasure.md](key-erasure.md) | Heap and stack secret-key erasure guarantees and tests across `rtci-dtls`, `rtci-srtp`, and `rtci-crypto` |
| [memory-safety.md](memory-safety.md) | Workspace `unsafe` inventory, `#![forbid(unsafe_code)]` core enforcement, Miri, and sanitizer coverage |
| [randomness-audit.md](randomness-audit.md) | Audit of CSPRNG usage and deterministic test seeding across ICE, SCTP, RTCP, and crypto |
| [security-review-brief.md](security-review-brief.md) | Architecture, threat model, attack surface, and cryptographic inventory for security reviewers |
| [security-audit-scope.md](security-audit-scope.md) | External security audit scope and target components (Issue `#114`) |
| [security-audit-packet.md](security-audit-packet.md) | External security audit packet with commit/release references, threat model, and verification evidence |
| [crypto-provider-migration.md](crypto-provider-migration.md) | Migration to the per-connection pluggable `RTCCryptoProvider` abstraction |
| [crypto-provider-decisions.md](crypto-provider-decisions.md) | Design decisions behind the `ring` (`rtci-ring`) and `aws-lc-rs` crypto provider backends |
| [crypto-provider-baseline.md](crypto-provider-baseline.md) | Pre-migration crypto provider baseline measurements and inventory |
| [benchmarking-crypto-migration.md](benchmarking-crypto-migration.md) | Methodology for benchmarking crypto provider changes against the baseline |
| [Formal Verification (`formal/lean/`)](../formal/lean/README.md) | Machine-checked Lean 4 proofs (17 modules, 193 theorems, `0 sorry`) and Rust differential oracle (`rtci-oracle`) |

## Conformance, Interoperability, Testing & Performance

| Document | Description |
| --- | --- |
| [conformance.md](conformance.md) | Specification conformance overview, standing departures, and intentional non-goals |
| [conformance-status.md](conformance-status.md) | Summary roll-up of clause-by-clause audit coverage across 114 specifications |
| [interop.md](interop.md) | Cross-platform real browser interop (Chromium, Firefox, WebKit, Safari, Edge) and peer interop (Pion, str0m, aiortc) |
| [performance.md](performance.md) | Reproducible performance ledger and regression measurements |
| [oss-fuzz.md](oss-fuzz.md) | Fuzzing tiers in `fuzz.yml`, target registry, and OSS-Fuzz integration files |
| [mutation-testing.md](mutation-testing.md) | `cargo-mutants` workflow (`mutants.yml`) and feeding missed mutants into clause audits |
| [test-exclusions.md](test-exclusions.md) | Policy and audit confirming zero silently ignored or orphaned tests |
| [upstream-test-parity.md](upstream-test-parity.md) | Accounting of every upstream `webrtc-rs/rtc` and `webrtc-rs/webrtc` test against the fork |

### Conformance Audit, External Suites & Upstream Inventories

- **Clause-by-clause specification audits (`conformance/audit/`):** 114+ per-RFC and W3C audit sheets — start with [COUNTS.md](conformance/audit/COUNTS.md), [RULES.md](conformance/audit/RULES.md), [OPEN-MUST.md](conformance/audit/OPEN-MUST.md), and the domain summaries ([DTLS/SRTP](conformance/audit/dtls-srtp-summary.md), [RTP/RTCP](conformance/audit/rtp-rtcp-summary.md), [SCTP/DataChannel](conformance/audit/sctp-datachannel-summary.md), [W3C API/Stats](conformance/audit/w3c-api-stats-summary.md)).
- **Conformance working notes & test vectors (`conformance/`):** [draft-work.md](conformance/draft-work.md), [libwebrtc-feedback-parity.md](conformance/libwebrtc-feedback-parity.md), [spec-issues.md](conformance/spec-issues.md), [vectors.tsv](conformance/vectors.tsv), and audit wave logs ([w1.md](conformance/w1.md), [w2.md](conformance/w2.md), [w3.md](conformance/w3.md), [w4.md](conformance/w4.md), [w5.md](conformance/w5.md), [w6.md](conformance/w6.md), [w7.md](conformance/w7.md)).
- **External conformance suites (`external-suites/`):** [etsi-ts-102-369.md](external-suites/etsi-ts-102-369.md) (ETSI TS 102 369 SCTP conformance test vectors).
- **Upstream test inventories (`upstream-tests/`):** [rtc-master.txt](upstream-tests/rtc-master.txt) and [webrtc-v0.17.1.txt](upstream-tests/webrtc-v0.17.1.txt).

## Migrations, Versioning & Releases

| Document | Description |
| --- | --- |
| [migrations/README.md](migrations/README.md) | Side-by-side migration guides from other WebRTC engines, TURN relays, and SFUs: [`webrtc-rs`](migrations/from-webrtc-rs.md), [`str0m`](migrations/from-str0m.md), [Pion](migrations/from-pion.md), [`libwebrtc`](migrations/from-libwebrtc.md), [`coturn`](migrations/from-coturn.md), and [`mediasoup` / LiveKit](migrations/from-mediasoup-livekit.md) |
| [migration-0.9-to-1.0.md](migration-0.9-to-1.0.md) | Upgrading `rtci` from `0.9.x` to `1.0.0` |
| [migration-0.9.md](migration-0.9.md) | Upgrading `rtci` from `0.8.x` to `0.9.x` |
| [rename.md](rename.md) | History and mapping of the upstream crate rename to `rtci` at `0.1.0` |
| [stability.md](stability.md) | Workspace crate stability tiers, MSRV policy, deprecation rules, and 1.0 guarantees |
| [semver.md](semver.md) | API stability and `#[non_exhaustive]` enum policy and inventory |
| [releasing.md](releasing.md) | Release checklist, crate publish order, and verification gates |

## Examples & Top-Level Project Documents

- [examples/README.md](../examples/README.md) — Runnable examples for data channels, media, simulcast/SVC, SFU, STUN/TURN servers, SFrame, and custom runtimes
- [README.md](../README.md) — Project overview, quick start, sans-I/O loop, and crate directory
- [BENCHMARK.md](../BENCHMARK.md) — Reproducible cross-stack performance benchmarks
- [CHANGELOG.md](../CHANGELOG.md) — Release-by-release changelog
- [FORK.md](../FORK.md) — Lineage and differences from upstream `webrtc-rs/rtc`
- [SECURITY.md](../SECURITY.md) — Vulnerability disclosure process and supported versions
