//! Linux eBPF loader and map controller backed by `aya`.

use std::collections::HashMap as StdHashMap;
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;
use std::sync::Mutex;

use aya::maps::{HashMap as BpfHashMap, MapData, MapError, PerCpuArray, PerCpuHashMap};
use aya::programs::{SchedClassifier, TcAttachType, Xdp, XdpMode, tc};
use aya::{Ebpf, EbpfLoader, Pod};
use log::{debug, info, warn};

use crate::abi::{
    ChannelKeyV6, ClientToPeerKey, ClientToPeerVal, KernelRateLimit, OffloadStats, PeerKeyV6,
    PeerToClientKey, PeerToClientVal, PolicerStats, RouteKey, RouteStats, TURN_OFFLOAD_MAX_ENTRIES,
};
use crate::{
    ChannelOffloadRoute, ChannelOffloadRouteV6, OffloadConfig, OffloadEngine, OffloadError,
    OffloadRule,
};

const MAP_CLIENT_TO_PEER: &str = "CLIENT_TO_PEER";
const MAP_PEER_TO_CLIENT: &str = "PEER_TO_CLIENT";
const MAP_CLIENT_TO_PEER_V6: &str = "CLIENT_TO_PEER_V6";
const MAP_PEER_TO_CLIENT_V6: &str = "PEER_TO_CLIENT_V6";
const MAP_OFFLOAD_STATS: &str = "OFFLOAD_STATS";
const MAP_ROUTE_STATS: &str = "ROUTE_STATS";
const MAP_RATE_LIMITS: &str = "RATE_LIMITS";
const MAP_POLICER_STATS: &str = "POLICER_STATS";
const PROG_XDP: &str = "turn_xdp";
const PROG_TC: &str = "turn_tc";

// SAFETY: `ClientToPeerKey` is `#[repr(C)]`, `Copy + 'static`, composed solely of
// fixed-width integers, and has explicit zero padding with zero implicit padding bytes.
unsafe impl Pod for ClientToPeerKey {}

// SAFETY: `ClientToPeerVal` is `#[repr(C)]`, `Copy + 'static`, composed solely of
// fixed-width integers and byte arrays, and has explicit padding with zero implicit padding bytes.
unsafe impl Pod for ClientToPeerVal {}

// SAFETY: `PeerToClientKey` is `#[repr(C)]`, `Copy + 'static`, composed solely of
// fixed-width integers, and has zero implicit padding bytes.
unsafe impl Pod for PeerToClientKey {}

// SAFETY: `PeerToClientVal` is `#[repr(C)]`, `Copy + 'static`, composed solely of
// fixed-width integers and byte arrays, and has explicit padding with zero implicit padding bytes.
unsafe impl Pod for PeerToClientVal {}

// SAFETY: `OffloadStats` is `#[repr(C)]`, `Copy + 'static`, composed solely of
// nine `u64` fields, and has zero implicit padding bytes.
unsafe impl Pod for OffloadStats {}

/// Returns the current Linux `CLOCK_MONOTONIC` timestamp in nanoseconds, matching
/// kernel `bpf_ktime_get_ns()`.
#[must_use]
pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable `libc::timespec` on the stack and
    // `CLOCK_MONOTONIC` is a standard Linux clock ID.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

#[derive(Debug, Clone, Copy)]
struct InstalledRoute {
    route: ChannelOffloadRoute,
    c2p_key: ClientToPeerKey,
    c2p_val: ClientToPeerVal,
    p2c_key: PeerToClientKey,
    p2c_val: PeerToClientVal,
}

#[derive(Debug, Clone, Copy)]
struct InstalledRouteV6 {
    route: ChannelOffloadRouteV6,
    c2p_key: ChannelKeyV6,
    p2c_key: PeerKeyV6,
}

struct LinuxInner {
    // Kept alive so attached XDP/TC links stay active until `TurnOffload` is dropped.
    _ebpf: Ebpf,
    c2p: BpfHashMap<MapData, ClientToPeerKey, ClientToPeerVal>,
    p2c: BpfHashMap<MapData, PeerToClientKey, PeerToClientVal>,
    c2p_v6: Option<BpfHashMap<MapData, [u8; 40], [u8; 88]>>,
    p2c_v6: Option<BpfHashMap<MapData, [u8; 36], [u8; 88]>>,
    stats: PerCpuArray<MapData, OffloadStats>,
    route_stats: Option<PerCpuHashMap<MapData, [u8; 40], [u64; 6]>>,
    rate_limits_map: Option<BpfHashMap<MapData, [u8; 40], [u64; 6]>>,
    policer_stats: Option<PerCpuArray<MapData, [u64; 2]>>,
    routes: StdHashMap<(SocketAddrV4, SocketAddrV4, u16), InstalledRoute>,
    routes_v6: StdHashMap<(SocketAddrV6, SocketAddrV6, u16), InstalledRouteV6>,
    rate_limits: StdHashMap<(SocketAddr, SocketAddr, u16), (u64, u64)>,
}

impl LinuxInner {
    fn read_route_stats_raw(&self, rkey: &RouteKey) -> Result<Option<RouteStats>, OffloadError> {
        let Some(ref map) = self.route_stats else {
            return Ok(None);
        };
        let raw_key = rkey.to_raw_bytes();
        match map.get(&raw_key, 0) {
            Ok(per_cpu) => {
                let mut total = RouteStats::default();
                for cpu_words in per_cpu.iter() {
                    total.saturating_add_assign(&RouteStats::from_raw_words(*cpu_words));
                }
                Ok(Some(total))
            }
            Err(MapError::KeyNotFound) => Ok(None),
            Err(e) => Err(OffloadError::MapOpFailed {
                map: MAP_ROUTE_STATS,
                detail: e.to_string(),
            }),
        }
    }

    fn delete_route_stats_raw(&mut self, rkey: &RouteKey) -> Result<(), OffloadError> {
        let Some(ref mut map) = self.route_stats else {
            return Ok(());
        };
        let raw_key = rkey.to_raw_bytes();
        match map.remove(&raw_key) {
            Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
            Err(e) => Err(OffloadError::MapOpFailed {
                map: MAP_ROUTE_STATS,
                detail: e.to_string(),
            }),
        }
    }

    fn write_rate_limit_raw(
        &mut self,
        rkey: &RouteKey,
        max_bps: u64,
        burst_bytes: u64,
    ) -> Result<(), OffloadError> {
        let Some(ref mut map) = self.rate_limits_map else {
            return Ok(());
        };
        let raw_key = rkey.to_raw_bytes();
        if max_bps == 0 {
            match map.remove(&raw_key) {
                Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
                Err(e) => Err(OffloadError::MapOpFailed {
                    map: MAP_RATE_LIMITS,
                    detail: e.to_string(),
                }),
            }
        } else {
            let entry = KernelRateLimit::new(max_bps, burst_bytes);
            map.insert(raw_key, entry.to_raw_words(), 0)
                .map_err(|e| OffloadError::MapOpFailed {
                    map: MAP_RATE_LIMITS,
                    detail: e.to_string(),
                })
        }
    }

    fn delete_rate_limit_raw(&mut self, rkey: &RouteKey) -> Result<(), OffloadError> {
        self.write_rate_limit_raw(rkey, 0, 0)
    }
}

/// Active Linux eBPF TURN ChannelData offload controller.
pub struct LinuxOffload {
    engine: OffloadEngine,
    interfaces: Vec<String>,
    in_kernel_policing: bool,
    inner: Mutex<LinuxInner>,
}

impl std::fmt::Debug for LinuxOffload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxOffload")
            .field("engine", &self.engine)
            .field("interfaces", &self.interfaces)
            .field("in_kernel_policing", &self.in_kernel_policing)
            .field("route_count", &self.route_count())
            .finish()
    }
}

fn route_key_from_addrs(
    client: SocketAddr,
    server: SocketAddr,
    channel: u16,
) -> Result<RouteKey, OffloadError> {
    match (client, server) {
        (SocketAddr::V4(c), SocketAddr::V4(s)) => Ok(RouteKey::from_v4(
            *c.ip(),
            *s.ip(),
            c.port(),
            s.port(),
            channel,
        )),
        (SocketAddr::V6(c), SocketAddr::V6(s)) => Ok(RouteKey::from_v6(
            *c.ip(),
            *s.ip(),
            c.port(),
            s.port(),
            channel,
        )),
        _ => Err(OffloadError::InvalidRoute {
            reason: "client and server addresses must share the same IP address family",
        }),
    }
}

fn load_elf_bytes(path: Option<&PathBuf>) -> Result<(PathBuf, Vec<u8>), OffloadError> {
    if let Some(p) = path {
        let bytes = std::fs::read(p).map_err(|source| OffloadError::BpfObjectRead {
            path: p.clone(),
            source,
        })?;
        return Ok((p.clone(), bytes));
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(env_path) = std::env::var("RTCI_TURN_EBPF_ELF")
        && !env_path.is_empty()
    {
        candidates.push(PathBuf::from(env_path));
    }
    candidates.push(PathBuf::from("turn_offload.o"));
    candidates.push(PathBuf::from("rtci-turn-ebpf/bpf/turn_offload.o"));
    candidates.push(PathBuf::from("/usr/lib/rtci/turn_offload.o"));
    candidates.push(PathBuf::from("/usr/local/lib/rtci/turn_offload.o"));

    for candidate in candidates {
        if candidate.is_file() {
            let bytes =
                std::fs::read(&candidate).map_err(|source| OffloadError::BpfObjectRead {
                    path: candidate.clone(),
                    source,
                })?;
            return Ok((candidate, bytes));
        }
    }

    Err(OffloadError::MissingBpfObject)
}

fn load_ebpf(elf_bytes: &[u8], max_entries: u32) -> Result<Ebpf, OffloadError> {
    let entries = if max_entries == 0 {
        TURN_OFFLOAD_MAX_ENTRIES
    } else {
        max_entries
    };
    EbpfLoader::new()
        .map_max_entries(MAP_CLIENT_TO_PEER, entries)
        .map_max_entries(MAP_PEER_TO_CLIENT, entries)
        .map_max_entries(MAP_CLIENT_TO_PEER_V6, entries)
        .map_max_entries(MAP_PEER_TO_CLIENT_V6, entries)
        .map_max_entries(MAP_ROUTE_STATS, entries)
        .map_max_entries(MAP_RATE_LIMITS, entries)
        .load(elf_bytes)
        .map_err(|e| OffloadError::LoadFailed {
            detail: e.to_string(),
        })
}

fn attach_xdp(
    elf_bytes: &[u8],
    interfaces: &[String],
    max_entries: u32,
    engine: OffloadEngine,
    mode: XdpMode,
) -> Result<Ebpf, OffloadError> {
    let mut ebpf = load_ebpf(elf_bytes, max_entries)?;
    let prog = ebpf
        .program_mut(PROG_XDP)
        .ok_or(OffloadError::ProgramNotFound { name: PROG_XDP })?;
    let xdp: &mut Xdp = prog.try_into().map_err(|e| OffloadError::LoadFailed {
        detail: format!("program {PROG_XDP}: {e}"),
    })?;
    xdp.load().map_err(|e| OffloadError::LoadFailed {
        detail: format!("load {PROG_XDP}: {e}"),
    })?;
    for iface in interfaces {
        xdp.attach(iface, mode)
            .map_err(|e| OffloadError::AttachFailed {
                engine,
                interface: iface.clone(),
                detail: e.to_string(),
            })?;
    }
    Ok(ebpf)
}

fn attach_tc(
    elf_bytes: &[u8],
    interfaces: &[String],
    max_entries: u32,
) -> Result<Ebpf, OffloadError> {
    let mut ebpf = load_ebpf(elf_bytes, max_entries)?;
    for iface in interfaces {
        match tc::qdisc_add_clsact(iface) {
            Ok(()) => {}
            Err(tc::TcError::AlreadyAttached) => {}
            Err(tc::TcError::IoError(ref io)) if io.kind() == std::io::ErrorKind::AlreadyExists => {
            }
            Err(e) => {
                // On kernels >= 6.6 aya uses TCX and does not require clsact; log and continue
                // so TCX attachment still succeeds when clsact creation is unavailable.
                debug!("qdisc_add_clsact({iface}): {e}");
            }
        }
    }
    let prog = ebpf
        .program_mut(PROG_TC)
        .ok_or(OffloadError::ProgramNotFound { name: PROG_TC })?;
    let cls: &mut SchedClassifier = prog.try_into().map_err(|e| OffloadError::LoadFailed {
        detail: format!("program {PROG_TC}: {e}"),
    })?;
    cls.load().map_err(|e| OffloadError::LoadFailed {
        detail: format!("load {PROG_TC}: {e}"),
    })?;
    for iface in interfaces {
        cls.attach(iface, TcAttachType::Ingress)
            .map_err(|e| OffloadError::AttachFailed {
                engine: OffloadEngine::Tc,
                interface: iface.clone(),
                detail: e.to_string(),
            })?;
    }
    Ok(ebpf)
}

fn build_inner(mut ebpf: Ebpf) -> Result<(LinuxInner, bool), OffloadError> {
    let c2p_map = ebpf
        .take_map(MAP_CLIENT_TO_PEER)
        .ok_or(OffloadError::MapNotFound {
            name: MAP_CLIENT_TO_PEER,
        })?;
    let c2p: BpfHashMap<MapData, ClientToPeerKey, ClientToPeerVal> = BpfHashMap::try_from(c2p_map)
        .map_err(|e| OffloadError::MapOpFailed {
            map: MAP_CLIENT_TO_PEER,
            detail: e.to_string(),
        })?;

    let p2c_map = ebpf
        .take_map(MAP_PEER_TO_CLIENT)
        .ok_or(OffloadError::MapNotFound {
            name: MAP_PEER_TO_CLIENT,
        })?;
    let p2c: BpfHashMap<MapData, PeerToClientKey, PeerToClientVal> = BpfHashMap::try_from(p2c_map)
        .map_err(|e| OffloadError::MapOpFailed {
            map: MAP_PEER_TO_CLIENT,
            detail: e.to_string(),
        })?;

    let stats_map = ebpf
        .take_map(MAP_OFFLOAD_STATS)
        .ok_or(OffloadError::MapNotFound {
            name: MAP_OFFLOAD_STATS,
        })?;
    let stats: PerCpuArray<MapData, OffloadStats> =
        PerCpuArray::try_from(stats_map).map_err(|e| OffloadError::MapOpFailed {
            map: MAP_OFFLOAD_STATS,
            detail: e.to_string(),
        })?;

    let c2p_v6 = match ebpf.take_map(MAP_CLIENT_TO_PEER_V6) {
        Some(m) => Some(
            BpfHashMap::<MapData, [u8; 40], [u8; 88]>::try_from(m).map_err(|e| {
                OffloadError::MapOpFailed {
                    map: MAP_CLIENT_TO_PEER_V6,
                    detail: e.to_string(),
                }
            })?,
        ),
        None => None,
    };

    let p2c_v6 = match ebpf.take_map(MAP_PEER_TO_CLIENT_V6) {
        Some(m) => Some(
            BpfHashMap::<MapData, [u8; 36], [u8; 88]>::try_from(m).map_err(|e| {
                OffloadError::MapOpFailed {
                    map: MAP_PEER_TO_CLIENT_V6,
                    detail: e.to_string(),
                }
            })?,
        ),
        None => None,
    };

    let route_stats = match ebpf.take_map(MAP_ROUTE_STATS) {
        Some(m) => Some(
            PerCpuHashMap::<MapData, [u8; 40], [u64; 6]>::try_from(m).map_err(|e| {
                OffloadError::MapOpFailed {
                    map: MAP_ROUTE_STATS,
                    detail: e.to_string(),
                }
            })?,
        ),
        None => None,
    };

    let rate_limits_map = match ebpf.take_map(MAP_RATE_LIMITS) {
        Some(m) => Some(
            BpfHashMap::<MapData, [u8; 40], [u64; 6]>::try_from(m).map_err(|e| {
                OffloadError::MapOpFailed {
                    map: MAP_RATE_LIMITS,
                    detail: e.to_string(),
                }
            })?,
        ),
        None => None,
    };

    let policer_stats = match ebpf.take_map(MAP_POLICER_STATS) {
        Some(m) => Some(PerCpuArray::<MapData, [u64; 2]>::try_from(m).map_err(|e| {
            OffloadError::MapOpFailed {
                map: MAP_POLICER_STATS,
                detail: e.to_string(),
            }
        })?),
        None => None,
    };

    let in_kernel_policing = route_stats.is_some() && rate_limits_map.is_some();

    Ok((
        LinuxInner {
            _ebpf: ebpf,
            c2p,
            p2c,
            c2p_v6,
            p2c_v6,
            stats,
            route_stats,
            rate_limits_map,
            policer_stats,
            routes: StdHashMap::new(),
            routes_v6: StdHashMap::new(),
            rate_limits: StdHashMap::new(),
        },
        in_kernel_policing,
    ))
}

impl LinuxOffload {
    pub fn attach(cfg: OffloadConfig) -> Result<Self, OffloadError> {
        if cfg.engine == OffloadEngine::None {
            return Err(OffloadError::Disabled);
        }
        if cfg.interfaces.is_empty() {
            return Err(OffloadError::NoInterfaces);
        }

        let (elf_path, elf_bytes) = load_elf_bytes(cfg.bpf_elf_path.as_ref())?;
        let (active_engine, ebpf) = match cfg.engine {
            OffloadEngine::None => return Err(OffloadError::Disabled),
            OffloadEngine::XdpNative => (
                OffloadEngine::XdpNative,
                attach_xdp(
                    &elf_bytes,
                    &cfg.interfaces,
                    cfg.max_entries,
                    OffloadEngine::XdpNative,
                    XdpMode::Driver,
                )?,
            ),
            OffloadEngine::XdpGeneric => (
                OffloadEngine::XdpGeneric,
                attach_xdp(
                    &elf_bytes,
                    &cfg.interfaces,
                    cfg.max_entries,
                    OffloadEngine::XdpGeneric,
                    XdpMode::Skb,
                )?,
            ),
            OffloadEngine::Tc => (
                OffloadEngine::Tc,
                attach_tc(&elf_bytes, &cfg.interfaces, cfg.max_entries)?,
            ),
            OffloadEngine::Auto => match attach_xdp(
                &elf_bytes,
                &cfg.interfaces,
                cfg.max_entries,
                OffloadEngine::XdpNative,
                XdpMode::Driver,
            ) {
                Ok(ebpf) => (OffloadEngine::XdpNative, ebpf),
                Err(xdp_err) => {
                    warn!(
                        "native XDP attach failed ({xdp_err}); falling back to TC ingress offload"
                    );
                    (
                        OffloadEngine::Tc,
                        attach_tc(&elf_bytes, &cfg.interfaces, cfg.max_entries)?,
                    )
                }
            },
        };

        let (inner, in_kernel_policing) = build_inner(ebpf)?;
        info!(
            "attached TURN eBPF offload ({active_engine}, in_kernel_policing={in_kernel_policing}) from {} on interfaces [{}]",
            elf_path.display(),
            cfg.interfaces.join(", ")
        );

        Ok(Self {
            engine: active_engine,
            interfaces: cfg.interfaces,
            in_kernel_policing,
            inner: Mutex::new(inner),
        })
    }

    pub const fn active_engine(&self) -> OffloadEngine {
        self.engine
    }

    pub fn interfaces(&self) -> &[String] {
        &self.interfaces
    }

    pub const fn supports_in_kernel_policing(&self) -> bool {
        self.in_kernel_policing
    }

    pub fn route_count(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.routes.len() + g.routes_v6.len())
            .unwrap_or(0)
    }

    pub fn upsert_channel_route(&self, route: ChannelOffloadRoute) -> Result<(), OffloadError> {
        let (c2p_key, c2p_val, p2c_key, p2c_val) = route.to_abi()?;
        let mut inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;

        inner
            .c2p
            .insert(c2p_key, c2p_val, 0)
            .map_err(|e| OffloadError::MapOpFailed {
                map: MAP_CLIENT_TO_PEER,
                detail: e.to_string(),
            })?;
        inner
            .p2c
            .insert(p2c_key, p2c_val, 0)
            .map_err(|e| OffloadError::MapOpFailed {
                map: MAP_PEER_TO_CLIENT,
                detail: e.to_string(),
            })?;

        let idx_key = (route.client, route.server, route.channel);
        if let Some(prev) = inner.routes.insert(
            idx_key,
            InstalledRoute {
                route,
                c2p_key,
                c2p_val,
                p2c_key,
                p2c_val,
            },
        ) && prev.p2c_key != p2c_key
        {
            let _ = inner.p2c.remove(&prev.p2c_key);
        }
        Ok(())
    }

    pub fn upsert_channel_route_v6(
        &self,
        route: ChannelOffloadRouteV6,
    ) -> Result<(), OffloadError> {
        let (c2p_key, c2p_val, p2c_key, p2c_val) = route.to_abi()?;
        let mut inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;

        if let Some(ref mut map) = inner.c2p_v6 {
            map.insert(c2p_key.to_raw_bytes(), c2p_val.to_raw_bytes(), 0)
                .map_err(|e| OffloadError::MapOpFailed {
                    map: MAP_CLIENT_TO_PEER_V6,
                    detail: e.to_string(),
                })?;
        }
        if let Some(ref mut map) = inner.p2c_v6 {
            map.insert(p2c_key.to_raw_bytes(), p2c_val.to_raw_bytes(), 0)
                .map_err(|e| OffloadError::MapOpFailed {
                    map: MAP_PEER_TO_CLIENT_V6,
                    detail: e.to_string(),
                })?;
        }

        let idx_key = (route.client, route.server, route.channel);
        if let Some(prev) = inner.routes_v6.insert(
            idx_key,
            InstalledRouteV6 {
                route,
                c2p_key,
                p2c_key,
            },
        ) && prev.p2c_key != p2c_key
            && let Some(ref mut map) = inner.p2c_v6
        {
            let _ = map.remove(&prev.p2c_key.to_raw_bytes());
        }
        Ok(())
    }

    pub fn remove_channel_route(
        &self,
        client: SocketAddrV4,
        server: SocketAddrV4,
        channel: u16,
    ) -> Result<(), OffloadError> {
        let mut inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;
        let c2p_key = ClientToPeerKey::new(
            *client.ip(),
            *server.ip(),
            client.port(),
            server.port(),
            channel,
        );
        match inner.c2p.remove(&c2p_key) {
            Ok(()) | Err(MapError::KeyNotFound) => {}
            Err(e) => {
                return Err(OffloadError::MapOpFailed {
                    map: MAP_CLIENT_TO_PEER,
                    detail: e.to_string(),
                });
            }
        }
        if let Some(prev) = inner.routes.remove(&(client, server, channel)) {
            match inner.p2c.remove(&prev.p2c_key) {
                Ok(()) | Err(MapError::KeyNotFound) => {}
                Err(e) => {
                    return Err(OffloadError::MapOpFailed {
                        map: MAP_PEER_TO_CLIENT,
                        detail: e.to_string(),
                    });
                }
            }
        }
        let rkey = RouteKey::from_c2p_v4(&c2p_key);
        inner.delete_rate_limit_raw(&rkey)?;
        inner.delete_route_stats_raw(&rkey)?;
        inner
            .rate_limits
            .remove(&(SocketAddr::V4(client), SocketAddr::V4(server), channel));
        Ok(())
    }

    pub fn remove_allocation(
        &self,
        client: SocketAddrV4,
        server: SocketAddrV4,
    ) -> Result<usize, OffloadError> {
        let mut inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;
        let matching: Vec<(SocketAddrV4, SocketAddrV4, u16)> = inner
            .routes
            .keys()
            .copied()
            .filter(|(c, s, _)| *c == client && *s == server)
            .collect();
        let mut removed = 0usize;
        for key in matching {
            if let Some(installed) = inner.routes.remove(&key) {
                match inner.c2p.remove(&installed.c2p_key) {
                    Ok(()) | Err(MapError::KeyNotFound) => {}
                    Err(e) => {
                        return Err(OffloadError::MapOpFailed {
                            map: MAP_CLIENT_TO_PEER,
                            detail: e.to_string(),
                        });
                    }
                }
                match inner.p2c.remove(&installed.p2c_key) {
                    Ok(()) | Err(MapError::KeyNotFound) => {}
                    Err(e) => {
                        return Err(OffloadError::MapOpFailed {
                            map: MAP_PEER_TO_CLIENT,
                            detail: e.to_string(),
                        });
                    }
                }
                let rkey = RouteKey::from_c2p_v4(&installed.c2p_key);
                inner.delete_rate_limit_raw(&rkey)?;
                inner.delete_route_stats_raw(&rkey)?;
                inner
                    .rate_limits
                    .remove(&(SocketAddr::V4(key.0), SocketAddr::V4(key.1), key.2));
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub fn refresh_allocation_expiry(
        &self,
        client: SocketAddrV4,
        server: SocketAddrV4,
        expiry_ns: u64,
    ) -> Result<usize, OffloadError> {
        let mut inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;
        let matching: Vec<(SocketAddrV4, SocketAddrV4, u16)> = inner
            .routes
            .keys()
            .copied()
            .filter(|(c, s, _)| *c == client && *s == server)
            .collect();
        let mut updated = 0usize;
        for key in matching {
            let Some(mut installed) = inner.routes.get(&key).copied() else {
                continue;
            };
            installed.route.expiry_ns = expiry_ns;
            installed.c2p_val.expiry_ns = expiry_ns;
            installed.p2c_val.expiry_ns = expiry_ns;
            inner
                .c2p
                .insert(installed.c2p_key, installed.c2p_val, 0)
                .map_err(|e| OffloadError::MapOpFailed {
                    map: MAP_CLIENT_TO_PEER,
                    detail: e.to_string(),
                })?;
            inner
                .p2c
                .insert(installed.p2c_key, installed.p2c_val, 0)
                .map_err(|e| OffloadError::MapOpFailed {
                    map: MAP_PEER_TO_CLIENT,
                    detail: e.to_string(),
                })?;
            inner.routes.insert(key, installed);
            updated += 1;
        }
        Ok(updated)
    }

    pub fn stats(&self) -> Result<OffloadStats, OffloadError> {
        let inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;
        let per_cpu = inner
            .stats
            .get(&0, 0)
            .map_err(|e| OffloadError::MapOpFailed {
                map: MAP_OFFLOAD_STATS,
                detail: e.to_string(),
            })?;
        let mut total = OffloadStats::default();
        for cpu in per_cpu.iter() {
            total.saturating_add_assign(cpu);
        }
        Ok(total)
    }

    pub fn policer_stats(&self) -> Result<PolicerStats, OffloadError> {
        let inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;
        let Some(ref map) = inner.policer_stats else {
            return Ok(PolicerStats::default());
        };
        let per_cpu = map.get(&0, 0).map_err(|e| OffloadError::MapOpFailed {
            map: MAP_POLICER_STATS,
            detail: e.to_string(),
        })?;
        let mut total = PolicerStats::default();
        for cpu_words in per_cpu.iter() {
            total.saturating_add_assign(&PolicerStats::from_raw_words(*cpu_words));
        }
        Ok(total)
    }

    pub fn route_stats(&self, rule: &OffloadRule) -> Result<Option<RouteStats>, OffloadError> {
        let rkey = rule.route_key()?;
        let inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;
        let installed = match (rule.client, rule.server) {
            (SocketAddr::V4(c), SocketAddr::V4(s)) => {
                inner.routes.contains_key(&(c, s, rule.channel))
            }
            (SocketAddr::V6(c), SocketAddr::V6(s)) => {
                inner.routes_v6.contains_key(&(c, s, rule.channel))
            }
            _ => false,
        };
        match inner.read_route_stats_raw(&rkey)? {
            Some(stats) => Ok(Some(stats)),
            None if installed => Ok(Some(RouteStats::default())),
            None => Ok(None),
        }
    }

    pub fn all_route_stats(&self) -> Result<Vec<(OffloadRule, RouteStats)>, OffloadError> {
        let inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;
        let mut out = Vec::with_capacity(inner.routes.len() + inner.routes_v6.len());

        for installed in inner.routes.values() {
            let mut rule = OffloadRule::from(installed.route);
            if let Some(&(max_bps, burst_bytes)) =
                inner
                    .rate_limits
                    .get(&(rule.client, rule.server, rule.channel))
            {
                rule.max_bps = max_bps;
                rule.burst_bytes = burst_bytes;
            }
            let rkey = RouteKey::from_c2p_v4(&installed.c2p_key);
            let stats = inner.read_route_stats_raw(&rkey)?.unwrap_or_default();
            out.push((rule, stats));
        }

        for installed in inner.routes_v6.values() {
            let mut rule = OffloadRule::from(installed.route);
            if let Some(&(max_bps, burst_bytes)) =
                inner
                    .rate_limits
                    .get(&(rule.client, rule.server, rule.channel))
            {
                rule.max_bps = max_bps;
                rule.burst_bytes = burst_bytes;
            }
            let rkey = RouteKey::from_c2p_v6(&installed.c2p_key);
            let stats = inner.read_route_stats_raw(&rkey)?.unwrap_or_default();
            out.push((rule, stats));
        }

        Ok(out)
    }

    pub fn remove_rule_with_stats(
        &self,
        rule: &OffloadRule,
    ) -> Result<Option<RouteStats>, OffloadError> {
        let rkey = rule.route_key()?;
        let mut inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;

        let was_installed = match (rule.client, rule.server) {
            (SocketAddr::V4(client), SocketAddr::V4(server)) => {
                let c2p_key = ClientToPeerKey::new(
                    *client.ip(),
                    *server.ip(),
                    client.port(),
                    server.port(),
                    rule.channel,
                );
                match inner.c2p.remove(&c2p_key) {
                    Ok(()) | Err(MapError::KeyNotFound) => {}
                    Err(e) => {
                        return Err(OffloadError::MapOpFailed {
                            map: MAP_CLIENT_TO_PEER,
                            detail: e.to_string(),
                        });
                    }
                }
                if let Some(prev) = inner.routes.remove(&(client, server, rule.channel)) {
                    match inner.p2c.remove(&prev.p2c_key) {
                        Ok(()) | Err(MapError::KeyNotFound) => {}
                        Err(e) => {
                            return Err(OffloadError::MapOpFailed {
                                map: MAP_PEER_TO_CLIENT,
                                detail: e.to_string(),
                            });
                        }
                    }
                    true
                } else {
                    false
                }
            }
            (SocketAddr::V6(client), SocketAddr::V6(server)) => {
                let c2p_key = ChannelKeyV6::new(
                    *client.ip(),
                    *server.ip(),
                    client.port(),
                    server.port(),
                    rule.channel,
                );
                if let Some(ref mut map) = inner.c2p_v6 {
                    match map.remove(&c2p_key.to_raw_bytes()) {
                        Ok(()) | Err(MapError::KeyNotFound) => {}
                        Err(e) => {
                            return Err(OffloadError::MapOpFailed {
                                map: MAP_CLIENT_TO_PEER_V6,
                                detail: e.to_string(),
                            });
                        }
                    }
                }
                if let Some(prev) = inner.routes_v6.remove(&(client, server, rule.channel)) {
                    if let Some(ref mut map) = inner.p2c_v6 {
                        match map.remove(&prev.p2c_key.to_raw_bytes()) {
                            Ok(()) | Err(MapError::KeyNotFound) => {}
                            Err(e) => {
                                return Err(OffloadError::MapOpFailed {
                                    map: MAP_PEER_TO_CLIENT_V6,
                                    detail: e.to_string(),
                                });
                            }
                        }
                    }
                    true
                } else {
                    false
                }
            }
            _ => {
                return Err(OffloadError::InvalidRoute {
                    reason: "offload rule addresses must share the same IP address family",
                });
            }
        };

        // Read final per-CPU counters after removing the match maps so zero tail bytes are lost.
        let final_stats = match inner.read_route_stats_raw(&rkey)? {
            Some(stats) => Some(stats),
            None if was_installed => Some(RouteStats::default()),
            None => None,
        };

        inner.delete_rate_limit_raw(&rkey)?;
        inner.delete_route_stats_raw(&rkey)?;
        inner
            .rate_limits
            .remove(&(rule.client, rule.server, rule.channel));

        Ok(final_stats)
    }

    pub fn set_rate_limit(
        &self,
        client: SocketAddr,
        server: SocketAddr,
        channel: u16,
        max_bps: u64,
        burst_bytes: u64,
    ) -> Result<(), OffloadError> {
        let rkey = route_key_from_addrs(client, server, channel)?;
        let mut inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;
        inner.write_rate_limit_raw(&rkey, max_bps, burst_bytes)?;
        let key = (client, server, channel);
        if max_bps == 0 {
            inner.rate_limits.remove(&key);
        } else {
            inner.rate_limits.insert(key, (max_bps, burst_bytes));
        }
        Ok(())
    }

    pub fn rate_limit(
        &self,
        client: SocketAddr,
        server: SocketAddr,
        channel: u16,
    ) -> Result<Option<(u64, u64)>, OffloadError> {
        let inner = self.inner.lock().map_err(|_| OffloadError::LockPoisoned)?;
        Ok(inner.rate_limits.get(&(client, server, channel)).copied())
    }
}
