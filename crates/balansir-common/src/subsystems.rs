//! Unified operational snapshot of the non-policy subsystems (QoS, network
//! interfaces, Tailscale) plus the control seam the API/WebUI use to drive
//! them.
//!
//! This is deliberately a *view model*: the daemon's subsystem managers update
//! the shared snapshot, the HTTP layer and the WebUI read it. State flows:
//!
//! ```text
//! executor (privileged)
//!     ↓ typed IPC
//! daemon subsystem managers
//!     ↓ update
//! SharedSubsystemSnapshot
//!     ↓ read
//! REST / SSE / WebUI
//! ```

use crate::network::{InterfaceInfo, InterfaceResult, TailscaleResult, TailscaleStatus};
use crate::qos::{AppliedQdisc, QosCapabilities, QosConfig};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Filesystem usage information.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilesystemInfo {
    pub mount_point: String,
    pub total_mb: u64,
    pub used_mb: u64,
    pub available_mb: u64,
    pub usage_percent: f64,
    pub fstype: String,
}

/// QoS view: what the daemon intends vs. what the kernel reports.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QosSnapshot {
    /// Shaping configurations the daemon wants applied.
    pub desired: Vec<QosConfig>,
    /// Qdiscs currently present in the kernel (executor report).
    pub applied: Vec<AppliedQdisc>,
    /// Kernel shaping capabilities probed by the executor.
    pub capabilities: Option<QosCapabilities>,
    /// True when desired and applied disagree.
    pub drift: bool,
    /// Last error encountered by the QoS manager (actionable).
    pub last_error: Option<String>,
}

/// Tailscale view: last observed status plus whether the daemon can talk to
/// the executor for operations.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TailscaleSnapshot {
    pub status: Option<TailscaleStatus>,
    pub error: Option<String>,
    pub pending_op: bool,
}

/// Per-flow B4 adaptation view (one entry per tracked flow / policy domain).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct B4FlowView {
    /// Flow key (policy domain).
    pub flow: String,
    /// Engine lifecycle state: Idle / Observing / Adapting / Monitoring /
    /// Recovered / Fallback / StrictFail.
    pub state: String,
    /// Profile the policy assigns to this flow.
    pub profile: String,
    /// Last decision, when one was made.
    pub last_decision: Option<String>,
    /// Effective path MTU the engine last decided for this flow.
    pub mtu: Option<u16>,
    /// Last connectivity classification: Direct / Degraded / Interfered /
    /// Blocked / Unknown (from the engine's host-stack observation).
    pub health: String,
    /// Last observed RTT in ms, when available.
    pub rtt_ms: Option<u64>,
    /// Last observed RTT variance in ms, when available.
    pub rtt_var_ms: Option<u64>,
    /// Last observed TCP connect latency in ms, when available.
    pub connect_latency_ms: Option<u64>,
    /// Last observed retransmission count, when available.
    pub retransmissions: Option<u32>,
    /// Last observed throughput in bytes/sec, when available.
    pub throughput_bps: Option<u64>,
    /// DNS resolution status for this flow (true/false when known).
    pub dns_ok: Option<bool>,
    /// Whether a reset/timeout was observed for this flow.
    pub reset_or_timeout: Option<bool>,
    /// Unified path-health view (mission §9): hysteresis-smoothed state and
    /// the reasons behind the current state, built from the same
    /// host-stack observation as `health`.
    #[serde(default)]
    pub path: crate::path_health::PathHealthView,
}

/// DPI-bypass engine view: enabled state, queue, ports, profiles, counters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DpiSnapshot {
    pub enabled: bool,
    pub config_path: Option<String>,
    pub queue_num: u16,
    pub ports: Vec<u16>,
    pub profiles: Vec<String>,
    pub packets_seen: u64,
    pub tls_packets: u64,
    pub mutated: u64,
    pub accepted: u64,
    pub dropped: u64,
    pub errors: u64,
    /// Whether the engine thread exited unexpectedly (e.g. a panic). When
    /// true the engine is NOT processing packets and `enabled` is false;
    /// kernel FAIL_OPEN keeps traffic flowing while this is the case.
    #[serde(default)]
    pub engine_dead: bool,
    pub last_error: Option<String>,
    /// B4 Discovery state (mission §7): auto-selected strategies per domain.
    #[serde(default)]
    pub discovery: DiscoveryView,
}

/// B4 component view: policy intent, per-flow adaptation state, ownership
/// (intended vs reported MTU), and diagnostics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct B4Snapshot {
    /// B4 adaptation enabled (from engine config).
    pub enabled: bool,
    /// Whether MTU adaptation is currently gated by policy.
    pub mtu_enabled: bool,
    /// Config file the engine was loaded from.
    pub config_path: Option<String>,
    /// Per-flow adaptation state.
    pub flows: Vec<B4FlowView>,
    /// Daemon-intended per-path MTU (ownership desired state).
    pub intended_mtu: Vec<crate::PathMtu>,
    /// Executor-reported per-path MTU (ownership actual state).
    pub reported_mtu: Vec<crate::PathMtu>,
    /// True when intended and reported disagree.
    pub drift: bool,
    /// Last engine/manager error (actionable).
    pub last_error: Option<String>,
    /// Engine enabled/disabled toggle reachable by the operator.
    pub paused: bool,
}

/// One Xray endpoint view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayProfileView {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub transport: String,
    pub tls: bool,
    /// Lower is preferred for automatic selection.
    pub priority: i32,
    pub enabled: bool,
    /// Whether this endpoint is the one currently running.
    pub active: bool,
    /// Last observed health: Unknown / Healthy / Degraded / Unhealthy.
    pub health: String,
    /// Consecutive failed health probes (drives failover).
    pub failure_count: u32,
    /// Best-effort TCP connect latency to the endpoint server (ms). None when
    /// unreachable or not yet probed. Observability only — failover uses the
    /// local inbound liveness probe.
    pub latency_ms: Option<u64>,
    /// Unified path-health view (mission §9): hysteresis-smoothed state and
    /// the reasons behind the current state. `health`/`failure_count` above
    /// are the flattened WebUI-compatible projections of this.
    #[serde(default)]
    pub path: crate::path_health::PathHealthView,
}

/// Xray component view: endpoint profiles, the active transport endpoint,
/// selection mode, and failover/rotation diagnostics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XraySnapshot {
    pub profiles: Vec<XrayProfileView>,
    /// Name of the active endpoint, if one is running.
    pub active: Option<String>,
    /// Operator pause: the proxy process is stopped and traffic stays direct.
    pub paused: bool,
    /// Operator pinned an endpoint (manual override, still failover-aware).
    pub pinned: Option<String>,
    pub last_error: Option<String>,
    /// Local SOCKS/HTTP inbound ports of the active endpoint.
    pub socks_port: u16,
    pub http_port: u16,
    /// Why the last switch happened (actionable, e.g. "endpoint jp-2 failed 3
    /// health probes", "manual rotation").
    pub switch_reason: Option<String>,
    /// Unix epoch millis of the last switch.
    pub last_switch_ms: i64,
}

/// VPN pool view: aggregate pool state + per-profile health (mission §16).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VpnSnapshot {
    /// Pool enabled (not paused).
    pub enabled: bool,
    /// Operator pause (traffic stays direct).
    pub paused: bool,
    /// Per-profile health/load view (no credentials).
    pub profiles: Vec<balansir_vpn::profile::ProfileHealth>,
    /// Active profile_id selected by the pool (drives the Xray manager).
    pub active: Option<String>,
    /// Why the last rotation happened.
    pub last_rotation_reason: Option<String>,
    /// Unix epoch millis of the last rotation.
    pub last_rotation_ms: i64,
    /// Last subscription refresh result (human readable).
    pub last_refresh_reason: Option<String>,
    /// Last pool error (actionable).
    pub last_error: Option<String>,
    /// Unix epoch millis of the last pool refresh.
    pub updated_ms: i64,
    /// Per-profile probe diagnostics (M9 G2): explicit L1/L2 health level,
    /// verdict and reason for the LAST probe — the operator sees WHY a
    /// profile is healthy/unhealthy, not just that it is.
    #[serde(default)]
    pub probe_details: Vec<VpnProbeDetail>,
}

/// One profile's last probe observation, operator-facing (no credentials).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VpnProbeDetail {
    pub profile_id: String,
    /// Probe plane of the verdict: "L1" (reachability), "L2" (handshake),
    /// "ok" (protocol exchange succeeded).
    pub level: String,
    /// Stable verdict label: unreachable / tcp_reachable / handshake_timeout /
    /// handshake_failed / server_closed / protocol_mismatch / healthy.
    pub verdict: String,
    /// Human-readable reason line.
    pub reason: String,
    /// Unix epoch millis of the observation.
    pub at_ms: i64,
    /// Consecutive bad observations (escalation counter).
    pub consecutive_bad: u32,
}

/// Lightweight system resource view (read from `/proc`, no extra collectors).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemStats {
    /// CPU utilization percent since the previous sample.
    pub cpu_percent: f64,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub uptime_secs: u64,
    /// Filesystem usage for mounted filesystems (excluding virtual FS).
    #[serde(default)]
    pub filesystems: Vec<FilesystemInfo>,
}

/// Interface throughput derived from consecutive counter samples (bits/sec).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterfaceRate {
    pub interface: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

/// Availability of one BalanSir feature for the detected resource profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureAvailability {
    pub name: String,
    pub available: bool,
    /// Present but with reduced expectations (e.g. Xray on a Minimal box).
    pub limited: bool,
    /// Why (actionable, shown in the WebUI, never fake).
    pub reason: Option<String>,
}

impl FeatureAvailability {
    pub fn available(name: &str) -> Self {
        Self {
            name: name.to_string(),
            available: true,
            limited: false,
            reason: None,
        }
    }
    pub fn limited(name: &str, reason: &str) -> Self {
        Self {
            name: name.to_string(),
            available: true,
            limited: true,
            reason: Some(reason.to_string()),
        }
    }
    pub fn unavailable(name: &str, reason: &str) -> Self {
        Self {
            name: name.to_string(),
            available: false,
            limited: false,
            reason: Some(reason.to_string()),
        }
    }
}

/// Runtime-detected hardware capability tier. BalanSir treats devices as
/// capability tiers, not separate products: `Minimal` (256–512 MB) through
/// `Performance` (4 GB+). Feature availability below is derived at runtime.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilityProfile {
    /// Minimal / Standard / Performance / Unknown.
    pub tier: String,
    /// Detected total RAM in MB.
    pub ram_mb: u64,
    /// Detected CPU count.
    pub cores: u32,
    pub features: Vec<FeatureAvailability>,
}

/// Subsystem state-change events, emitted by the daemon managers and bridged
/// to SSE for the WebUI (one event vocabulary, not one per subsystem).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubsystemEvent {
    QosApplied {
        interface: String,
        kind: String,
    },
    QosRemoved {
        interface: String,
    },
    QosDrift {
        interface: String,
        detail: String,
    },
    QosError {
        detail: String,
    },
    InterfaceMacChanged {
        interface: String,
        mac: String,
    },
    InterfaceMacRestored {
        interface: String,
    },
    InterfaceError {
        detail: String,
    },
    TailscaleStatusChanged {
        state: String,
    },
    TailscaleReconnected,
    TailscaleError {
        detail: String,
    },
    B4StateChanged {
        flow: String,
        state: String,
    },
    B4Adapted {
        flow: String,
        capability: String,
    },
    B4Recovered {
        flow: String,
    },
    B4Drift {
        detail: String,
    },
    B4Error {
        detail: String,
    },
    XrayStarted {
        profile: String,
    },
    XrayStopped,
    XraySwitched {
        from: Option<String>,
        to: String,
        reason: String,
    },
    XrayHealthChanged {
        profile: String,
        health: String,
    },
    XrayError {
        detail: String,
    },
    /// VPN pool replaced after a successful subscription refresh.
    VpnPoolUpdated {
        profiles: u32,
        source: String,
    },
    /// The pool switched the active profile (failure/planned/manual).
    VpnActiveChanged {
        profile_id: String,
        reason: String,
    },
    VpnPoolError {
        detail: String,
    },
}

impl SubsystemEvent {
    /// Short stable label for SSE `event:` fields and logs.
    pub fn name(&self) -> &'static str {
        match self {
            Self::QosApplied { .. } => "qos_applied",
            Self::QosRemoved { .. } => "qos_removed",
            Self::QosDrift { .. } => "qos_drift",
            Self::QosError { .. } => "qos_error",
            Self::InterfaceMacChanged { .. } => "interface_mac_changed",
            Self::InterfaceMacRestored { .. } => "interface_mac_restored",
            Self::InterfaceError { .. } => "interface_error",
            Self::TailscaleStatusChanged { .. } => "tailscale_status_changed",
            Self::TailscaleReconnected => "tailscale_reconnected",
            Self::TailscaleError { .. } => "tailscale_error",
            Self::B4StateChanged { .. } => "b4_state_changed",
            Self::B4Adapted { .. } => "b4_adapted",
            Self::B4Recovered { .. } => "b4_recovered",
            Self::B4Drift { .. } => "b4_drift",
            Self::B4Error { .. } => "b4_error",
            Self::XrayStarted { .. } => "xray_started",
            Self::XrayStopped => "xray_stopped",
            Self::XraySwitched { .. } => "xray_switched",
            Self::XrayHealthChanged { .. } => "xray_health_changed",
            Self::XrayError { .. } => "xray_error",
            Self::VpnPoolUpdated { .. } => "vpn_pool_updated",
            Self::VpnActiveChanged { .. } => "vpn_active_changed",
            Self::VpnPoolError { .. } => "vpn_pool_error",
        }
    }
}

/// Unified path decision (mission §17): the single authoritative answer for
/// which path traffic takes (direct / B4 / VPN pool), derived from the
/// already-health-tracked subsystem state. Pure projection, no second health
/// model.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PathDecision {
    pub overall: String,
    pub active_candidate: String,
    pub reason: String,
    pub direct_state: String,
    pub b4_active: bool,
    pub b4_ineffective: bool,
    pub vpn_active: Option<String>,
    pub vpn_paused: bool,
    pub dpi_active: bool,
}

/// Wi-Fi subsystem view (detected interfaces, scan results, association state).
/// No credentials are ever serialized into this view.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WifiSubsystemView {
    /// Interfaces that look like Wi-Fi (kind `wlan`/`wifi`).
    #[serde(default)]
    pub interfaces: Vec<String>,
    /// Most recent scan results.
    #[serde(default)]
    pub networks: Vec<crate::network::WifiNetwork>,
    /// Association state per interface: `"connected"` / `"disconnected"`.
    #[serde(default)]
    pub states: Vec<(String, String)>,
    pub last_error: Option<String>,
    pub busy: bool,
}

/// MPTCP subsystem view (kernel stack state, paths, subflow health).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MptcpSubsystemView {
    /// Whether the kernel MPTCP stack is enabled.
    pub enabled: bool,
    /// Local endpoints (paths) currently advertised.
    #[serde(default)]
    pub endpoints: Vec<crate::network::MptcpEndpoint>,
    /// Live subflows observed in `/proc/net/mptcp`.
    #[serde(default)]
    pub subflows: Vec<crate::network::MptcpSubflow>,
    /// Health per subflow: `"established"` / `"syn-sent"` / `"failing"`.
    #[serde(default)]
    pub flow_health: Vec<(String, String)>,
    /// Estimated per-path throughput in Mbps.
    #[serde(default)]
    pub throughput_mbps: Vec<(String, u64)>,
    pub last_error: Option<String>,
    pub busy: bool,
}

/// B4 Discovery view (mission §7): auto-selected bypass strategies per domain.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryView {
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<DiscoveryDomainView>,
    pub last_error: Option<String>,
}

/// One domain's Discovery state in the view model.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryDomainView {
    pub domain: String,
    pub active: Option<String>,
    /// Candidate names with their status.
    #[serde(default)]
    pub candidates: Vec<DiscoveryCandidateView>,
    pub selected_ms: i64,
    pub validated_ms: i64,
    pub observed_blocked: bool,
    pub last_event: Option<String>,
}

/// One candidate's Discovery state in the view model.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryCandidateView {
    pub name: String,
    pub status: String,
    pub quality: f64,
    pub rejected_reason: Option<String>,
    pub trial_ends_ms: i64,
}

/// A consistent point-in-time view of all non-policy subsystems.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubsystemSnapshot {
    pub qos: QosSnapshot,
    pub interfaces: Vec<InterfaceInfo>,
    /// WAN identity: how the device presents itself to the ISP (MAC identity,
    /// DHCP/route observation). `None` when no WAN interface is detected.
    #[serde(default)]
    pub wan_identity: Option<crate::network::WanIdentity>,
    pub tailscale: TailscaleSnapshot,
    pub b4: B4Snapshot,
    /// DPI-bypass engine (Rust-native NFQUEUE).
    #[serde(default)]
    pub dpi: DpiSnapshot,
    pub xray: XraySnapshot,
    /// VPN alternative-path pool (health-aware selection, rotation, LB).
    #[serde(default)]
    pub vpn_pool: VpnSnapshot,
    /// Wi-Fi subsystem (detected interfaces, scan results, association state).
    #[serde(default)]
    pub wifi: WifiSubsystemView,
    /// MPTCP subsystem (kernel stack enabled state, paths, subflow health).
    #[serde(default)]
    pub mptcp: MptcpSubsystemView,
    /// Unified path decision (direct / B4 / VPN) — one authoritative answer.
    #[serde(default)]
    pub path_decision: PathDecision,
    /// Live system resources (CPU/RAM/load/uptime), refreshed by the daemon.
    pub system: SystemStats,
    /// Per-interface throughput derived from counter deltas.
    pub interface_rates: Vec<InterfaceRate>,
    /// Runtime-detected capability tier and feature availability.
    pub capabilities: CapabilityProfile,
    /// Unix epoch millis of the last successful refresh.
    pub updated_at_ms: i64,
    /// True when the executor could not be reached for the last refresh.
    pub executor_unreachable: bool,
}

/// Shared, cloneable handle to the latest subsystem snapshot.
#[derive(Clone, Default)]
pub struct SharedSubsystemSnapshot {
    inner: Arc<RwLock<SubsystemSnapshot>>,
}

impl SharedSubsystemSnapshot {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(SubsystemSnapshot::default())),
        }
    }

    pub async fn read(&self) -> SubsystemSnapshot {
        self.inner.read().await.clone()
    }

    /// Update a single field group under the write lock.
    pub async fn update(&self, f: impl FnOnce(&mut SubsystemSnapshot)) {
        let mut guard = self.inner.write().await;
        f(&mut guard);
        guard.updated_at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
    }

    /// Snapshot for tests without a runtime.
    pub fn replace(&self, snapshot: SubsystemSnapshot) {
        let mut guard = self.inner.blocking_write();
        *guard = snapshot;
    }
}

/// Control seam for the API/WebUI. Every operation is forwarded to the
/// executor over typed IPC — the WebUI never touches privileged state
/// directly.
#[async_trait::async_trait]
pub trait SubsystemControl: Send + Sync {
    /// Replace the QoS intent (empty = no shaping).
    async fn set_qos_intent(&self, configs: Vec<QosConfig>) -> Result<(), String>;
    /// Remove shaping from one interface.
    async fn remove_qos(&self, interface: &str) -> Result<(), String>;
    /// Clone a WAN MAC (factory MAC is preserved by the executor).
    async fn set_mac(&self, interface: &str, mac: &str) -> Result<InterfaceResult, String>;
    /// Restore the factory MAC.
    async fn restore_mac(&self, interface: &str) -> Result<InterfaceResult, String>;
    /// Bring the tailnet up (optional auth key).
    async fn tailscale_up(&self, auth_key: Option<String>) -> Result<TailscaleResult, String>;
    /// Take the tailnet down.
    async fn tailscale_down(&self) -> Result<TailscaleResult, String>;
    /// Reconnect to the control plane.
    async fn tailscale_reconnect(&self) -> Result<TailscaleResult, String>;
    /// Advertise subnet routes / exit node.
    async fn tailscale_set_routes(
        &self,
        routes: Vec<String>,
        exit_node: bool,
    ) -> Result<TailscaleResult, String>;
    /// Pause/resume the B4 adaptation engine (no config change, just the loop).
    async fn b4_set_paused(&self, paused: bool) -> Result<(), String>;
    /// Whether the B4 engine is currently paused.
    async fn b4_is_paused(&self) -> bool;
    /// Pause/resume the Xray transport (stop/start the proxy process).
    async fn xray_set_paused(&self, paused: bool) -> Result<(), String>;
    /// Whether the Xray transport is currently paused.
    async fn xray_is_paused(&self) -> bool;
    /// Pin a specific Xray endpoint (manual override; failover-aware).
    async fn xray_select(&self, profile: &str) -> Result<(), String>;
    /// Rotate to the next enabled endpoint (manual rotation).
    async fn xray_rotate(&self) -> Result<(), String>;
    /// Pause/resume the VPN pool (traffic stays direct while paused).
    async fn vpn_set_paused(&self, paused: bool) -> Result<(), String>;
    /// Whether the VPN pool is currently paused.
    async fn vpn_is_paused(&self) -> bool;
    /// Trigger a subscription refresh (keeps the known-good pool on failure).
    async fn vpn_refresh(&self) -> Result<(), String>;
    /// Manual rotation to the next eligible profile.
    async fn vpn_rotate(&self) -> Result<(), String>;
    /// Pin a profile (by profile_id) for the pool's active selection.
    async fn vpn_set_pin(&self, profile_id: Option<String>) -> Result<(), String>;
    /// Scan a Wi-Fi interface and return the scan results.
    async fn wifi_scan(&self, interface: &str) -> Result<crate::network::WifiResult, String>;
    /// Connect a Wi-Fi interface to a network (open / WPA / WPA2 / WPA3 /
    /// EAP). `security` is auto-detected when None.
    async fn wifi_connect(
        &self,
        interface: &str,
        ssid: &str,
        password: Option<String>,
        identity: Option<String>,
        security: Option<String>,
    ) -> Result<crate::network::WifiResult, String>;
    /// Disconnect a Wi-Fi interface.
    async fn wifi_disconnect(&self, interface: &str) -> Result<crate::network::WifiResult, String>;
    /// Set the MPTCP stack enabled/disabled.
    async fn mptcp_set_enabled(&self, enabled: bool)
        -> Result<crate::network::MptcpResult, String>;
    /// Set the MPTCP local endpoints (`(address, interface)` list).
    async fn mptcp_set_endpoints(
        &self,
        endpoints: Vec<(String, String)>,
    ) -> Result<crate::network::MptcpResult, String>;
    /// Notify B4 Discovery that a domain is blocked/interfered; runs a bounded
    /// strategy search and returns the selected strategy name (if any).
    async fn b4_notify_discovery(&self, domain: &str) -> Result<Option<String>, String>;
    /// Pause/resume the DPI-bypass engine (stop/start + queue rules).
    async fn dpi_set_paused(&self, paused: bool) -> Result<(), String>;
    /// Whether the DPI-bypass engine is currently running.
    async fn dpi_is_paused(&self) -> bool;
}
