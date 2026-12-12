//! HTTP surface for the non-policy subsystems (QoS shaping, WAN interfaces,
//! Tailscale). Read handlers serve the unified `SharedSubsystemSnapshot`;
//! write handlers forward to the daemon's `SubsystemControl`, which is the
//! only path that talks to the privileged executor. The WebUI never touches
//! privileged state directly.

use crate::ApiState;
use axum::{
    extract::{Path, State},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    Json,
};
use balansir_common::qos::{QdiscKind, QosConfig, QosDirection};
use balansir_common::subsystems::InterfaceRate;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::sync::Arc;
use tokio_stream::wrappers::BroadcastStream;

/// System monitoring information exposed via `/system`.
#[derive(Debug, Clone, Serialize)]
pub struct SystemInfo {
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub load: LoadInfo,
    pub uptime_secs: u64,
    pub filesystems: Vec<balansir_common::subsystems::FilesystemInfo>,
    pub interface_rates: Vec<InterfaceRate>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CpuInfo {
    pub usage_percent: f64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryInfo {
    pub used_mb: u64,
    pub total_mb: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadInfo {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
}

/// `GET /system` — comprehensive system monitoring snapshot (CPU, memory,
/// load, uptime, filesystem usage, interface rates, temperatures where
/// available). This is the canonical source for the System Monitoring page.
pub async fn get_system(State(state): State<Arc<ApiState>>) -> Response {
    match snapshot_or_unavailable(&state).await {
        Ok(snapshot) => {
            let system = SystemInfo {
                cpu: CpuInfo {
                    usage_percent: snapshot.system.cpu_percent,
                    load1: snapshot.system.load1,
                    load5: snapshot.system.load5,
                    load15: snapshot.system.load15,
                },
                memory: MemoryInfo {
                    used_mb: snapshot.system.mem_used_mb,
                    total_mb: snapshot.system.mem_total_mb,
                },
                load: LoadInfo {
                    load1: snapshot.system.load1,
                    load5: snapshot.system.load5,
                    load15: snapshot.system.load15,
                },
                uptime_secs: snapshot.system.uptime_secs,
                filesystems: snapshot.system.filesystems,
                interface_rates: snapshot.interface_rates,
            };
            Json(system).into_response()
        }
        Err(resp) => resp,
    }
}

/// Wrap errors as actionable JSON rather than opaque 500s.
#[derive(Serialize)]
struct SubsystemError {
    error: String,
    actionable: bool,
}

fn error_response(detail: &str) -> Response {
    let body = SubsystemError {
        error: detail.to_string(),
        actionable: true,
    };
    (axum::http::StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response()
}

// Pre-existing signature (b87850d); newer clippy flags the large Response
// error variant. Boxing it would ripple through every handler for zero
// practical gain — silenced deliberately.
#[allow(clippy::result_large_err)]
async fn snapshot_or_unavailable(
    state: &ApiState,
) -> Result<balansir_common::subsystems::SubsystemSnapshot, Response> {
    match state.subsystem_snapshot.clone() {
        Some(s) => Ok(s.read().await),
        None => Err((
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "subsystem managers not attached (daemon not wired?)",
                "actionable": false,
            })),
        )
            .into_response()),
    }
}

#[allow(clippy::result_large_err)]
fn control_or_unavailable(
    state: &ApiState,
) -> Result<Arc<dyn balansir_common::subsystems::SubsystemControl>, Response> {
    state.subsystems.clone().ok_or_else(|| {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "subsystem control not attached (daemon not wired?)",
                "actionable": false,
            })),
        )
            .into_response()
    })
}

/// `GET /subsystems` — full unified snapshot.
pub async fn get_snapshot(State(state): State<Arc<ApiState>>) -> Response {
    match snapshot_or_unavailable(&state).await {
        Ok(snapshot) => Json(snapshot).into_response(),
        Err(resp) => resp,
    }
}

/// Envelope variant for `/api/v1/subsystems` (hardware-agnostic, consistent shape).
pub async fn get_snapshot_envelope(
    AxExt(req): AxExt<crate::RequestId>,
    State(state): State<Arc<ApiState>>,
) -> Response {
    let rid = req_id(&req);
    match snapshot_or_unavailable(&state).await {
        Ok(snapshot) => {
            Json(crate::response::ApiResponse::ok_in_ext(snapshot, rid)).into_response()
        }
        Err(_) => envelope_status(
            "SUBSYSTEM_UNAVAILABLE",
            "subsystem managers not attached (daemon not wired?)",
            AxStatus::SERVICE_UNAVAILABLE,
            rid,
        ),
    }
}

/// Envelope variant for `/api/v1/system`.
pub async fn get_system_envelope(
    AxExt(req): AxExt<crate::RequestId>,
    State(state): State<Arc<ApiState>>,
) -> Response {
    let rid = req_id(&req);
    match snapshot_or_unavailable(&state).await {
        Ok(snapshot) => {
            let system = SystemInfo {
                cpu: CpuInfo {
                    usage_percent: snapshot.system.cpu_percent,
                    load1: snapshot.system.load1,
                    load5: snapshot.system.load5,
                    load15: snapshot.system.load15,
                },
                memory: MemoryInfo {
                    used_mb: snapshot.system.mem_used_mb,
                    total_mb: snapshot.system.mem_total_mb,
                },
                load: LoadInfo {
                    load1: snapshot.system.load1,
                    load5: snapshot.system.load5,
                    load15: snapshot.system.load15,
                },
                uptime_secs: snapshot.system.uptime_secs,
                filesystems: snapshot.system.filesystems,
                interface_rates: snapshot.interface_rates,
            };
            Json(crate::response::ApiResponse::ok_in_ext(system, rid)).into_response()
        }
        Err(_) => envelope_status(
            "SUBSYSTEM_UNAVAILABLE",
            "subsystem managers not attached (daemon not wired?)",
            AxStatus::SERVICE_UNAVAILABLE,
            rid,
        ),
    }
}

/// Envelope variant for `/api/v1/interfaces`.
pub async fn get_interfaces_envelope(
    AxExt(req): AxExt<crate::RequestId>,
    State(state): State<Arc<ApiState>>,
) -> Response {
    let rid = req_id(&req);
    match snapshot_or_unavailable(&state).await {
        Ok(s) => Json(crate::response::ApiResponse::ok_in_ext(s.interfaces, rid)).into_response(),
        Err(_) => envelope_status(
            "SUBSYSTEM_UNAVAILABLE",
            "subsystem managers not attached (daemon not wired?)",
            AxStatus::SERVICE_UNAVAILABLE,
            rid,
        ),
    }
}

/// `GET /b4` — B4 component state (enabled, per-flow adaptation, MTU
/// ownership drift, pause state, diagnostics).
pub async fn get_b4(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(snapshot.b4).into_response()
}

/// `GET /dpi` — DPI-bypass engine state (enabled, queue, profiles, counters).
pub async fn get_dpi(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(snapshot.dpi).into_response()
}

/// `GET /b4/discovery` — B4 Discovery state (mission §7): auto-selected
/// strategies per domain.
pub async fn get_b4_discovery(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(snapshot.dpi.discovery).into_response()
}

/// Body for `POST /b4/discovery/notify`.
#[derive(Deserialize)]
pub struct DiscoveryNotifyBody {
    pub domain: String,
}

/// `POST /b4/discovery/notify` — tell Discovery that a domain is observed
/// blocked/interfered; it runs a bounded strategy search and applies the best
/// candidate to the engine.
pub async fn notify_b4_discovery(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<DiscoveryNotifyBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.b4_notify_discovery(&body.domain).await {
        Ok(selected) => Json(serde_json::json!({
            "domain": body.domain,
            "selected": selected,
        }))
        .into_response(),
        Err(e) => error_response(&e),
    }
}

/// `POST /dpi/pause` — pause/resume the DPI-bypass engine (stop/start the
/// NFQUEUE loop and its queue rules; traffic returns to the direct path while
/// paused).
pub async fn set_dpi_paused(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let paused = match body.get("paused").and_then(|v| v.as_bool()) {
        Some(p) => p,
        None => return error_response("body requires \"paused\": true|false"),
    };
    match control.dpi_set_paused(paused).await {
        Ok(()) => Json(serde_json::json!({ "paused": paused })).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `POST /b4/pause` — pause/resume the B4 adaptation engine.
pub async fn set_b4_paused(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let paused = match body.get("paused").and_then(|v| v.as_bool()) {
        Some(p) => p,
        None => return error_response("body requires \"paused\": true|false"),
    };
    match control.b4_set_paused(paused).await {
        Ok(()) => Json(serde_json::json!({ "paused": paused })).into_response(),
        Err(detail) => error_response(&detail),
    }
}

/// `GET /xray` — Xray transport state (profiles, active endpoint, selection
/// mode, failover/rotation diagnostics).
pub async fn get_xray(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(snapshot.xray).into_response()
}

/// `POST /xray/pause` — pause/resume the Xray transport (stop/start the
/// proxy process; traffic falls back to the direct path while paused).
pub async fn set_xray_paused(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let paused = match body.get("paused").and_then(|v| v.as_bool()) {
        Some(p) => p,
        None => return error_response("body requires \"paused\": true|false"),
    };
    match control.xray_set_paused(paused).await {
        Ok(()) => Json(serde_json::json!({ "paused": paused })).into_response(),
        Err(detail) => error_response(&detail),
    }
}

/// `POST /xray/select` — pin a specific endpoint (manual override; still
/// failover-aware so a dead endpoint cannot pin the network indefinitely).
pub async fn select_xray(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let profile = match body.get("profile").and_then(|v| v.as_str()) {
        Some(p) if !p.trim().is_empty() => p.trim().to_string(),
        _ => return error_response("body requires \"profile\": <endpoint name>"),
    };
    match control.xray_select(&profile).await {
        Ok(()) => Json(serde_json::json!({ "pinned": profile })).into_response(),
        Err(detail) => error_response(&detail),
    }
}

/// `POST /xray/rotate` — move to the next enabled endpoint (manual rotation).
pub async fn rotate_xray(State(state): State<Arc<ApiState>>) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.xray_rotate().await {
        Ok(()) => Json(serde_json::json!({ "rotated": true })).into_response(),
        Err(detail) => error_response(&detail),
    }
}

/// `GET /path/decision` — unified path decision (Direct / B4 / VPN pool).
pub async fn get_path_decision(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(snapshot.path_decision).into_response()
}

/// `GET /vpn/pool` — VPN alternative-path pool state (health, selection,
/// load, rotation diagnostics). No credentials exposed.
pub async fn get_vpn_pool(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(snapshot.vpn_pool).into_response()
}

/// `POST /vpn/pause` — pause/resume the VPN pool.
pub async fn set_vpn_paused(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let paused = match body.get("paused").and_then(|v| v.as_bool()) {
        Some(p) => p,
        None => return error_response("body requires \"paused\": true|false"),
    };
    match control.vpn_set_paused(paused).await {
        Ok(()) => Json(serde_json::json!({ "paused": paused })).into_response(),
        Err(detail) => error_response(&detail),
    }
}

/// `POST /vpn/refresh` — trigger a subscription refresh (keeps the known-good
/// pool on failure).
pub async fn refresh_vpn_pool(State(state): State<Arc<ApiState>>) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.vpn_refresh().await {
        Ok(()) => Json(serde_json::json!({ "refreshed": true })).into_response(),
        Err(detail) => error_response(&detail),
    }
}

/// `POST /vpn/rotate` — manual rotation to the next eligible profile.
pub async fn rotate_vpn_pool(State(state): State<Arc<ApiState>>) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.vpn_rotate().await {
        Ok(()) => Json(serde_json::json!({ "rotated": true })).into_response(),
        Err(detail) => error_response(&detail),
    }
}

/// `POST /vpn/pin` — pin a profile (by profile_id) or clear with `null`.
pub async fn pin_vpn_pool(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let profile_id = body
        .get("profile_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    match control.vpn_set_pin(profile_id.clone()).await {
        Ok(()) => Json(serde_json::json!({ "pinned": profile_id })).into_response(),
        Err(detail) => error_response(&detail),
    }
}

/// `GET /qos` — shaping intent, applied qdiscs, capabilities and drift.
pub async fn get_qos(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    // Use the typed `QosSnapshot` (balansir-common) instead of an ad-hoc JSON
    // shape so new fields (e.g. last error, drift timestamp) propagate
    // without separate serializer maintenance.
    Json(snapshot.qos).into_response()
}

/// Body for `POST /qos`.
#[derive(Deserialize)]
pub struct QosIntentBody {
    /// One or more shaping policies. An empty list clears all shaping.
    pub interfaces: Vec<QosEntryBody>,
}

#[derive(Deserialize)]
pub struct QosEntryBody {
    pub interface: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub bandwidth_mbps: Option<u64>,
    #[serde(default)]
    pub latency_target_ms: Option<u64>,
}

/// `POST /qos` — replace the shaping intent (reconciled by the daemon).
pub async fn set_qos(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<QosIntentBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let mut configs = Vec::new();
    for entry in body.interfaces {
        let interface = entry.interface.trim().to_string();
        if interface.is_empty() {
            return error_response("qos interface must not be empty");
        }
        let kind = match entry.kind.as_deref().unwrap_or("fq_codel") {
            "fq_codel" => QdiscKind::FqCodel,
            "cake" => QdiscKind::Cake,
            "ingress" => QdiscKind::Ingress,
            other => return error_response(&format!("unsupported qdisc kind: {other}")),
        };
        let direction = match entry.direction.as_deref().unwrap_or("egress") {
            "egress" => QosDirection::Egress,
            "ingress" => QosDirection::Ingress,
            other => return error_response(&format!("unsupported qos direction: {other}")),
        };
        configs.push(QosConfig {
            interface,
            direction,
            kind,
            bandwidth_bps: entry.bandwidth_mbps.map(|m| m * 1_000_000),
            latency_target_ms: entry.latency_target_ms,
            overhead_bytes: None,
            ecn: true,
            wash: false,
            memory_limit_bytes: None,
            classes: vec![],
            comment: QosConfig::identity(entry.interface.trim()),
        });
    }

    match control.set_qos_intent(configs).await {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `DELETE /qos/:interface` — remove shaping from one interface.
pub async fn remove_qos(
    State(state): State<Arc<ApiState>>,
    Path(interface): Path<String>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.remove_qos(&interface).await {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /interfaces` — live interface info.
pub async fn get_interfaces(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(snapshot.interfaces).into_response()
}

/// Body for `POST /interfaces/:interface/mac`.
#[derive(Deserialize)]
pub struct SetMacBody {
    pub mac: String,
}

/// `POST /interfaces/:interface/mac` — clone a WAN MAC (factory MAC kept).
pub async fn set_mac(
    State(state): State<Arc<ApiState>>,
    Path(interface): Path<String>,
    Json(body): Json<SetMacBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let mac = body.mac.trim().to_string();
    if validate_mac_strict(&mac).is_none() {
        return error_response(
            "malformed MAC address (expected aa:bb:cc:dd:ee:ff, unicast, 6 octets)",
        );
    }
    match control.set_mac(&interface, &mac).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

fn validate_mac_strict(input: &str) -> Option<String> {
    let cleaned: String = input
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == ':' || *c == '-')
        .collect();
    let parts: Vec<&str> = cleaned
        .split([':', '-'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() > 2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = parts
        .iter()
        .map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    let bytes = bytes?;
    if bytes[0] & 0x01 != 0 {
        return None; // multicast
    }
    if bytes.iter().all(|&b| b == 0) || bytes.iter().all(|&b| b == 0xff) {
        return None; // all-zero / broadcast
    }
    Some(
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// `POST /interfaces/:interface/mac/restore` — restore the factory MAC.
pub async fn restore_mac(
    State(state): State<Arc<ApiState>>,
    Path(interface): Path<String>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.restore_mac(&interface).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /tailscale` — tailnet status (never exposes secrets).
pub async fn get_tailscale(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(serde_json::json!({
        "status": snapshot.tailscale.status,
        "error": snapshot.tailscale.error,
        "pending_op": snapshot.tailscale.pending_op,
    }))
    .into_response()
}

/// Body for `POST /tailscale/up`.
#[derive(Deserialize)]
pub struct TailscaleUpBody {
    #[serde(default)]
    pub auth_key: Option<String>,
}

/// `POST /tailscale/up` — bring the tailnet up (optional auth key).
pub async fn tailscale_up(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<TailscaleUpBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // Auth keys are passed through to the executor once and never logged.
    match control.tailscale_up(body.auth_key).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `POST /tailscale/down`.
pub async fn tailscale_down(State(state): State<Arc<ApiState>>) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.tailscale_down().await {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `POST /tailscale/reconnect`.
pub async fn tailscale_reconnect(State(state): State<Arc<ApiState>>) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.tailscale_reconnect().await {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

/// Body for `POST /tailscale/routes`.
#[derive(Deserialize)]
pub struct TailscaleRoutesBody {
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub exit_node: bool,
}

/// `POST /tailscale/routes` — advertise subnet routes / exit node.
pub async fn tailscale_set_routes(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<TailscaleRoutesBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    for route in &body.routes {
        if route.parse::<std::net::IpAddr>().is_err()
            && route.parse::<std::net::Ipv4Addr>().is_err()
            && route.parse::<std::net::Ipv6Addr>().is_err()
        {
            // Subnet routes like "192.168.1.0/24" are validated by the
            // executor's allowlist; only obviously malformed strings are
            // rejected here.
            let prefix_ok = route
                .split('/')
                .nth(1)
                .map(|p| p.parse::<u8>().is_ok())
                .unwrap_or(false);
            let addr_ok = route
                .split('/')
                .next()
                .map(|a| a.parse::<std::net::IpAddr>().is_ok())
                .unwrap_or(false);
            if !(prefix_ok && addr_ok) {
                return error_response(&format!("malformed route: {route}"));
            }
        }
    }
    match control
        .tailscale_set_routes(body.routes, body.exit_node)
        .await
    {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /subsystems/events` — SSE stream of subsystem state changes.
/// Reconnects fast (default EventSource retry); no client polling needed.
pub async fn events_stream(State(state): State<Arc<ApiState>>) -> impl IntoResponse {
    let events = match state.subsystem_events.clone() {
        Some(sender) => sender,
        None => {
            let body = serde_json::json!({
                "error": "subsystem events not attached (daemon not wired?)",
                "actionable": false,
            });
            return (axum::http::StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response();
        }
    };

    let stream = BroadcastStream::new(events.subscribe()).filter_map(|item| async move {
        match item {
            Ok(event) => {
                let name = event.name();
                let payload = serde_json::to_string(&event).unwrap_or_else(|_| "{}".into());
                Some(Ok::<Event, Infallible>(
                    Event::default().event(name).data(payload),
                ))
            }
            Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(_)) => {
                // Subscriber too slow: the next full snapshot fetch reconciles.
                Some(Ok::<Event, Infallible>(
                    Event::default().event("resync_required").data("{}"),
                ))
            }
        }
    });

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(20)))
        .into_response()
}

/// `GET /wifi` — Wi-Fi subsystem view (detected interfaces, scan results,
/// association state). No credentials ever cross the API.
pub async fn get_wifi(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(snapshot.wifi).into_response()
}

/// Body for `POST /wifi/scan`.
#[derive(Deserialize)]
pub struct WifiScanBody {
    pub interface: String,
}

/// `POST /wifi/scan` — scan a Wi-Fi interface.
pub async fn wifi_scan(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<WifiScanBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.wifi_scan(&body.interface).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

/// Body for `POST /wifi/connect`.
#[derive(Deserialize)]
pub struct WifiConnectBody {
    pub interface: String,
    pub ssid: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub identity: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
}

/// `POST /wifi/connect` — connect a Wi-Fi interface (open / WPA / WPA2 /
/// WPA3 / EAP). Security is auto-detected from the last scan when omitted.
pub async fn wifi_connect(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<WifiConnectBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control
        .wifi_connect(
            &body.interface,
            &body.ssid,
            body.password,
            body.identity,
            body.security,
        )
        .await
    {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

/// Body for `POST /wifi/disconnect`.
#[derive(Deserialize)]
pub struct WifiDisconnectBody {
    pub interface: String,
}

/// `POST /wifi/disconnect`.
pub async fn wifi_disconnect(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<WifiDisconnectBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.wifi_disconnect(&body.interface).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `GET /mptcp` — MPTCP subsystem view.
pub async fn get_mptcp(State(state): State<Arc<ApiState>>) -> Response {
    let snapshot = match snapshot_or_unavailable(&state).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(snapshot.mptcp).into_response()
}

/// Body for `POST /mptcp/enabled`.
#[derive(Deserialize)]
pub struct MptcpEnabledBody {
    pub enabled: bool,
}

/// `POST /mptcp/enabled` — enable/disable the kernel MPTCP stack.
pub async fn set_mptcp_enabled(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<MptcpEnabledBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match control.mptcp_set_enabled(body.enabled).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

/// Body for `POST /mptcp/endpoints`.
#[derive(Deserialize)]
pub struct MptcpEndpointsBody {
    /// List of `(address, interface)` pairs to advertise as MPTCP paths.
    #[serde(default)]
    pub endpoints: Vec<(String, String)>,
}

/// `POST /mptcp/endpoints` — set the MPTCP local endpoints (paths).
pub async fn set_mptcp_endpoints(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<MptcpEndpointsBody>,
) -> Response {
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    for (addr, _) in &body.endpoints {
        if addr.parse::<std::net::IpAddr>().is_err() {
            return error_response(&format!("invalid endpoint address: {addr}"));
        }
    }
    match control.mptcp_set_endpoints(body.endpoints).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => error_response(&e),
    }
}

// ────────────────────────── v1 envelope wrappers ───────────────────────────
//
// These wrap the legacy flat handlers above and present a uniform envelope
// `{ success, data, error, meta }` (with `meta.request_id` from
// request_id_middleware). The legacy routes stay at root for backward compat.
// Status codes follow REST: 400 (bad input), 404 (not found), 409 (conflict),
// 500 (downstream failure), 503 (control plane not attached).

use crate::response::ApiResponse;
use axum::extract::Extension as AxExt;
use axum::http::StatusCode as AxStatus;

fn req_id(rid: &crate::RequestId) -> Option<&str> {
    Some(&rid.0)
}

fn envelope_status(code: &str, message: &str, status: AxStatus, rid: Option<&str>) -> Response {
    (
        status,
        Json(ApiResponse::<()>::err_in_ext(code, message, rid)),
    )
        .into_response()
}

// --- Wi-Fi ---
pub async fn wifi_scan_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<WifiScanBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.wifi_scan(&body.interface).await {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "WIFI_SCAN_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn wifi_connect_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<WifiConnectBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control
        .wifi_connect(
            &body.interface,
            &body.ssid,
            body.password,
            body.identity,
            body.security,
        )
        .await
    {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "WIFI_CONNECT_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn wifi_disconnect_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<WifiDisconnectBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.wifi_disconnect(&body.interface).await {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "WIFI_DISCONNECT_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

// --- B4 ---
pub async fn set_b4_paused_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    let paused = match body.get("paused").and_then(|v| v.as_bool()) {
        Some(p) => p,
        None => {
            return envelope_status(
                "BAD_REQUEST",
                r#"body requires "paused": true|false"#,
                AxStatus::BAD_REQUEST,
                rid_str,
            )
        }
    };
    match control.b4_set_paused(paused).await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"paused": paused}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "B4_PAUSE_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn notify_b4_discovery_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<DiscoveryNotifyBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.b4_notify_discovery(&body.domain).await {
        Ok(selected) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"domain": body.domain, "selected": selected}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "B4_NOTIFY_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

// --- DPI ---
pub async fn set_dpi_paused_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    let paused = match body.get("paused").and_then(|v| v.as_bool()) {
        Some(p) => p,
        None => {
            return envelope_status(
                "BAD_REQUEST",
                r#"body requires "paused": true|false"#,
                AxStatus::BAD_REQUEST,
                rid_str,
            )
        }
    };
    match control.dpi_set_paused(paused).await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"paused": paused}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "DPI_PAUSE_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

// --- Xray ---
pub async fn set_xray_paused_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    let paused = match body.get("paused").and_then(|v| v.as_bool()) {
        Some(p) => p,
        None => {
            return envelope_status(
                "BAD_REQUEST",
                r#"body requires "paused": true|false"#,
                AxStatus::BAD_REQUEST,
                rid_str,
            )
        }
    };
    match control.xray_set_paused(paused).await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"paused": paused}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "XRAY_PAUSE_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn select_xray_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    let profile = match body.get("profile").and_then(|v| v.as_str()) {
        Some(p) if !p.trim().is_empty() => p.trim().to_string(),
        _ => {
            return envelope_status(
                "BAD_REQUEST",
                r#"body requires "profile": <endpoint name>"#,
                AxStatus::BAD_REQUEST,
                rid_str,
            )
        }
    };
    match control.xray_select(&profile).await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"pinned": profile}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "XRAY_SELECT_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn rotate_xray_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.xray_rotate().await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"rotated": true}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "XRAY_ROTATE_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

// --- VPN pool ---
pub async fn set_vpn_paused_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    let paused = match body.get("paused").and_then(|v| v.as_bool()) {
        Some(p) => p,
        None => {
            return envelope_status(
                "BAD_REQUEST",
                r#"body requires "paused": true|false"#,
                AxStatus::BAD_REQUEST,
                rid_str,
            )
        }
    };
    match control.vpn_set_paused(paused).await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"paused": paused}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "VPN_PAUSE_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn refresh_vpn_pool_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.vpn_refresh().await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"refreshed": true}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "VPN_REFRESH_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn rotate_vpn_pool_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.vpn_rotate().await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"rotated": true}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "VPN_ROTATE_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn pin_vpn_pool_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    let profile_id = body
        .get("profile_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    match control.vpn_set_pin(profile_id.clone()).await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"pinned": profile_id}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "VPN_PIN_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

// --- QoS ---
pub async fn set_qos_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<QosIntentBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    let mut configs = Vec::new();
    for entry in body.interfaces {
        let interface = entry.interface.trim().to_string();
        if interface.is_empty() {
            return envelope_status(
                "BAD_REQUEST",
                "qos interface must not be empty",
                AxStatus::BAD_REQUEST,
                rid_str,
            );
        }
        let kind = match entry.kind.as_deref().unwrap_or("fq_codel") {
            "fq_codel" => QdiscKind::FqCodel,
            "cake" => QdiscKind::Cake,
            "ingress" => QdiscKind::Ingress,
            other => {
                return envelope_status(
                    "BAD_REQUEST",
                    &format!("unsupported qdisc kind: {other}"),
                    AxStatus::BAD_REQUEST,
                    rid_str,
                )
            }
        };
        let direction = match entry.direction.as_deref().unwrap_or("egress") {
            "egress" => QosDirection::Egress,
            "ingress" => QosDirection::Ingress,
            other => {
                return envelope_status(
                    "BAD_REQUEST",
                    &format!("unsupported qos direction: {other}"),
                    AxStatus::BAD_REQUEST,
                    rid_str,
                )
            }
        };
        configs.push(QosConfig {
            interface,
            direction,
            kind,
            bandwidth_bps: entry.bandwidth_mbps.map(|m| m * 1_000_000),
            latency_target_ms: entry.latency_target_ms,
            overhead_bytes: None,
            ecn: true,
            wash: false,
            memory_limit_bytes: None,
            classes: vec![],
            comment: QosConfig::identity(entry.interface.trim()),
        });
    }
    match control.set_qos_intent(configs).await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"ok": true}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status("QOS_FAILED", &e, AxStatus::UNPROCESSABLE_ENTITY, rid_str),
    }
}

pub async fn remove_qos_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::extract::Path(interface): axum::extract::Path<String>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.remove_qos(&interface).await {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"ok": true}),
            rid_str,
        ))
        .into_response(),
        Err(e) => envelope_status(
            "QOS_REMOVE_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

// --- MAC cloning ---
fn validate_mac_strict_envelope(input: &str) -> Option<String> {
    let cleaned: String = input
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == ':' || *c == '-')
        .collect();
    let parts: Vec<&str> = cleaned
        .split([':', '-'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() > 2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = parts
        .iter()
        .map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    let bytes = bytes?;
    if bytes[0] & 0x01 != 0 {
        return None;
    }
    if bytes.iter().all(|&b| b == 0) || bytes.iter().all(|&b| b == 0xff) {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub async fn set_mac_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::extract::Path(interface): axum::extract::Path<String>,
    axum::Json(body): axum::Json<SetMacBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    let mac = body.mac.trim().to_string();
    if validate_mac_strict_envelope(&mac).is_none() {
        return envelope_status(
            "INVALID_MAC",
            "malformed MAC (expected aa:bb:cc:dd:ee:ff, unicast, 6 octets)",
            AxStatus::BAD_REQUEST,
            rid_str,
        );
    }
    match control.set_mac(&interface, &mac).await {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "MAC_SET_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn restore_mac_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::extract::Path(interface): axum::extract::Path<String>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.restore_mac(&interface).await {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "MAC_RESTORE_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

// --- Tailscale ---
pub async fn tailscale_up_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<TailscaleUpBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.tailscale_up(body.auth_key).await {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "TAILSCALE_UP_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn tailscale_down_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.tailscale_down().await {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "TAILSCALE_DOWN_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn tailscale_reconnect_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.tailscale_reconnect().await {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "TAILSCALE_RECONNECT_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn tailscale_set_routes_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<TailscaleRoutesBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    for route in &body.routes {
        if route.parse::<std::net::IpAddr>().is_err()
            && route.parse::<std::net::Ipv4Addr>().is_err()
            && route.parse::<std::net::Ipv6Addr>().is_err()
        {
            let prefix_ok = route
                .split('/')
                .nth(1)
                .map(|p| p.parse::<u8>().is_ok())
                .unwrap_or(false);
            let addr_ok = route
                .split('/')
                .next()
                .map(|a| a.parse::<std::net::IpAddr>().is_ok())
                .unwrap_or(false);
            if !(prefix_ok && addr_ok) {
                return envelope_status(
                    "INVALID_ROUTE",
                    &format!("malformed route: {route}"),
                    AxStatus::BAD_REQUEST,
                    rid_str,
                );
            }
        }
    }
    match control
        .tailscale_set_routes(body.routes, body.exit_node)
        .await
    {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "TAILSCALE_ROUTES_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

// --- MPTCP ---
pub async fn set_mptcp_enabled_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<MptcpEnabledBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    match control.mptcp_set_enabled(body.enabled).await {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "MPTCP_ENABLED_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}

pub async fn set_mptcp_endpoints_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::ApiState>>,
    axum::Json(body): axum::Json<MptcpEndpointsBody>,
) -> Response {
    let rid_str = req_id(&rid);
    let control = match control_or_unavailable(&state) {
        Ok(c) => c,
        Err(_) => {
            return envelope_status(
                "CONTROL_UNAVAILABLE",
                "control plane not attached",
                AxStatus::SERVICE_UNAVAILABLE,
                rid_str,
            )
        }
    };
    for (addr, _) in &body.endpoints {
        if addr.parse::<std::net::IpAddr>().is_err() {
            return envelope_status(
                "INVALID_ENDPOINT",
                &format!("invalid endpoint address: {addr}"),
                AxStatus::BAD_REQUEST,
                rid_str,
            );
        }
    }
    match control.mptcp_set_endpoints(body.endpoints).await {
        Ok(r) => Json(ApiResponse::ok_in_ext(r, rid_str)).into_response(),
        Err(e) => envelope_status(
            "MPTCP_ENDPOINTS_FAILED",
            &e,
            AxStatus::UNPROCESSABLE_ENTITY,
            rid_str,
        ),
    }
}
