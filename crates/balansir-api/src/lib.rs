use axum::{
    extract::{Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Router,
};
use balansir_common::subsystems::{SharedSubsystemSnapshot, SubsystemControl, SubsystemEvent};
use serde::Serialize;
use std::sync::{Arc, OnceLock};

use dns_dashboard as dns_dash;
use std::time::Instant;
use tokio::net::TcpListener;

/// Process uptime in seconds, cached from the first call.
pub fn uptime_seconds() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs()
}

pub mod auth;
pub mod control;
pub mod dns_dashboard;
pub mod handlers;
pub mod openapi;
pub mod operational;
pub mod response;
pub mod subsystems;
pub mod webui;

#[cfg(test)]
mod envelope_integration;

/// API state
pub struct ApiState {
    pub metrics: Arc<balansir_common::metrics::SharedMetrics>,
    pub control: Option<Arc<crate::control::ControlPlane>>,
    pub api_token: Option<Arc<str>>,
    /// Subsystem (QoS / interfaces / Tailscale) control seam.
    pub subsystems: Option<Arc<dyn SubsystemControl>>,
    /// Live unified snapshot shared with the daemon managers.
    pub subsystem_snapshot: Option<SharedSubsystemSnapshot>,
    /// Subsystem event stream for SSE.
    pub subsystem_events: Option<tokio::sync::broadcast::Sender<SubsystemEvent>>,
    /// M11: shared DNS query log for the dashboard.
    pub dns_query_log: Option<Arc<balansir_common::dns_log::DnsQueryLog>>,
}

impl ApiState {
    pub fn new(metrics: Arc<balansir_common::metrics::SharedMetrics>) -> Self {
        Self {
            metrics,
            control: None,
            api_token: auth::token_from_env(),
            subsystems: None,
            subsystem_snapshot: None,
            subsystem_events: None,
            dns_query_log: None,
        }
    }

    /// Attach the subsystem manager wiring (daemon-side).
    pub fn with_subsystems(
        mut self,
        control: Arc<dyn SubsystemControl>,
        snapshot: SharedSubsystemSnapshot,
        events: tokio::sync::broadcast::Sender<SubsystemEvent>,
    ) -> Self {
        self.subsystems = Some(control);
        self.subsystem_snapshot = Some(snapshot);
        self.subsystem_events = Some(events);
        self
    }

    /// M11: attach the DNS query log for the dashboard.
    pub fn with_dns_query_log(mut self, log: Arc<balansir_common::dns_log::DnsQueryLog>) -> Self {
        self.dns_query_log = Some(log);
        self
    }

    /// Attach the shared control plane (the daemon's reconciler coordinator).
    pub fn with_control(mut self, control: Arc<crate::control::ControlPlane>) -> Self {
        self.control = Some(control);
        self
    }
}

/// Health check response
#[derive(Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
}

/// Metrics response
#[derive(Serialize)]
pub struct MetricsResponse {
    pub content_type: String,
    pub body: String,
}

/// Desired state response
#[derive(Serialize)]
pub struct DesiredResponse {
    pub rules: Vec<DesiredRuleInfo>,
    pub rule_count: usize,
}

#[derive(Serialize)]
pub struct DesiredRuleInfo {
    pub id: u32,
    pub action: String,
    pub priority: u32,
}

/// Drift response
#[derive(Serialize)]
pub struct DriftResponse {
    pub drift_count: usize,
    pub items: Vec<DriftItemInfo>,
}

#[derive(Serialize)]
pub struct DriftItemInfo {
    pub rule_id: u32,
    pub kind: String,
    pub details: String,
}

/// Create API router — mounts both legacy flat routes and new `/api/v1/*` envelope routes.
/// Legacy routes stay at root for backward compat; v1 routes always return `ApiResponse` envelope.
pub fn create_router(state: Arc<ApiState>) -> Router {
    // v1 envelope router (always envelope, platform-aware). New `*_envelope`
    // handlers are added here as we migrate; until then POST/PUT/DELETE
    // endpoints stay on the legacy flat path with `Accept: application/json`
    // and a request_id-aware `X-Request-Id` header for log correlation.
    let v1 = Router::new()
        // Health & Status (envelope)
        .route("/health", get(handlers::health_envelope))
        .route("/ready", get(handlers::ready_envelope))
        .route("/live", get(handlers::live_envelope))
        .route("/version", get(handlers::version_envelope))
        .route("/build-info", get(handlers::build_info_envelope))
        .route("/platform", get(handlers::platform))
        // Subsystem snapshot (envelope)
        .route("/subsystems", get(subsystems::get_snapshot_envelope))
        .route("/system", get(subsystems::get_system_envelope))
        .route("/interfaces", get(subsystems::get_interfaces_envelope))
        // Policy / control (envelope)
        .route("/desired", get(handlers::get_desired_envelope))
        .route("/desired", post(handlers::set_desired_envelope))
        .route("/reload", post(handlers::set_desired_envelope))
        .route("/reconcile", post(handlers::trigger_reconcile_envelope))
        .route("/drift", get(handlers::get_drift_envelope))
        .route("/actual", get(handlers::get_actual_envelope))
        .route("/state", get(handlers::get_state_envelope))
        .route("/drivers", get(handlers::list_drivers_envelope))
        .route("/dns/dashboard", get(dns_dash::dns_dashboard_envelope))
        // Subsystem control (envelope)
        .route("/b4/pause", post(subsystems::set_b4_paused_envelope))
        .route("/dpi/pause", post(subsystems::set_dpi_paused_envelope))
        .route(
            "/b4/discovery/notify",
            post(subsystems::notify_b4_discovery_envelope),
        )
        .route("/xray/pause", post(subsystems::set_xray_paused_envelope))
        .route("/xray/select", post(subsystems::select_xray_envelope))
        .route("/xray/rotate", post(subsystems::rotate_xray_envelope))
        .route("/vpn/pause", post(subsystems::set_vpn_paused_envelope))
        .route("/vpn/refresh", post(subsystems::refresh_vpn_pool_envelope))
        .route("/vpn/rotate", post(subsystems::rotate_vpn_pool_envelope))
        .route("/vpn/pin", post(subsystems::pin_vpn_pool_envelope))
        .route("/qos", post(subsystems::set_qos_envelope))
        .route("/qos/:interface", delete(subsystems::remove_qos_envelope))
        .route(
            "/interfaces/:interface/mac",
            post(subsystems::set_mac_envelope),
        )
        .route(
            "/interfaces/:interface/mac/restore",
            post(subsystems::restore_mac_envelope),
        )
        .route("/tailscale/up", post(subsystems::tailscale_up_envelope))
        .route("/tailscale/down", post(subsystems::tailscale_down_envelope))
        .route(
            "/tailscale/reconnect",
            post(subsystems::tailscale_reconnect_envelope),
        )
        .route(
            "/tailscale/routes",
            post(subsystems::tailscale_set_routes_envelope),
        )
        .route("/wifi/scan", post(subsystems::wifi_scan_envelope))
        .route("/wifi/connect", post(subsystems::wifi_connect_envelope))
        .route(
            "/wifi/disconnect",
            post(subsystems::wifi_disconnect_envelope),
        )
        .route(
            "/mptcp/enabled",
            post(subsystems::set_mptcp_enabled_envelope),
        )
        .route(
            "/mptcp/endpoints",
            post(subsystems::set_mptcp_endpoints_envelope),
        )
        // Operational control (envelope)
        .route(
            "/ota/boot-confirm",
            post(operational::ota_boot_confirm_envelope),
        )
        .route("/ota/rollback", post(operational::ota_rollback_envelope))
        .route(
            "/vpn/profiles/add",
            post(operational::vpn_add_profile_envelope),
        )
        .route(
            "/vpn/profiles/:id",
            delete(operational::vpn_remove_profile_envelope),
        )
        .route("/b4/explain", post(operational::b4_explain_envelope))
        .route("/dns/blocklist/reload", post(dns_dash::dns_reload_envelope))
        .route(
            "/dns/blocklist/append",
            post(dns_dash::dns_blocklist_append_envelope),
        )
        // Meta
        .route("/openapi.json", get(openapi::openapi_json))
        .with_state(state.clone());

    Router::new()
        .route("/", get(webui::root))
        // Health & Status (legacy flat)
        .route("/health", get(handlers::health))
        .route("/ready", get(handlers::ready))
        .route("/live", get(handlers::live))
        .route("/version", get(handlers::version))
        .route("/build-info", get(handlers::build_info))
        // OpenAPI (both roots for discoverability)
        .route("/openapi.json", get(openapi::openapi_json))
        // Metrics
        .route("/metrics", get(handlers::metrics))
        // State
        .route("/desired", get(handlers::get_desired))
        .route("/desired", post(handlers::set_desired))
        .route("/actual", get(handlers::get_actual))
        .route("/state", get(handlers::get_state))
        .route("/drift", get(handlers::get_drift))
        // Drivers
        .route("/drivers", get(handlers::list_drivers))
        .route("/drivers/:id", get(handlers::get_driver))
        .route("/drivers/:id/restart", post(handlers::restart_driver))
        // Actions
        .route("/reconcile", post(handlers::trigger_reconcile))
        .route("/reload", post(handlers::set_desired))
        // Events
        .route("/events", get(handlers::get_events))
        .route("/events/stream", get(handlers::events_stream))
        // Subsystems: QoS, interfaces, Tailscale, B4 (unified snapshot + SSE)
        .route("/subsystems", get(subsystems::get_snapshot))
        .route("/system", get(subsystems::get_system))
        .route("/subsystems/events", get(subsystems::events_stream))
        .route("/b4", get(subsystems::get_b4))
        .route("/b4/pause", post(subsystems::set_b4_paused))
        .route("/dpi", get(subsystems::get_dpi))
        .route("/dpi/pause", post(subsystems::set_dpi_paused))
        .route("/b4/discovery", get(subsystems::get_b4_discovery))
        .route(
            "/b4/discovery/notify",
            post(subsystems::notify_b4_discovery),
        )
        .route("/xray", get(subsystems::get_xray))
        .route("/xray/pause", post(subsystems::set_xray_paused))
        .route("/xray/select", post(subsystems::select_xray))
        .route("/xray/rotate", post(subsystems::rotate_xray))
        .route("/vpn/pool", get(subsystems::get_vpn_pool))
        .route("/vpn/pause", post(subsystems::set_vpn_paused))
        .route("/vpn/refresh", post(subsystems::refresh_vpn_pool))
        .route("/vpn/rotate", post(subsystems::rotate_vpn_pool))
        .route("/vpn/pin", post(subsystems::pin_vpn_pool))
        .route("/path/decision", get(subsystems::get_path_decision))
        .route("/qos", get(subsystems::get_qos))
        .route("/qos", post(subsystems::set_qos))
        .route("/qos/:interface", delete(subsystems::remove_qos))
        .route("/interfaces", get(subsystems::get_interfaces))
        .route("/interfaces/:interface/mac", post(subsystems::set_mac))
        .route(
            "/interfaces/:interface/mac/restore",
            post(subsystems::restore_mac),
        )
        .route("/tailscale", get(subsystems::get_tailscale))
        .route("/tailscale/up", post(subsystems::tailscale_up))
        .route("/tailscale/down", post(subsystems::tailscale_down))
        .route(
            "/tailscale/reconnect",
            post(subsystems::tailscale_reconnect),
        )
        .route("/tailscale/routes", post(subsystems::tailscale_set_routes))
        // Wi-Fi (mission §3, §4) + MPTCP (mission §5).
        .route("/wifi", get(subsystems::get_wifi))
        .route("/wifi/scan", post(subsystems::wifi_scan))
        .route("/wifi/connect", post(subsystems::wifi_connect))
        .route("/wifi/disconnect", post(subsystems::wifi_disconnect))
        .route("/mptcp", get(subsystems::get_mptcp))
        .route("/mptcp/enabled", post(subsystems::set_mptcp_enabled))
        .route("/mptcp/endpoints", post(subsystems::set_mptcp_endpoints))
        // Operational control plane (M6): OTA + VPN profile diagnostics.
        .route("/ota/status", get(operational::ota_status))
        .route("/ota/boot-confirm", post(operational::ota_boot_confirm))
        .route("/ota/rollback", post(operational::ota_rollback))
        .route("/vpn/profiles", get(operational::vpn_profiles))
        .route("/vpn/profiles/add", post(operational::vpn_add_profile))
        .route("/vpn/profiles/:id", delete(operational::vpn_remove_profile))
        .route("/b4/explain", post(operational::b4_explain))
        .route("/dns/dashboard", get(dns_dash::dns_dashboard))
        .route("/dns/blocklist/reload", post(dns_dash::dns_reload))
        .route(
            "/dns/blocklist/append",
            post(dns_dash::dns_blocklist_append),
        )
        // Versioned envelope namespace
        .nest("/api/v1", v1)
        .with_state(state.clone())
        // Layer order matters: the last added layer is outermost and runs
        // first. `request_id_middleware` must therefore be added last so it
        // generates/echoes the `RequestId` before `auth_middleware` runs —
        // the auth rejection envelope embeds `meta.request_id`.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(middleware::from_fn(request_id_middleware))
        // Serve the built WebUI (Svelte SPA) when available; otherwise 404.
        .fallback(webui::fallback)
}

/// Start API server. `bind` is a `host:port` string (default loopback).
/// The management API is never exposed on all interfaces out of the box —
/// callers must explicitly opt into a non-loopback bind.
///
/// `shutdown` is awaited to drain in-flight requests before the server
/// returns. Pass `tokio::sync::oneshot::channel().1` to disable, or wire to
/// `tokio::signal::ctrl_c()` / a supervisor's cancel signal for graceful
/// exit (P7.2). Without this, SIGTERM drops in-flight requests.
pub async fn start_server(
    state: Arc<ApiState>,
    bind: &str,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let app = create_router(state);

    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("Failed to bind {bind}: {e}"))?;

    tracing::info!("API server listening on {bind}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| format!("Server error: {e}"))
}

/// Start API server without graceful shutdown (legacy callers). Equivalent
/// to passing a future that never completes.
pub async fn start_server_blocking(state: Arc<ApiState>, bind: &str) -> Result<(), String> {
    start_server(state, bind, std::future::pending::<()>()).await
}

/// Attach a per-request id (reuse client-provided or generate). Always sets
/// `X-Request-Id` on the response so the WebUI can correlate logs.
async fn request_id_middleware(mut request: Request, next: Next) -> Response {
    let req_id = request
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    request.extensions_mut().insert(RequestId(req_id.clone()));
    let mut response = next.run(request).await;
    if let Ok(val) = req_id.parse() {
        response.headers_mut().insert("x-request-id", val);
    }
    response
}

#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// Reject requests without a valid bearer token when auth is enabled.
/// Returns envelope-shaped 401 for `/api/v1/*` so clients can parse `error.code`.
/// Reads the `RequestId` (set by the inner request_id_middleware) to include
/// in the rejection envelope — so even 401s are traceable.
async fn auth_middleware(
    State(state): State<Arc<ApiState>>,
    request: Request,
    next: Next,
) -> Response {
    if auth::verify_request(&request, &state.api_token).is_err() {
        let req_id = request.extensions().get::<RequestId>().map(|r| r.0.clone());
        let is_v1 = request.uri().path().starts_with("/api/v1");
        let mut resp = if is_v1 {
            auth::unauthorized_envelope(req_id.clone())
        } else {
            // legacy flat shape for backward compat
            let r: Response = (
                axum::http::StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({ "error": "unauthorized" })),
            )
                .into_response();
            r
        };
        // Belt-and-suspenders: also stamp the response header so 401s are
        // logged alongside the request id (the inner middleware already
        // does this for next.run() responses; we re-stamp for direct returns).
        if let Some(rid) = req_id {
            if let Ok(val) = rid.parse() {
                resp.headers_mut().insert("x-request-id", val);
            }
        }
        return resp;
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    /// GET with retries: the in-test server is spawned right before the first
    /// request and under heavy parallel CI load the connect can transiently
    /// fail; retry instead of panicking on a spurious network error.
    async fn retry_get(url: &str) -> reqwest::Response {
        let mut last = None;
        for attempt in 0..5 {
            match reqwest::get(url).await {
                Ok(resp) => return resp,
                Err(e) => {
                    last = Some(e);
                    tokio::time::sleep(std::time::Duration::from_millis(50 * (attempt + 1))).await;
                }
            }
        }
        panic!("GET {url} failed after retries: {last:?}");
    }

    #[tokio::test]
    async fn test_index() {
        let state = Arc::new(ApiState::new(Arc::new(
            balansir_common::metrics::SharedMetrics::new(),
        )));
        let app = create_router(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let resp = retry_get(&format!("http://{}/", addr)).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["name"], "BalanSir API");
    }

    #[tokio::test]
    async fn test_auth_rejects_wrong_token() {
        let mut state = ApiState::new(Arc::new(balansir_common::metrics::SharedMetrics::new()));
        state.api_token = Some(Arc::from("sekret"));
        let state = Arc::new(state);
        let app = create_router(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();

        let no_auth = client
            .get(format!("http://{}/", addr))
            .send()
            .await
            .unwrap();
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

        let bad = client
            .get(format!("http://{}/", addr))
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

        let ok = client
            .get(format!("http://{}/", addr))
            .bearer_auth("sekret")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_real_handlers_with_control_plane() {
        use crate::control::ControlPlane;
        use balansir_common::{Action, DesiredDriver, DesiredRule, DesiredState, DriverAction};
        use balansir_control::executor::MockExecutor;
        use balansir_control::planner::BasicPlanner;
        use balansir_control::provider::{MemoryDesiredProvider, MemoryStateProvider};
        use balansir_control::snapshot_store::MemorySnapshotStore;
        use balansir_control::NoopRollback;

        let desired = DesiredState {
            rules: vec![DesiredRule {
                id: 7,
                action: Action::Block,
                priority: 50,
                flow: None,
            }],
            drivers: vec![DesiredDriver {
                id: balansir_common::DriverId::Hysteria,
                action: DriverAction::Start,
            }],
        };

        let plane = ControlPlane::assemble(
            Arc::new(MemoryDesiredProvider::new(desired)),
            Arc::new(MemoryStateProvider::default()),
            Arc::new(BasicPlanner),
            Arc::new(MockExecutor::new()),
            Arc::new(MemorySnapshotStore::new()),
            Arc::new(NoopRollback),
            32,
        );

        let mut state = ApiState::new(Arc::new(balansir_common::metrics::SharedMetrics::new()));
        state.control = Some(plane);
        let app = create_router(Arc::new(state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();

        // Desired reflects the configured rule and drivers.
        let resp = client
            .get(format!("http://{}/desired", addr))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["rule_count"], 1);
        assert_eq!(body["rules"][0]["id"], 7);

        // Drivers list comes from desired config.
        let resp = client
            .get(format!("http://{}/drivers", addr))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["count"], 1, "drivers: {body}");
        assert_eq!(body["drivers"][0]["name"], "Hysteria");

        // Reconcile actually converges: generation bumps and events are recorded.
        let resp = client
            .post(format!("http://{}/reconcile", addr))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["ok"], true, "reconcile response: {body}");

        let resp = client
            .get(format!("http://{}/events", addr))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        let events = body["events"].as_array().unwrap();
        assert!(
            events.iter().any(|e| e["event_type"] == "reconciled"),
            "missing reconciled event in {events:?}"
        );
    }

    #[tokio::test]
    async fn test_reload_endpoint_applies_candidate() {
        use crate::control::{ControlPlane, UpdatableDesiredStore};
        use balansir_common::DesiredState;
        use balansir_control::executor::MockExecutor;
        use balansir_control::planner::BasicPlanner;
        use balansir_control::provider::MemoryStateProvider;
        use balansir_control::snapshot_store::MemorySnapshotStore;
        use balansir_control::NoopRollback;

        let store = Arc::new(UpdatableDesiredStore::new(DesiredState::default()));
        let plane = ControlPlane::assemble_with_updater(
            store.clone(),
            Arc::new(MemoryStateProvider::default()),
            Arc::new(BasicPlanner),
            Arc::new(MockExecutor::new()),
            Arc::new(MemorySnapshotStore::new()),
            Arc::new(NoopRollback),
            32,
            Some(store.clone()),
        );

        let mut state = ApiState::new(Arc::new(balansir_common::metrics::SharedMetrics::new()));
        state.control = Some(plane);
        let app = create_router(Arc::new(state));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let candidate = serde_json::json!({
            "rules": [
                {"id": 21, "action": "Block", "priority": 90}
            ],
            "drivers": []
        });

        let resp = client
            .post(format!("http://{}/reload", addr))
            .json(&candidate)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "reload response body: {}",
            resp.text().await.unwrap_or_default()
        );

        let resp = client
            .get(format!("http://{}/desired", addr))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["rule_count"], 1, "desired: {body}");
    }
}
