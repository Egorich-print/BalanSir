//! Optional HTTP/SSE server wiring for the daemon.
//!
//! The API is part of the daemon process (no separate service): the subsystem
//! managers own the shared snapshot and event bus, `ControlImpl` forwards
//! operator actions through the same typed IPC boundary as the reconciler, and
//! the axum router serves them read-only + action endpoints. Enable it with
//! `BALANSIR_API_BIND=0.0.0.0:8080` (or `[api]` in the config file).
//! The management firewall (nftables filter input, policy drop) blocks WAN
//! access to management ports; binding to 0.0.0.0 is safe because only LAN
//! clients can reach the API port.

use balansir_api::control::{ControlPlane, DesiredUpdater};
use balansir_common::DesiredState;
use balansir_control::ControlResult;
use std::sync::Arc;
use tracing::info;

use crate::reconciliation::reconciler::Reconciler;
use crate::subsystems::{ControlImpl, SubsystemManager};

/// Bind address resolution order: `[api] bind` from BALANSIR_CONFIG, then
/// BALANSIR_API_BIND, then the default loopback.
pub fn api_bind() -> String {
    if let Ok(config) = std::env::var("BALANSIR_CONFIG") {
        if let Ok(text) = std::fs::read_to_string(&config) {
            if let Ok(parsed) = text.parse::<toml::Table>() {
                if let Some(api) = parsed.get("api").and_then(|v| v.as_table()) {
                    if let Some(enabled) = api.get("enabled").and_then(|v| v.as_bool()) {
                        if !enabled {
                            return String::new();
                        }
                    }
                    if let Some(bind) = api.get("bind").and_then(|v| v.as_str()) {
                        if !bind.trim().is_empty() {
                            return bind.trim().to_string();
                        }
                    }
                }
            }
        }
    }
    std::env::var("BALANSIR_API_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string())
}

/// Start the HTTP/SSE server on `bind` (empty string disables the API) over
/// the daemon-managed `SubsystemManager` and optional B4 controller handle.
/// The manager ownership loop and the B4 runtime loop are spawned by the
/// caller (main); this function only wires the API and runs until it exits.
///
/// `metrics` is the daemon's shared instance so `/metrics` and the IPC
/// `GetMetrics` endpoint report the same counters/gauges (one metrics system).
pub async fn start_api_server(
    manager: Arc<SubsystemManager>,
    reconciler: Arc<Reconciler>,
    metrics: Arc<balansir_common::metrics::SharedMetrics>,
    b4_control: Option<crate::b4_manager::B4ManagerHandle>,
    #[cfg(feature = "xray")] xray_control: Option<crate::xray_manager::XrayManagerHandle>,
    bind: String,
    dns_query_log: Option<std::sync::Arc<balansir_common::dns_log::DnsQueryLog>>,
) -> Result<(), String> {
    if bind.trim().is_empty() {
        info!("API disabled (empty bind)");
        return Ok(());
    }

    if let Some(handle) = b4_control {
        manager.set_b4_handle(handle).await;
    }
    #[cfg(feature = "xray")]
    if let Some(handle) = xray_control {
        manager.set_xray_handle(handle).await;
    }

    let control: Arc<dyn balansir_common::subsystems::SubsystemControl> =
        Arc::new(ControlImpl::new(Arc::clone(&manager)));
    let snapshot = manager.snapshot();
    let events = manager.event_sender();

    // Wire the policy control plane to the daemon's single reconciler
    // coordinator: same desired/actual stores, same coordinator, same executor.
    // The event bridge is attached to the coordinator's dynamic sink so both
    // background-loop and API-triggered reconciles flow to the WebUI.
    let bridge = Arc::new(balansir_api::control::EventBridge::new(256));
    reconciler.attach_event_sink(bridge.clone());
    let plane = ControlPlane::wrap(
        reconciler.coordinator(),
        reconciler.desired_provider(),
        reconciler.actual_provider(),
        bridge,
        Some(Arc::new(ReconcilerUpdater(Arc::clone(&reconciler)))),
    );

    let state = Arc::new(
        balansir_api::ApiState::new(metrics)
            .with_subsystems(control, snapshot, events)
            .with_control(plane)
            .with_dns_query_log(dns_query_log.unwrap_or_else(|| {
                std::sync::Arc::new(balansir_common::dns_log::DnsQueryLog::new(4096))
            })),
    );

    balansir_api::start_server(state, &bind, shutdown_signal()).await
}

/// Shutdown future: resolves on SIGTERM or SIGINT. Wired to axum's
/// `with_graceful_shutdown` so in-flight requests drain instead of being
/// dropped on daemon stop. Returns the future as `'static` so it can be
/// passed across the spawn boundary.
pub fn shutdown_signal() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = match signal(SignalKind::terminate()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to install SIGTERM handler; falling back to ctrl_c");
                    let _ = tokio::signal::ctrl_c().await;
                    return;
                }
            };
            let mut sigint = match signal(SignalKind::interrupt()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to install SIGINT handler; awaiting SIGTERM only");
                    sigterm.recv().await;
                    return;
                }
            };
            tokio::select! {
                _ = sigterm.recv() => tracing::info!("SIGTERM received, draining HTTP"),
                _ = sigint.recv() => tracing::info!("SIGINT received, draining HTTP"),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    })
}

/// Writable desired-state seam for transactional `/reload`: writes go through
/// the reconciler's `set_desired` (flow compilation + fingerprint included),
/// so an API reload is exactly equivalent to a startup config load.
struct ReconcilerUpdater(Arc<Reconciler>);

#[async_trait::async_trait]
impl DesiredUpdater for ReconcilerUpdater {
    async fn set_desired(&self, state: DesiredState) {
        self.0.set_desired(state).await;
    }

    async fn desired(&self) -> ControlResult<DesiredState> {
        Ok(self.0.desired().await)
    }
}
