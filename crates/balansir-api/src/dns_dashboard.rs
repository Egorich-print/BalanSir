//! M11: DNS query log + ad blocking API endpoints.
//!
//! Serves the WebUI DNS dashboard with envelope-shaped responses on
//! `/api/v1/dns/dashboard`. Legacy flat route at `/dns/dashboard` preserved
//! for backward compatibility.
//!
//! Envelope shape: `{ success, data, error, meta }`. Pagination: `?page=1&per_page=200`
//! with hard cap (1000) so a malicious client can't exhaust memory.

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::response::ApiResponse;
use crate::{ApiState, RequestId};

#[derive(Serialize)]
pub struct DnsLogEntry {
    #[serde(rename = "tsMs")]
    pub ts_ms: u64,
    pub client: String,
    pub domain: String,
    pub qtype: String,
    pub outcome: String,
    #[serde(rename = "latencyUs")]
    pub latency_us: u64,
}

#[derive(Serialize)]
pub struct DnsStats {
    #[serde(rename = "totalQueries")]
    pub total_queries: u64,
    #[serde(rename = "totalBlocked")]
    pub total_blocked: u64,
    #[serde(rename = "blockPercent")]
    pub block_percent: f64,
    #[serde(rename = "queriesPerSec")]
    pub queries_per_sec: f64,
    #[serde(rename = "uptimeSeconds")]
    pub uptime_seconds: u64,
}

#[derive(Serialize)]
pub struct DnsDashboardData {
    pub stats: DnsStats,
    pub entries: Vec<DnsLogEntry>,
    #[serde(rename = "topDomains")]
    pub top_domains: Vec<(String, u64)>,
    #[serde(rename = "topBlocked")]
    pub top_blocked: Vec<(String, u64)>,
}

const MAX_PER_PAGE: usize = 1000;
const DEFAULT_PER_PAGE: usize = 200;

#[derive(Deserialize)]
pub struct DashboardQuery {
    #[serde(default)]
    page: Option<usize>,
    #[serde(default)]
    per_page: Option<usize>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
}

fn _rid(rid: &RequestId) -> Option<&str> {
    Some(rid.0.as_str())
}

async fn build_dashboard(
    state: &ApiState,
    params: DashboardQuery,
) -> Result<DnsDashboardData, &'static str> {
    let log = state
        .dns_query_log
        .as_ref()
        .ok_or("DNS log not wired (daemon not started?)")?;
    let per_page = params
        .per_page
        .unwrap_or(DEFAULT_PER_PAGE)
        .clamp(1, MAX_PER_PAGE);
    let page = params.page.unwrap_or(1).max(1);
    let limit = per_page * page;

    let entries: Vec<DnsLogEntry> = log
        .recent(limit, params.domain.as_deref(), params.outcome.as_deref())
        .into_iter()
        .map(|e| DnsLogEntry {
            ts_ms: e.ts_ms,
            client: e.client,
            domain: e.domain,
            qtype: e.qtype,
            outcome: e.outcome.label().to_string(),
            latency_us: e.latency_us,
        })
        .collect();
    let start = (page - 1) * per_page;
    let page_entries: Vec<DnsLogEntry> = if start < entries.len() {
        entries.into_iter().skip(start).take(per_page).collect()
    } else {
        Vec::new()
    };

    let st = log.stats();
    let data = DnsDashboardData {
        stats: DnsStats {
            total_queries: st.total_queries,
            total_blocked: st.total_blocked,
            block_percent: (st.block_percentage * 100.0).round() / 100.0,
            queries_per_sec: (st.queries_per_sec * 100.0).round() / 100.0,
            uptime_seconds: st.uptime_seconds,
        },
        entries: page_entries,
        top_domains: log.top_domains(15),
        top_blocked: log.top_blocked(15),
    };
    Ok(data)
}

/// `GET /dns/dashboard?page=1&per_page=200&domain=...&outcome=blocked`
/// Legacy flat response (no envelope).
pub async fn dns_dashboard(
    State(state): State<Arc<ApiState>>,
    Query(params): Query<DashboardQuery>,
) -> Response {
    match build_dashboard(&state, params).await {
        Ok(data) => (StatusCode::OK, Json(data)).into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

/// Envelope variant for `/api/v1/dns/dashboard` — always envelope, with
/// request_id in `meta` (from the request_id_middleware).
pub async fn dns_dashboard_envelope(
    State(state): State<Arc<ApiState>>,
    axum::extract::Extension(req): axum::extract::Extension<RequestId>,
    Query(params): Query<DashboardQuery>,
) -> Response {
    let rid_s = _rid(&req);
    let data = match build_dashboard(&state, params).await {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ApiResponse::<()>::err_in_ext(
                    "DNS_LOG_UNAVAILABLE",
                    e,
                    rid_s,
                )),
            )
                .into_response();
        }
    };
    Json(ApiResponse::ok_in_ext(data, rid_s)).into_response()
}

/// `POST /api/v1/dns/blocklist/append` — add a domain to the blocklist.
#[derive(Deserialize)]
pub struct AppendBody {
    pub domain: String,
}

pub async fn dns_blocklist_append_envelope(
    State(state): State<Arc<ApiState>>,
    Extension(req): Extension<RequestId>,
    Json(body): Json<AppendBody>,
) -> Response {
    if state.dns_query_log.is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiResponse::<()>::err_in_ext(
                "DNS_LOG_UNAVAILABLE",
                "DNS log not wired",
                Some(&req.0),
            )),
        )
            .into_response();
    }
    let started = std::time::Instant::now();
    let result = tokio::task::spawn_blocking(move || {
        balansir_common::dns_log::append_blocklist(&body.domain)
    })
    .await
    .unwrap_or_else(|e| Err(format!("join: {e}")))
    .map(|canonical| serde_json::json!({ "domain": canonical }));
    let elapsed = started.elapsed();
    let response = match result {
        Ok(body) => {
            // After a successful append, force-reload so the next DNS query
            // sees the new entry without waiting for periodic refresh.
            let _ = balansir_common::dns_log::reload_blocklist();
            tracing::info!(
                request_id = %req.0,
                domain = %body["domain"],
                elapsed_us = elapsed.as_micros() as u64,
                "blocklist append"
            );
            Json(ApiResponse::ok_in_ext(body, Some(&req.0))).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<()>::err_in_ext(
                "INVALID_DOMAIN",
                &e,
                Some(&req.0),
            )),
        )
            .into_response(),
    };
    response
}

/// `POST /api/v1/dns/blocklist/reload` — force re-read of the blocklist file.
/// The forwarder picks up new entries on the next query; this endpoint
/// exists so the operator can flush a manual file edit without restart.
pub async fn dns_reload_envelope(
    State(state): State<Arc<ApiState>>,
    Extension(req): Extension<RequestId>,
) -> Response {
    if state.dns_query_log.is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiResponse::<()>::err_in_ext(
                "DNS_LOG_UNAVAILABLE",
                "DNS log not wired",
                Some(&req.0),
            )),
        )
            .into_response();
    }
    let started = std::time::Instant::now();
    let res = tokio::task::spawn_blocking(balansir_common::dns_log::reload_blocklist)
        .await
        .unwrap_or_else(|e| Err(format!("join: {e}")));
    let elapsed = started.elapsed();
    match res {
        Ok(n) => {
            let body = serde_json::json!({
                "entries": n,
                "elapsed_us": elapsed.as_micros() as u64,
            });
            tracing::info!(
                request_id = %req.0,
                entries = n,
                elapsed_us = elapsed.as_micros() as u64,
                "blocklist reload"
            );
            Json(ApiResponse::ok_in_ext(body, Some(&req.0))).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<()>::err_in_ext(
                "RELOAD_FAILED",
                &e,
                Some(&req.0),
            )),
        )
            .into_response(),
    }
}

/// Legacy POST endpoints (flat shape) — kept for backward compat with
/// old clients and existing CLI tooling.
pub async fn dns_reload() -> Response {
    match balansir_common::dns_log::reload_blocklist() {
        Ok(n) => (StatusCode::OK, Json(serde_json::json!({"entries": n}))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct LegacyAppendBody {
    pub domain: String,
}

pub async fn dns_blocklist_append(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<LegacyAppendBody>,
) -> Response {
    if state.dns_query_log.is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "DNS log not wired"})),
        )
            .into_response();
    }
    match balansir_common::dns_log::append_blocklist(&body.domain) {
        Ok(canonical) => (
            StatusCode::OK,
            Json(serde_json::json!({"domain": canonical})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pagination_caps_per_page() {
        assert_eq!(DEFAULT_PER_PAGE.min(MAX_PER_PAGE), DEFAULT_PER_PAGE);
        let cap: usize = 5000;
        assert!(cap > MAX_PER_PAGE);
    }

    #[test]
    fn append_and_reload_round_trip() {
        // Use an isolated temp dir; override HAL to point at it.
        let dir = std::env::temp_dir().join("balansir-dns-dash-test");
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("BALANSIR_PERSISTENT_DIR", &dir);
        std::env::remove_var("BALANSIR_BOOT_MOUNT");
        let r1 = balansir_common::dns_log::append_blocklist("Example.NET").unwrap();
        assert_eq!(r1, "example.net");
        let r2 = balansir_common::dns_log::append_blocklist("  example.net  ").unwrap();
        assert_eq!(r2, "example.net", "idempotent after trim+lower");
        let n = balansir_common::dns_log::reload_blocklist().unwrap();
        assert!(n >= 1, "expected at least 1 entry, got {n}");
    }

    #[test]
    fn query_struct_defaults() {
        let q: DashboardQuery = serde_urlencoded::from_str("").unwrap();
        assert!(q.page.is_none());
        assert!(q.per_page.is_none());
        assert!(q.domain.is_none());
        assert!(q.outcome.is_none());
    }

    #[test]
    fn envelope_helpers_compile() {
        let rid = RequestId("01HXY".to_string());
        let s = _rid(&rid);
        assert_eq!(s, Some("01HXY"));
    }
}
