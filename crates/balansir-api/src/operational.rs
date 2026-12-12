//! Operational control-plane API (mission M6).
//!
//! Extends the existing HTTP surface with:
//! - OTA slot status, boot-confirm, and rollback
//! - VPN profile health diagnostics
//!
//! All mutations go through existing daemon services — no UI-only source of
//! truth, no direct boot-metadata writes from the frontend.

use axum::extract::{Extension as AxExt, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use std::sync::Arc;

use crate::response::ApiResponse;
use crate::ApiState;

fn envelope_status(code: &str, message: &str, status: StatusCode, rid: Option<&str>) -> Response {
    (
        status,
        Json(ApiResponse::<()>::err_in_ext(code, message, rid)),
    )
        .into_response()
}

fn envelope_unavailable(msg: &str, rid: Option<&str>) -> Response {
    envelope_status("UNAVAILABLE", msg, StatusCode::SERVICE_UNAVAILABLE, rid)
}

fn unavailable(msg: &str) -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

fn error_response(msg: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// OTA status
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct OtaStatusResponse {
    pub available: bool,
    #[serde(rename = "currentSlot")]
    pub current_slot: Option<String>,
    #[serde(rename = "nextSlot")]
    pub next_slot: Option<String>,
    pub state: Option<String>,
    #[serde(rename = "activeVersion")]
    pub active_version: Option<String>,
    #[serde(rename = "nextVersion")]
    pub next_version: Option<String>,
    #[serde(rename = "rollbackCount")]
    pub rollback_count: Option<u32>,
    #[serde(rename = "lastRollbackReason")]
    pub last_rollback_reason: Option<String>,
    #[serde(rename = "triesRemaining")]
    pub tries_remaining: Option<u8>,
}

/// `GET /ota/status` — current A/B slot state for the WebUI.
pub async fn ota_status() -> Response {
    let result = tokio::task::spawn_blocking(balansir_ota::slot::BootMetadata::load).await;

    match result {
        Ok(Ok(meta)) => {
            let body = OtaStatusResponse {
                available: true,
                current_slot: Some(format!("{:?}", meta.active_slot)),
                next_slot: Some(format!("{:?}", meta.next_slot)),
                state: Some(format!("{:?}", meta.state)),
                active_version: Some(meta.active_version.clone()),
                next_version: if meta.next_version.is_empty() {
                    None
                } else {
                    Some(meta.next_version.clone())
                },
                rollback_count: Some(meta.rollback_count),
                last_rollback_reason: if meta.last_rollback_reason.is_empty() {
                    None
                } else {
                    Some(meta.last_rollback_reason.clone())
                },
                tries_remaining: balansir_ota::slot::tries_remaining(),
            };
            (StatusCode::OK, Json(body)).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::OK,
            Json(OtaStatusResponse {
                available: false,
                current_slot: None,
                next_slot: None,
                state: Some(e.to_string()),
                active_version: None,
                next_version: None,
                rollback_count: None,
                last_rollback_reason: None,
                tries_remaining: None,
            }),
        )
            .into_response(),
        Err(e) => unavailable(&format!("OTA task failed: {e}")),
    }
}

/// `POST /ota/boot-confirm` — confirm the current candidate boot as healthy.
pub async fn ota_boot_confirm() -> Response {
    let result = tokio::task::spawn_blocking(|| -> Result<(), balansir_common::Error> {
        let mut meta = balansir_ota::slot::BootMetadata::load()?;
        let version = env!("CARGO_PKG_VERSION").to_string();
        meta.confirm_boot(version)?;
        meta.save()?;
        Ok(())
    })
    .await;

    match result {
        Ok(Ok(())) => (
            StatusCode::OK,
            Json(serde_json::json!({ "confirmed": true })),
        )
            .into_response(),
        Ok(Err(e)) => error_response(&e.to_string()),
        Err(e) => unavailable(&format!("{e}")),
    }
}

/// `POST /ota/rollback` — force rollback to the previous slot.
pub async fn ota_rollback() -> Response {
    let result = tokio::task::spawn_blocking(|| -> Result<String, balansir_common::Error> {
        let mut meta = balansir_ota::slot::BootMetadata::load()?;
        meta.force_rollback("manual rollback via API".to_string())?;
        meta.save()?;
        Ok(format!("{:?}", meta.active_slot))
    })
    .await;

    match result {
        Ok(Ok(slot)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "rolledBackTo": slot })),
        )
            .into_response(),
        Ok(Err(e)) => error_response(&e.to_string()),
        Err(e) => unavailable(&format!("{e}")),
    }
}

// ---------------------------------------------------------------------------
// VPN profile diagnostics
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct VpnProfileDetail {
    #[serde(rename = "profileId")]
    pub profile_id: String,
    pub label: String,
    pub state: String,
    pub weight: u32,
    #[serde(rename = "latencyMs")]
    pub latency_ms: Option<f64>,
    #[serde(rename = "lossPct")]
    pub loss_pct: Option<f64>,
    pub availability: Option<f64>,
    #[serde(rename = "consecutiveSuccesses")]
    pub consecutive_successes: u32,
    #[serde(rename = "consecutiveFailures")]
    pub consecutive_failures: u32,
    #[serde(rename = "failureCount")]
    pub failure_count: u64,
    #[serde(rename = "sampleCount")]
    pub sample_count: u64,
    pub reasons: Vec<String>,
    /// M9 G2 probe diagnostics: explicit health level + verdict + reason of
    /// the last probe (None until the first health cycle ran).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<VpnProbeView>,
}

#[derive(Serialize)]
pub struct VpnProbeView {
    /// "L1" (reachability) | "L2" (handshake) | "ok" (protocol exchange).
    pub level: String,
    /// Stable label: unreachable / tcp_reachable / handshake_timeout /
    /// handshake_failed / server_closed / protocol_mismatch / healthy.
    pub verdict: String,
    pub reason: String,
    #[serde(rename = "atMs")]
    pub at_ms: i64,
    #[serde(rename = "consecutiveBad")]
    pub consecutive_bad: u32,
}

/// `GET /vpn/profiles` — detailed VPN profile health with per-profile
/// diagnostics (reasons for state, consecutive counts, last probe verdict).
/// Transport/security credentials are intentionally excluded — use
/// `balansir-cli identify` over SSH for identity inspection.
pub async fn vpn_profiles(State(state): State<Arc<ApiState>>) -> Response {
    let Some(snapshot) = &state.subsystem_snapshot else {
        return unavailable("subsystem snapshot not wired");
    };
    let snap = snapshot.read().await;
    let pool = &snap.vpn_pool;

    let profiles: Vec<VpnProfileDetail> = pool
        .profiles
        .iter()
        .map(|p| {
            let probe = pool
                .probe_details
                .iter()
                .find(|d| d.profile_id == p.profile_id)
                .map(|d| VpnProbeView {
                    level: d.level.clone(),
                    verdict: d.verdict.clone(),
                    reason: d.reason.clone(),
                    at_ms: d.at_ms,
                    consecutive_bad: d.consecutive_bad,
                });
            VpnProfileDetail {
                profile_id: p.profile_id.clone(),
                label: p.label.clone(),
                state: format!("{:?}", p.state),
                weight: p.weight,
                latency_ms: p.latency_ms,
                loss_pct: p.loss_pct,
                availability: p.availability,
                consecutive_successes: p.consecutive_successes,
                consecutive_failures: p.consecutive_failures,
                failure_count: p.failure_count,
                sample_count: p.sample_count,
                reasons: p.reasons.clone(),
                probe,
            }
        })
        .collect();

    (StatusCode::OK, Json(profiles)).into_response()
}

// ---------------------------------------------------------------------------
// VPN manual profile management
// ---------------------------------------------------------------------------

/// `POST /vpn/profiles/add` — add a VLESS URI as a manual profile.
/// Manual profiles survive subscription refreshes (stored in /persistent).
#[derive(serde::Deserialize)]
pub struct AddProfileBody {
    pub uri: String,
}

pub async fn vpn_add_profile(
    State(_state): State<Arc<ApiState>>,
    body: axum::extract::Json<AddProfileBody>,
) -> Response {
    let uri = body.uri.trim();
    if !uri.starts_with("vless://") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "only vless:// URIs are supported" })),
        )
            .into_response();
    }
    if uri.len() > 4096 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({ "error": "URI too long (max 4096 bytes)" })),
        )
            .into_response();
    }

    match balansir_vpn::append_manual_profile(uri) {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "added": true }))).into_response(),
        Err(e) => error_response(&e),
    }
}

/// `DELETE /vpn/profiles/:id` — remove a manual profile by ID prefix.
pub async fn vpn_remove_profile(
    axum::extract::Path(profile_id): axum::extract::Path<String>,
) -> Response {
    if profile_id.len() < 4 || profile_id.len() > 64 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "profile_id must be 4-64 chars" })),
        )
            .into_response();
    }

    match balansir_vpn::remove_manual_profile(&profile_id) {
        Ok(true) => (StatusCode::OK, Json(serde_json::json!({ "removed": true }))).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "profile not found in manual profiles" })),
        )
            .into_response(),
        Err(e) => error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// B4 Explain
// ---------------------------------------------------------------------------

/// `POST /b4/explain` — "Why is this domain handled by B4?"
///
/// Returns the matching profile, strategies, and fallback for a hostname.
/// Uses the real decision path (EngineConfig::profile_for), not a UI-only
/// simulation.
#[derive(serde::Deserialize)]
pub struct B4ExplainBody {
    pub domain: String,
}

pub async fn b4_explain(axum::extract::Json(body): axum::extract::Json<B4ExplainBody>) -> Response {
    let domain = body.domain.trim().to_lowercase();
    if domain.is_empty() || domain.len() > 253 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid domain" })),
        )
            .into_response();
    }

    // Read the DPI config to get the actual engine configuration.
    let config_path = std::env::var("BALANSIR_DPI_CONFIG")
        .unwrap_or_else(|_| "/etc/balansir/dpi.toml".to_string());
    let raw = match std::fs::read_to_string(&config_path) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": format!("read {config_path}: {e}") })),
            )
                .into_response()
        }
    };

    let cfg: balansir_b4::config::B4Config = match balansir_b4::config::B4Config::parse(&raw) {
        Ok(c) => c,
        Err(e) => {
            return error_response(&format!("B4 config parse: {e}"));
        }
    };

    let engine_cfg = cfg.into_engine();
    let profile = engine_cfg.profile_for(&domain);

    match profile {
        Some(p) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "domain": domain,
                "matched": true,
                "profile": p.name,
                "domains": p.domains,
                "strategies": p.strategies.iter().map(|s| format!("{:?}", s)).collect::<Vec<_>>(),
                "fallback": "FAIL_OPEN",
            })),
        )
            .into_response(),
        None => (
            StatusCode::OK,
            Json(serde_json::json!({
                "domain": domain,
                "matched": false,
                "reason": "no profile matches this domain; traffic goes direct",
            })),
        )
            .into_response(),
    }
}

// ────────────────────────── v1 envelope wrappers ───────────────────────────

pub async fn ota_boot_confirm_envelope(AxExt(rid): AxExt<crate::RequestId>) -> Response {
    let rid_s = Some(rid.0.as_str());
    let result = tokio::task::spawn_blocking(|| -> Result<(), balansir_common::Error> {
        let mut meta = balansir_ota::slot::BootMetadata::load()?;
        let version = env!("CARGO_PKG_VERSION").to_string();
        meta.confirm_boot(version)?;
        meta.save()?;
        Ok(())
    })
    .await;
    match result {
        Ok(Ok(())) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"confirmed": true}),
            rid_s,
        ))
        .into_response(),
        Ok(Err(e)) => envelope_status(
            "OTA_CONFIRM_FAILED",
            &e.to_string(),
            StatusCode::INTERNAL_SERVER_ERROR,
            rid_s,
        ),
        Err(e) => envelope_unavailable(&format!("{e}"), rid_s),
    }
}

pub async fn ota_rollback_envelope(AxExt(rid): AxExt<crate::RequestId>) -> Response {
    let rid_s = Some(rid.0.as_str());
    let result = tokio::task::spawn_blocking(|| -> Result<String, balansir_common::Error> {
        let mut meta = balansir_ota::slot::BootMetadata::load()?;
        meta.force_rollback("manual rollback via API".to_string())?;
        meta.save()?;
        Ok(format!("{:?}", meta.active_slot))
    })
    .await;
    match result {
        Ok(Ok(slot)) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"rolledBackTo": slot}),
            rid_s,
        ))
        .into_response(),
        Ok(Err(e)) => envelope_status(
            "OTA_ROLLBACK_FAILED",
            &e.to_string(),
            StatusCode::INTERNAL_SERVER_ERROR,
            rid_s,
        ),
        Err(e) => envelope_unavailable(&format!("{e}"), rid_s),
    }
}

pub async fn vpn_add_profile_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    body: axum::extract::Json<AddProfileBody>,
) -> Response {
    let rid_s = Some(rid.0.as_str());
    let uri = body.uri.trim();
    if !uri.starts_with("vless://") {
        return envelope_status(
            "UNSUPPORTED_SCHEME",
            "only vless:// URIs are supported",
            StatusCode::BAD_REQUEST,
            rid_s,
        );
    }
    if uri.len() > 4096 {
        return envelope_status(
            "PAYLOAD_TOO_LARGE",
            "URI too long (max 4096 bytes)",
            StatusCode::PAYLOAD_TOO_LARGE,
            rid_s,
        );
    }
    match balansir_vpn::append_manual_profile(uri) {
        Ok(()) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"added": true}),
            rid_s,
        ))
        .into_response(),
        Err(e) => envelope_status("ADD_FAILED", &e, StatusCode::INTERNAL_SERVER_ERROR, rid_s),
    }
}

pub async fn vpn_remove_profile_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::Path(profile_id): axum::extract::Path<String>,
) -> Response {
    let rid_s = Some(rid.0.as_str());
    if profile_id.len() < 4 || profile_id.len() > 64 {
        return envelope_status(
            "INVALID_PROFILE_ID",
            "profile_id must be 4-64 chars",
            StatusCode::BAD_REQUEST,
            rid_s,
        );
    }
    match balansir_vpn::remove_manual_profile(&profile_id) {
        Ok(true) => Json(ApiResponse::ok_in_ext(
            serde_json::json!({"removed": true}),
            rid_s,
        ))
        .into_response(),
        Ok(false) => envelope_status(
            "NOT_FOUND",
            "profile not found in manual profiles",
            StatusCode::NOT_FOUND,
            rid_s,
        ),
        Err(e) => envelope_status(
            "REMOVE_FAILED",
            &e,
            StatusCode::INTERNAL_SERVER_ERROR,
            rid_s,
        ),
    }
}

pub async fn b4_explain_envelope(
    AxExt(rid): AxExt<crate::RequestId>,
    axum::extract::Json(body): axum::extract::Json<B4ExplainBody>,
) -> Response {
    let rid_s = Some(rid.0.as_str());
    let domain = body.domain.trim().to_lowercase();
    if domain.is_empty() || domain.len() > 253 {
        return envelope_status(
            "INVALID_DOMAIN",
            "invalid domain",
            StatusCode::BAD_REQUEST,
            rid_s,
        );
    }
    let config_path = std::env::var("BALANSIR_DPI_CONFIG")
        .unwrap_or_else(|_| "/etc/balansir/dpi.toml".to_string());
    let raw = match std::fs::read_to_string(&config_path) {
        Ok(r) => r,
        Err(e) => {
            return envelope_status(
                "B4_CONFIG_NOT_READABLE",
                &format!("read {config_path}: {e}"),
                StatusCode::NOT_FOUND,
                rid_s,
            );
        }
    };
    let cfg: balansir_b4::config::B4Config = match balansir_b4::config::B4Config::parse(&raw) {
        Ok(c) => c,
        Err(e) => {
            return envelope_status(
                "B4_CONFIG_INVALID",
                &format!("parse: {e}"),
                StatusCode::INTERNAL_SERVER_ERROR,
                rid_s,
            )
        }
    };
    let engine_cfg = cfg.into_engine();
    let profile = engine_cfg.profile_for(&domain);
    let body = match profile {
        Some(p) => serde_json::json!({
            "domain": domain,
            "matched": true,
            "profile": p.name,
            "domains": p.domains,
            "strategies": p.strategies.iter().map(|s| format!("{:?}", s)).collect::<Vec<_>>(),
            "fallback": "FAIL_OPEN",
        }),
        None => serde_json::json!({
            "domain": domain,
            "matched": false,
            "reason": "no profile matches this domain; traffic goes direct",
        }),
    };
    Json(ApiResponse::ok_in_ext(body, rid_s)).into_response()
}
