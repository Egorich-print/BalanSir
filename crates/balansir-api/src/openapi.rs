//! Minimal OpenAPI skeleton — generated at compile time from the route table.
//!
//! We intentionally avoid pulling `utoipa` / `schemars` (heavy) on the
//! embedded target. Instead we emit a hand-curated spec that mirrors the
//! real routes; the `/openapi.json` endpoint serves it. Clients and the WebUI
//! can fetch it for typed code-gen.

use axum::{response::IntoResponse, Json};
use serde_json::json;

/// Serve the OpenAPI 3.0 spec (JSON). Keep in sync with `create_router()`.
pub async fn openapi_json() -> impl IntoResponse {
    Json(spec())
}

pub fn spec() -> serde_json::Value {
    let version = env!("CARGO_PKG_VERSION");
    let mut paths = serde_json::Map::new();
    // Legacy flat
    for (p, s, t) in [
        ("/health", "Health (legacy flat)", "system"),
        ("/ready", "Readiness probe (legacy flat)", "system"),
        ("/live", "Liveness probe (legacy flat)", "system"),
        ("/version", "Version (legacy flat)", "system"),
        ("/build-info", "Build info (legacy flat)", "system"),
        ("/subsystems", "Legacy subsystem snapshot", "subsystems"),
        ("/system", "Legacy system stats", "subsystems"),
        ("/interfaces", "Legacy network interfaces", "network"),
        ("/actual", "Legacy actual state", "policy"),
        ("/state", "Legacy combined state", "policy"),
        ("/drift", "Legacy drift", "policy"),
        ("/drivers", "Legacy drivers", "policy"),
        ("/b4", "Legacy B4 state", "b4"),
        ("/xray", "Legacy Xray state", "xray"),
        ("/vpn/pool", "Legacy VPN pool", "vpn"),
        ("/dns/dashboard", "Legacy DNS dashboard", "dns"),
    ] {
        paths.insert(p.into(), json!({"get": _h(s, t)}));
    }
    paths.insert(
        "/metrics".into(),
        json!({"get": _h_text("Prometheus metrics (text/plain)", "system")}),
    );
    paths.insert(
        "/desired".into(),
        json!({
            "get": _h("Legacy desired state", "policy"),
            "post": _h_post("Legacy set desired", "policy")
        }),
    );

    // v1 envelope
    for (p, s, t) in [
        ("/api/v1/health", "Health envelope", "system"),
        ("/api/v1/ready", "Readiness envelope", "system"),
        ("/api/v1/live", "Liveness envelope", "system"),
        ("/api/v1/version", "Version envelope", "system"),
        ("/api/v1/build-info", "Build info envelope", "system"),
        ("/api/v1/platform", "Platform descriptor (HAL)", "system"),
        (
            "/api/v1/subsystems",
            "Subsystem snapshot envelope",
            "subsystems",
        ),
        ("/api/v1/system", "System stats envelope", "subsystems"),
        (
            "/api/v1/interfaces",
            "Network interfaces envelope",
            "network",
        ),
        (
            "/api/v1/drift",
            "Drift (desired vs actual) envelope",
            "policy",
        ),
        ("/api/v1/actual", "Actual state envelope", "policy"),
        ("/api/v1/state", "Combined state envelope", "policy"),
        ("/api/v1/drivers", "List drivers envelope", "policy"),
        (
            "/api/v1/dns/dashboard",
            "DNS dashboard envelope (paginated)",
            "dns",
        ),
    ] {
        paths.insert(p.into(), json!({"get": _h(s, t)}));
    }
    paths.insert(
        "/api/v1/openapi.json".into(),
        json!({"get": _h_text("This spec", "meta")}),
    );
    paths.insert(
        "/api/v1/desired".into(),
        json!({
            "get": _h("Desired state envelope", "policy"),
            "post": _h_post("Set desired state envelope", "policy")
        }),
    );

    // v1 POST / DELETE
    for (p, s, t) in [
        (
            "/api/v1/reload",
            "Reload desired state (alias of /desired)",
            "policy",
        ),
        (
            "/api/v1/reconcile",
            "Trigger manual reconciliation",
            "policy",
        ),
        (
            "/api/v1/dns/blocklist/reload",
            "Force blocklist reload",
            "dns",
        ),
        (
            "/api/v1/dns/blocklist/append",
            "Append domain to blocklist",
            "dns",
        ),
        ("/api/v1/b4/pause", "Pause/resume B4", "b4"),
        ("/api/v1/b4/discovery/notify", "B4 discovery notify", "b4"),
        ("/api/v1/b4/explain", "B4 explain domain", "b4"),
        ("/api/v1/dpi/pause", "Pause/resume DPI", "dpi"),
        ("/api/v1/xray/pause", "Pause/resume Xray", "xray"),
        ("/api/v1/xray/select", "Pin Xray endpoint", "xray"),
        ("/api/v1/xray/rotate", "Rotate Xray endpoint", "xray"),
        ("/api/v1/vpn/pause", "Pause/resume VPN pool", "vpn"),
        ("/api/v1/vpn/refresh", "Refresh VPN pool", "vpn"),
        ("/api/v1/vpn/rotate", "Rotate VPN pool", "vpn"),
        ("/api/v1/vpn/pin", "Pin VPN profile", "vpn"),
        ("/api/v1/vpn/profiles/add", "Add manual VPN profile", "vpn"),
        ("/api/v1/qos", "Set QoS shaping", "network"),
        (
            "/api/v1/qos/{interface}",
            "Remove QoS from interface",
            "network",
        ),
        (
            "/api/v1/interfaces/{interface}/mac",
            "Set interface MAC",
            "network",
        ),
        (
            "/api/v1/interfaces/{interface}/mac/restore",
            "Restore factory MAC",
            "network",
        ),
        ("/api/v1/tailscale/up", "Bring tailnet up", "tailscale"),
        ("/api/v1/tailscale/down", "Bring tailnet down", "tailscale"),
        (
            "/api/v1/tailscale/reconnect",
            "Reconnect tailnet",
            "tailscale",
        ),
        (
            "/api/v1/tailscale/routes",
            "Advertise routes / exit node",
            "tailscale",
        ),
        ("/api/v1/wifi/scan", "Scan Wi-Fi", "wifi"),
        ("/api/v1/wifi/connect", "Connect Wi-Fi", "wifi"),
        ("/api/v1/wifi/disconnect", "Disconnect Wi-Fi", "wifi"),
        ("/api/v1/mptcp/enabled", "Enable/disable MPTCP", "mptcp"),
        ("/api/v1/mptcp/endpoints", "Set MPTCP endpoints", "mptcp"),
        ("/api/v1/ota/boot-confirm", "Confirm current boot", "ota"),
        ("/api/v1/ota/rollback", "Roll back to other slot", "ota"),
    ] {
        paths.insert(p.into(), json!({"post": _h_post(s, t)}));
    }
    paths.insert(
        "/api/v1/vpn/profiles/{id}".into(),
        json!({"delete": _h_post("Remove manual VPN profile", "vpn")}),
    );

    json!({
        "openapi": "3.0.3",
        "info": {
            "title": "BalanSir API",
            "version": version,
            "description": "Hardware-agnostic gateway API — envelopes under /api/v1, legacy flat routes at root. POST endpoints return 400 for bad input, 401 for auth, 404 for missing, 409 for conflict, 422 for rejected candidate, 500 for downstream failure, 503 for control plane unavailable."
        },
        "servers": [{ "url": "/" }],
        "components": {
            "securitySchemes": {
                "BearerAuth": { "type": "http", "scheme": "bearer" }
            }
        },
        "security": [{ "BearerAuth": [] }],
        "tags": [
            { "name": "system" }, { "name": "subsystems" }, { "name": "network" },
            { "name": "dns" }, { "name": "b4" }, { "name": "dpi" },
            { "name": "xray" }, { "name": "vpn" }, { "name": "wifi" },
            { "name": "mptcp" }, { "name": "tailscale" }, { "name": "ota" },
            { "name": "policy" }, { "name": "meta" }
        ],
        "paths": serde_json::Value::Object(paths),
        "components": {
            "schemas": {
                "ApiResponse": {
                    "type": "object",
                    "required": ["success", "meta"],
                    "properties": {
                        "success": { "type": "boolean" },
                        "data": { "type": "object", "nullable": true },
                        "error": {
                            "type": "object",
                            "nullable": true,
                            "properties": {
                                "code": { "type": "string" },
                                "message": { "type": "string" },
                                "details": { "type": "object", "nullable": true }
                            }
                        },
                        "meta": {
                            "type": "object",
                            "properties": {
                                "version": { "type": "string" },
                                "timestamp": { "type": "string", "format": "date-time" },
                                "request_id": { "type": "string", "nullable": true },
                                "platform": { "type": "string", "nullable": true }
                            }
                        }
                    }
                }
            }
        }
    })
}

fn _h(summary: &str, tag: &str) -> serde_json::Value {
    json!({
        "summary": summary,
        "tags": [tag],
        "security": [{ "BearerAuth": [] }],
        "responses": {
            "200": { "description": "OK", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ApiResponse" } } } },
            "401": { "description": "Unauthorized (envelope)" },
            "503": { "description": "Control plane / subsystem unavailable" }
        }
    })
}

fn _h_text(summary: &str, tag: &str) -> serde_json::Value {
    json!({
        "summary": summary,
        "tags": [tag],
        "security": [{ "BearerAuth": [] }],
        "responses": {
            "200": { "description": "OK (text/plain)", "content": { "text/plain": { "schema": { "type": "string" } } } },
            "401": { "description": "Unauthorized" }
        }
    })
}

fn _h_post(summary: &str, tag: &str) -> serde_json::Value {
    let mut op = _h(summary, tag);
    if let Some(obj) = op.as_object_mut() {
        obj.insert(
            "requestBody".to_string(),
            json!({
                "required": true,
                "content": { "application/json": { "schema": { "type": "object" } } }
            }),
        );
        obj["responses"] = json!({
            "200": { "description": "OK", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ApiResponse" } } } },
            "400": { "description": "Bad request (e.g. malformed MAC / missing field)" },
            "401": { "description": "Unauthorized" },
            "404": { "description": "Not found" },
            "409": { "description": "Conflict (e.g. reconcile already in progress)" },
            "413": { "description": "Payload too large" },
            "422": { "description": "Unprocessable entity (e.g. invalid action / rejected candidate)" },
            "500": { "description": "Downstream failure" },
            "503": { "description": "Control plane / subsystem unavailable" }
        });
    }
    op
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn spec_is_valid_json() {
        let v = spec();
        assert_eq!(v["openapi"], "3.0.3");
        assert!(v["paths"]["/health"].is_object());
        assert!(v["paths"]["/api/v1/platform"].is_object());
        // New v1 POST endpoints are in the spec.
        assert!(v["paths"]["/api/v1/reload"].is_object());
        assert!(v["paths"]["/api/v1/dns/blocklist/append"].is_object());
        assert!(v["paths"]["/api/v1/b4/pause"].is_object());
        assert!(v["paths"]["/api/v1/qos/{interface}"].is_object());
    }
}
