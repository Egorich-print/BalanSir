//! Integration tests for the `/api/v1` envelope contract (M12).
//!
//! These drive the real `create_router()` over a loopback TCP socket, so the
//! whole stack runs: request-id middleware, auth middleware, extractors and
//! handlers. Contract assertions:
//!
//!   * every `/api/v1/*` response is an `ApiResponse` envelope,
//!   * `meta.request_id` is present and mirrors the `X-Request-Id` header,
//!   * a client-supplied `X-Request-Id` is echoed back,
//!   * failures carry a machine-readable `error.code`,
//!   * `401` reuses the envelope shape; malformed JSON is a documented
//!     deviation (axum's built-in rejection, not the envelope).

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use balansir_common::subsystems::SubsystemControl;
use tokio::net::TcpListener;

use crate::{create_router, ApiState};

/// Test double for the subsystem control seam. Only `b4_set_paused` is
/// exercised; everything else reports "unavailable", mirroring a
/// partially-wired daemon.
#[derive(Default)]
struct MockSubsystemControl {
    b4_pause_calls: Mutex<Vec<bool>>,
}

#[async_trait::async_trait]
impl SubsystemControl for MockSubsystemControl {
    async fn set_qos_intent(
        &self,
        _configs: Vec<balansir_common::qos::QosConfig>,
    ) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn remove_qos(&self, _interface: &str) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn set_mac(
        &self,
        _interface: &str,
        _mac: &str,
    ) -> Result<balansir_common::network::InterfaceResult, String> {
        Err("not wired in test".into())
    }
    async fn restore_mac(
        &self,
        _interface: &str,
    ) -> Result<balansir_common::network::InterfaceResult, String> {
        Err("not wired in test".into())
    }
    async fn tailscale_up(
        &self,
        _auth_key: Option<String>,
    ) -> Result<balansir_common::network::TailscaleResult, String> {
        Err("not wired in test".into())
    }
    async fn tailscale_down(&self) -> Result<balansir_common::network::TailscaleResult, String> {
        Err("not wired in test".into())
    }
    async fn tailscale_reconnect(
        &self,
    ) -> Result<balansir_common::network::TailscaleResult, String> {
        Err("not wired in test".into())
    }
    async fn tailscale_set_routes(
        &self,
        _routes: Vec<String>,
        _exit_node: bool,
    ) -> Result<balansir_common::network::TailscaleResult, String> {
        Err("not wired in test".into())
    }
    async fn b4_set_paused(&self, paused: bool) -> Result<(), String> {
        self.b4_pause_calls.lock().unwrap().push(paused);
        Ok(())
    }
    async fn b4_is_paused(&self) -> bool {
        *self.b4_pause_calls.lock().unwrap().last().unwrap_or(&false)
    }
    async fn xray_set_paused(&self, _paused: bool) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn xray_is_paused(&self) -> bool {
        false
    }
    async fn xray_select(&self, _profile: &str) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn xray_rotate(&self) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn vpn_set_paused(&self, _paused: bool) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn vpn_is_paused(&self) -> bool {
        false
    }
    async fn vpn_refresh(&self) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn vpn_rotate(&self) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn vpn_set_pin(&self, _profile_id: Option<String>) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn wifi_scan(
        &self,
        _interface: &str,
    ) -> Result<balansir_common::network::WifiResult, String> {
        Err("not wired in test".into())
    }
    async fn wifi_connect(
        &self,
        _interface: &str,
        _ssid: &str,
        _password: Option<String>,
        _identity: Option<String>,
        _security: Option<String>,
    ) -> Result<balansir_common::network::WifiResult, String> {
        Err("not wired in test".into())
    }
    async fn wifi_disconnect(
        &self,
        _interface: &str,
    ) -> Result<balansir_common::network::WifiResult, String> {
        Err("not wired in test".into())
    }
    async fn mptcp_set_enabled(
        &self,
        _enabled: bool,
    ) -> Result<balansir_common::network::MptcpResult, String> {
        Err("not wired in test".into())
    }
    async fn mptcp_set_endpoints(
        &self,
        _endpoints: Vec<(String, String)>,
    ) -> Result<balansir_common::network::MptcpResult, String> {
        Err("not wired in test".into())
    }
    async fn b4_notify_discovery(&self, _domain: &str) -> Result<Option<String>, String> {
        Err("not wired in test".into())
    }
    async fn dpi_set_paused(&self, _paused: bool) -> Result<(), String> {
        Err("not wired in test".into())
    }
    async fn dpi_is_paused(&self) -> bool {
        false
    }
}

fn state_with_token(token: Option<&str>) -> ApiState {
    let mut state = ApiState::new(Arc::new(balansir_common::metrics::SharedMetrics::new()));
    state.api_token = token.map(Arc::from);
    state
}

async fn spawn(state: ApiState) -> std::net::SocketAddr {
    let app = create_router(Arc::new(state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn header_rid(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned())
}

#[tokio::test]
async fn v1_health_is_envelope_with_request_id_and_platform() {
    let addr = spawn(state_with_token(None)).await;
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("http://{addr}/api/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let from_header = header_rid(&resp);
    let body: serde_json::Value = resp.json().await.unwrap();

    assert_eq!(body["success"], true, "envelope: {body}");
    assert_eq!(body["data"]["status"], "ok");
    let rid = body["meta"]["request_id"]
        .as_str()
        .expect("meta.request_id is present");
    assert!(!rid.is_empty());
    assert_eq!(
        from_header.as_deref(),
        Some(rid),
        "X-Request-Id header mirrors meta.request_id: {body}"
    );
    assert!(body["meta"]["version"]
        .as_str()
        .is_some_and(|v| !v.is_empty()));
    assert!(body["meta"]["timestamp"]
        .as_str()
        .is_some_and(|v| !v.is_empty()));
    assert!(
        body["meta"]["platform"].is_string(),
        "platform label present: {body}"
    );
}

#[tokio::test]
async fn v1_echoes_client_supplied_request_id() {
    let addr = spawn(state_with_token(None)).await;
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("http://{addr}/api/v1/health"))
        .header("x-request-id", "trace-42")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(header_rid(&resp).as_deref(), Some("trace-42"));

    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["meta"]["request_id"], "trace-42");
}

#[tokio::test]
async fn v1_without_token_is_unauthorized_envelope() {
    let addr = spawn(state_with_token(Some("sekret"))).await;
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("http://{addr}/api/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let from_header = header_rid(&resp);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["success"], false, "envelope: {body}");
    assert_eq!(body["error"]["code"], "UNAUTHORIZED");
    let rid = body["meta"]["request_id"]
        .as_str()
        .expect("401 envelope carries meta.request_id");
    assert_eq!(from_header.as_deref(), Some(rid));
}

#[tokio::test]
async fn v1_b4_pause_missing_field_is_400_envelope() {
    let mut state = state_with_token(Some("sekret"));
    state.subsystems = Some(Arc::new(MockSubsystemControl::default()));
    let addr = spawn(state).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("http://{addr}/api/v1/b4/pause"))
        .bearer_auth("sekret")
        .json(&serde_json::json!({"enabled": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["success"], false, "envelope: {body}");
    assert_eq!(body["error"]["code"], "BAD_REQUEST");
    assert!(body["meta"]["request_id"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
}

#[tokio::test]
async fn v1_b4_pause_valid_body_is_200_envelope() {
    let mock = Arc::new(MockSubsystemControl::default());
    let mut state = state_with_token(Some("sekret"));
    state.subsystems = Some(mock.clone());
    let addr = spawn(state).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("http://{addr}/api/v1/b4/pause"))
        .bearer_auth("sekret")
        .json(&serde_json::json!({"paused": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["success"], true, "envelope: {body}");
    assert_eq!(body["data"]["paused"], true);
    assert!(body["meta"]["request_id"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert_eq!(
        *mock.b4_pause_calls.lock().unwrap(),
        vec![true],
        "request reached the subsystem control seam"
    );
}

#[tokio::test]
async fn v1_subsystem_unavailable_is_503_envelope() {
    // No subsystems attached: the envelope must still be well formed.
    let addr = spawn(state_with_token(Some("sekret"))).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("http://{addr}/api/v1/b4/pause"))
        .bearer_auth("sekret")
        .json(&serde_json::json!({"paused": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["success"], false, "envelope: {body}");
    assert_eq!(body["error"]["code"], "CONTROL_UNAVAILABLE");
    assert!(body["meta"]["request_id"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
}

#[tokio::test]
async fn v1_malformed_json_is_400_but_not_an_envelope_known_gap() {
    let mut state = state_with_token(Some("sekret"));
    state.subsystems = Some(Arc::new(MockSubsystemControl::default()));
    let addr = spawn(state).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("http://{addr}/api/v1/b4/pause"))
        .bearer_auth("sekret")
        .header("content-type", "application/json")
        .body("{ this is not json")
        .send()
        .await
        .unwrap();

    // Documented deviation: axum's built-in `Json` extractor rejects the body
    // before the handler runs, so the payload is axum's text rejection rather
    // than the envelope. The status is still 400, which is what clients branch
    // on; a custom rejection handler would close this gap.
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let raw = resp.text().await.unwrap();
    assert!(
        !raw.contains("\"success\""),
        "documented deviation — malformed JSON yields a non-envelope body: {raw}"
    );
}
