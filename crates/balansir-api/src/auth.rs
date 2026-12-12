//! API token authentication.
//!
//! Opt-in bearer-token auth. Enabled only when `BALANSIR_API_TOKEN` is set, so
//! health probes and local unauthenticated installs keep working.

use axum::extract::Request as AxumRequest;
use axum::http::{header::AUTHORIZATION, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::sync::Arc;

const TOKEN_ENV: &str = "BALANSIR_API_TOKEN";
const TOKEN_QUERY_PARAM: &str = "token";

/// Read the configured token once at startup (empty when auth disabled).
pub fn token_from_env() -> Option<Arc<str>> {
    match std::env::var(TOKEN_ENV) {
        Ok(t) if !t.is_empty() => Some(Arc::from(t)),
        _ => None,
    }
}

/// Verify the bearer token in the request against the configured token.
/// Returns `Ok(())` when auth is disabled or the token matches.
///
/// Token resolution order (so EventSource can use `?token=...` since it
/// cannot send Authorization headers):
///   1. `Authorization: Bearer <token>` header
///   2. `?token=<token>` query string (only allowed for the SSE route —
///      the JSON API requires the header so a stolen URL with `?token=`
///      can't be reused in a script context)
pub fn verify_request(
    request: &AxumRequest,
    expected: &Option<Arc<str>>,
) -> Result<(), Box<Response>> {
    let expected = match expected {
        Some(t) => t,
        None => return Ok(()),
    };

    // 1) Authorization header (preferred)
    let from_header = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    // 2) Query string — but ONLY for the SSE events route, to prevent the
    //    token from leaking into server access logs of regular API calls.
    let path = request.uri().path();
    let allow_query =
        path.ends_with("/subsystems/events") || path.ends_with("/api/v1/subsystems/events");
    let from_query = if allow_query {
        request.uri().query().and_then(|q| {
            q.split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(k, _)| *k == TOKEN_QUERY_PARAM)
                .map(|(_, v)| v)
        })
    } else {
        None
    };

    if from_header == Some(expected.as_ref()) || from_query == Some(expected.as_ref()) {
        Ok(())
    } else {
        Err(Box::new(unauthorized()))
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": "unauthorized" })),
    )
        .into_response()
}

/// 401 response for `/api/v1/*` routes. Pulls `X-Request-Id` (or the
/// generated uuid) from the request headers when present so clients can
/// correlate the rejection with server logs.
pub fn unauthorized_envelope(req_id: Option<String>) -> Response {
    let body = serde_json::json!({
        "success": false,
        "data": null,
        "error": {
            "code": "UNAUTHORIZED",
            "message": "unauthorized",
        },
        "meta": {
            "version": env!("CARGO_PKG_VERSION"),
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "request_id": req_id,
        }
    });
    let mut resp: Response = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    if let Some(rid) = req_id {
        if let Ok(val) = rid.parse() {
            resp.headers_mut().insert("x-request-id", val);
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    fn req_with_token(path: &str, query: Option<&str>, header: Option<&str>) -> AxumRequest {
        let uri = match query {
            Some(q) => format!("http://x{path}?{q}"),
            None => format!("http://x{path}"),
        };
        let mut r = AxumRequest::new(Body::empty());
        *r.uri_mut() = uri.parse().unwrap();
        if let Some(h) = header {
            r.headers_mut().insert(AUTHORIZATION, h.parse().unwrap());
        }
        r
    }

    #[test]
    fn disabled_auth_passes() {
        assert!(verify_request(&req_with_token("/x", None, None), &None).is_ok());
    }

    #[test]
    fn header_token_matches() {
        let r = req_with_token("/api/v1/health", None, Some("Bearer s3cret"));
        assert!(verify_request(&r, &Some(Arc::from("s3cret"))).is_ok());
    }

    #[test]
    fn query_token_only_allowed_for_events() {
        let r = req_with_token("/api/v1/health", Some("token=s3cret"), None);
        assert!(verify_request(&r, &Some(Arc::from("s3cret"))).is_err());
    }

    #[test]
    fn query_token_allowed_for_sse() {
        let r = req_with_token("/subsystems/events", Some("token=s3cret&foo=bar"), None);
        assert!(verify_request(&r, &Some(Arc::from("s3cret"))).is_ok());
    }

    #[test]
    fn query_token_allowed_for_v1_sse() {
        let r = req_with_token("/api/v1/subsystems/events", Some("token=s3cret"), None);
        assert!(verify_request(&r, &Some(Arc::from("s3cret"))).is_ok());
    }
}
