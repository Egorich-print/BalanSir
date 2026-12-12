//! Unified API response envelope.
//!
//! Every JSON response is wrapped in `ApiResponse<T>` so clients can rely
//! on a single shape regardless of endpoint. Legacy flat responses remain
//! available for backward compat, but new `/api/v1/*` routes always use the
//! envelope.
//!
//! ```json
//! {
//!   "success": true,
//!   "data": { ... },
//!   "error": null,
//!   "meta": { "version": "0.4.0", "timestamp": "2026-08-30T...", "request_id": "01H..." }
//! }
//! ```

use axum::{http::StatusCode, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseMeta {
    pub version: String,
    pub timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
}

impl Default for ResponseMeta {
    fn default() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            request_id: None,
            platform: None,
        }
    }
}

impl ResponseMeta {
    pub fn new(request_id: Option<String>) -> Self {
        let platform = detect_platform_label();
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            request_id,
            platform,
        }
    }
}

fn detect_platform_label() -> Option<String> {
    // Cheap, cached HAL detection — never panics, never blocks.
    static CACHE: OnceLock<Option<String>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let kind = balansir_platform::PlatformDescriptor::detect().kind;
            Some(kind.to_string())
        })
        .clone()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiResponse<T: Serialize> {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiErrorBody>,
    pub meta: ResponseMeta,
}

impl<T: Serialize> ApiResponse<T> {
    /// Convenience: read `RequestId` from request extensions (if the
    /// request_id_middleware ran) and attach it to the meta block.
    pub fn ok_in_ext(data: T, req_id: Option<&str>) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
            meta: ResponseMeta::new(req_id.map(|s| s.to_string())),
        }
    }

    pub fn err_in_ext(
        code: impl Into<String>,
        message: impl Into<String>,
        req_id: Option<&str>,
    ) -> ApiResponse<()> {
        ApiResponse {
            success: false,
            data: None,
            error: Some(ApiErrorBody {
                code: code.into(),
                message: message.into(),
                details: None,
            }),
            meta: ResponseMeta::new(req_id.map(|s| s.to_string())),
        }
    }

    pub fn ok(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
            meta: ResponseMeta::new(None),
        }
    }

    pub fn ok_with_meta(data: T, meta: ResponseMeta) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
            meta,
        }
    }

    pub fn err(code: impl Into<String>, message: impl Into<String>) -> ApiResponse<()> {
        ApiResponse {
            success: false,
            data: None,
            error: Some(ApiErrorBody {
                code: code.into(),
                message: message.into(),
                details: None,
            }),
            meta: ResponseMeta::new(None),
        }
    }

    pub fn err_with_details(
        code: impl Into<String>,
        message: impl Into<String>,
        details: serde_json::Value,
    ) -> ApiResponse<()> {
        ApiResponse {
            success: false,
            data: None,
            error: Some(ApiErrorBody {
                code: code.into(),
                message: message.into(),
                details: Some(details),
            }),
            meta: ResponseMeta::new(None),
        }
    }
}

/// Convenience: JSON envelope with status code.
pub fn ok_json<T: Serialize>(data: T) -> impl IntoResponse {
    (StatusCode::OK, Json(ApiResponse::ok(data)))
}

pub fn err_json(code: &str, message: &str, status: StatusCode) -> impl IntoResponse {
    (status, Json(ApiResponse::<()>::err(code, message)))
}

/// Paginated data wrapper — use for list endpoints instead of ad-hoc `count`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Paginated<T: Serialize> {
    pub items: Vec<T>,
    pub total: usize,
    pub page: usize,
    pub per_page: usize,
}

impl<T: Serialize> Paginated<T> {
    pub fn new(items: Vec<T>, total: usize, page: usize, per_page: usize) -> Self {
        Self {
            items,
            total,
            page,
            per_page,
        }
    }

    pub fn single(items: Vec<T>) -> Self {
        let total = items.len();
        Self {
            items,
            total,
            page: 1,
            per_page: total.max(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_ok_roundtrips() {
        let resp = ApiResponse::ok(serde_json::json!({"hello": "world"}));
        assert!(resp.success);
        assert!(resp.error.is_none());
        let json = serde_json::to_string(&resp).unwrap();
        let back: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(back["success"], true);
        assert!(back["meta"]["version"].is_string());
    }

    #[test]
    fn envelope_err_has_code() {
        let resp: ApiResponse<()> = ApiResponse::<()>::err("NOT_FOUND", "thing missing");
        assert!(!resp.success);
        assert_eq!(resp.error.as_ref().unwrap().code, "NOT_FOUND");
    }

    #[test]
    fn paginated_single() {
        let p = Paginated::single(vec![1, 2, 3]);
        assert_eq!(p.total, 3);
        assert_eq!(p.page, 1);
    }
}
