use std::collections::BTreeMap;

use laravel::http::{IntoResponse, Json, Response, header};
use laravel::time::Timestamp;
use serde::{Serialize, Serializer};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum HttpErrorCode {
    Success = 0,
    GeneralError = 10000,
    InvalidTenantId = 10001,
    InvalidAccess = 10002,
    InvalidToken = 10003,
    InvalidRequest = 10004,
    InvalidResource = 10005,
    InvalidPermission = 10006,
    InvalidCredential = 10007,
    PermissionDenied = 10008,
    ResourceNotFound = 10009,
    InternalServerError = 10010,
    UnknownError = 10011,
    TenantNotFound = 10012,
    TenantDisabled = 10013,
    NoTenantPmsAccess = 10014,
    TokenExpired = 10015,
    VersionConflict = 10016,
}

impl HttpErrorCode {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

impl Serialize for HttpErrorCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u16(self.as_u16())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct SpApiError {
    status: u16,
    code: HttpErrorCode,
    message: String,
    errors: BTreeMap<String, Vec<String>>,
    current_record: Option<Value>,
    retry_after_seconds: Option<u64>,
    request_id: Option<String>,
    allow: Option<String>,
}

impl SpApiError {
    pub fn new(status: u16, code: HttpErrorCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            errors: BTreeMap::new(),
            current_record: None,
            retry_after_seconds: None,
            request_id: None,
            allow: None,
        }
    }

    pub fn validation(message: impl Into<String>, errors: BTreeMap<String, Vec<String>>) -> Self {
        let mut err = Self::new(422, HttpErrorCode::InvalidRequest, message);
        err.errors = errors;
        err
    }

    /// `409` / `10016` carrying the stored row, rendered as `errors.current_record`.
    /// Callers must pass an already-sanitized row (no hidden columns, no `deleted_at`).
    pub fn version_conflict(current_record: Value) -> Self {
        let mut err = Self::new(
            409,
            HttpErrorCode::VersionConflict,
            "The record was changed by someone else",
        );
        err.current_record = Some(current_record);
        err
    }

    pub fn rate_limited(retry_after_seconds: u64) -> Self {
        let mut err = Self::new(429, HttpErrorCode::GeneralError, "Too Many Requests");
        err.retry_after_seconds = Some(retry_after_seconds);
        err
    }

    /// Methods listed in the `Allow` header of a `405` response, e.g. `"GET, HEAD, POST"`.
    pub fn with_allow(mut self, methods: impl Into<String>) -> Self {
        self.allow = Some(methods.into());
        self
    }

    /// The HTTP status of the error.
    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn allow(&self) -> Option<&str> {
        self.allow.as_deref()
    }

    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    /// Map package-route HTTP status codes (`404`, `405`, `429`) to an [`SpApiError`] envelope.
    pub fn from_package_status(status: u16, request_id: impl Into<String>) -> Option<Self> {
        let err = match status {
            404 => Self::new(404, HttpErrorCode::ResourceNotFound, "Not Found"),
            405 => Self::new(405, HttpErrorCode::GeneralError, "Method Not Allowed"),
            429 => Self::rate_limited(60),
            _ => return None,
        };
        Some(err.with_request_id(request_id))
    }

    pub const fn status_code(&self) -> u16 {
        self.status
    }

    pub const fn error_code(&self) -> HttpErrorCode {
        self.code
    }

    pub fn to_json_body(&self, request_id: &str) -> Value {
        let mut body = serde_json::json!({
            "success": false,
            "error_code": self.code.as_u16(),
            "message": self.message,
            "errors": self.errors,
            "meta": {
                "request_id": request_id,
                "timestamp": Timestamp::now().to_string(),
            },
        });
        // PHP `RecordApiResponseService::conflict` (and the JS/Dart clients) carry the stored
        // row under `errors.current_record`.
        if let Some(ref rec) = self.current_record {
            body["errors"]["current_record"] = rec.clone();
        }
        if let Some(secs) = self.retry_after_seconds {
            body["errors"]["retry_after_seconds"] = serde_json::json!(secs);
        }
        body
    }
}

impl IntoResponse for SpApiError {
    fn into_response(self) -> Response {
        let request_id = self.request_id.as_deref().unwrap_or("");
        let body = self.to_json_body(request_id);
        let mut response = Json(body).with_status(self.status);
        if let Some(secs) = self.retry_after_seconds {
            response = response.with_header(header::RETRY_AFTER, secs.to_string());
        }
        if let Some(allow) = self.allow {
            response = response.with_header(header::ALLOW, allow);
        }
        response
            .extensions_mut()
            .insert(crate::http::package_error::PackageEnvelopeRendered);
        response
    }
}
