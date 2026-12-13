use std::collections::BTreeMap;
use std::sync::Arc;

use laravel::axum::body::Bytes;
use laravel::http::{IntoResponse, Json, Response};
use laravel::time::Timestamp;
use serde::Serialize;
use serde_json::{Map, Value};

/// Recursively strip `deleted_at` and any field in `hidden` from JSON objects and arrays.
pub fn strip_fields(value: Value, hidden: &[&str]) -> Value {
    match value {
        Value::Array(items) => {
            Value::Array(items.into_iter().map(|v| strip_fields(v, hidden)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "deleted_at" || hidden.contains(&k.as_str()) {
                    continue;
                }
                out.insert(k, strip_fields(v, hidden));
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// Dynamic metadata provider callback for enriching `ApiResponse.meta`.
pub type MetaProvider = Arc<dyn Fn() -> BTreeMap<String, Value> + Send + Sync>;

/// Registry for static and dynamic extra metadata fields merged into `ApiResponse.meta`.
#[derive(Default, Clone)]
pub struct MetaRegistry {
    static_meta: BTreeMap<String, Value>,
    providers: Vec<MetaProvider>,
}

impl MetaRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_meta(&mut self, key: impl Into<String>, value: impl Into<Value>) -> &mut Self {
        self.static_meta.insert(key.into(), value.into());
        self
    }

    pub fn add_meta_provider<F>(&mut self, provider: F) -> &mut Self
    where
        F: Fn() -> BTreeMap<String, Value> + Send + Sync + 'static,
    {
        self.providers.push(Arc::new(provider));
        self
    }

    pub fn resolve(&self) -> Map<String, Value> {
        let mut out = Map::new();
        for (k, v) in &self.static_meta {
            out.insert(k.clone(), v.clone());
        }
        for provider in &self.providers {
            for (k, v) in provider() {
                out.insert(k, v);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiResponse<T: Serialize> {
    pub success: bool,
    pub error_code: u16,
    pub message: String,
    pub data: T,
    pub meta: Value,
    #[serde(skip)]
    status: u16,
    /// Extra response headers (e.g. `X-Total-Count`, `X-Cursor`); not part of the body.
    #[serde(skip)]
    headers: Vec<(String, String)>,
    /// A raw (non-JSON) body that replaces the envelope: file downloads such as an
    /// attachment `view`. `None` for every JSON response.
    #[serde(skip)]
    raw_body: Option<Bytes>,
}

impl<T: Serialize> ApiResponse<T> {
    pub fn ok(data: T, request_id: impl Into<String>) -> Self {
        Self {
            success: true,
            error_code: 0,
            message: "Success".to_owned(),
            data,
            meta: serde_json::json!({
                "request_id": request_id.into(),
                "timestamp": Timestamp::now().to_string(),
            }),
            status: 200,
            headers: Vec::new(),
            raw_body: None,
        }
    }

    pub fn created(data: T, request_id: impl Into<String>) -> Self {
        Self::ok(data, request_id).with_status(201)
    }

    pub const fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }

    pub fn with_meta(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        if let Some(map) = self.meta.as_object_mut() {
            map.insert(key.into(), value.into());
        }
        self
    }

    pub fn with_meta_registry(mut self, registry: &MetaRegistry) -> Self {
        if let Some(map) = self.meta.as_object_mut() {
            for (k, v) in registry.resolve() {
                map.insert(k, v);
            }
        }
        self
    }

    /// Sends `name: value` as a response header, replacing an earlier value for `name`.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(&name));
        self.headers.push((name, value.into()));
        self
    }

    /// Sends `body` as is instead of the JSON envelope (binary downloads). The caller sets
    /// `Content-Type` and the rest of the headers with [`Self::with_header`].
    pub fn with_raw_body(mut self, body: impl Into<Bytes>) -> Self {
        self.raw_body = Some(body.into());
        self
    }

    /// Response headers added with [`Self::with_header`].
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub fn with_debug(self, debug: impl Into<Value>) -> Self {
        self.with_meta("debug", debug)
    }

    pub const fn status_code(&self) -> u16 {
        self.status
    }
}

impl<T: Serialize> IntoResponse for ApiResponse<T> {
    fn into_response(mut self) -> Response {
        let status = self.status;
        let headers = std::mem::take(&mut self.headers);
        if let Some(body) = self.raw_body.take() {
            return body.with_status(status).with_headers(headers);
        }
        let mut response = Json(self).with_status(status).with_headers(headers);
        response
            .extensions_mut()
            .insert(crate::http::package_error::PackageEnvelopeRendered);
        response
    }
}
