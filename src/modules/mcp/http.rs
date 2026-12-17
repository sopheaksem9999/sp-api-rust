//! The MCP HTTP endpoints (PHP `ApiSchemaMcpController`, `McpHttpController`,
//! `VerifySchemaMcpToken`):
//!
//! - `POST {api}/mcp/schema`: schema tools only, guarded by the schema token;
//! - `POST {api}/mcp` and `POST {api}/mcp/message`: the data server, for an authenticated
//!   caller (the host's auth layer sets [`AuthenticatedPrincipal`]);
//! - `GET {api}/mcp/sse`: `405` with `Allow: POST` (PHP dropped the SSE transport).
//!
//! A browser request (one with an `Origin` header) from an origin that is not allowed is
//! refused with 403 first (`SP_MCP_ALLOWED_ORIGINS`; default same host or loopback).
//! Authentication runs before the body is read, let alone parsed. The schema token is read
//! from the `Authorization: Bearer` header only (never the query string), compared in
//! constant time, and refuses everyone while unset, empty, shorter than 16 bytes or of
//! fewer than 8 distinct bytes. Failed attempts are counted across all sources and lock the
//! endpoint out (429) once the per-minute limit is spent.
//! Responses are `Cache-Control: no-store`.

use laravel::axum::body::to_bytes;
use laravel::axum::extract::{Extension, Request};
use laravel::axum::http::{HeaderMap, header};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Response};
use serde_json::Value;

use crate::auth::AuthenticatedPrincipal;
use crate::crud::active::ActiveRecordStore;
use crate::crud::service::RecordService;
use crate::error::SpApiError;
use crate::http::handlers::records::header_str;
use crate::http::middleware::RequestId;

use super::server::{McpOutcome, McpRuntime, McpServer, error_response};
use super::tool::{McpCaller, McpPrincipal};

fn request_id(id: &Option<Extension<RequestId>>) -> String {
    id.as_ref()
        .map(|Extension(id)| id.as_str().to_owned())
        .unwrap_or_default()
}

/// No caching and no sniffing on any answer of the MCP surface, errors included.
fn harden(response: Response) -> Response {
    response
        .with_header(header::CACHE_CONTROL, "no-store")
        .with_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
}

fn not_found(id: &Option<Extension<RequestId>>) -> Response {
    harden(
        SpApiError::from_package_status(404, request_id(id))
            .map(IntoResponse::into_response)
            .unwrap_or_else(|| Json(Value::Null).with_status(404)),
    )
}

fn rpc_error(status: u16, code: i32, message: &str) -> Response {
    reply(McpOutcome {
        status,
        body: Some(error_response(&Value::Null, code, message)),
        retry_after: None,
    })
}

fn reply(outcome: McpOutcome) -> Response {
    let status = outcome.status;
    let mut response = match outcome.body {
        Some(body) => Json(body).with_status(status),
        None => Response::new(laravel::axum::body::Body::empty()).with_status(status),
    };
    response = harden(response);
    if let Some(retry) = outcome.retry_after {
        response = response.with_header(header::RETRY_AFTER, retry.to_string());
    }
    response
        .extensions_mut()
        .insert(crate::http::package_error::PackageEnvelopeRendered);
    response
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        })
}

/// The bearer token of an `Authorization` header, if it is one.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
        .filter(|t| !t.is_empty())
}

/// Reads the body through the cap; `None` when it is larger.
async fn read_body(request: Request, cap: usize) -> Option<Vec<u8>> {
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > cap as u64) {
        return None;
    }
    to_bytes(request.into_body(), cap)
        .await
        .ok()
        .map(|b| b.to_vec())
}

/// Refuses a browser request from an origin that is not allowed (before anything else, the
/// token and the body included). The origin is never echoed back.
fn origin_refused(request: &Request, settings: &super::settings::McpSettings) -> Option<Response> {
    let headers = request.headers();
    let origin = headers
        .get(header::ORIGIN)
        .map(|v| v.to_str().unwrap_or("\u{0}"));
    // HTTP/2 carries the host as the URI authority, not as a `Host` header.
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| request.uri().authority().map(|a| a.as_str()));
    if settings.origin_allowed(origin, host) {
        None
    } else {
        Some(rpc_error(403, -32000, "Origin not allowed"))
    }
}

/// `POST {api}/mcp/schema`.
pub async fn schema(
    runtime: Inject<McpRuntime>,
    service: Inject<RecordService<ActiveRecordStore>>,
    req_id: Option<Extension<RequestId>>,
    request: Request,
) -> Response {
    if !runtime.settings.schema_enabled {
        return not_found(&req_id);
    }
    if let Some(refused) = origin_refused(&request, &runtime.settings) {
        return refused;
    }
    // A lockout after too many failed guesses applies before the token is even looked at.
    if let Err(retry) = runtime
        .schema_failures
        .check(runtime.settings.schema_failure_limit)
    {
        return reply(McpOutcome {
            status: 429,
            body: Some(error_response(
                &Value::Null,
                -32000,
                "Too many failed attempts. Try again later.",
            )),
            retry_after: Some(retry),
        });
    }
    // Authentication first: nothing of the body is read for a caller without the token.
    if !runtime
        .settings
        .verify_schema_token(bearer(request.headers()))
    {
        runtime.schema_failures.record_failure();
        return reply(McpOutcome {
            status: 401,
            body: Some(error_response(&Value::Null, -32001, "Invalid MCP token")),
            retry_after: None,
        })
        .with_header(header::WWW_AUTHENTICATE, "Bearer");
    }
    if !is_json(request.headers()) {
        return rpc_error(415, -32600, "Content-Type must be application/json");
    }
    let Some(body) = read_body(request, runtime.settings.max_body_bytes).await else {
        return rpc_error(413, -32600, "Request body too large");
    };
    let server = McpServer::new(&service, &runtime, true);
    // The schema endpoint has no user: it serves metadata only.
    reply(server.handle_body(&body, &McpCaller::default()).await)
}

/// `POST {api}/mcp` and `POST {api}/mcp/message`.
pub async fn data(
    runtime: Inject<McpRuntime>,
    service: Inject<RecordService<ActiveRecordStore>>,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    scopes: Option<Extension<McpPrincipal>>,
    request: Request,
) -> Response {
    if !runtime.settings.data_enabled {
        return not_found(&req_id);
    }
    if let Some(refused) = origin_refused(&request, &runtime.settings) {
        return refused;
    }
    let principal: Option<AuthenticatedPrincipal> = principal.map(|Extension(p)| p);
    if principal.is_none() {
        return reply(McpOutcome {
            status: 401,
            body: Some(error_response(&Value::Null, -32001, "Unauthenticated")),
            retry_after: None,
        })
        .with_header(
            header::WWW_AUTHENTICATE,
            www_authenticate_unauthenticated(&runtime.settings),
        );
    }
    let scopes: Option<McpPrincipal> = scopes.map(|Extension(s)| s);
    if runtime
        .settings
        .effective_oauth_resource_metadata_url()
        .is_some()
        && let Some(ref p) = scopes
        && !runtime.settings.can_read(p)
    {
        return reply(McpOutcome {
            status: 403,
            body: Some(error_response(&Value::Null, -32002, "Forbidden")),
            retry_after: None,
        })
        .with_header(
            header::WWW_AUTHENTICATE,
            www_authenticate_insufficient_scope(&runtime.settings, &runtime.settings.scope_read),
        );
    }
    if !is_json(request.headers()) {
        return rpc_error(415, -32600, "Content-Type must be application/json");
    }
    // The tenant comes from the configured tenant header like every REST call, never from
    // the JSON-RPC body.
    let tenant = header_str(request.headers(), &runtime.record.tenant_header).map(str::to_owned);
    let caller = McpCaller::new(principal, tenant).with_scopes(scopes);
    let Some(body) = read_body(request, runtime.settings.max_body_bytes).await else {
        return rpc_error(413, -32600, "Request body too large");
    };
    let server = McpServer::new(&service, &runtime, false);
    reply(server.handle_body(&body, &caller).await)
}

/// `GET {api}/mcp`: Streamable HTTP POST-only endpoint returns `405` with `Allow: POST`.
pub async fn method_not_allowed(req_id: Option<Extension<RequestId>>) -> Response {
    harden(
        SpApiError::new(
            405,
            crate::error::HttpErrorCode::GeneralError,
            "Method Not Allowed",
        )
        .with_allow("POST")
        .with_request_id(request_id(&req_id))
        .into_response(),
    )
}

/// `GET {api}/mcp/sse`: the legacy SSE transport answers `405`, POST only (PHP).
pub async fn sse(runtime: Inject<McpRuntime>, req_id: Option<Extension<RequestId>>) -> Response {
    if !runtime.settings.data_enabled {
        return not_found(&req_id);
    }
    method_not_allowed(req_id).await
}

/// `GET /.well-known/oauth-protected-resource` and
/// `GET /.well-known/oauth-protected-resource/{*path}` (RFC 9728).
pub async fn oauth_protected_resource(
    runtime: Inject<McpRuntime>,
    req_id: Option<Extension<RequestId>>,
) -> Response {
    let settings = &runtime.settings;
    if !settings.oauth_enabled() {
        return not_found(&req_id);
    }
    let mut doc = serde_json::Map::new();
    if let Some(resource) = &settings.oauth_resource {
        doc.insert("resource".to_owned(), Value::String(resource.clone()));
    }
    doc.insert(
        "authorization_servers".to_owned(),
        serde_json::json!(settings.oauth_authorization_servers),
    );
    doc.insert(
        "scopes_supported".to_owned(),
        serde_json::json!(settings.oauth_scopes_supported),
    );
    doc.insert(
        "bearer_methods_supported".to_owned(),
        serde_json::json!(["header"]),
    );
    let mut response = harden(Json(Value::Object(doc)).with_status(200));
    response
        .extensions_mut()
        .insert(crate::http::package_error::PackageEnvelopeRendered);
    response
}

fn sanitize_header_param(value: &str) -> String {
    value
        .chars()
        .filter(|c| !matches!(c, '"' | '\r' | '\n' | '\\'))
        .collect()
}

fn www_authenticate_unauthenticated(settings: &super::settings::McpSettings) -> String {
    let Some(metadata_url) = settings.effective_oauth_resource_metadata_url() else {
        return "Bearer".to_owned();
    };
    let metadata_url = sanitize_header_param(&metadata_url);
    let scopes = sanitize_header_param(&settings.oauth_default_scopes());
    if scopes.is_empty() {
        format!("Bearer resource_metadata=\"{metadata_url}\"")
    } else {
        format!("Bearer resource_metadata=\"{metadata_url}\", scope=\"{scopes}\"")
    }
}

fn www_authenticate_insufficient_scope(
    settings: &super::settings::McpSettings,
    required_scope: &str,
) -> String {
    let required = sanitize_header_param(required_scope);
    let Some(metadata_url) = settings.effective_oauth_resource_metadata_url() else {
        return format!("Bearer error=\"insufficient_scope\", scope=\"{required}\"");
    };
    let metadata_url = sanitize_header_param(&metadata_url);
    format!(
        "Bearer error=\"insufficient_scope\", scope=\"{required}\", resource_metadata=\"{metadata_url}\""
    )
}
