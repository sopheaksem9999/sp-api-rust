use std::fmt;

use laravel::http::{Middleware, Next, Request, Response};

pub const REQUEST_ID_HEADER: &str = "x-request-id";
pub const MAX_REQUEST_ID_LEN: usize = 128;

/// Request-scoped correlation ID stored in request extensions by [`RequestIdMiddleware`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(pub String);

impl RequestId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validate an incoming `X-Request-ID` header value or generate a fresh UUID v4.
pub fn sanitize_or_generate(raw: Option<&str>) -> String {
    match raw {
        Some(value) if is_valid_request_id(value) => value.to_owned(),
        _ => laravel::str::uuid().to_string(),
    }
}

fn is_valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REQUEST_ID_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Longest `User-Agent` kept (the `sp_audit_logs.user_agent` column is a 255-character string).
const MAX_USER_AGENT_LEN: usize = 255;

tokio::task_local! {
    static CLIENT_CONTEXT: ClientContext;
}

/// Who and what the current request is, as the server saw it (never a client-supplied
/// identity header): the correlation id, the client address (through the trusted-proxy
/// settings) and the `User-Agent`. [`RequestIdMiddleware`] scopes it around the handler, so
/// the audit trail can stamp it on writes made while the request runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientContext {
    pub request_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

impl ClientContext {
    /// The context of the request running on this task, if any.
    pub fn current() -> Option<Self> {
        CLIENT_CONTEXT.try_with(Clone::clone).ok()
    }

    /// Runs `future` with `self` as the current context (hosts and tests that make writes
    /// outside an HTTP request).
    pub async fn scope<F: std::future::Future>(self, future: F) -> F::Output {
        CLIENT_CONTEXT.scope(self, future).await
    }
}

/// Reads `X-Request-ID` (or generates a UUID), stores [`RequestId`] in request extensions,
/// and echoes `X-Request-ID` on the response.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestIdMiddleware;

impl Middleware for RequestIdMiddleware {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        // Installed by the host and by the package's routes: the outer one wins.
        if let Some(existing) = request.extension::<RequestId>().map(|id| id.0.clone()) {
            if ClientContext::current().is_some() {
                return Ok(next.run(request).await);
            }
            let context = ClientContext {
                request_id: Some(existing),
                ip_address: Some(request.ip().to_string()),
                user_agent: request
                    .header("user-agent")
                    .map(|agent| agent.chars().take(MAX_USER_AGENT_LEN).collect()),
            };
            return Ok(context.scope(next.run(request)).await);
        }
        let id = sanitize_or_generate(request.header(REQUEST_ID_HEADER));
        request.extensions_mut().insert(RequestId(id.clone()));
        let context = ClientContext {
            request_id: Some(id.clone()),
            ip_address: Some(request.ip().to_string()),
            user_agent: request
                .header("user-agent")
                .map(|agent| agent.chars().take(MAX_USER_AGENT_LEN).collect()),
        };
        let response = context.scope(next.run(request)).await;
        Ok(response.with_header(REQUEST_ID_HEADER, id))
    }
}
