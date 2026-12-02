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

/// Reads `X-Request-ID` (or generates a UUID), stores [`RequestId`] in request extensions,
/// and echoes `X-Request-ID` on the response.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestIdMiddleware;

impl Middleware for RequestIdMiddleware {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let id = sanitize_or_generate(request.header(REQUEST_ID_HEADER));
        request.extensions_mut().insert(RequestId(id.clone()));
        let response = next.run(request).await;
        Ok(response.with_header(REQUEST_ID_HEADER, id))
    }
}
