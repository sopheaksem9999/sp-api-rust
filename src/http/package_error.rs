use laravel::http::{IntoResponse, Middleware, Next, Request, Response, header};

use crate::error::SpApiError;
use crate::http::middleware::RequestId;

fn request_id_from_extensions(request: &Request) -> String {
    request
        .extension::<RequestId>()
        .map(|id| id.as_str().to_owned())
        .unwrap_or_default()
}

/// Converts non-JSON `404`, `405`, and `429` responses on package routes into [`SpApiError`] JSON envelopes.
#[derive(Debug, Clone, Copy, Default)]
pub struct PackageEnvelopeErrorMiddleware;

/// Alias for [`PackageEnvelopeErrorMiddleware`] for layer-style naming.
pub type PackageEnvelopeErrorLayer = PackageEnvelopeErrorMiddleware;

impl Middleware for PackageEnvelopeErrorMiddleware {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let request_id = request_id_from_extensions(&request);
        let response = next.run(request).await;

        let is_json = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("application/json"));

        if is_json {
            return Ok(response);
        }

        let status = response.status().as_u16();
        let Some(err) = SpApiError::from_package_status(status, request_id) else {
            return Ok(response);
        };

        let allow = response.headers().get(header::ALLOW).cloned();
        let mut rendered = err.into_response();
        if let Some(allow_value) = allow {
            rendered.headers_mut().insert(header::ALLOW, allow_value);
        }
        Ok(rendered)
    }
}

/// Fallback handler rendering a `404 Not Found` [`SpApiError`] JSON envelope with `RequestId`.
pub async fn fallback_not_found(request: Request) -> SpApiError {
    let request_id = request_id_from_extensions(&request);
    SpApiError::from_package_status(404, request_id).expect("404 is mapped")
}

/// Handler rendering a `405 Method Not Allowed` [`SpApiError`] JSON envelope with `RequestId`.
pub async fn method_not_allowed(request: Request) -> SpApiError {
    let request_id = request_id_from_extensions(&request);
    SpApiError::from_package_status(405, request_id).expect("405 is mapped")
}
