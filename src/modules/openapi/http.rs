//! HTTP side of the docs: `/{api}/docs/*` and the root-level `/api-docs` web routes.
#![allow(clippy::result_large_err)]

use laravel::axum::extract::Extension;
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::routing::Router;
use serde_json::{Value, json};

use super::docs_ui::DocsService;
use super::{LLMS_CONTENT_TYPE, OPENAPI_CONTENT_TYPE, OpenApiService};
use crate::auth::AuthenticatedPrincipal;
use crate::error::{HttpErrorCode, SpApiError};
use crate::http::handlers::records::{JsonBody, json_payload, request_id_from_ext};
use crate::http::middleware::{ClientContext, RequestId, RequestIdMiddleware};

fn request_id(request: &Request) -> String {
    request
        .extension::<RequestId>()
        .map(|id| id.as_str().to_owned())
        .unwrap_or_default()
}

fn not_found(request_id: String) -> SpApiError {
    SpApiError::from_package_status(404, request_id)
        .unwrap_or_else(|| SpApiError::new(404, HttpErrorCode::ResourceNotFound, "Not Found"))
}

fn with_safe_headers(response: Response) -> Response {
    response
        .with_header("X-Content-Type-Options", "nosniff")
        .with_header("Cache-Control", "no-cache, private")
}

/// `GET /{api}/docs/openapi(.json)`: `404` when `docs_private`, else the document.
pub(crate) fn openapi_json(
    service: &OpenApiService,
    docs_private: bool,
    request_id: String,
) -> Result<Response, SpApiError> {
    if docs_private {
        return Err(not_found(request_id));
    }
    let spec = service
        .generate()
        .map_err(|_| generation_failed(&request_id))?;
    let body = serde_json::to_string(&spec).map_err(|_| generation_failed(&request_id))?;
    Ok(with_safe_headers(
        Response::new(body).with_header("Content-Type", OPENAPI_CONTENT_TYPE),
    ))
}

/// A generation failure never carries the contribution error (it may name internals).
fn generation_failed(request_id: &str) -> SpApiError {
    SpApiError::new(
        500,
        HttpErrorCode::InternalServerError,
        "Failed to generate OpenAPI specification",
    )
    .with_request_id(request_id.to_owned())
}

/// `GET /{api}/docs/llms.{txt,mdx}`.
pub(crate) fn llms(
    service: &OpenApiService,
    docs_private: bool,
    request_id: String,
) -> Result<Response, SpApiError> {
    if docs_private {
        return Err(not_found(request_id));
    }
    Ok(with_safe_headers(
        Response::new(service.generate_llms()).with_header("Content-Type", LLMS_CONTENT_TYPE),
    ))
}

/// Mounts the `/docs/*` routes inside the API prefix group.
pub(crate) fn register_docs_routes(route: &mut Router, docs_private: bool) {
    for path in ["/docs/openapi", "/docs/openapi.json"] {
        route.get(
            path,
            move |service: Inject<OpenApiService>, request: Request| async move {
                openapi_json(&service, docs_private, request_id(&request))
            },
        );
    }
    for path in ["/docs/llms.mdx", "/docs/llms.txt"] {
        route.get(
            path,
            move |service: Inject<OpenApiService>, request: Request| async move {
                llms(&service, docs_private, request_id(&request))
            },
        );
    }
}

/// Mounts `/api-docs` and its helpers at the root (PHP web routes, outside `api_prefix`).
pub(crate) fn register_web_routes(router: &mut Router, docs_private: bool) {
    router
        .prefix("")
        .middleware(RequestIdMiddleware)
        .group(move |route| {
            route.get("/api-docs", |docs: Inject<DocsService>| async move {
                let nonce = laravel::str::uuid().to_string().replace('-', "");
                let page = docs.render_page(&nonce);
                Response::new(page.html)
                    .with_header("Content-Type", "text/html; charset=utf-8")
                    .with_header("Content-Security-Policy", page.csp)
                    .with_header("X-Content-Type-Options", "nosniff")
                    .with_header("X-Frame-Options", "DENY")
                    .with_header("Referrer-Policy", "no-referrer")
                    .with_header("Cache-Control", "no-store")
            });
            route.get(
                "/api-docs/openapi.json",
                move |service: Inject<OpenApiService>, request: Request| async move {
                    let id = request_id(&request);
                    // Private: a caller the host authenticated (PHP: a session holding the
                    // token the login helper returned).
                    if docs_private && request.extension::<AuthenticatedPrincipal>().is_none() {
                        return Err(SpApiError::new(
                            401,
                            HttpErrorCode::InvalidAccess,
                            "Unauthorized",
                        )
                        .with_request_id(id));
                    }
                    let mut response = openapi_json(&service, false, id)?;
                    if docs_private {
                        response = response.with_header("Cache-Control", "no-store");
                    }
                    Ok(response)
                },
            );
            route.post(
                "/api-docs/auth/login",
                |docs: Inject<DocsService>,
                 req_id: Option<Extension<RequestId>>,
                 body: JsonBody| async move {
                    let id = request_id_from_ext(req_id);
                    let input = match json_payload(body, &id) {
                        Ok(input) => input,
                        Err(error) => return Ok::<Response, SpApiError>(error.into_response()),
                    };
                    let client = super::docs_ui::client_rate_key(
                        ClientContext::current()
                            .and_then(|c| c.ip_address)
                            .as_deref(),
                    );
                    Ok(match docs.login(&input, &client).await {
                        Ok(token) => login_response(200, token, None),
                        Err(failure) => login_response(
                            failure.status,
                            json!({ "message": failure.message }),
                            failure.retry_after_seconds,
                        ),
                    })
                },
            );
            route.post("/api-docs/auth/logout", || async {
                login_response(200, json!({ "ok": true }), None)
            });
        });
}

fn login_response(status: u16, body: Value, retry_after: Option<u64>) -> Response {
    let mut response = Json(body)
        .with_status(status)
        .with_header("Cache-Control", "no-store")
        .with_header("X-Content-Type-Options", "nosniff");
    if let Some(seconds) = retry_after {
        response = response.with_header("Retry-After", seconds.to_string());
    }
    response
}
