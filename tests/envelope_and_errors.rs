use std::collections::BTreeMap;

use laravel::http::{IntoResponse, header};
use sp_api_rust::error::{HttpErrorCode, SpApiError};

#[test]
fn error_codes_match_php_constants() {
    assert_eq!(HttpErrorCode::Success.as_u16(), 0);
    assert_eq!(HttpErrorCode::GeneralError.as_u16(), 10000);
    assert_eq!(HttpErrorCode::InvalidTenantId.as_u16(), 10001);
    assert_eq!(HttpErrorCode::InvalidAccess.as_u16(), 10002);
    assert_eq!(HttpErrorCode::InvalidToken.as_u16(), 10003);
    assert_eq!(HttpErrorCode::InvalidRequest.as_u16(), 10004);
    assert_eq!(HttpErrorCode::InvalidResource.as_u16(), 10005);
    assert_eq!(HttpErrorCode::InvalidPermission.as_u16(), 10006);
    assert_eq!(HttpErrorCode::InvalidCredential.as_u16(), 10007);
    assert_eq!(HttpErrorCode::PermissionDenied.as_u16(), 10008);
    assert_eq!(HttpErrorCode::ResourceNotFound.as_u16(), 10009);
    assert_eq!(HttpErrorCode::InternalServerError.as_u16(), 10010);
    assert_eq!(HttpErrorCode::UnknownError.as_u16(), 10011);
    assert_eq!(HttpErrorCode::TenantNotFound.as_u16(), 10012);
    assert_eq!(HttpErrorCode::TenantDisabled.as_u16(), 10013);
    assert_eq!(HttpErrorCode::NoTenantPmsAccess.as_u16(), 10014);
    assert_eq!(HttpErrorCode::TokenExpired.as_u16(), 10015);
    assert_eq!(HttpErrorCode::VersionConflict.as_u16(), 10016);

    assert_eq!(
        serde_json::to_value(HttpErrorCode::InvalidRequest).unwrap(),
        serde_json::json!(10004)
    );

    let conflict = SpApiError::version_conflict(serde_json::json!({ "id": 1, "version": 2 }));
    assert_eq!(conflict.status_code(), 409);
    assert_eq!(conflict.error_code(), HttpErrorCode::VersionConflict);
}

#[test]
fn sp_api_error_into_response_sets_status_headers_and_body() {
    let mut field_errors = BTreeMap::new();
    field_errors.insert(
        "email".to_string(),
        vec!["The email field is required.".to_string()],
    );
    let validation =
        SpApiError::validation("Validation failed", field_errors).with_request_id("req-123");

    let body = validation.to_json_body("req-123");
    assert_eq!(body["success"], false);
    assert_eq!(body["error_code"], 10004);
    assert_eq!(body["message"], "Validation failed");
    assert_eq!(body["errors"]["email"][0], "The email field is required.");
    assert_eq!(body["meta"]["request_id"], "req-123");
    assert!(body["meta"]["timestamp"].is_string());

    let response = validation.into_response();
    assert_eq!(response.status().as_u16(), 422);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert!(response.headers().get(header::RETRY_AFTER).is_none());

    let rate_limited = SpApiError::rate_limited(30);
    let rl_body = rate_limited.to_json_body("");
    assert_eq!(rl_body["errors"]["retry_after_seconds"], 30);
    assert_eq!(rl_body["meta"]["request_id"], "");

    let rl_response = rate_limited.into_response();
    assert_eq!(rl_response.status().as_u16(), 429);
    assert_eq!(
        rl_response.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(
        rl_response.headers().get(header::RETRY_AFTER).unwrap(),
        "30"
    );
}

#[test]
fn strips_hidden_and_deleted_at_recursively() {
    let input = serde_json::json!({
        "id": 1,
        "secret": "x",
        "deleted_at": "2026-01-01T00:00:00Z",
        "customer": { "id": 9, "secret": "y", "deleted_at": null }
    });
    let cleaned = sp_api_rust::envelope::strip_fields(input, &["secret"]);
    assert!(cleaned.get("secret").is_none());
    assert!(cleaned.get("deleted_at").is_none());
    assert!(cleaned["customer"].get("secret").is_none());
    assert!(cleaned["customer"].get("deleted_at").is_none());
    assert_eq!(cleaned["customer"]["id"], 9);
}

#[test]
fn strips_hidden_and_deleted_at_in_arrays() {
    let input = serde_json::json!([
        { "id": 1, "password": "abc", "deleted_at": "2026-01-01" },
        { "id": 2, "password": "def", "deleted_at": null }
    ]);
    let cleaned = sp_api_rust::envelope::strip_fields(input, &["password"]);
    let arr = cleaned.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert!(arr[0].get("password").is_none());
    assert!(arr[0].get("deleted_at").is_none());
    assert!(arr[1].get("password").is_none());
    assert!(arr[1].get("deleted_at").is_none());
    assert_eq!(arr[1]["id"], 2);
}

#[test]
fn api_response_envelope_and_meta_registry() {
    use sp_api_rust::envelope::{ApiResponse, MetaRegistry};

    let mut registry = MetaRegistry::new();
    registry.add_meta("api_version", "v1");
    registry.add_meta_provider(|| {
        let mut map = BTreeMap::new();
        map.insert("provider_key".to_owned(), serde_json::json!(42));
        map
    });

    let resp = ApiResponse::created(serde_json::json!({ "id": 7 }), "req-abc")
        .with_message("Created")
        .with_meta_registry(&registry)
        .with_debug(serde_json::json!({ "queries": 1 }));

    assert_eq!(resp.status_code(), 201);
    let json = serde_json::to_value(&resp).unwrap();
    assert_eq!(json["success"], true);
    assert_eq!(json["error_code"], 0);
    assert_eq!(json["message"], "Created");
    assert_eq!(json["data"]["id"], 7);
    assert_eq!(json["meta"]["request_id"], "req-abc");
    assert!(json["meta"]["timestamp"].is_string());
    assert_eq!(json["meta"]["api_version"], "v1");
    assert_eq!(json["meta"]["provider_key"], 42);
    assert_eq!(json["meta"]["debug"]["queries"], 1);

    let http_resp = resp.into_response();
    assert_eq!(http_resp.status().as_u16(), 201);
    assert_eq!(
        http_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
}

#[laravel::test]
async fn request_id_middleware_propagates_and_generates_ids() {
    use laravel::http::Request;
    use laravel::testing::prelude::*;
    use sp_api_rust::envelope::ApiResponse;
    use sp_api_rust::http::middleware::{REQUEST_ID_HEADER, RequestId, RequestIdMiddleware};

    async fn echo_id(request: Request) -> ApiResponse<serde_json::Value> {
        let id = request
            .extension::<RequestId>()
            .map(|r| r.as_str().to_owned())
            .unwrap_or_default();
        ApiResponse::ok(serde_json::json!({ "id": id.clone() }), id)
    }

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/ping", echo_id).middleware(RequestIdMiddleware);
            });
        })
        .create();

    // Valid incoming X-Request-ID is propagated and echoed
    let res = app
        .get("/api/ping")
        .header(REQUEST_ID_HEADER, "req_client-123.abc:1")
        .await;
    res.assert_ok();
    res.assert_header(REQUEST_ID_HEADER, "req_client-123.abc:1");
    let body: serde_json::Value = res.json();
    assert_eq!(body["data"]["id"], "req_client-123.abc:1");
    assert_eq!(body["meta"]["request_id"], "req_client-123.abc:1");

    // Invalid incoming X-Request-ID (e.g. contains spaces/newlines) is replaced by a UUID
    let res_invalid = app
        .get("/api/ping")
        .header(REQUEST_ID_HEADER, "bad id with spaces")
        .await;
    res_invalid.assert_ok();
    let echoed = res_invalid
        .headers()
        .get(REQUEST_ID_HEADER)
        .unwrap()
        .to_str()
        .unwrap();
    assert_ne!(echoed, "bad id with spaces");
    assert_eq!(echoed.len(), 36);
}

fn is_uuid_v4_like(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

#[laravel::test]
async fn version_conflict_and_rate_limited_into_response_http_integration() {
    use laravel::testing::prelude::*;

    let conflict = SpApiError::version_conflict(serde_json::json!({ "id": 1, "version": 2 }));
    let vc_json = conflict.to_json_body("req-vc");
    assert_eq!(vc_json["success"], false);
    assert_eq!(vc_json["error_code"], 10016);
    assert_eq!(vc_json["errors"]["current_record"]["id"], 1);
    assert_eq!(vc_json["errors"]["current_record"]["version"], 2);
    assert!(vc_json.get("current_record").is_none());
    assert_eq!(vc_json["meta"]["request_id"], "req-vc");

    async fn conflict_handler() -> SpApiError {
        SpApiError::version_conflict(serde_json::json!({ "id": 1, "version": 2 }))
            .with_request_id("req-vc")
    }

    async fn rate_limit_handler() -> SpApiError {
        SpApiError::rate_limited(30)
    }

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/conflict", conflict_handler);
                route.get("/rate-limit", rate_limit_handler);
            });
        })
        .create();

    let vc_res = app.get("/api/conflict").await;
    vc_res.assert_status(409);
    let vc_body = vc_res.json();
    assert_eq!(vc_body["success"], false);
    assert_eq!(vc_body["error_code"], 10016);
    assert_eq!(vc_body["errors"]["current_record"]["id"], 1);
    assert_eq!(vc_body["errors"]["current_record"]["version"], 2);
    assert!(vc_body.get("current_record").is_none());
    assert_eq!(vc_body["meta"]["request_id"], "req-vc");

    let rl_res = app.get("/api/rate-limit").await;
    rl_res.assert_status(429);
    rl_res.assert_header("retry-after", "30");
    let rl_body = rl_res.json();
    assert_eq!(rl_body["success"], false);
    assert_eq!(rl_body["errors"]["retry_after_seconds"], 30);
}

#[laravel::test]
async fn request_id_middleware_missing_and_overlong_headers() {
    use laravel::http::Request;
    use laravel::testing::prelude::*;
    use sp_api_rust::envelope::ApiResponse;
    use sp_api_rust::http::middleware::{REQUEST_ID_HEADER, RequestId, RequestIdMiddleware};

    async fn echo_id(request: Request) -> ApiResponse<serde_json::Value> {
        let id = request
            .extension::<RequestId>()
            .map(|r| r.as_str().to_owned())
            .unwrap_or_default();
        ApiResponse::ok(serde_json::json!({ "id": id.clone() }), id)
    }

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/ping", echo_id).middleware(RequestIdMiddleware);
            });
        })
        .create();

    // Missing X-Request-ID generates a valid UUID and propagates to meta.request_id + response header
    let res_missing = app.get("/api/ping").await;
    res_missing.assert_ok();
    let generated = res_missing
        .headers()
        .get(REQUEST_ID_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        is_uuid_v4_like(&generated),
        "expected UUID, got {generated}"
    );
    let body_missing = res_missing.json();
    assert_eq!(body_missing["data"]["id"], generated);
    assert_eq!(body_missing["meta"]["request_id"], generated);

    // Over-long (> 128 chars) X-Request-ID is replaced with a valid UUID
    let overlong = "a".repeat(129);
    let res_overlong = app
        .get("/api/ping")
        .header(REQUEST_ID_HEADER, overlong.as_str())
        .await;
    res_overlong.assert_ok();
    let replaced = res_overlong
        .headers()
        .get(REQUEST_ID_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(replaced, overlong);
    assert!(is_uuid_v4_like(&replaced), "expected UUID, got {replaced}");
    let body_overlong = res_overlong.json();
    assert_eq!(body_overlong["data"]["id"], replaced);
    assert_eq!(body_overlong["meta"]["request_id"], replaced);
}

#[laravel::test]
async fn meta_registry_resolved_from_application_provider() {
    use laravel::container::Inject;
    use laravel::testing::prelude::*;
    use sp_api_rust::SpApiRustServiceProvider;
    use sp_api_rust::envelope::{ApiResponse, MetaRegistry};

    async fn meta_handler(meta: Inject<MetaRegistry>) -> ApiResponse<serde_json::Value> {
        ApiResponse::ok(serde_json::json!({ "ok": true }), "req-meta").with_meta_registry(&meta)
    }

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(
                SpApiRustServiceProvider::default().with_meta_registry(|meta| {
                    meta.add_meta("service", "sp-api-rust");
                    meta.add_meta_provider(|| {
                        let mut map = BTreeMap::new();
                        map.insert("dynamic".to_owned(), serde_json::json!(true));
                        map
                    });
                }),
            );
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/meta", meta_handler);
            });
        })
        .create();

    let res = app.get("/api/meta").await;
    res.assert_ok();
    let body = res.json();
    assert_eq!(body["data"]["ok"], true);
    assert_eq!(body["meta"]["request_id"], "req-meta");
    assert_eq!(body["meta"]["service"], "sp-api-rust");
    assert_eq!(body["meta"]["dynamic"], true);

    // Default provider via ::new also binds MetaRegistry
    let default_app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|_| {}));
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/meta", meta_handler);
            });
        })
        .create();

    let default_res = default_app.get("/api/meta").await;
    default_res.assert_ok();
    let default_body = default_res.json();
    assert_eq!(default_body["meta"]["request_id"], "req-meta");
    assert!(default_body["meta"].get("service").is_none());
}

#[laravel::test]
async fn package_envelope_error_middleware_renders_404_and_405_with_request_id() {
    use laravel::testing::prelude::*;
    use sp_api_rust::envelope::ApiResponse;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::{REQUEST_ID_HEADER, RequestIdMiddleware};

    async fn list_items() -> ApiResponse<serde_json::Value> {
        ApiResponse::ok(serde_json::json!([]), "req-list")
    }

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/items", list_items);
            });
        })
        .create();

    let res_404 = app
        .get("/api/missing")
        .header(REQUEST_ID_HEADER, "req-404")
        .await;
    res_404.assert_status(404);
    res_404.assert_header(REQUEST_ID_HEADER, "req-404");
    let body_404 = res_404.json();
    assert_eq!(body_404["success"], false);
    assert_eq!(body_404["error_code"], 10009);
    assert_eq!(body_404["message"], "Not Found");
    assert_eq!(body_404["meta"]["request_id"], "req-404");
    assert!(body_404["meta"]["timestamp"].is_string());

    let res_405 = app
        .post("/api/items")
        .header(REQUEST_ID_HEADER, "req-405")
        .await;
    res_405.assert_status(405);
    res_405.assert_header(REQUEST_ID_HEADER, "req-405");
    let body_405 = res_405.json();
    assert_eq!(body_405["success"], false);
    assert_eq!(body_405["error_code"], 10000);
    assert_eq!(body_405["message"], "Method Not Allowed");
    assert_eq!(body_405["meta"]["request_id"], "req-405");
    assert!(body_405["meta"]["timestamp"].is_string());
}
