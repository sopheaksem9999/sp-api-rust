use std::collections::BTreeMap;

use laravel::http::{IntoResponse, header};
use sp_api_rust::error::{HttpErrorCode, SpApiError};

#[test]
fn error_codes_match_php_constants() {
    assert_eq!(HttpErrorCode::Success.as_u16(), 0);
    assert_eq!(HttpErrorCode::InvalidTenantId.as_u16(), 10001);
    assert_eq!(HttpErrorCode::InvalidAccess.as_u16(), 10002);
    assert_eq!(HttpErrorCode::InvalidRequest.as_u16(), 10004);
    assert_eq!(HttpErrorCode::PermissionDenied.as_u16(), 10008);
    assert_eq!(HttpErrorCode::ResourceNotFound.as_u16(), 10009);
    assert_eq!(HttpErrorCode::InternalServerError.as_u16(), 10010);
    assert_eq!(HttpErrorCode::VersionConflict.as_u16(), 10016);

    let conflict = SpApiError::version_conflict(serde_json::json!({ "id": 1, "version": 2 }));
    assert_eq!(conflict.status_code(), 409);
    assert_eq!(conflict.error_code(), HttpErrorCode::VersionConflict);
}

#[test]
fn sp_api_error_into_response_sets_status_headers_and_body() {
    let mut field_errors = BTreeMap::new();
    field_errors.insert("email".to_string(), vec!["The email field is required.".to_string()]);
    let validation = SpApiError::validation("Validation failed", field_errors)
        .with_request_id("req-123");

    let body = validation.to_json_body("req-123");
    assert_eq!(body["success"], false);
    assert_eq!(body["error_code"], 10004);
    assert_eq!(body["message"], "Validation failed");
    assert_eq!(body["errors"]["email"][0], "The email field is required.");
    assert_eq!(body["meta"]["request_id"], "req-123");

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
    assert_eq!(rl_response.headers().get(header::RETRY_AFTER).unwrap(), "30");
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
