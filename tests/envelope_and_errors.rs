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
