use serde_json::{Value, json};
use sp_api_rust::crud::service::{
    ExpectedVersion, check_optimistic_concurrency, parse_if_match,
};
use sp_api_rust::crud::validation::{
    DefaultValidator, RecordPayloadExtractor, RecordValidator, WriteAction, WriteOptions,
};
use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::schema::{ColumnDef, ColumnType, TableSchema};

fn posts_schema() -> TableSchema {
    TableSchema::new("posts")
        .tenant("tenant_id")
        .version_column("version")
        .userstamps(true)
        .soft_deletes(true)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(false))
        .column(ColumnDef::new("views", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("rating", ColumnType::Float).nullable(true))
        .column(ColumnDef::new("published", ColumnType::Boolean).nullable(true))
        .column(
            ColumnDef::new("computed_slug", ColumnType::String)
                .nullable(false)
                .read_only(true),
        )
        .column(ColumnDef::new("created_at", ColumnType::DateTime).nullable(false))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime).nullable(false))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
}

#[test]
fn extractor_strips_timestamps_read_only_and_version_fields_and_applies_userstamps() {
    let schema = posts_schema();
    let opts = WriteOptions {
        override_timestamps: false,
        tenant_enabled: true,
        tenant_id: Some("t-1".to_owned()),
        actor_id: Some("user-42".to_owned()),
    };

    let payload = json!({
        "title": "Hello",
        "views": 10,
        "computed_slug": "should-be-stripped",
        "created_at": "2020-01-01T00:00:00Z",
        "updated_at": "2020-01-01T00:00:00Z",
        "deleted_at": "2020-01-01T00:00:00Z",
        "expected_version": 1,
        "_version": 1
    });

    let extracted =
        RecordPayloadExtractor::extract(payload.clone(), &schema, WriteAction::Create, &opts)
            .expect("create payload should extract");

    assert!(!extracted.contains_key("created_at"));
    assert!(!extracted.contains_key("updated_at"));
    assert!(!extracted.contains_key("deleted_at"));
    assert!(!extracted.contains_key("computed_slug"));
    assert!(!extracted.contains_key("expected_version"));
    assert!(!extracted.contains_key("_version"));
    assert_eq!(extracted.get("tenant_id"), Some(&json!("t-1")));
    assert_eq!(extracted.get("created_by"), Some(&json!("user-42")));
    assert_eq!(extracted.get("updated_by"), Some(&json!("user-42")));
    assert_eq!(extracted.get("title"), Some(&json!("Hello")));

    // Update sets updated_by but not created_by
    let updated =
        RecordPayloadExtractor::extract(json!({"title": "Updated"}), &schema, WriteAction::Update, &opts)
            .expect("update payload should extract");
    assert!(!updated.contains_key("created_by"));
    assert_eq!(updated.get("updated_by"), Some(&json!("user-42")));

    // override_timestamps preserves timestamps
    let override_opts = WriteOptions {
        override_timestamps: true,
        ..opts
    };
    let with_ts =
        RecordPayloadExtractor::extract(payload, &schema, WriteAction::Create, &override_opts)
            .expect("override_timestamps should extract");
    assert_eq!(
        with_ts.get("created_at"),
        Some(&json!("2020-01-01T00:00:00Z"))
    );
    assert_eq!(
        with_ts.get("updated_at"),
        Some(&json!("2020-01-01T00:00:00Z"))
    );
}

#[test]
fn extractor_rejects_non_object_and_missing_tenant() {
    let schema = posts_schema();
    let opts = WriteOptions {
        tenant_enabled: true,
        tenant_id: None,
        ..Default::default()
    };

    let non_obj = RecordPayloadExtractor::extract(
        json!(["not", "an", "object"]),
        &schema,
        WriteAction::Create,
        &opts,
    )
    .expect_err("array payload must fail");
    assert_eq!(non_obj.status_code(), 422);
    assert_eq!(non_obj.error_code(), HttpErrorCode::InvalidRequest);

    let missing_tenant =
        RecordPayloadExtractor::extract(json!({"title": "A", "views": 1}), &schema, WriteAction::Create, &opts)
            .expect_err("missing tenant_id must fail");
    assert_eq!(missing_tenant.status_code(), 422);
    assert_eq!(missing_tenant.error_code(), HttpErrorCode::InvalidTenantId);
}

#[test]
fn default_validator_returns_422_with_all_field_errors() {
    let schema = posts_schema();
    let validator = DefaultValidator;

    // Missing required `title`, wrong type for `views` and `published`
    let data = json!({
        "views": "not-an-int",
        "published": "not-a-bool"
    })
    .as_object()
    .unwrap()
    .clone();

    let err = validator
        .validate(&data, &schema, WriteAction::Create)
        .expect_err("validation should fail");

    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    assert_eq!(err.error_code().as_u16(), 10004);

    let body = err.to_json_body("req-1");
    assert_eq!(body["error_code"], 10004);
    assert!(body["errors"]["title"].is_array());
    assert!(body["errors"]["views"].is_array());
    assert!(body["errors"]["published"].is_array());
    // Excluded columns must not be required
    assert!(body["errors"].get("id").is_none());
    assert!(body["errors"].get("tenant_id").is_none());
    assert!(body["errors"].get("computed_slug").is_none());
    assert!(body["errors"].get("created_at").is_none());

    // Patch does not require omitted non-nullable fields
    let patch_data = json!({"title": "Valid"})
        .as_object()
        .unwrap()
        .clone();
    validator
        .validate(&patch_data, &schema, WriteAction::Patch)
        .expect("partial patch should pass");
}

#[test]
fn parse_if_match_handles_weak_quotes_wildcard_and_rejects_malformed_with_412() {
    assert_eq!(parse_if_match("\"3\"").unwrap(), json!(3));
    assert_eq!(parse_if_match("W/\"3\"").unwrap(), json!(3));
    assert_eq!(parse_if_match("3").unwrap(), json!(3));
    assert_eq!(parse_if_match("W/\"abc-1\"").unwrap(), json!("abc-1"));
    assert_eq!(parse_if_match("*").unwrap(), json!("*"));

    assert_eq!(
        ExpectedVersion::from_if_match("*").unwrap(),
        ExpectedVersion::Any
    );
    assert_eq!(
        ExpectedVersion::from_if_match("W/\"7\"").unwrap(),
        ExpectedVersion::Exact(json!(7))
    );

    for bad in ["", "   ", "W/", "\"\"", "\"3", "3\"", "a b"] {
        let err = parse_if_match(bad).expect_err(&format!("expected 412 for {bad:?}"));
        assert_eq!(err.status_code(), 412);
        assert_eq!(err.error_code(), HttpErrorCode::GeneralError);
    }
}

#[test]
fn optimistic_concurrency_returns_409_10016_with_current_record_on_mismatch() {
    let schema = posts_schema();
    let current = json!({
        "id": 1,
        "title": "Server Title",
        "version": 5
    });

    // Matching If-Match and expected_version pass
    check_optimistic_concurrency(&current, &schema, None, Some("W/\"5\""))
        .expect("matching If-Match should pass");
    check_optimistic_concurrency(&current, &schema, None, Some("*"))
        .expect("wildcard If-Match should pass");
    let v5 = Value::from(5);
    check_optimistic_concurrency(&current, &schema, Some(&v5), None)
        .expect("matching expected_version should pass");

    // Stale expected_version -> 409 / 10016 with current_record
    let v4 = Value::from(4);
    let err = check_optimistic_concurrency(&current, &schema, Some(&v4), None)
        .expect_err("stale expected_version must fail");
    assert_eq!(err.status_code(), 409);
    assert_eq!(err.error_code(), HttpErrorCode::VersionConflict);
    assert_eq!(err.error_code().as_u16(), 10016);
    let body = err.to_json_body("req-409");
    assert_eq!(body["error_code"], 10016);
    assert_eq!(body["current_record"], current);

    // Stale If-Match -> 409 / 10016 with current_record
    let err_if_match = check_optimistic_concurrency(&current, &schema, None, Some("\"4\""))
        .expect_err("stale If-Match must fail");
    assert_eq!(err_if_match.status_code(), 409);
    assert_eq!(err_if_match.error_code(), HttpErrorCode::VersionConflict);
    assert_eq!(err_if_match.to_json_body("req-409-2")["current_record"], current);

    // Invalid If-Match -> 412
    let err_bad = check_optimistic_concurrency(&current, &schema, None, Some("\"unterminated"))
        .expect_err("malformed If-Match must fail with 412");
    assert_eq!(err_bad.status_code(), 412);
}
