use serde_json::json;
use sp_api_rust::config::SpRecordConfig;
use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::query::cursor::{
    CursorDirection, CursorOptions, CursorToken, parse_cursor_params,
};
use sp_api_rust::query::select::{SortOrder, SortSpec};
use sp_api_rust::schema::{ColumnDef, ColumnType, TableSchema};

fn sample_schema() -> TableSchema {
    TableSchema::new("invoices")
        .column(ColumnDef::new("id", ColumnType::Integer))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .column(ColumnDef::new("amount", ColumnType::Decimal))
}

fn default_sort() -> SortSpec {
    SortSpec {
        column: "created_at".to_owned(),
        order: SortOrder::Desc,
    }
}

#[test]
fn cursor_token_round_trip() {
    let token = CursorToken {
        col: "created_at".to_owned(),
        val: json!("2026-01-15T10:30:00Z"),
        id: json!(42),
    };

    let encoded = token.encode().expect("token should encode");
    assert!(
        !encoded.contains('='),
        "base64url no-pad should not contain '=': {encoded}"
    );
    assert!(
        !encoded.contains('+') && !encoded.contains('/'),
        "base64url should not contain '+' or '/': {encoded}"
    );

    let decoded = CursorToken::decode(&encoded).expect("token should decode");
    assert_eq!(decoded, token);
}

#[test]
fn cursor_token_decode_rejects_malformed_inputs_with_422() {
    let empty_col = CursorToken {
        col: "".to_owned(),
        val: json!(1),
        id: json!(1),
    }
    .encode()
    .expect("encode should succeed");

    for bad in [
        "!!!not-base64!!!",
        "YQ",           // "a" - valid base64url, invalid JSON
        "e30",          // "{}" - valid JSON, missing fields
        "abcde",        // invalid base64url length (len % 4 == 1)
        &empty_col,     // empty col
    ] {
        let err = CursorToken::decode(bad).expect_err(&format!("should reject `{bad}`"));
        assert_eq!(err.status_code(), 422, "bad input `{bad}`");
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }
}

#[test]
fn parse_cursor_params_rejects_page_param_with_422() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();

    let err = parse_cursor_params(&[("page", "2")], &sort, &schema, &opts)
        .expect_err("page=2 must be rejected");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    assert_eq!(err.error_code().as_u16(), 10004);
}

#[test]
fn parse_cursor_params_allows_page_param_when_ignore_page_param_is_true() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions {
        ignore_page_param: true,
        ..CursorOptions::default()
    };

    let parsed = parse_cursor_params(&[("page", "2"), ("per_page", "10")], &sort, &schema, &opts)
        .expect("page should be ignored when ignore_page_param = true");
    assert_eq!(parsed.per_page, 10);
    assert_eq!(parsed.direction, CursorDirection::Next);
    assert!(parsed.cursor.is_none());
}

#[test]
fn parse_cursor_params_rejects_cursor_column_mismatch_with_422() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();

    let token = CursorToken {
        col: "amount".to_owned(),
        val: json!(100),
        id: json!(5),
    };
    let encoded = token.encode().unwrap();

    // sort.column is "created_at", token.col is "amount" -> 422
    let err = parse_cursor_params(&[("cursor", &encoded)], &sort, &schema, &opts)
        .expect_err("mismatched cursor column must fail");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);

    // Explicit cursor_column=amount matches token.col -> OK
    let ok = parse_cursor_params(
        &[("cursor", &encoded), ("cursor_column", "amount")],
        &sort,
        &schema,
        &opts,
    )
    .expect("matching explicit cursor_column should succeed");
    assert_eq!(ok.cursor_column, "amount");
    assert_eq!(ok.cursor, Some(token));
}

#[test]
fn parse_cursor_params_validates_direction_per_page_and_totals() {
    let schema = sample_schema();
    let sort = default_sort();
    let cfg = SpRecordConfig {
        api_prefix: "api/v1".to_owned(),
        rpc_prefix: "rpc".to_owned(),
        enable_tenant_id: false,
        tenant_column: "tenant_id".to_owned(),
        tenant_header: "X-Tenant-ID".to_owned(),
        id_type: "integer".to_owned(),
        default_per_page: 25,
        per_page_max: 10_000,
        bulk_operations: true,
        bulk_max: 1_000,
        max_depth: 10,
        skip_total_default: true,
        broadcast_events: false,
        docs_private: false,
    };
    let opts = CursorOptions::from_config(&cfg);

    let parsed = parse_cursor_params(
        &[("direction", "prev"), ("per_page", "50"), ("add_total", "1")],
        &sort,
        &schema,
        &opts,
    )
    .expect("valid params should parse");
    assert_eq!(parsed.direction, CursorDirection::Prev);
    assert_eq!(parsed.direction.as_str(), "prev");
    assert_eq!(parsed.per_page, 50);
    assert!(parsed.include_total);

    for bad_params in [
        vec![("direction", "sideways")],
        vec![("per_page", "0")],
        vec![("per_page", "10001")],
        vec![("per_page", "abc")],
        vec![("cursor_column", "nonexistent")],
    ] {
        let err = parse_cursor_params(&bad_params, &sort, &schema, &opts)
            .expect_err(&format!("should reject {bad_params:?}"));
        assert_eq!(err.status_code(), 422);
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }
}

#[test]
fn parse_cursor_params_fallbacks_and_empty_cursor_and_serialize() {
    let schema_no_created_at =
        TableSchema::new("items").column(ColumnDef::new("id", ColumnType::Integer));
    let empty_sort = SortSpec {
        column: String::new(),
        order: SortOrder::Asc,
    };
    let opts = CursorOptions::default();

    let parsed = parse_cursor_params(
        &[("cursor", "   "), ("skip_total", "")],
        &empty_sort,
        &schema_no_created_at,
        &opts,
    )
    .expect("empty cursor and skip_total flag should succeed");
    assert_eq!(parsed.cursor, None);
    assert_eq!(parsed.cursor_column, "id");
    assert_eq!(parsed.per_page, 25);
    assert!(!parsed.include_total);

    assert_eq!(
        serde_json::to_value(CursorDirection::Next).unwrap(),
        json!("next")
    );
    assert_eq!(
        serde_json::to_value(CursorDirection::Prev).unwrap(),
        json!("prev")
    );
}
