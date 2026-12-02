use serde_json::json;
use sp_api_rust::config::SpRecordConfig;
use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::helpers::paginate_query;
use sp_api_rust::query::catalog::DbDialect;
use sp_api_rust::query::compiler::BindValue;
use sp_api_rust::query::cursor::{
    CursorDirection, CursorMeta, CursorOptions, CursorPaginator, CursorToken, parse_cursor_params,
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
        "YQ",       // "a" - valid base64url, invalid JSON
        "e30",      // "{}" - valid JSON, missing fields
        "abcde",    // invalid base64url length (len % 4 == 1)
        &empty_col, // empty col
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
        &[
            ("direction", "prev"),
            ("per_page", "50"),
            ("add_total", "1"),
        ],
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

fn eval_keyset_predicate(
    row: &serde_json::Value,
    cursor: Option<&CursorToken>,
    sort: &SortSpec,
    direction: CursorDirection,
    pk: &str,
) -> bool {
    let Some(tok) = cursor else {
        return true;
    };

    let want_gt = matches!(
        (sort.order, direction),
        (SortOrder::Asc, CursorDirection::Next) | (SortOrder::Desc, CursorDirection::Prev)
    );

    let row_col = row.get(&tok.col).and_then(|v| v.as_str()).unwrap_or("");
    let tok_col = tok.val.as_str().unwrap_or("");
    let row_id = row.get(pk).and_then(|v| v.as_i64()).unwrap_or(0);
    let tok_id = tok.id.as_i64().unwrap_or(0);

    if tok.col == pk {
        if want_gt {
            row_id > tok_id
        } else {
            row_id < tok_id
        }
    } else if want_gt {
        row_col > tok_col || (row_col == tok_col && row_id > tok_id)
    } else {
        row_col < tok_col || (row_col == tok_col && row_id < tok_id)
    }
}

fn simulate_fetch(
    dataset: &[serde_json::Value],
    query: &sp_api_rust::query::cursor::CursorQuery,
    sort: &SortSpec,
    pk: &str,
) -> Vec<serde_json::Value> {
    let want_asc = matches!(
        (sort.order, query.direction),
        (SortOrder::Asc, CursorDirection::Next) | (SortOrder::Desc, CursorDirection::Prev)
    );

    let mut filtered: Vec<serde_json::Value> = dataset
        .iter()
        .filter(|row| eval_keyset_predicate(row, query.cursor.as_ref(), sort, query.direction, pk))
        .cloned()
        .collect();

    filtered.sort_by(|a, b| {
        let a_col = a
            .get(&query.cursor_column)
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let b_col = b
            .get(&query.cursor_column)
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let a_id = a.get(pk).and_then(|v| v.as_i64()).unwrap_or(0);
        let b_id = b.get(pk).and_then(|v| v.as_i64()).unwrap_or(0);
        let ord = a_col.cmp(b_col).then_with(|| a_id.cmp(&b_id));
        if want_asc { ord } else { ord.reverse() }
    });

    filtered.truncate((query.per_page + 1) as usize);
    filtered
}

#[test]
fn cursor_paginator_tie_breaking_next_and_prev_without_overlap_or_skips() {
    let schema = sample_schema();
    let sort = default_sort(); // created_at DESC
    let opts = CursorOptions::default();

    // 5 rows where 3 rows share the exact same created_at timestamp
    let dataset = vec![
        json!({"id": 5, "created_at": "2026-02-01T12:00:00Z", "amount": 50}),
        json!({"id": 4, "created_at": "2026-02-01T12:00:00Z", "amount": 40}),
        json!({"id": 3, "created_at": "2026-02-01T12:00:00Z", "amount": 30}),
        json!({"id": 2, "created_at": "2026-02-01T11:00:00Z", "amount": 20}),
        json!({"id": 1, "created_at": "2026-02-01T10:00:00Z", "amount": 10}),
    ];

    // Page 1: per_page=2 -> ids [5, 4]
    let q1 = parse_cursor_params(&[("per_page", "2")], &sort, &schema, &opts).unwrap();
    let plan1 = CursorPaginator::compile_keyset(&q1, &sort, &schema, DbDialect::Postgres).unwrap();
    assert!(plan1.where_clause.is_none());
    assert_eq!(plan1.order_by, "created_at DESC, id DESC");
    assert_eq!(plan1.limit, 3);

    let page1 = CursorPaginator::paginate_rows(
        simulate_fetch(&dataset, &q1, &sort, "id"),
        &q1,
        &schema,
        Some(5),
    )
    .unwrap();
    let p1_ids: Vec<i64> = page1
        .rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(p1_ids, vec![5, 4]);
    assert!(page1.meta.cursor.is_some());
    assert_eq!(page1.meta.cursor, page1.meta.last_cursor);

    // Page 2: next from page 1 -> ids [3, 2] (breaks tie at id=4 without skipping id=3!)
    let c1 = page1.meta.cursor.as_deref().unwrap();
    let q2 =
        parse_cursor_params(&[("per_page", "2"), ("cursor", c1)], &sort, &schema, &opts).unwrap();
    let plan2 = CursorPaginator::compile_keyset(&q2, &sort, &schema, DbDialect::Postgres).unwrap();
    let wc2 = plan2.where_clause.expect("cursor should produce WHERE");
    assert_eq!(
        wc2.sql,
        "(created_at < $1 OR (created_at = $2 AND id < $3))"
    );
    assert_eq!(
        wc2.binds,
        vec![
            BindValue::String("2026-02-01T12:00:00Z".to_owned()),
            BindValue::String("2026-02-01T12:00:00Z".to_owned()),
            BindValue::Int(4),
        ]
    );

    let page2 = CursorPaginator::paginate_rows(
        simulate_fetch(&dataset, &q2, &sort, "id"),
        &q2,
        &schema,
        Some(5),
    )
    .unwrap();
    let p2_ids: Vec<i64> = page2
        .rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(p2_ids, vec![3, 2]);
    assert!(page2.meta.cursor.is_some());

    // Page 3: next from page 2 -> id [1], no more pages
    let c2 = page2.meta.cursor.as_deref().unwrap();
    let q3 =
        parse_cursor_params(&[("per_page", "2"), ("cursor", c2)], &sort, &schema, &opts).unwrap();
    let page3 = CursorPaginator::paginate_rows(
        simulate_fetch(&dataset, &q3, &sort, "id"),
        &q3,
        &schema,
        Some(5),
    )
    .unwrap();
    let p3_ids: Vec<i64> = page3
        .rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(p3_ids, vec![1]);
    assert_eq!(page3.meta.cursor, None);

    // Go backward from page 2's first_cursor (id=3) -> should return [5, 4] in canonical DESC order!
    let prev_cursor = page2.meta.first_cursor.as_deref().unwrap();
    let q_prev = parse_cursor_params(
        &[
            ("per_page", "2"),
            ("cursor", prev_cursor),
            ("direction", "prev"),
        ],
        &sort,
        &schema,
        &opts,
    )
    .unwrap();
    let plan_prev =
        CursorPaginator::compile_keyset(&q_prev, &sort, &schema, DbDialect::Sqlite).unwrap();
    assert_eq!(plan_prev.order_by, "created_at ASC, id ASC");
    assert_eq!(
        plan_prev.where_clause.unwrap().sql,
        "(created_at > ? OR (created_at = ? AND id > ?))"
    );

    let page_prev = CursorPaginator::paginate_rows(
        simulate_fetch(&dataset, &q_prev, &sort, "id"),
        &q_prev,
        &schema,
        Some(5),
    )
    .unwrap();
    let prev_ids: Vec<i64> = page_prev
        .rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(prev_ids, vec![5, 4]);
    assert_eq!(page_prev.meta.direction, CursorDirection::Prev);
    assert_eq!(page_prev.meta.cursor, None);
}

#[test]
fn cursor_meta_total_visibility_and_serialized_keys() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();

    let rows = vec![json!({"id": 10, "created_at": "2026-02-01T12:00:00Z", "amount": 99})];

    // total=false omits meta.total and total_count_header
    let q_no_total = parse_cursor_params(&[("total", "false")], &sort, &schema, &opts).unwrap();
    let page_no_total =
        CursorPaginator::paginate_rows(rows.clone(), &q_no_total, &schema, Some(42)).unwrap();
    assert_eq!(page_no_total.meta.total, None);
    assert_eq!(page_no_total.total_count_header, None);

    let serialized: serde_json::Value = serde_json::to_value(&page_no_total.meta).unwrap();
    let obj = serialized.as_object().unwrap();
    assert!(!obj.contains_key("total"));
    assert!(!obj.contains_key("page"));
    assert!(!obj.contains_key("last_page"));
    assert!(!obj.contains_key("from"));
    assert!(!obj.contains_key("to"));

    // skip_total=true also omits meta.total and total_count_header
    let q_skip = parse_cursor_params(&[("skip_total", "true")], &sort, &schema, &opts).unwrap();
    let page_skip =
        CursorPaginator::paginate_rows(rows.clone(), &q_skip, &schema, Some(42)).unwrap();
    assert_eq!(page_skip.meta.total, None);
    assert_eq!(page_skip.total_count_header, None);

    // total=true includes both
    let q_with_total = parse_cursor_params(&[("total", "true")], &sort, &schema, &opts).unwrap();
    let page_with_total =
        CursorPaginator::paginate_rows(rows, &q_with_total, &schema, Some(42)).unwrap();
    assert_eq!(page_with_total.meta.total, Some(42));
    assert_eq!(page_with_total.total_count_header, Some(42));
    let serialized_with_total: serde_json::Value =
        serde_json::to_value(&page_with_total.meta).unwrap();
    assert_eq!(serialized_with_total["total"], json!(42));

    let _: CursorMeta = page_with_total.meta;
}

#[test]
fn paginate_query_combines_filters_and_keyset_with_postgres_reindexing() {
    let schema = sample_schema();
    let opts = CursorOptions::default();

    let tok = CursorToken {
        col: "created_at".to_owned(),
        val: json!("2026-02-01T12:00:00Z"),
        id: json!(15),
    }
    .encode()
    .unwrap();

    let plan = paginate_query(
        &[
            ("amount", "gt.100"),
            ("sortby", "created_at"),
            ("order", "asc"),
            ("per_page", "10"),
            ("cursor", &tok),
        ],
        &schema,
        None,
        DbDialect::Postgres,
        5,
        false,
        None,
        &opts,
    )
    .expect("paginate_query should succeed");

    assert_eq!(plan.limit, 11);
    assert_eq!(plan.order_by, "created_at ASC, id ASC");
    let wc = plan.where_clause.expect("combined WHERE expected");
    assert_eq!(
        wc.sql,
        "amount > $1 AND (created_at > $2 OR (created_at = $3 AND id > $4))"
    );
    assert_eq!(
        wc.binds,
        vec![
            BindValue::Float(100.0),
            BindValue::String("2026-02-01T12:00:00Z".to_owned()),
            BindValue::String("2026-02-01T12:00:00Z".to_owned()),
            BindValue::Int(15),
        ]
    );
}
