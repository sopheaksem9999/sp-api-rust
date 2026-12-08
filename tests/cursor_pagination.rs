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
        docs_enabled: true,
        store: "memory".to_owned(),
        validate_store_schema: true,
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
    // PHP reads backwards only when a cursor is present and direction=prev.
    let backwards = query.cursor.is_some() && query.direction == CursorDirection::Prev;
    let want_asc = matches!(
        (sort.order, backwards),
        (SortOrder::Asc, false) | (SortOrder::Desc, true)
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

fn decode_id(token: &str) -> i64 {
    CursorToken::decode(token).unwrap().id.as_i64().unwrap()
}

fn five_rows() -> Vec<serde_json::Value> {
    vec![
        json!({"id": 5, "created_at": "2026-02-01T12:00:00Z"}),
        json!({"id": 4, "created_at": "2026-02-01T12:00:00Z"}),
        json!({"id": 3, "created_at": "2026-02-01T12:00:00Z"}),
        json!({"id": 2, "created_at": "2026-02-01T11:00:00Z"}),
        json!({"id": 1, "created_at": "2026-02-01T10:00:00Z"}),
    ]
}

/// Full list flow: list fetch, boundary plan + fetch (reversed order, same dataset), paginate.
fn page_of(
    dataset: &[serde_json::Value],
    q: &sp_api_rust::query::cursor::CursorQuery,
    sort: &SortSpec,
    schema: &TableSchema,
    total: u64,
) -> sp_api_rust::query::cursor::CursorPage {
    let boundary_rows =
        CursorPaginator::compile_last_boundary(q, sort, schema, DbDialect::Postgres, Some(total))
            .unwrap()
            .map(|plan| {
                let mut bq = q.clone();
                bq.cursor = None;
                bq.direction = CursorDirection::Next;
                bq.per_page = plan.limit;
                let rev = SortSpec {
                    column: sort.column.clone(),
                    order: if sort.order == SortOrder::Asc {
                        SortOrder::Desc
                    } else {
                        SortOrder::Asc
                    },
                };
                let mut rows = simulate_fetch(dataset, &bq, &rev, &schema.primary_key);
                rows.truncate(plan.limit as usize);
                rows
            });
    CursorPaginator::paginate_rows(
        simulate_fetch(dataset, q, sort, &schema.primary_key),
        boundary_rows.as_deref(),
        q,
        schema,
        Some(total),
    )
    .unwrap()
}

#[test]
fn cursor_meta_php_parity_keys_and_last_cursor_opens_last_page() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();
    let dataset = five_rows();

    let q1 = parse_cursor_params(&[("per_page", "2")], &sort, &schema, &opts).unwrap();

    // Boundary plan: list read from its end, last_page_size (5 % 2 = 1) + 1 rows.
    let boundary_plan =
        CursorPaginator::compile_last_boundary(&q1, &sort, &schema, DbDialect::Postgres, Some(5))
            .unwrap()
            .expect("total > per_page needs a boundary read");
    assert_eq!(boundary_plan.order_by, "created_at ASC, id ASC");
    assert_eq!(boundary_plan.limit, 2);
    let mut bq = q1.clone();
    bq.per_page = boundary_plan.limit;
    let rev_sort = SortSpec {
        column: "created_at".to_owned(),
        order: SortOrder::Asc,
    };
    let mut boundary_rows = simulate_fetch(&dataset, &bq, &rev_sort, "id");
    boundary_rows.truncate(boundary_plan.limit as usize);

    let page1 = CursorPaginator::paginate_rows(
        simulate_fetch(&dataset, &q1, &sort, "id"),
        Some(&boundary_rows),
        &q1,
        &schema,
        Some(5),
    )
    .unwrap();
    assert_eq!(page1.meta.cursor, page1.meta.next_cursor);
    assert_eq!(page1.meta.next_cursor.as_deref().map(decode_id), Some(4));
    assert_eq!(page1.meta.prev_cursor.as_deref().map(decode_id), Some(5));
    assert_eq!(page1.meta.first_cursor, None);
    assert_eq!(page1.meta.last_cursor.as_deref().map(decode_id), Some(2));
    assert_eq!(page1.x_cursor, page1.meta.next_cursor.clone().unwrap());

    // cursor=<last_cursor>&direction=next opens exactly the last page.
    let last = page1.meta.last_cursor.as_deref().unwrap();
    let ql = parse_cursor_params(
        &[("per_page", "2"), ("cursor", last)],
        &sort,
        &schema,
        &opts,
    )
    .unwrap();
    let pagel = page_of(&dataset, &ql, &sort, &schema, 5);
    let ids: Vec<i64> = pagel
        .rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, vec![1]);

    // All keys are serialised, first_cursor as null.
    let v = serde_json::to_value(&page1.meta).unwrap();
    for key in [
        "cursor",
        "next_cursor",
        "prev_cursor",
        "direction",
        "cursor_column",
        "total",
        "first_cursor",
        "last_cursor",
    ] {
        assert!(v.get(key).is_some(), "missing key {key}");
    }
    assert!(v["first_cursor"].is_null());
}

#[test]
fn compile_last_boundary_is_none_when_total_unknown_or_fits_one_page() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();
    let q = parse_cursor_params(&[("per_page", "5")], &sort, &schema, &opts).unwrap();
    assert!(
        CursorPaginator::compile_last_boundary(&q, &sort, &schema, DbDialect::Postgres, Some(5))
            .unwrap()
            .is_none()
    );
    assert!(
        CursorPaginator::compile_last_boundary(&q, &sort, &schema, DbDialect::Postgres, None)
            .unwrap()
            .is_none()
    );
    let q2 = parse_cursor_params(
        &[("per_page", "2"), ("total", "false")],
        &sort,
        &schema,
        &opts,
    )
    .unwrap();
    assert!(
        CursorPaginator::compile_last_boundary(&q2, &sort, &schema, DbDialect::Postgres, Some(5))
            .unwrap()
            .is_none()
    );
    // total divisible by per_page: last page holds a full page.
    let q3 = parse_cursor_params(&[("per_page", "2")], &sort, &schema, &opts).unwrap();
    assert_eq!(
        CursorPaginator::compile_last_boundary(&q3, &sort, &schema, DbDialect::Postgres, Some(4))
            .unwrap()
            .unwrap()
            .limit,
        3
    );
}

#[test]
fn empty_page_has_null_cursors_and_empty_x_cursor() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();
    let q = parse_cursor_params(&[("per_page", "2")], &sort, &schema, &opts).unwrap();
    let page = CursorPaginator::paginate_rows(vec![], None, &q, &schema, Some(0)).unwrap();
    assert_eq!(page.meta.cursor, None);
    assert_eq!(page.meta.next_cursor, None);
    assert_eq!(page.meta.prev_cursor, None);
    assert_eq!(page.meta.last_cursor, None);
    assert_eq!(page.x_cursor, "");
    let v = serde_json::to_value(&page.meta).unwrap();
    assert!(v["next_cursor"].is_null() && v["prev_cursor"].is_null());
}

#[test]
fn prev_without_cursor_reads_forward_like_php() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();
    let q = parse_cursor_params(
        &[("per_page", "2"), ("direction", "prev")],
        &sort,
        &schema,
        &opts,
    )
    .unwrap();
    // PHP only reads backwards when a cursor is present.
    let plan = CursorPaginator::compile_keyset(&q, &sort, &schema, DbDialect::Sqlite).unwrap();
    // `created_at` is nullable: SQLite is told to sort NULL first descending (SPAPI-68).
    assert_eq!(plan.order_by, "created_at DESC NULLS FIRST, id DESC");
    let dataset = five_rows();
    let page = page_of(&dataset, &q, &sort, &schema, 5);
    let ids: Vec<i64> = page
        .rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, vec![5, 4]);
    assert_eq!(page.meta.direction, CursorDirection::Prev);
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

    let page1 = page_of(&dataset, &q1, &sort, &schema, 5);
    let p1_ids: Vec<i64> = page1
        .rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(p1_ids, vec![5, 4]);
    assert!(page1.meta.cursor.is_some());
    assert_eq!(page1.meta.cursor, page1.meta.next_cursor);

    // Page 2: next from page 1 -> ids [3, 2] (breaks tie at id=4 without skipping id=3!)
    let c1 = page1.meta.cursor.as_deref().unwrap();
    let q2 =
        parse_cursor_params(&[("per_page", "2"), ("cursor", c1)], &sort, &schema, &opts).unwrap();
    let plan2 = CursorPaginator::compile_keyset(&q2, &sort, &schema, DbDialect::Postgres).unwrap();
    let wc2 = plan2.where_clause.expect("cursor should produce WHERE");
    assert_eq!(
        wc2.sql,
        "(created_at < $1::timestamptz OR (created_at = $2::timestamptz AND id < $3))"
    );
    assert_eq!(
        wc2.binds,
        vec![
            // A `DateTime` cursor value binds as canonical UTC (SPAPI-67).
            BindValue::String("2026-02-01T12:00:00.000000Z".to_owned()),
            BindValue::String("2026-02-01T12:00:00.000000Z".to_owned()),
            BindValue::Int(4),
        ]
    );

    let page2 = page_of(&dataset, &q2, &sort, &schema, 5);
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
    let page3 = page_of(&dataset, &q3, &sort, &schema, 5);
    let p3_ids: Vec<i64> = page3
        .rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(p3_ids, vec![1]);
    // PHP sets cursor/next_cursor on every non-empty page, including the last.
    assert_eq!(page3.meta.cursor, page3.meta.next_cursor);
    assert_eq!(
        page3.meta.cursor.as_deref().map(decode_id),
        Some(1),
        "last page next cursor is the last row's token"
    );
    assert_eq!(page3.x_cursor, page3.meta.cursor.clone().unwrap());

    // Go backward from page 2's prev_cursor (id=3) -> should return [5, 4] in canonical DESC order!
    let prev_cursor = page2.meta.prev_cursor.as_deref().unwrap();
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
    // Reading backwards is ascending: NULL rows come after every value (SPAPI-68).
    assert_eq!(plan_prev.order_by, "created_at ASC NULLS LAST, id ASC");
    assert_eq!(
        plan_prev.where_clause.unwrap().sql,
        "(created_at > ? OR (created_at = ? AND id > ?) OR created_at IS NULL)"
    );

    let page_prev = page_of(&dataset, &q_prev, &sort, &schema, 5);
    let prev_ids: Vec<i64> = page_prev
        .rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    assert_eq!(prev_ids, vec![5, 4]);
    assert_eq!(page_prev.meta.direction, CursorDirection::Prev);
    // After reversal into list order: next = last row (id 4), prev = first row (id 5).
    assert_eq!(
        page_prev.meta.next_cursor.as_deref().map(decode_id),
        Some(4)
    );
    assert_eq!(
        page_prev.meta.prev_cursor.as_deref().map(decode_id),
        Some(5)
    );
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
        CursorPaginator::paginate_rows(rows.clone(), Some(&[]), &q_no_total, &schema, Some(42))
            .unwrap();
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
        CursorPaginator::paginate_rows(rows.clone(), Some(&[]), &q_skip, &schema, Some(42))
            .unwrap();
    assert_eq!(page_skip.meta.total, None);
    assert_eq!(page_skip.total_count_header, None);

    // total=true includes both
    let q_with_total = parse_cursor_params(&[("total", "true")], &sort, &schema, &opts).unwrap();
    let page_with_total =
        CursorPaginator::paginate_rows(rows, Some(&[]), &q_with_total, &schema, Some(42)).unwrap();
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
        "amount > $1 AND (created_at > $2::timestamptz OR (created_at = $3::timestamptz AND id > $4) OR created_at IS NULL)"
    );
    assert_eq!(
        wc.binds,
        vec![
            BindValue::Float(100.0),
            // A `DateTime` cursor value binds as canonical UTC (SPAPI-67).
            BindValue::String("2026-02-01T12:00:00.000000Z".to_owned()),
            BindValue::String("2026-02-01T12:00:00.000000Z".to_owned()),
            BindValue::Int(15),
        ]
    );
}

fn ids_of(page: &sp_api_rust::query::cursor::CursorPage) -> Vec<i64> {
    page.rows
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect()
}

#[test]
fn boundary_for_asc_sort_opens_last_page() {
    let schema = sample_schema();
    let sort = SortSpec {
        column: "created_at".to_owned(),
        order: SortOrder::Asc,
    };
    let opts = CursorOptions::default();
    let dataset = five_rows();
    let q = parse_cursor_params(&[("per_page", "2")], &sort, &schema, &opts).unwrap();
    let plan =
        CursorPaginator::compile_last_boundary(&q, &sort, &schema, DbDialect::Postgres, Some(5))
            .unwrap()
            .unwrap();
    assert_eq!(plan.order_by, "created_at DESC, id DESC");
    assert_eq!(plan.limit, 2);

    let page1 = page_of(&dataset, &q, &sort, &schema, 5);
    assert_eq!(ids_of(&page1), vec![1, 2]);
    // ASC list: 1,2,3,4,5; last page = [5]; row before it = 4.
    assert_eq!(page1.meta.last_cursor.as_deref().map(decode_id), Some(4));
    let last = page1.meta.last_cursor.as_deref().unwrap();
    let ql = parse_cursor_params(
        &[("per_page", "2"), ("cursor", last)],
        &sort,
        &schema,
        &opts,
    )
    .unwrap();
    assert_eq!(ids_of(&page_of(&dataset, &ql, &sort, &schema, 5)), vec![5]);
}

#[test]
fn boundary_with_cursor_column_equal_to_primary_key() {
    let schema = sample_schema();
    let sort = SortSpec {
        column: "id".to_owned(),
        order: SortOrder::Desc,
    };
    let opts = CursorOptions::default();
    let dataset = five_rows();
    let q = parse_cursor_params(&[("per_page", "2")], &sort, &schema, &opts).unwrap();
    assert_eq!(q.cursor_column, "id");
    let plan =
        CursorPaginator::compile_last_boundary(&q, &sort, &schema, DbDialect::Postgres, Some(5))
            .unwrap()
            .unwrap();
    assert_eq!(plan.order_by, "id ASC");

    let page1 = page_of(&dataset, &q, &sort, &schema, 5);
    assert_eq!(ids_of(&page1), vec![5, 4]);
    assert_eq!(page1.meta.last_cursor.as_deref().map(decode_id), Some(2));
    let last = page1.meta.last_cursor.as_deref().unwrap();
    let ql = parse_cursor_params(
        &[("per_page", "2"), ("cursor", last)],
        &sort,
        &schema,
        &opts,
    )
    .unwrap();
    assert_eq!(ids_of(&page_of(&dataset, &ql, &sort, &schema, 5)), vec![1]);
}

#[test]
fn divisible_total_last_cursor_opens_full_last_page() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();
    let dataset = five_rows()[1..].to_vec(); // ids 4,3,2,1
    let q = parse_cursor_params(&[("per_page", "2")], &sort, &schema, &opts).unwrap();
    let page1 = page_of(&dataset, &q, &sort, &schema, 4);
    assert_eq!(ids_of(&page1), vec![4, 3]);
    // last page is [2, 1]; the row before it is 3.
    assert_eq!(page1.meta.last_cursor.as_deref().map(decode_id), Some(3));
    let last = page1.meta.last_cursor.as_deref().unwrap();
    let ql = parse_cursor_params(
        &[("per_page", "2"), ("cursor", last)],
        &sort,
        &schema,
        &opts,
    )
    .unwrap();
    assert_eq!(
        ids_of(&page_of(&dataset, &ql, &sort, &schema, 4)),
        vec![2, 1]
    );
}

#[test]
fn prev_page_also_computes_last_cursor() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();
    let dataset = five_rows();
    // Rows before id=3 in DESC list order are [5, 4].
    let tok = CursorToken {
        col: "created_at".to_owned(),
        val: json!("2026-02-01T12:00:00Z"),
        id: json!(3),
    }
    .encode()
    .unwrap();
    let q = parse_cursor_params(
        &[("per_page", "2"), ("cursor", &tok), ("direction", "prev")],
        &sort,
        &schema,
        &opts,
    )
    .unwrap();
    let page = page_of(&dataset, &q, &sort, &schema, 5);
    assert_eq!(ids_of(&page), vec![5, 4]);
    assert_eq!(page.meta.direction, CursorDirection::Prev);
    assert_eq!(page.meta.next_cursor.as_deref().map(decode_id), Some(4));
    assert_eq!(page.meta.prev_cursor.as_deref().map(decode_id), Some(5));
    assert_eq!(page.meta.last_cursor.as_deref().map(decode_id), Some(2));
}

#[test]
fn missing_boundary_rows_is_an_error_not_a_silent_null() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();
    let q = parse_cursor_params(&[("per_page", "2")], &sort, &schema, &opts).unwrap();
    let rows = simulate_fetch(&five_rows(), &q, &sort, "id");
    let err = CursorPaginator::paginate_rows(rows.clone(), None, &q, &schema, Some(5)).unwrap_err();
    assert_eq!(err.to_json_body("r")["error_code"], json!(10010));
    // Not needed when total unknown or fits one page.
    assert!(CursorPaginator::paginate_rows(rows.clone(), None, &q, &schema, None).is_ok());
    assert!(CursorPaginator::paginate_rows(rows, None, &q, &schema, Some(2)).is_ok());
}

#[test]
fn cursor_zero_in_any_digit_form_is_the_first_page_with_no_keyset_where() {
    let schema = sample_schema();
    let sort = default_sort();
    let opts = CursorOptions::default();
    for zero in ["0", "00", "000", " 0 "] {
        let q = parse_cursor_params(
            &[("cursor", zero), ("per_page", "3")],
            &sort,
            &schema,
            &opts,
        )
        .unwrap_or_else(|e| panic!("cursor={zero:?} must be the first page: {e}"));
        assert_eq!(q.cursor, None, "cursor={zero:?}");
        assert_eq!(q.per_page, 3);
        let plan =
            CursorPaginator::compile_keyset(&q, &sort, &schema, DbDialect::Postgres).unwrap();
        assert_eq!(
            plan.where_clause, None,
            "cursor={zero:?} adds no keyset WHERE"
        );
    }
    // Not a zero: still decoded as a token (and rejected when malformed).
    let err = parse_cursor_params(&[("cursor", "01")], &sort, &schema, &opts).unwrap_err();
    assert_eq!(err.status_code(), 422);
}

// ---------------------------------------------------------------------------
// SPAPI-68: NULL cursor values. The keyset treats NULL as the largest value (PostgreSQL's
// default order, and the in-memory store's): last ascending, first descending.
// ---------------------------------------------------------------------------

fn nullable_schema() -> TableSchema {
    TableSchema::new("invoices")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("amount", ColumnType::Decimal))
        .column(ColumnDef::new("code", ColumnType::String).nullable(false))
}

fn keyset_query(
    col: &str,
    val: serde_json::Value,
    id: i64,
    direction: CursorDirection,
) -> sp_api_rust::query::cursor::CursorQuery {
    sp_api_rust::query::cursor::CursorQuery {
        cursor: Some(CursorToken {
            col: col.to_owned(),
            val,
            id: json!(id),
        }),
        direction,
        cursor_column: col.to_owned(),
        per_page: 2,
        include_total: false,
    }
}

fn sort_by(col: &str, order: SortOrder) -> SortSpec {
    SortSpec {
        column: col.to_owned(),
        order,
    }
}

#[test]
fn keyset_after_a_null_cursor_value_is_null_aware() {
    let schema = nullable_schema();
    // (sort order, direction) -> effective order: asc reads NULLs last, desc reads them first.
    let after_null_asc = "(amount IS NULL AND id > $1)";
    let after_null_desc = "(amount IS NOT NULL OR (amount IS NULL AND id < $1))";
    for (order, direction, want) in [
        (SortOrder::Asc, CursorDirection::Next, after_null_asc),
        (SortOrder::Desc, CursorDirection::Prev, after_null_asc),
        (SortOrder::Desc, CursorDirection::Next, after_null_desc),
        (SortOrder::Asc, CursorDirection::Prev, after_null_desc),
    ] {
        let q = keyset_query("amount", serde_json::Value::Null, 3, direction);
        let plan = CursorPaginator::compile_keyset(
            &q,
            &sort_by("amount", order),
            &schema,
            DbDialect::Postgres,
        )
        .unwrap();
        let wc = plan.where_clause.expect("a cursor WHERE");
        assert_eq!(wc.sql, want, "{order:?} {direction:?}");
        // No NULL is bound: `amount > NULL` would end paging.
        assert_eq!(wc.binds, vec![BindValue::Int(3)], "{order:?} {direction:?}");

        let sqlite = CursorPaginator::compile_keyset(
            &q,
            &sort_by("amount", order),
            &schema,
            DbDialect::Sqlite,
        )
        .unwrap();
        assert_eq!(
            sqlite.where_clause.unwrap().sql,
            want.replace("$1", "?"),
            "sqlite {order:?} {direction:?}"
        );
    }
}

#[test]
fn ascending_keyset_from_a_value_continues_into_nulls() {
    let schema = nullable_schema();
    // Effective ascending: the NULL rows come after every value.
    for (order, direction) in [
        (SortOrder::Asc, CursorDirection::Next),
        (SortOrder::Desc, CursorDirection::Prev),
    ] {
        let q = keyset_query("amount", json!(10), 3, direction);
        let wc = CursorPaginator::compile_keyset(
            &q,
            &sort_by("amount", order),
            &schema,
            DbDialect::Postgres,
        )
        .unwrap()
        .where_clause
        .unwrap();
        assert_eq!(
            wc.sql,
            "(amount > $1 OR (amount = $2 AND id > $3) OR amount IS NULL)"
        );
        assert_eq!(
            wc.binds,
            // Cursor values bind by their JSON type.
            vec![BindValue::Int(10), BindValue::Int(10), BindValue::Int(3)]
        );
    }
    // Effective descending: NULLs come before every value, so `<` already excludes them.
    for (order, direction) in [
        (SortOrder::Desc, CursorDirection::Next),
        (SortOrder::Asc, CursorDirection::Prev),
    ] {
        let q = keyset_query("amount", json!(10), 3, direction);
        let wc = CursorPaginator::compile_keyset(
            &q,
            &sort_by("amount", order),
            &schema,
            DbDialect::Postgres,
        )
        .unwrap()
        .where_clause
        .unwrap();
        assert_eq!(wc.sql, "(amount < $1 OR (amount = $2 AND id < $3))");
    }
    // A NOT NULL column keeps the plain keyset.
    let q = keyset_query("code", json!("b"), 3, CursorDirection::Next);
    let plan = CursorPaginator::compile_keyset(
        &q,
        &sort_by("code", SortOrder::Asc),
        &schema,
        DbDialect::Sqlite,
    )
    .unwrap();
    assert_eq!(
        plan.where_clause.unwrap().sql,
        "(code > ? OR (code = ? AND id > ?))"
    );
    assert_eq!(plan.order_by, "code ASC, id ASC");
}

#[test]
fn keyset_order_puts_nulls_last_ascending_on_every_dialect() {
    let schema = nullable_schema();
    for (dialect, asc, desc) in [
        (
            DbDialect::Postgres,
            "amount ASC, id ASC",
            "amount DESC, id DESC",
        ),
        (
            DbDialect::Sqlite,
            "amount ASC NULLS LAST, id ASC",
            "amount DESC NULLS FIRST, id DESC",
        ),
        (
            DbDialect::Mysql,
            "amount IS NULL ASC, amount ASC, id ASC",
            "amount IS NULL DESC, amount DESC, id DESC",
        ),
    ] {
        let first_page = sp_api_rust::query::cursor::CursorQuery {
            cursor: None,
            direction: CursorDirection::Next,
            cursor_column: "amount".to_owned(),
            per_page: 2,
            include_total: true,
        };
        let plan_asc = CursorPaginator::compile_keyset(
            &first_page,
            &sort_by("amount", SortOrder::Asc),
            &schema,
            dialect,
        )
        .unwrap();
        assert_eq!(plan_asc.order_by, asc, "{dialect:?}");
        let plan_desc = CursorPaginator::compile_keyset(
            &first_page,
            &sort_by("amount", SortOrder::Desc),
            &schema,
            dialect,
        )
        .unwrap();
        assert_eq!(plan_desc.order_by, desc, "{dialect:?}");

        // Reading backwards flips the whole order, NULL placement included.
        let prev = keyset_query("amount", json!(10), 3, CursorDirection::Prev);
        let plan_prev = CursorPaginator::compile_keyset(
            &prev,
            &sort_by("amount", SortOrder::Desc),
            &schema,
            dialect,
        )
        .unwrap();
        assert_eq!(plan_prev.order_by, asc, "{dialect:?} prev");

        // The last-page boundary reads the list from its end in the same NULL placement.
        let boundary = CursorPaginator::compile_last_boundary(
            &first_page,
            &sort_by("amount", SortOrder::Desc),
            &schema,
            dialect,
            Some(5),
        )
        .unwrap()
        .unwrap();
        assert_eq!(boundary.order_by, asc, "{dialect:?} boundary");
    }
}

/// Walk every page forward, then every page backward, with the in-memory keyset (the reference
/// the SQL plans above mirror): with NULL cursor values no row is skipped or repeated.
#[test]
fn in_memory_walk_over_null_cursor_values_sees_every_row_once() {
    use sp_api_rust::query::memory_eval::apply_keyset;

    let schema = nullable_schema();
    let rows = vec![
        json!({"id": 1, "amount": 5, "code": "a"}),
        json!({"id": 2, "amount": null, "code": "a"}),
        json!({"id": 3, "amount": 5, "code": "a"}),
        json!({"id": 4, "amount": null, "code": "a"}),
        json!({"id": 5, "amount": 1, "code": "a"}),
        json!({"id": 6, "amount": null, "code": "a"}),
    ];
    for order in [SortOrder::Asc, SortOrder::Desc] {
        let sort = sort_by("amount", order);
        for per_page in 1..=4u32 {
            let mut q = sp_api_rust::query::cursor::CursorQuery {
                cursor: None,
                direction: CursorDirection::Next,
                cursor_column: "amount".to_owned(),
                per_page,
                include_total: false,
            };
            let mut seen = Vec::new();
            let mut pages = Vec::new();
            loop {
                let fetched = apply_keyset(rows.clone(), &q, &sort, &schema).unwrap();
                let has_more = fetched.len() > per_page as usize;
                let page =
                    CursorPaginator::paginate_rows(fetched, None, &q, &schema, None).unwrap();
                seen.extend(ids_of(&page));
                pages.push(page.clone());
                if !has_more {
                    break;
                }
                q.cursor =
                    Some(CursorToken::decode(page.meta.next_cursor.as_deref().unwrap()).unwrap());
            }
            let mut sorted = seen.clone();
            sorted.sort_unstable();
            assert_eq!(
                sorted,
                vec![1, 2, 3, 4, 5, 6],
                "{order:?} per_page={per_page}: {seen:?}"
            );
            let expected = match order {
                SortOrder::Asc => vec![5, 1, 3, 2, 4, 6],
                SortOrder::Desc => vec![6, 4, 2, 3, 1, 5],
            };
            assert_eq!(seen, expected, "{order:?} per_page={per_page}");

            // prev from each page's first row returns the page before it.
            for pair in pages.windows(2) {
                let prev_q = sp_api_rust::query::cursor::CursorQuery {
                    cursor: Some(
                        CursorToken::decode(pair[1].meta.prev_cursor.as_deref().unwrap()).unwrap(),
                    ),
                    direction: CursorDirection::Prev,
                    cursor_column: "amount".to_owned(),
                    per_page,
                    include_total: false,
                };
                let fetched = apply_keyset(rows.clone(), &prev_q, &sort, &schema).unwrap();
                let page =
                    CursorPaginator::paginate_rows(fetched, None, &prev_q, &schema, None).unwrap();
                assert_eq!(
                    ids_of(&page),
                    ids_of(&pair[0]),
                    "{order:?} per_page={per_page} prev"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SPAPI-72: a forged NULL cursor on a NOT NULL column is rejected, not read as "restart".
// ---------------------------------------------------------------------------

#[test]
fn null_cursor_value_on_a_not_null_column_is_422_everywhere() {
    use sp_api_rust::query::memory_eval::apply_keyset;

    let schema = nullable_schema();
    for dialect in [DbDialect::Postgres, DbDialect::Mysql, DbDialect::Sqlite] {
        for direction in [CursorDirection::Next, CursorDirection::Prev] {
            let q = keyset_query("code", serde_json::Value::Null, 3, direction);
            let err = CursorPaginator::compile_keyset(
                &q,
                &sort_by("code", SortOrder::Asc),
                &schema,
                dialect,
            )
            .expect_err("NULL on a NOT NULL column is forged");
            assert_eq!(err.status_code(), 422, "{dialect:?} {direction:?}");
            assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
            assert!(err.to_string().contains("Invalid cursor token"), "{err}");
        }
    }
    // The in-memory store refuses it too.
    let q = keyset_query("code", serde_json::Value::Null, 3, CursorDirection::Next);
    let err = apply_keyset(vec![], &q, &sort_by("code", SortOrder::Asc), &schema).unwrap_err();
    assert_eq!(err.status_code(), 422);

    // A null primary key in the token is forged for any column.
    let mut q = keyset_query("amount", json!(1), 3, CursorDirection::Next);
    q.cursor.as_mut().unwrap().id = serde_json::Value::Null;
    let err = CursorPaginator::compile_keyset(
        &q,
        &sort_by("amount", SortOrder::Asc),
        &schema,
        DbDialect::Sqlite,
    )
    .unwrap_err();
    assert_eq!(err.status_code(), 422);

    // A NULL value on a nullable column stays valid.
    let q = keyset_query("amount", serde_json::Value::Null, 3, CursorDirection::Next);
    assert!(
        CursorPaginator::compile_keyset(
            &q,
            &sort_by("amount", SortOrder::Asc),
            &schema,
            DbDialect::Sqlite,
        )
        .is_ok()
    );
}

#[test]
fn parse_cursor_params_rejects_a_forged_null_token_on_a_not_null_column() {
    use sp_api_rust::query::cursor::{CursorOptions, parse_cursor_params};

    let schema = nullable_schema();
    let token = CursorToken {
        col: "code".to_owned(),
        val: serde_json::Value::Null,
        id: json!(3),
    }
    .encode()
    .unwrap();
    let err = parse_cursor_params(
        &[("cursor_column", "code"), ("cursor", token.as_str())],
        &sort_by("code", SortOrder::Asc),
        &schema,
        &CursorOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.status_code(), 422);
}

/// A schema may declare the cursor column NOT NULL (the usual `created_at` with a default) so
/// the compiler emits the plain `(created_at, id)` order and keyset: no `IS NULL` / `NULLS`
/// clause, so a `(created_at, id)` index serves the query on every dialect.
#[test]
fn not_null_cursor_column_compiles_index_friendly_order_and_keyset() {
    let schema = TableSchema::new("events")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("created_at", ColumnType::DateTime).nullable(false));
    for dialect in [DbDialect::Postgres, DbDialect::Mysql, DbDialect::Sqlite] {
        for (order, dir) in [(SortOrder::Desc, "DESC"), (SortOrder::Asc, "ASC")] {
            let q = keyset_query(
                "created_at",
                json!("2026-12-03T10:00:00.000000Z"),
                3,
                CursorDirection::Next,
            );
            let plan = CursorPaginator::compile_keyset(
                &q,
                &sort_by("created_at", order),
                &schema,
                dialect,
            )
            .unwrap();
            assert_eq!(
                plan.order_by,
                format!("created_at {dir}, id {dir}"),
                "{dialect:?}"
            );
            let sql = plan.where_clause.unwrap().sql;
            assert!(!sql.contains("IS NULL"), "{dialect:?}: {sql}");
        }
    }
    // The nullable default keeps the NULL-aware shapes (documented cost: no index use on MySQL).
    let nullable = TableSchema::new("events")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("created_at", ColumnType::DateTime));
    let q = keyset_query(
        "created_at",
        serde_json::Value::Null,
        3,
        CursorDirection::Next,
    );
    let plan = CursorPaginator::compile_keyset(
        &q,
        &sort_by("created_at", SortOrder::Desc),
        &nullable,
        DbDialect::Mysql,
    )
    .unwrap();
    assert_eq!(
        plan.order_by,
        "created_at IS NULL DESC, created_at DESC, id DESC"
    );
}
