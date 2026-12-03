//! SPAPI-67: `DateTime` columns compare and sort as instants, not as strings.
//!
//! The in-memory store stamps fixed-precision UTC (`YYYY-MM-DDTHH:MM:SS.ffffffZ`, the format
//! Laravel serializes dates in), and the query engine parses `DateTime` values (offset forms,
//! no-offset forms read as UTC, date-only as midnight UTC) in filters, sort and the keyset
//! cursor, as a database `timestamp` column would.

use serde_json::{Value, json};
use sp_api_rust::crud::service::{InMemoryRecordStore, ListOptions, RecordService};
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::error::{HttpErrorCode, SpApiError};
use sp_api_rust::helpers::{apply_request_filters, paginate_query};
use sp_api_rust::query::catalog::DbDialect;
use sp_api_rust::query::compiler::BindValue;
use sp_api_rust::query::cursor::{
    CursorDirection, CursorOptions, CursorPaginator, CursorQuery, CursorToken,
};
use sp_api_rust::query::memory_eval::{apply_keyset, row_matches, sort_rows};
use sp_api_rust::query::select::{SortOrder, SortSpec};
use sp_api_rust::schema::{ColumnDef, ColumnType, TableRegistry, TableSchema};

fn events_schema() -> TableSchema {
    TableSchema::new("events")
        .column(ColumnDef::new("id", ColumnType::Integer))
        .column(ColumnDef::new("name", ColumnType::String))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime))
        // Client-writable date columns.
        .column(ColumnDef::new("due_at", ColumnType::DateTime))
        .column(ColumnDef::new("due_on", ColumnType::Date))
}

fn ids(rows: &[Value]) -> Vec<i64> {
    rows.iter().map(|r| r["id"].as_i64().unwrap()).collect()
}

fn assert_422(err: &SpApiError, needle: &str) {
    assert_eq!(err.status_code(), 422, "unexpected status for `{err}`");
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    assert!(
        err.to_string().contains(needle),
        "message `{err}` should mention `{needle}`"
    );
}

fn offset_seed() -> Vec<Value> {
    vec![
        json!({"id": 1, "name": "a", "created_at": "2026-12-03T10:30:00Z"}),
        json!({"id": 2, "name": "b", "created_at": "2026-12-03T09:59:59Z"}),
        json!({"id": 3, "name": "c", "created_at": "2026-12-03T10:00:00.000000Z"}),
        // 10:30:00Z written with a -05:00 offset.
        json!({"id": 4, "name": "d", "created_at": "2026-12-03T05:30:00-05:00"}),
        json!({"id": 5, "name": "e", "created_at": "2026-12-02T23:59:59.999999Z"}),
        json!({"id": 6, "name": "f", "created_at": null}),
    ]
}

fn matching_ids(rows: &[Value], params: &[(&str, &str)]) -> Vec<i64> {
    let schema = events_schema();
    let q = apply_request_filters(params, &schema, None, DbDialect::Postgres, 3, false, None)
        .unwrap_or_else(|e| panic!("{params:?} should parse: {e}"));
    let expr = q.filter.expect("a filter");
    rows.iter()
        .filter(|row| row_matches(&expr, row, &schema).unwrap())
        .map(|r| r["id"].as_i64().unwrap())
        .collect()
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

#[test]
fn comparison_filters_with_an_offset_compare_instants() {
    let rows = offset_seed();
    // 17:00+07:00 is 10:00Z.
    assert_eq!(
        matching_ids(&rows, &[("created_at", "gte.2026-12-03T17:00:00+07:00")]),
        vec![1, 3, 4]
    );
    assert_eq!(
        matching_ids(&rows, &[("created_at", "gt.2026-12-03T17:00:00+07:00")]),
        vec![1, 4]
    );
    assert_eq!(
        matching_ids(&rows, &[("created_at", "lt.2026-12-03T17:00:00+07:00")]),
        vec![2, 5]
    );
    assert_eq!(
        matching_ids(&rows, &[("created_at", "lte.2026-12-03T17:00:00+07:00")]),
        vec![2, 3, 5]
    );
    // Equality is on the instant, whatever the textual form on either side.
    assert_eq!(
        matching_ids(&rows, &[("created_at", "eq.2026-12-03T17:30:00+07:00")]),
        vec![1, 4]
    );
    assert_eq!(
        matching_ids(&rows, &[("created_at", "neq.2026-12-03T10:30:00Z")]),
        vec![2, 3, 5]
    );
    assert_eq!(
        matching_ids(
            &rows,
            &[(
                "created_at",
                "in.(2026-12-03T10:00:00Z,2026-12-03T11:59:59+02:00)"
            )]
        ),
        vec![2, 3]
    );
    assert_eq!(
        matching_ids(
            &rows,
            &[(
                "created_at",
                "between.2026-12-03T16:00:00+07:00,2026-12-03T17:00:00+07:00"
            )]
        ),
        vec![2, 3]
    );
}

#[test]
fn date_only_and_no_offset_filter_values_are_read_as_utc() {
    let rows = offset_seed();
    // Date-only: midnight UTC, as a database casts `'2026-12-03'` to a timestamp.
    assert_eq!(
        matching_ids(&rows, &[("created_at", "gte.2026-12-03")]),
        vec![1, 2, 3, 4]
    );
    assert_eq!(
        matching_ids(&rows, &[("created_at", "lt.2026-12-03")]),
        vec![5]
    );
    // No offset (space or `T` separator): UTC.
    assert_eq!(
        matching_ids(&rows, &[("created_at", "eq.2026-12-03 10:30:00")]),
        vec![1, 4]
    );
    assert_eq!(
        matching_ids(&rows, &[("created_at", "eq.2026-12-03T10:00:00")]),
        vec![3]
    );
}

#[test]
fn date_operators_take_the_utc_date_of_an_offset_row_value() {
    let rows = vec![
        // 2026-12-04T02:00:00Z
        json!({"id": 1, "created_at": "2026-12-03T21:00:00-05:00"}),
        json!({"id": 2, "created_at": "2026-12-03T23:00:00Z"}),
    ];
    assert_eq!(
        matching_ids(&rows, &[("created_at", "date_eq.2026-12-04")]),
        vec![1]
    );
    assert_eq!(
        matching_ids(&rows, &[("created_at", "date_lt.2026-12-04")]),
        vec![2]
    );
}

#[test]
fn invalid_datetime_filter_values_return_422_in_both_evaluators() {
    let schema = events_schema();
    for raw in [
        "gte.soon",
        "eq.2026-13-01T00:00:00Z",
        "lt.2026-12-03T25:00:00Z",
        "in.(2026-12-03T10:00:00Z,nope)",
        "between.2026-12-03,later",
    ] {
        let err = apply_request_filters(
            &[("created_at", raw)],
            &schema,
            None,
            DbDialect::Postgres,
            3,
            false,
            None,
        )
        .expect_err(raw);
        assert_422(&err, "Invalid datetime filter value");
    }

    // The in-memory evaluator returns the same error (it shares the coercion).
    let expr = sp_api_rust::query::parser::FilterExpr::Condition(
        sp_api_rust::query::parser::FilterCondition {
            relation: None,
            column: "created_at".to_owned(),
            operator: sp_api_rust::query::catalog::FilterOperator::Gte,
            negated: false,
            quantifier: None,
            values: vec!["soon".to_owned()],
        },
    );
    let err = sp_api_rust::query::memory_eval::validate_filter(&expr, &schema).unwrap_err();
    assert_422(&err, "Invalid datetime filter value `soon`");
}

#[test]
fn sql_binds_for_datetime_filters_are_normalized_utc() {
    let schema = events_schema();
    let q = apply_request_filters(
        &[("created_at", "gte.2026-12-03T17:00:00+07:00")],
        &schema,
        None,
        DbDialect::Postgres,
        3,
        false,
        None,
    )
    .unwrap();
    let wc = q.where_clause.expect("a where clause");
    assert_eq!(
        wc.binds,
        vec![BindValue::String("2026-12-03T10:00:00.000000Z".to_owned())]
    );

    // Non-datetime columns keep their raw string.
    let q = apply_request_filters(
        &[("name", "gte.2026-12-03T17:00:00+07:00")],
        &schema,
        None,
        DbDialect::Postgres,
        3,
        false,
        None,
    )
    .unwrap();
    assert_eq!(
        q.where_clause.unwrap().binds,
        vec![BindValue::String("2026-12-03T17:00:00+07:00".to_owned())]
    );
}

// ---------------------------------------------------------------------------
// Sort
// ---------------------------------------------------------------------------

#[test]
fn sub_second_values_sort_by_instant_not_text() {
    let schema = events_schema();
    // jiff drops trailing fractional zeros: `.12345Z` is 123450us, before `.123451Z`.
    let mut rows = vec![
        json!({"id": 1, "created_at": "2026-12-03T10:00:00.123451Z"}),
        json!({"id": 2, "created_at": "2026-12-03T10:00:00.12345Z"}),
        json!({"id": 3, "created_at": "2026-12-03T10:00:00Z"}),
        json!({"id": 4, "created_at": "2026-12-03T17:00:00.5+07:00"}),
        json!({"id": 5, "created_at": null}),
    ];
    sort_rows(
        &mut rows,
        &SortSpec {
            column: "created_at".to_owned(),
            order: SortOrder::Asc,
        },
        &schema,
    );
    assert_eq!(ids(&rows), vec![3, 2, 1, 4, 5]);

    sort_rows(
        &mut rows,
        &SortSpec {
            column: "created_at".to_owned(),
            order: SortOrder::Desc,
        },
        &schema,
    );
    assert_eq!(ids(&rows), vec![5, 4, 1, 2, 3]);
}

#[test]
fn string_columns_still_sort_as_text() {
    let schema = events_schema();
    let mut rows = vec![
        json!({"id": 1, "name": "2026-12-03T10:00:00.123451Z"}),
        json!({"id": 2, "name": "2026-12-03T10:00:00.12345Z"}),
    ];
    sort_rows(
        &mut rows,
        &SortSpec {
            column: "name".to_owned(),
            order: SortOrder::Asc,
        },
        &schema,
    );
    assert_eq!(ids(&rows), vec![1, 2]);
}

// ---------------------------------------------------------------------------
// Keyset
// ---------------------------------------------------------------------------

/// Ties (the same instant in different textual forms) and sub-second neighbours.
fn tie_seed() -> Vec<Value> {
    vec![
        json!({"id": 1, "created_at": "2026-12-03T10:00:00.12345Z"}),
        json!({"id": 2, "created_at": "2026-12-03T10:00:00.123451Z"}),
        json!({"id": 3, "created_at": "2026-12-03T10:00:00.123450Z"}),
        json!({"id": 4, "created_at": "2026-12-03T17:00:00.12345+07:00"}),
        json!({"id": 5, "created_at": "2026-12-03T10:00:00.9Z"}),
        json!({"id": 6, "created_at": "2026-12-03T10:00:00Z"}),
        json!({"id": 7, "created_at": "2026-12-03T10:00:00.000000Z"}),
    ]
}

fn walk(order: &str, per_page: &str) -> Vec<i64> {
    let schema = events_schema();
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..20 {
        let mut params: Vec<(&str, &str)> = vec![
            ("sortby", "created_at"),
            ("order", order),
            ("per_page", per_page),
        ];
        if let Some(ref c) = cursor {
            params.push(("cursor", c));
        }
        let plan = paginate_query(
            &params,
            &schema,
            None,
            DbDialect::Postgres,
            3,
            false,
            None,
            &CursorOptions::default(),
        )
        .unwrap();
        let fetched = apply_keyset(
            tie_seed(),
            &plan.cursor_query,
            &plan.list_query.sort,
            &schema,
        )
        .unwrap();
        let page =
            CursorPaginator::paginate_rows(fetched, Some(&[]), &plan.cursor_query, &schema, None)
                .unwrap();
        if page.rows.is_empty() {
            break;
        }
        out.extend(ids(&page.rows));
        cursor = page.meta.next_cursor;
    }
    out
}

#[test]
fn keyset_paging_over_sub_second_ties_never_skips_or_repeats() {
    // asc instants: 6=7 (10:00:00), 1=3=4 (.12345), 2 (.123451), 5 (.9); ties by id.
    let asc = vec![6, 7, 1, 3, 4, 2, 5];
    let mut desc = asc.clone();
    desc.reverse();
    for per_page in ["1", "2", "3"] {
        assert_eq!(walk("asc", per_page), asc, "asc per_page={per_page}");
        assert_eq!(walk("desc", per_page), desc, "desc per_page={per_page}");
    }
}

#[test]
fn keyset_prev_over_sub_second_ties_returns_the_rows_before_the_cursor() {
    let schema = events_schema();
    // Cursor on row 3 (.123450Z): asc rows before it are 6, 7, 1.
    let tok = CursorToken {
        col: "created_at".to_owned(),
        val: json!("2026-12-03T10:00:00.123450Z"),
        id: json!(3),
    };
    let q = CursorQuery {
        cursor: Some(tok),
        direction: CursorDirection::Prev,
        cursor_column: "created_at".to_owned(),
        per_page: 10,
        include_total: false,
    };
    let sort = SortSpec {
        column: "created_at".to_owned(),
        order: SortOrder::Asc,
    };
    let fetched = apply_keyset(tie_seed(), &q, &sort, &schema).unwrap();
    let page = CursorPaginator::paginate_rows(fetched, None, &q, &schema, None).unwrap();
    assert_eq!(ids(&page.rows), vec![6, 7, 1]);
}

#[test]
fn forged_cursor_with_an_invalid_datetime_returns_the_same_422_in_both_evaluators() {
    let schema = events_schema();
    let q = CursorQuery {
        cursor: Some(CursorToken {
            col: "created_at".to_owned(),
            val: json!("yesterday-ish"),
            id: json!(3),
        }),
        direction: CursorDirection::Next,
        cursor_column: "created_at".to_owned(),
        per_page: 2,
        include_total: false,
    };
    let sort = SortSpec {
        column: "created_at".to_owned(),
        order: SortOrder::Desc,
    };
    let sql_err =
        CursorPaginator::compile_keyset(&q, &sort, &schema, DbDialect::Postgres).unwrap_err();
    let mem_err = apply_keyset(tie_seed(), &q, &sort, &schema).unwrap_err();
    assert_422(&sql_err, "Invalid cursor token");
    assert_eq!(mem_err.to_string(), sql_err.to_string());
    assert_eq!(mem_err.error_code(), sql_err.error_code());
}

#[test]
fn compile_keyset_binds_a_normalized_datetime_cursor_value() {
    let schema = events_schema();
    let q = CursorQuery {
        cursor: Some(CursorToken {
            col: "created_at".to_owned(),
            val: json!("2026-12-03T17:00:00.12345+07:00"),
            id: json!(4),
        }),
        direction: CursorDirection::Next,
        cursor_column: "created_at".to_owned(),
        per_page: 2,
        include_total: false,
    };
    let sort = SortSpec {
        column: "created_at".to_owned(),
        order: SortOrder::Desc,
    };
    let plan = CursorPaginator::compile_keyset(&q, &sort, &schema, DbDialect::Postgres).unwrap();
    let wc = plan.where_clause.unwrap();
    let ts = BindValue::String("2026-12-03T10:00:00.123450Z".to_owned());
    assert_eq!(wc.binds, vec![ts.clone(), ts, BindValue::Int(4)]);
}

// ---------------------------------------------------------------------------
// Service: stamps and end-to-end paging
// ---------------------------------------------------------------------------

fn is_fixed_utc(s: &str) -> bool {
    // YYYY-MM-DDTHH:MM:SS.ffffffZ
    let b = s.as_bytes();
    b.len() == 27
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'.',
            26 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

fn service() -> RecordService<InMemoryRecordStore> {
    let mut registry = TableRegistry::default();
    registry.register_table(events_schema());
    RecordService::new(InMemoryRecordStore::new(), registry)
}

#[tokio::test]
async fn the_service_stamps_fixed_precision_utc() {
    let svc = service();
    let opts = WriteOptions::trusted();
    let created = svc
        .create("events", json!({"name": "a"}), &opts)
        .await
        .unwrap();
    let created_at = created["created_at"].as_str().unwrap();
    let updated_at = created["updated_at"].as_str().unwrap();
    assert!(is_fixed_utc(created_at), "{created_at}");
    assert!(is_fixed_utc(updated_at), "{updated_at}");

    let id = created["id"].clone();
    let updated = svc
        .update("events", &id, json!({"name": "b"}), &opts, None)
        .await
        .unwrap();
    let updated_at = updated["updated_at"].as_str().unwrap();
    assert!(is_fixed_utc(updated_at), "{updated_at}");
}

#[tokio::test]
async fn service_list_filters_sorts_and_pages_datetime_as_instants() {
    let svc = service();
    let opts = WriteOptions {
        override_timestamps: true,
        ..WriteOptions::trusted()
    };
    for row in tie_seed() {
        let mut payload = row.clone();
        payload["name"] = json!(format!("n{}", row["id"]));
        svc.create("events", payload, &opts).await.unwrap();
    }

    let list_opts = ListOptions::default();
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let mut params: Vec<(&str, &str)> = vec![
            ("sortby", "created_at"),
            ("order", "asc"),
            ("per_page", "2"),
            ("created_at", "gte.2026-12-03T17:00:00+07:00"),
        ];
        if let Some(ref c) = cursor {
            params.push(("cursor", c));
        }
        let page = svc
            .list("events", &params, &opts, &list_opts)
            .await
            .unwrap();
        if page.rows.is_empty() {
            break;
        }
        seen.extend(ids(&page.rows));
        cursor = page.meta.next_cursor;
    }
    assert_eq!(seen, vec![6, 7, 1, 3, 4, 2, 5]);

    let err = svc
        .list(
            "events",
            &[("created_at", "gte.not-a-date")],
            &opts,
            &list_opts,
        )
        .await
        .unwrap_err();
    assert_422(&err, "Invalid datetime filter value");
}

// ---------------------------------------------------------------------------
// Review fixes: write validation (I1) and non-string cursor values (M4)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn writing_a_non_date_to_a_date_column_is_422_even_when_trusted() {
    let svc = service();
    for opts in [
        WriteOptions::trusted(),
        WriteOptions {
            override_timestamps: true,
            ..WriteOptions::trusted()
        },
    ] {
        for (field, bad) in [
            ("due_at", json!("tbd")),
            ("due_at", json!("2026-13-01T00:00:00Z")),
            ("due_at", json!(5)),
            ("due_on", json!("someday")),
            ("created_at", json!("yesterday-ish")),
        ] {
            if field == "created_at" && !opts.override_timestamps {
                continue; // stripped from the payload without override_timestamps
            }
            let err = svc
                .create("events", json!({"name": "x", field: bad}), &opts)
                .await
                .expect_err(&format!("{field}={bad} must be refused"));
            assert_eq!(err.status_code(), 422, "{field}={bad}");
            assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
            let body = err.to_json_body("req");
            assert_eq!(body["error_code"], 10004);
            assert_eq!(
                body["errors"][field],
                json!([format!("The {field} field must be a valid date.")]),
                "{field}={bad}"
            );
        }
    }

    // Updates are validated too.
    let opts = WriteOptions::trusted();
    let created = svc
        .create("events", json!({"name": "ok"}), &opts)
        .await
        .unwrap();
    let err = svc
        .update(
            "events",
            &created["id"],
            json!({"due_at": "tbd"}),
            &opts,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
}

#[tokio::test]
async fn valid_date_values_in_any_accepted_form_are_written_and_page_cleanly() {
    let svc = service();
    let opts = WriteOptions::trusted();
    let values = [
        "2026-12-03T17:00:00.12345+07:00", // 10:00:00.12345Z
        "2026-12-03T10:00:00.123451Z",
        "2026-12-03 10:00:00",
        "2026-12-03",
        "2026-12-03T10:00:00.123450Z",
        "2026-12-03T10:00:00.9Z",
    ];
    for v in values {
        svc.create(
            "events",
            json!({"name": "n", "due_at": v, "due_on": "2026-12-03"}),
            &opts,
        )
        .await
        .unwrap_or_else(|e| panic!("{v} should be accepted: {e}"));
    }

    // ids 1..=6 in insert order; asc by instant: 4 (00:00), 3 (10:00), 1=5 (.12345), 2, 6.
    let list_opts = ListOptions::default();
    for (order, expected) in [
        ("asc", vec![4, 3, 1, 5, 2, 6]),
        ("desc", vec![6, 2, 5, 1, 3, 4]),
    ] {
        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..10 {
            let mut params: Vec<(&str, &str)> =
                vec![("sortby", "due_at"), ("order", order), ("per_page", "2")];
            if let Some(ref c) = cursor {
                params.push(("cursor", c));
            }
            let page = svc
                .list("events", &params, &opts, &list_opts)
                .await
                .unwrap();
            if page.rows.is_empty() {
                break;
            }
            seen.extend(ids(&page.rows));
            cursor = page.meta.next_cursor;
        }
        assert_eq!(seen, expected, "order {order}");
    }
}

#[test]
fn forged_non_string_cursor_values_on_a_datetime_column_return_422_in_both_evaluators() {
    let schema = events_schema();
    let sort = SortSpec {
        column: "created_at".to_owned(),
        order: SortOrder::Desc,
    };
    for val in [json!(5), json!(true), json!(1.5)] {
        for direction in [CursorDirection::Next, CursorDirection::Prev] {
            let q = CursorQuery {
                cursor: Some(CursorToken {
                    col: "created_at".to_owned(),
                    val: val.clone(),
                    id: json!(3),
                }),
                direction,
                cursor_column: "created_at".to_owned(),
                per_page: 2,
                include_total: false,
            };
            let sql_err = CursorPaginator::compile_keyset(&q, &sort, &schema, DbDialect::Postgres)
                .expect_err(&format!("{val} must be refused"));
            let mem_err = apply_keyset(tie_seed(), &q, &sort, &schema).unwrap_err();
            assert_422(
                &sql_err,
                "Invalid cursor token: cursor value is not a valid datetime",
            );
            assert_eq!(mem_err.to_string(), sql_err.to_string());
            assert_eq!(mem_err.error_code(), sql_err.error_code());
        }
    }

    // A NULL cursor value stays valid (NULL rows page through the NULL tie-break).
    let q = CursorQuery {
        cursor: Some(CursorToken {
            col: "created_at".to_owned(),
            val: Value::Null,
            id: json!(3),
        }),
        direction: CursorDirection::Next,
        cursor_column: "created_at".to_owned(),
        per_page: 2,
        include_total: false,
    };
    assert!(CursorPaginator::compile_keyset(&q, &sort, &schema, DbDialect::Postgres).is_ok());
    assert!(apply_keyset(tie_seed(), &q, &sort, &schema).is_ok());
}

// ---------------------------------------------------------------------------
// SPAPI-68: DateTime binds in each database's form
// ---------------------------------------------------------------------------

fn filter_binds(column: &str, raw: &str, dialect: DbDialect) -> Vec<BindValue> {
    apply_request_filters(
        &[(column, raw)],
        &events_schema(),
        None,
        dialect,
        3,
        false,
        None,
    )
    .unwrap()
    .where_clause
    .expect("a where clause")
    .binds
}

fn s(v: &str) -> BindValue {
    BindValue::String(v.to_owned())
}

#[test]
fn datetime_filter_binds_use_each_dialects_text_form() {
    for (raw, pg, mysql, sqlite) in [
        (
            "gte.2026-12-03T17:00:00+07:00",
            "2026-12-03T10:00:00.000000Z",
            "2026-12-03 10:00:00.000000",
            "2026-12-03 10:00:00",
        ),
        (
            "lt.2026-12-03T17:00:00.5+07:00",
            "2026-12-03T10:00:00.500000Z",
            "2026-12-03 10:00:00.500000",
            "2026-12-03 10:00:00.500",
        ),
        (
            "eq.2026-12-03 10:00:00.123456",
            "2026-12-03T10:00:00.123456Z",
            "2026-12-03 10:00:00.123456",
            "2026-12-03 10:00:00.123456",
        ),
        (
            "gt.2026-12-03",
            "2026-12-03T00:00:00.000000Z",
            "2026-12-03 00:00:00.000000",
            "2026-12-03 00:00:00",
        ),
    ] {
        assert_eq!(
            filter_binds("created_at", raw, DbDialect::Postgres),
            vec![s(pg)],
            "{raw}"
        );
        assert_eq!(
            filter_binds("created_at", raw, DbDialect::Mysql),
            vec![s(mysql)],
            "{raw}"
        );
        assert_eq!(
            filter_binds("created_at", raw, DbDialect::Sqlite),
            vec![s(sqlite)],
            "{raw}"
        );
    }
    // Lists and ranges too.
    assert_eq!(
        filter_binds(
            "created_at",
            "between.2026-12-03T00:00:00Z,2026-12-04T01:02:03.000004+01:00",
            DbDialect::Sqlite
        ),
        vec![s("2026-12-03 00:00:00"), s("2026-12-04 00:02:03.000004")]
    );
    assert_eq!(
        filter_binds(
            "created_at",
            "in.(2026-12-03T00:00:00Z,2026-12-04T00:00:00Z)",
            DbDialect::Mysql
        ),
        vec![
            s("2026-12-03 00:00:00.000000"),
            s("2026-12-04 00:00:00.000000")
        ]
    );
}

#[test]
fn datetime_cursor_binds_use_each_dialects_text_form() {
    let schema = events_schema();
    let sort = SortSpec {
        column: "created_at".to_owned(),
        order: SortOrder::Desc,
    };
    let q = CursorQuery {
        cursor: Some(CursorToken {
            col: "created_at".to_owned(),
            val: json!("2026-12-03T17:00:00.12345+07:00"),
            id: json!(4),
        }),
        direction: CursorDirection::Next,
        cursor_column: "created_at".to_owned(),
        per_page: 2,
        include_total: false,
    };
    for (dialect, want) in [
        (DbDialect::Postgres, "2026-12-03T10:00:00.123450Z"),
        (DbDialect::Mysql, "2026-12-03 10:00:00.123450"),
        (DbDialect::Sqlite, "2026-12-03 10:00:00.123450"),
    ] {
        let wc = CursorPaginator::compile_keyset(&q, &sort, &schema, dialect)
            .unwrap()
            .where_clause
            .unwrap();
        assert_eq!(
            wc.binds,
            vec![s(want), s(want), BindValue::Int(4)],
            "{dialect:?}"
        );
    }
}

/// SQLite compares the stored text: the bound form must sort like the instant it stands for
/// against Laravel's `Y-m-d H:i:s[.fraction]` text.
#[test]
fn sqlite_bind_text_sorts_like_the_instant() {
    let instants = [
        "2026-12-03T09:59:59.999999Z",
        "2026-12-03T10:00:00Z",
        "2026-12-03T10:00:00.000001Z",
        "2026-12-03T10:00:00.01Z",
        "2026-12-03T10:00:00.1Z",
        "2026-12-03T10:00:00.123Z",
        "2026-12-03T10:00:00.1234Z",
        "2026-12-03T10:00:00.5Z",
        "2026-12-03T10:00:01Z",
        "2026-12-04T00:00:00Z",
    ];
    let texts: Vec<String> = instants
        .iter()
        .map(
            |raw| match filter_binds("created_at", &format!("eq.{raw}"), DbDialect::Sqlite)[0] {
                BindValue::String(ref t) => t.clone(),
                ref other => panic!("{other:?}"),
            },
        )
        .collect();
    for pair in texts.windows(2) {
        assert!(
            pair[0] < pair[1],
            "`{}` must sort before `{}`",
            pair[0],
            pair[1]
        );
    }
    // Laravel's default stored text for a whole second is matched exactly.
    assert_eq!(texts[1], "2026-12-03 10:00:00");
}

#[test]
fn date_operators_validate_and_bind_the_date_on_every_dialect() {
    let schema = events_schema();
    for raw in [
        "date_eq.soon",
        "date_gt.2026-13-45",
        "date_lt.2026-02-30",
        "date_gte.12/03/2026",
        "not.date_eq.2026-12-3",
        "date_eq.2026-12-03Tgarbage",
        "date_gt.2026-12-03T",
    ] {
        for dialect in [DbDialect::Postgres, DbDialect::Mysql, DbDialect::Sqlite] {
            let err = apply_request_filters(
                &[("created_at", raw)],
                &schema,
                None,
                dialect,
                3,
                false,
                None,
            )
            .expect_err(raw);
            assert_422(&err, "Invalid date filter value");
        }
    }
    // The in-memory evaluator refuses the same values, with the same message.
    let expr = sp_api_rust::query::parser::FilterExpr::Condition(
        sp_api_rust::query::parser::FilterCondition {
            relation: None,
            column: "created_at".to_owned(),
            operator: sp_api_rust::query::catalog::FilterOperator::DateGt,
            negated: false,
            quantifier: None,
            values: vec!["2026-13-45".to_owned()],
        },
    );
    let err = sp_api_rust::query::memory_eval::validate_filter(&expr, &schema).unwrap_err();
    assert_422(&err, "Invalid date filter value `2026-13-45`");

    // The bound value is the date itself (the value's `YYYY-MM-DD` prefix, as in memory), so
    // no database applies the value's time or offset (SQLite's `DATE()` would).
    for dialect in [DbDialect::Postgres, DbDialect::Mysql, DbDialect::Sqlite] {
        assert_eq!(
            filter_binds("created_at", "date_eq.2026-12-03T23:00:00-05:00", dialect),
            vec![s("2026-12-03")],
            "{dialect:?}"
        );
        assert_eq!(
            filter_binds("due_on", "date_lte.2026-12-03", dialect),
            vec![s("2026-12-03")],
            "{dialect:?}"
        );
    }
}
