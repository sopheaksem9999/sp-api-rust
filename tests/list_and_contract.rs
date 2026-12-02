//! SPAPI-64: list handler and contract gate.
//!
//! Task 2 cases: the in-memory evaluator (`query::memory_eval`) over parsed filters, sort and
//! keyset cursor, driven through the same `apply_request_filters` / `paginate_query` entry points
//! the list handler uses.

use serde_json::{Value, json};
use sp_api_rust::error::{HttpErrorCode, SpApiError};
use sp_api_rust::helpers::{apply_request_filters, paginate_query};
use sp_api_rust::query::catalog::{DbDialect, FilterOperator};
use sp_api_rust::query::cursor::{
    CursorDirection, CursorOptions, CursorPaginator, CursorQuery, CursorToken,
};
use sp_api_rust::query::memory_eval::{
    apply_keyset, apply_last_boundary, row_matches, sort_rows, validate_filter,
};
use sp_api_rust::query::parser::{FilterCondition, FilterExpr};
use sp_api_rust::query::select::{SortOrder, SortSpec};
use sp_api_rust::schema::{ColumnDef, ColumnType, RelationDef, RelationKind, TableSchema};

fn customers_schema() -> TableSchema {
    TableSchema::new("customers")
        .column(ColumnDef::new("id", ColumnType::Integer))
        .column(ColumnDef::new("name", ColumnType::String))
        .column(ColumnDef::new("status", ColumnType::String))
        .column(ColumnDef::new("total", ColumnType::Decimal))
        .column(ColumnDef::new("notes", ColumnType::Text))
        .column(ColumnDef::new("active", ColumnType::Boolean))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .relation(RelationDef::new(
            "orders",
            RelationKind::HasMany,
            "orders",
            "customer_id",
            "id",
        ))
}

fn seed() -> Vec<Value> {
    vec![
        json!({"id": 1, "name": "Acme, Inc.", "status": "open", "total": 250, "notes": "vip", "active": true, "created_at": "2026-01-01T10:00:00Z"}),
        json!({"id": 2, "name": "Globex", "status": "closed", "total": 50, "notes": "", "active": false, "created_at": "2026-01-02T10:00:00Z"}),
        json!({"id": 3, "name": "Initech", "status": "open", "total": 100, "notes": null, "active": true, "created_at": "2026-01-02T10:00:00Z"}),
        json!({"id": 4, "name": "acme labs", "status": "open", "total": 500, "notes": "100% sure", "active": true, "created_at": "2026-01-03T09:00:00Z"}),
        json!({"id": 5, "name": "Umbrella", "status": "closed", "total": 499.5, "notes": "a_b", "active": false, "created_at": "2026-01-04T08:00:00Z"}),
        json!({"id": 6, "name": "Hooli", "status": "open", "total": null, "notes": "x", "active": null, "created_at": null}),
    ]
}

#[allow(clippy::result_large_err)]
fn parse(params: &[(&str, &str)]) -> Result<Option<FilterExpr>, SpApiError> {
    let schema = customers_schema();
    apply_request_filters(params, &schema, None, DbDialect::Sqlite, 3, false, None)
        .map(|q| q.filter)
}

fn matching_ids(params: &[(&str, &str)]) -> Vec<i64> {
    let schema = customers_schema();
    let filter = parse(params).unwrap_or_else(|e| panic!("params {params:?} should parse: {e}"));
    let Some(expr) = filter else {
        return seed().iter().map(|r| r["id"].as_i64().unwrap()).collect();
    };
    seed()
        .iter()
        .filter(|row| row_matches(&expr, row, &schema).expect("row_matches should succeed"))
        .map(|r| r["id"].as_i64().unwrap())
        .collect()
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

// ---------------------------------------------------------------------------
// ParsedListQuery.filter
// ---------------------------------------------------------------------------

#[test]
fn parsed_list_query_keeps_the_filter_tree_next_to_the_compiled_where() {
    let schema = customers_schema();
    let q = apply_request_filters(
        &[("status", "eq.open"), ("per_page", "2")],
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
    )
    .unwrap();
    assert!(q.where_clause.is_some());
    match q.filter {
        Some(FilterExpr::Condition(FilterCondition {
            ref column,
            operator: FilterOperator::Eq,
            ref values,
            ..
        })) => {
            assert_eq!(column, "status");
            assert_eq!(values, &vec!["open".to_owned()]);
        }
        other => panic!("expected an eq condition, got {other:?}"),
    }

    let none = apply_request_filters(
        &[("per_page", "2"), ("sortby", "name")],
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
    )
    .unwrap();
    assert_eq!(none.filter, None);
}

// ---------------------------------------------------------------------------
// Operators
// ---------------------------------------------------------------------------

#[test]
fn eq_and_neq() {
    assert_eq!(matching_ids(&[("status", "eq.closed")]), vec![2, 5]);
    assert_eq!(matching_ids(&[("id", "eq.3")]), vec![3]);
    // `<>` never matches NULL (SQL three-valued logic): row 6 has total NULL.
    assert_eq!(matching_ids(&[("total", "neq.100")]), vec![1, 2, 4, 5]);
    assert_eq!(matching_ids(&[("status", "not.eq.open")]), vec![2, 5]);
    // Explicit list on eq is an IN.
    assert_eq!(matching_ids(&[("id", "eq.(1,4)")]), vec![1, 4]);
}

#[test]
fn empty_in_list_matches_nothing_and_empty_not_in_matches_everything() {
    assert_eq!(matching_ids(&[("name", "in.()")]), Vec::<i64>::new());
    assert_eq!(matching_ids(&[("id", "not.in.()")]), vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(matching_ids(&[("id", "not_in.()")]), vec![1, 2, 3, 4, 5, 6]);

    // The SQL compiler agrees: no error, a constant-false / constant-true predicate.
    let schema = customers_schema();
    let q = apply_request_filters(
        &[("name", "in.()")],
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
    )
    .unwrap();
    assert_eq!(q.where_clause.unwrap().sql, "1 = 0");
    let q = apply_request_filters(
        &[("name", "not_in.()")],
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
    )
    .unwrap();
    assert_eq!(q.where_clause.unwrap().sql, "1 = 1");
}

#[test]
fn in_list_and_not_in() {
    assert_eq!(matching_ids(&[("id", "in.(1,2)")]), vec![1, 2]);
    assert_eq!(
        matching_ids(&[("name", r#"in.("Acme, Inc.",Hooli)"#)]),
        vec![1, 6]
    );
    // NOT IN never matches a NULL column.
    assert_eq!(matching_ids(&[("total", "not_in.(50,100)")]), vec![1, 4, 5]);
}

#[test]
fn numeric_comparisons_use_the_column_type() {
    assert_eq!(matching_ids(&[("total", "gte.100")]), vec![1, 3, 4, 5]);
    assert_eq!(matching_ids(&[("total", "lt.500")]), vec![1, 2, 3, 5]);
    assert_eq!(matching_ids(&[("total", "gt.499")]), vec![4, 5]);
    // Numeric, not lexicographic: "50" > "100" as strings but 50 < 100 as numbers.
    assert_eq!(matching_ids(&[("total", "lte.99")]), vec![2]);
    assert_eq!(matching_ids(&[("id", "gt.4")]), vec![5, 6]);
    // `not.` of a comparison is NOT(..), which is still NULL for a NULL column.
    assert_eq!(matching_ids(&[("total", "not.gt.100")]), vec![2, 3]);
}

#[test]
fn two_operators_on_one_column_via_and_group() {
    assert_eq!(
        matching_ids(&[("and", "(total.gte.100,total.lt.500)")]),
        vec![1, 3, 5]
    );
}

#[test]
fn quoted_value_with_comma() {
    assert_eq!(matching_ids(&[("name", r#"eq."Acme, Inc.""#)]), vec![1]);
    assert_eq!(
        matching_ids(&[("or", r#"(name.eq."Acme, Inc.",name.eq.Hooli)"#)]),
        vec![1, 6]
    );
}

#[test]
fn like_family() {
    // like: `*` is a `%` alias, case-sensitive.
    assert_eq!(matching_ids(&[("name", "like.Ac*")]), vec![1]);
    assert_eq!(matching_ids(&[("name", "like.%me%")]), vec![1, 4]);
    assert_eq!(matching_ids(&[("name", "like.H_oli")]), vec![6]);
    // ilike: case-insensitive.
    assert_eq!(matching_ids(&[("name", "ilike.*ACME*")]), vec![1, 4]);
    assert_eq!(
        matching_ids(&[("name", "not.ilike.*acme*")]),
        vec![2, 3, 5, 6]
    );
    assert_eq!(
        matching_ids(&[("name", "not_like.*Inc*")]),
        vec![2, 3, 4, 5, 6]
    );
    // contains / starts_with / ends_with wrap the value in `%`.
    assert_eq!(matching_ids(&[("name", "contains.lob")]), vec![2]);
    assert_eq!(matching_ids(&[("name", "starts_with.Um")]), vec![5]);
    assert_eq!(matching_ids(&[("name", "ends_with.labs")]), vec![4]);
    assert_eq!(
        matching_ids(&[("name", "not.starts_with.acme")]),
        vec![1, 2, 3, 5, 6]
    );
    assert_eq!(
        matching_ids(&[("name", "not_ends_with.x")]),
        vec![1, 3, 4, 5, 6]
    );
    assert_eq!(
        matching_ids(&[("name", "not.contains.o")]),
        vec![1, 3, 4, 5]
    );
    // NULL never matches LIKE nor NOT LIKE.
    assert_eq!(
        matching_ids(&[("notes", "not.contains.zzz")]),
        vec![1, 2, 4, 5, 6]
    );
    // Backslash escapes a wildcard (default LIKE escape).
    assert_eq!(matching_ids(&[("notes", r"like.100\%*")]), vec![4]);
    assert_eq!(matching_ids(&[("notes", r"like.a\_b")]), vec![5]);
    assert_eq!(matching_ids(&[("notes", "like.a_b")]), vec![5]);
}

#[test]
fn is_null_is_not_null_and_empty() {
    assert_eq!(matching_ids(&[("notes", "is.null")]), vec![3]);
    assert_eq!(
        matching_ids(&[("notes", "not.is.null")]),
        vec![1, 2, 4, 5, 6]
    );
    assert_eq!(
        matching_ids(&[("notes", "is_not.null")]),
        vec![1, 2, 4, 5, 6]
    );
    assert_eq!(matching_ids(&[("active", "is.true")]), vec![1, 3, 4]);
    assert_eq!(matching_ids(&[("active", "is.false")]), vec![2, 5]);
    // IS NOT TRUE includes NULL.
    assert_eq!(matching_ids(&[("active", "is_not.true")]), vec![2, 5, 6]);
    // A missing key is NULL.
    let schema = customers_schema();
    let expr = parse(&[("notes", "is.null")]).unwrap().unwrap();
    assert!(row_matches(&expr, &json!({"id": 9}), &schema).unwrap());
    // empty on a string column is NULL or ''; on other types just NULL.
    assert_eq!(matching_ids(&[("notes", "empty")]), vec![2, 3]);
    assert_eq!(matching_ids(&[("notes", "not_empty")]), vec![1, 4, 5, 6]);
    assert_eq!(matching_ids(&[("total", "empty")]), vec![6]);
}

#[test]
fn between_and_not_between() {
    assert_eq!(
        matching_ids(&[("total", "between.(100,500)")]),
        vec![1, 3, 4, 5]
    );
    assert_eq!(
        matching_ids(&[("total", "between.100,499.5")]),
        vec![1, 3, 5]
    );
    assert_eq!(matching_ids(&[("total", "not_between.(100,500)")]), vec![2]);
    assert_eq!(matching_ids(&[("total", "not.between.(100,500)")]), vec![2]);
}

#[test]
fn date_operators_compare_the_date_part() {
    assert_eq!(
        matching_ids(&[("created_at", "date_eq.2026-01-02")]),
        vec![2, 3]
    );
    assert_eq!(
        matching_ids(&[("created_at", "date_gte.2026-01-03")]),
        vec![4, 5]
    );
    assert_eq!(
        matching_ids(&[("created_at", "date_lt.2026-01-02")]),
        vec![1]
    );
    assert_eq!(
        matching_ids(&[("created_at", "not.date_eq.2026-01-02")]),
        vec![1, 4, 5]
    );
}

#[test]
fn nested_or_and_groups() {
    assert_eq!(
        matching_ids(&[("or", "(status.eq.closed,and(total.gte.100,total.lt.300))")]),
        vec![1, 2, 3, 5]
    );
    assert_eq!(
        matching_ids(&[
            ("status", "eq.open"),
            ("or", "(name.ilike.acme*,total.is.null)")
        ]),
        vec![1, 4, 6]
    );
    // NULL OR TRUE is TRUE; NULL OR FALSE is NULL (no match).
    assert_eq!(matching_ids(&[("or", "(total.gt.1000,id.eq.6)")]), vec![6]);
}

#[test]
fn quantified_conditions() {
    assert_eq!(
        matching_ids(&[("name", "like(any).{Ac*,Hoo*}")]),
        vec![1, 6]
    );
    assert_eq!(
        matching_ids(&[("name", "ilike(all).{*a*,*c*}")]),
        vec![1, 4]
    );
}

// ---------------------------------------------------------------------------
// Unsupported in-memory
// ---------------------------------------------------------------------------

#[test]
fn unsupported_operators_return_422_naming_the_operator() {
    let schema = customers_schema();
    let row = &seed()[0];
    for (value, op) in [
        ("regex.^A", "regex"),
        ("match.^A", "match"),
        ("imatch.^a", "imatch"),
        ("fts.acme", "fts"),
        ("plfts.acme", "plfts"),
        ("phfts.acme", "phfts"),
        ("wfts.acme", "wfts"),
        ("cs.{a}", "cs"),
        ("ov.{a}", "ov"),
        ("adj.[1,2)", "adj"),
    ] {
        // These only parse on Postgres; the evaluator still must reject them cleanly.
        let expr = apply_request_filters(
            &[("name", value)],
            &schema,
            None,
            DbDialect::Postgres,
            3,
            false,
            None,
        )
        .unwrap_or_else(|e| panic!("`{value}` should parse on postgres: {e}"))
        .filter
        .unwrap();
        let err = row_matches(&expr, row, &schema).unwrap_err();
        assert_422(&err, &format!("`{op}`"));
        assert_422(&err, "in-memory");
        let err = validate_filter(&expr, &schema).unwrap_err();
        assert_422(&err, &format!("`{op}`"));
    }
}

#[test]
fn unsupported_operator_is_reported_even_inside_a_group_that_short_circuits() {
    let schema = customers_schema();
    let expr = apply_request_filters(
        &[("or", "(id.eq.1,name.regex.^A)")],
        &schema,
        None,
        DbDialect::Postgres,
        3,
        false,
        None,
    )
    .unwrap()
    .filter
    .unwrap();
    // Row 1 already satisfies the first branch; the error must not depend on the data.
    let err = row_matches(&expr, &seed()[0], &schema).unwrap_err();
    assert_422(&err, "`regex`");
}

#[test]
fn relation_filters_return_422() {
    let schema = customers_schema();
    let expr = parse(&[("orders.total", "gt.10")]).unwrap().unwrap();
    let err = row_matches(&expr, &seed()[0], &schema).unwrap_err();
    assert_422(&err, "orders.total");
    assert_422(&err, "in-memory");
}

#[test]
fn unknown_column_and_invalid_typed_value_return_422() {
    let schema = customers_schema();
    let expr = FilterExpr::Condition(FilterCondition {
        relation: None,
        column: "nope".to_owned(),
        operator: FilterOperator::Eq,
        negated: false,
        quantifier: None,
        values: vec!["x".to_owned()],
    });
    assert_422(
        &row_matches(&expr, &seed()[0], &schema).unwrap_err(),
        "nope",
    );

    let expr = FilterExpr::Condition(FilterCondition {
        relation: None,
        column: "total".to_owned(),
        operator: FilterOperator::Gt,
        negated: false,
        quantifier: None,
        values: vec!["abc".to_owned()],
    });
    assert_422(&row_matches(&expr, &seed()[0], &schema).unwrap_err(), "abc");

    let empty_group = FilterExpr::Or(Vec::new());
    assert_eq!(
        row_matches(&empty_group, &seed()[0], &schema)
            .unwrap_err()
            .status_code(),
        422
    );
}

// ---------------------------------------------------------------------------
// Sort
// ---------------------------------------------------------------------------

#[test]
fn sort_ties_are_broken_by_primary_key_in_the_sort_direction() {
    let mut rows = seed();
    rows.reverse();
    sort_rows(
        &mut rows,
        &SortSpec {
            column: "status".to_owned(),
            order: SortOrder::Asc,
        },
        "id",
    );
    assert_eq!(ids(&rows), vec![2, 5, 1, 3, 4, 6]);

    sort_rows(
        &mut rows,
        &SortSpec {
            column: "status".to_owned(),
            order: SortOrder::Desc,
        },
        "id",
    );
    assert_eq!(ids(&rows), vec![6, 4, 3, 1, 5, 2]);
}

#[test]
fn null_sorts_last_ascending_and_first_descending() {
    let mut rows = seed();
    sort_rows(
        &mut rows,
        &SortSpec {
            column: "total".to_owned(),
            order: SortOrder::Asc,
        },
        "id",
    );
    assert_eq!(ids(&rows), vec![2, 3, 1, 5, 4, 6]);

    sort_rows(
        &mut rows,
        &SortSpec {
            column: "total".to_owned(),
            order: SortOrder::Desc,
        },
        "id",
    );
    assert_eq!(ids(&rows), vec![6, 4, 5, 1, 3, 2]);

    // Same-date created_at (rows 2 and 3) tie on the column, then the pk decides.
    sort_rows(
        &mut rows,
        &SortSpec {
            column: "created_at".to_owned(),
            order: SortOrder::Asc,
        },
        "id",
    );
    assert_eq!(ids(&rows), vec![1, 2, 3, 4, 5, 6]);
}

// ---------------------------------------------------------------------------
// Keyset
// ---------------------------------------------------------------------------

/// Walk every page with `params` + `per_page`, following `next_cursor` like the JS client.
fn walk_pages(base: &[(&str, &str)], per_page: &str) -> Vec<Vec<i64>> {
    let schema = customers_schema();
    let opts = CursorOptions::default();
    let mut pages = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..20 {
        let mut params: Vec<(&str, &str)> = base.to_vec();
        params.push(("per_page", per_page));
        if let Some(ref c) = cursor {
            params.push(("cursor", c));
        }
        let plan = paginate_query(
            &params,
            &schema,
            None,
            DbDialect::Sqlite,
            3,
            false,
            None,
            &opts,
        )
        .unwrap();
        let mut rows: Vec<Value> = seed();
        if let Some(ref f) = plan.list_query.filter {
            rows.retain(|r| row_matches(f, r, &schema).unwrap());
        }
        let fetched = apply_keyset(
            rows,
            &plan.cursor_query,
            &plan.list_query.sort,
            &schema.primary_key,
        )
        .unwrap();
        assert!(fetched.len() <= plan.cursor_query.per_page as usize + 1);
        let page =
            CursorPaginator::paginate_rows(fetched, Some(&[]), &plan.cursor_query, &schema, None)
                .unwrap();
        if page.rows.is_empty() {
            break;
        }
        pages.push(ids(&page.rows));
        cursor = page.meta.next_cursor;
    }
    pages
}

#[test]
fn keyset_walks_every_row_once_in_sort_order() {
    let pages = walk_pages(&[("sortby", "id")], "2");
    assert_eq!(pages, vec![vec![1, 2], vec![3, 4], vec![5, 6]]);

    let pages = walk_pages(&[("sortby", "id"), ("order", "desc")], "4");
    assert_eq!(pages, vec![vec![6, 5, 4, 3], vec![2, 1]]);
}

#[test]
fn keyset_on_a_non_pk_column_with_ties_and_nulls_is_lossless() {
    // total asc: 50(2), 100(3), 250(1), 499.5(5), 500(4), NULL(6)
    let pages = walk_pages(&[("sortby", "total")], "2");
    assert_eq!(pages, vec![vec![2, 3], vec![1, 5], vec![4, 6]]);

    let pages = walk_pages(&[("sortby", "total"), ("order", "desc")], "2");
    assert_eq!(pages, vec![vec![6, 4], vec![5, 1], vec![3, 2]]);

    // status has ties: closed(2,5), open(1,3,4,6) -> pk breaks ties.
    let pages = walk_pages(&[("sortby", "status")], "3");
    assert_eq!(pages, vec![vec![2, 5, 1], vec![3, 4, 6]]);
}

#[test]
fn keyset_combines_with_filters() {
    let pages = walk_pages(&[("sortby", "id"), ("status", "eq.open")], "3");
    assert_eq!(pages, vec![vec![1, 3, 4], vec![6]]);
}

#[test]
fn keyset_prev_reads_backwards_from_the_cursor() {
    let schema = customers_schema();
    let token = CursorToken {
        col: "id".to_owned(),
        val: json!(5),
        id: json!(5),
    }
    .encode()
    .unwrap();
    let plan = paginate_query(
        &[
            ("sortby", "id"),
            ("per_page", "2"),
            ("cursor", &token),
            ("direction", "prev"),
        ],
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
        &CursorOptions::default(),
    )
    .unwrap();
    let fetched = apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, "id").unwrap();
    // Reading backwards: the rows before id 5 in reverse, per_page + 1 of them.
    assert_eq!(ids(&fetched), vec![4, 3, 2]);
    let page =
        CursorPaginator::paginate_rows(fetched, Some(&[]), &plan.cursor_query, &schema, None)
            .unwrap();
    assert_eq!(ids(&page.rows), vec![3, 4]);
}

#[test]
fn keyset_prev_without_cursor_reads_forward() {
    let schema = customers_schema();
    let plan = paginate_query(
        &[("sortby", "id"), ("per_page", "2"), ("direction", "prev")],
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
        &CursorOptions::default(),
    )
    .unwrap();
    let fetched = apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, "id").unwrap();
    assert_eq!(ids(&fetched), vec![1, 2, 3]);
}

#[test]
fn keyset_pk_cursor_with_null_value_falls_back_to_the_token_id() {
    let schema = customers_schema();
    let token = CursorToken {
        col: "id".to_owned(),
        val: Value::Null,
        id: json!(3),
    }
    .encode()
    .unwrap();
    let plan = paginate_query(
        &[("sortby", "id"), ("per_page", "10"), ("cursor", &token)],
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
        &CursorOptions::default(),
    )
    .unwrap();
    let fetched = apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, "id").unwrap();
    assert_eq!(ids(&fetched), vec![4, 5, 6]);
}

#[test]
fn keyset_uses_the_explicit_cursor_column_with_pk_tie_break() {
    let schema = customers_schema();
    let opts = CursorOptions::default();
    // created_at asc: 1, 2, 3 (tie with 2), 4, 5, then NULL (6).
    let token = CursorToken {
        col: "created_at".to_owned(),
        val: json!("2026-01-02T10:00:00Z"),
        id: json!(2),
    }
    .encode()
    .unwrap();
    let plan = paginate_query(
        &[
            ("sortby", "id"),
            ("cursor_column", "created_at"),
            ("per_page", "10"),
            ("cursor", &token),
        ],
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
        &opts,
    )
    .unwrap();
    let fetched = apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, "id").unwrap();
    assert_eq!(ids(&fetched), vec![3, 4, 5, 6]);
}

#[test]
fn last_boundary_mirrors_compile_last_boundary() {
    let schema = customers_schema();
    let plan = paginate_query(
        &[("sortby", "id"), ("per_page", "4")],
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
        &CursorOptions::default(),
    )
    .unwrap();
    // total 6, per_page 4 -> last page holds 2 rows; the boundary read takes 3 rows from the end.
    let boundary = apply_last_boundary(
        &seed(),
        &plan.cursor_query,
        &plan.list_query.sort,
        &schema,
        Some(6),
    )
    .unwrap()
    .expect("a boundary read is needed");
    assert_eq!(ids(&boundary), vec![6, 5, 4]);

    let page = CursorPaginator::paginate_rows(
        apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, "id").unwrap(),
        Some(&boundary),
        &plan.cursor_query,
        &schema,
        Some(6),
    )
    .unwrap();
    let last = CursorToken::decode(page.meta.last_cursor.as_deref().unwrap()).unwrap();
    assert_eq!(last.id, json!(4));

    // Fits in one page: no boundary read.
    assert_eq!(
        apply_last_boundary(
            &seed(),
            &plan.cursor_query,
            &plan.list_query.sort,
            &schema,
            Some(3)
        )
        .unwrap(),
        None
    );
}

#[test]
fn total_is_the_count_flag_only_when_boolean_like_otherwise_a_column_filter() {
    // PHP `hasBooleanQueryParameter('total')`: 1/0/true/false/yes/no/on/off are the flag.
    assert_eq!(matching_ids(&[("total", "gte.100")]), vec![1, 3, 4, 5]);
    assert_eq!(matching_ids(&[("total", "true")]), vec![1, 2, 3, 4, 5, 6]);

    let schema = customers_schema();
    let opts = CursorOptions::default();
    let plan = |params: &[(&str, &str)]| {
        paginate_query(
            params,
            &schema,
            None,
            DbDialect::Sqlite,
            3,
            false,
            None,
            &opts,
        )
        .unwrap_or_else(|e| panic!("{params:?} should plan: {e}"))
    };
    // A column filter, not a bad flag (no 422).
    let filtered = plan(&[("total", "gte.100")]);
    assert!(filtered.list_query.filter.is_some());
    assert!(filtered.cursor_query.include_total);
    for (flag, expected) in [
        ("false", false),
        ("0", false),
        ("no", false),
        ("off", false),
        ("true", true),
        ("1", true),
        ("Yes", true),
        ("on", true),
        ("", true),
    ] {
        let p = plan(&[("total", flag)]);
        assert_eq!(p.cursor_query.include_total, expected, "total={flag}");
        assert_eq!(p.list_query.filter, None, "total={flag}");
    }
}

// ---------------------------------------------------------------------------
// Fix round 1: forged tokens and nullable non-pk cursor columns
// ---------------------------------------------------------------------------

/// Seed plus a second NULL `total` row, so NULL ties are broken by the pk.
fn seed_two_nulls() -> Vec<Value> {
    let mut rows = seed();
    rows.push(json!({"id": 7, "name": "Stark", "status": "open", "total": null, "notes": null, "active": true, "created_at": null}));
    rows
}

fn token(col: &str, val: Value, id: Value) -> String {
    CursorToken {
        col: col.to_owned(),
        val,
        id,
    }
    .encode()
    .unwrap()
}

/// Plan for `params` and run the in-memory keyset + page over `rows`.
fn page_ids(rows: Vec<Value>, params: &[(&str, &str)]) -> Vec<i64> {
    let schema = customers_schema();
    let plan = paginate_query(
        params,
        &schema,
        None,
        DbDialect::Sqlite,
        3,
        false,
        None,
        &CursorOptions::default(),
    )
    .unwrap_or_else(|e| panic!("{params:?} should plan: {e}"));
    let fetched = apply_keyset(rows, &plan.cursor_query, &plan.list_query.sort, "id").unwrap();
    let page =
        CursorPaginator::paginate_rows(fetched, Some(&[]), &plan.cursor_query, &schema, None)
            .unwrap();
    ids(&page.rows)
}

#[test]
fn forged_non_scalar_cursor_tokens_return_the_same_422_as_compile_keyset() {
    let schema = customers_schema();
    let sort_total = SortSpec {
        column: "total".to_owned(),
        order: SortOrder::Asc,
    };
    let sort_id = SortSpec {
        column: "id".to_owned(),
        order: SortOrder::Asc,
    };
    let cases = [
        // non-pk cursor column: both val and id are bound
        ("total", json!({"a": 1}), json!(1), &sort_total),
        ("total", json!([1, 2]), json!(1), &sort_total),
        ("total", json!(100), json!({"id": 1}), &sort_total),
        ("total", json!(100), json!([1]), &sort_total),
        // pk cursor column: the val (or the id when val is null) is bound
        ("id", json!({"a": 1}), json!(1), &sort_id),
        ("id", Value::Null, json!([3]), &sort_id),
    ];
    for (col, val, id, sort) in cases {
        for direction in [CursorDirection::Next, CursorDirection::Prev] {
            let q = CursorQuery {
                cursor: Some(CursorToken {
                    col: col.to_owned(),
                    val: val.clone(),
                    id: id.clone(),
                }),
                direction,
                cursor_column: col.to_owned(),
                per_page: 2,
                include_total: false,
            };
            let sql_err =
                CursorPaginator::compile_keyset(&q, sort, &schema, DbDialect::Sqlite).unwrap_err();
            let mem_err = apply_keyset(seed(), &q, sort, "id").unwrap_err();
            assert_eq!(mem_err.status_code(), 422, "{col} {val} {id}");
            assert_eq!(mem_err.error_code(), sql_err.error_code());
            assert_eq!(mem_err.to_string(), sql_err.to_string());
            assert_422(&mem_err, "cursor value must be a scalar");
        }
    }

    // A token for another column is rejected as compile_keyset does.
    let q = CursorQuery {
        cursor: Some(CursorToken {
            col: "name".to_owned(),
            val: json!("x"),
            id: json!(1),
        }),
        direction: CursorDirection::Next,
        cursor_column: "total".to_owned(),
        per_page: 2,
        include_total: false,
    };
    let sql_err =
        CursorPaginator::compile_keyset(&q, &sort_total, &schema, DbDialect::Sqlite).unwrap_err();
    let mem_err = apply_keyset(seed(), &q, &sort_total, "id").unwrap_err();
    assert_eq!(mem_err.to_string(), sql_err.to_string());
    assert_eq!(mem_err.status_code(), 422);
}

#[test]
fn null_valued_cursor_token_ascending_continues_with_the_null_pk_tie_break() {
    // total asc: 50(2) 100(3) 250(1) 499.5(5) 500(4) NULL(6) NULL(7)
    let after_6 = token("total", Value::Null, json!(6));
    assert_eq!(
        page_ids(
            seed_two_nulls(),
            &[("sortby", "total"), ("per_page", "2"), ("cursor", &after_6)]
        ),
        vec![7]
    );
    let after_7 = token("total", Value::Null, json!(7));
    assert_eq!(
        page_ids(
            seed_two_nulls(),
            &[("sortby", "total"), ("per_page", "2"), ("cursor", &after_7)]
        ),
        Vec::<i64>::new()
    );
    // A non-null token still reaches the NULL rows ascending.
    let after_4 = token("total", json!(500), json!(4));
    assert_eq!(
        page_ids(
            seed_two_nulls(),
            &[("sortby", "total"), ("per_page", "5"), ("cursor", &after_4)]
        ),
        vec![6, 7]
    );
}

#[test]
fn prev_on_a_nullable_non_pk_cursor_column() {
    // asc order: 2 3 1 5 4 6 7 — the two rows before (NULL, 7) are 4 and 6.
    let at_7 = token("total", Value::Null, json!(7));
    assert_eq!(
        page_ids(
            seed_two_nulls(),
            &[
                ("sortby", "total"),
                ("per_page", "2"),
                ("cursor", &at_7),
                ("direction", "prev")
            ]
        ),
        vec![4, 6]
    );
    // Before (NULL, 6): 5 and 4.
    let at_6 = token("total", Value::Null, json!(6));
    assert_eq!(
        page_ids(
            seed_two_nulls(),
            &[
                ("sortby", "total"),
                ("per_page", "2"),
                ("cursor", &at_6),
                ("direction", "prev")
            ]
        ),
        vec![5, 4]
    );
    // desc order: 7 6 4 5 1 3 2 — before (500, 4) come the NULL rows 7, 6.
    let at_4 = token("total", json!(500), json!(4));
    assert_eq!(
        page_ids(
            seed_two_nulls(),
            &[
                ("sortby", "total"),
                ("order", "desc"),
                ("per_page", "3"),
                ("cursor", &at_4),
                ("direction", "prev")
            ]
        ),
        vec![7, 6]
    );
    // Before (NULL, 6) descending: only 7.
    assert_eq!(
        page_ids(
            seed_two_nulls(),
            &[
                ("sortby", "total"),
                ("order", "desc"),
                ("per_page", "3"),
                ("cursor", &at_6),
                ("direction", "prev")
            ]
        ),
        vec![7]
    );
}

#[test]
fn last_boundary_on_a_nullable_non_pk_cursor_column_opens_the_last_page() {
    let schema = customers_schema();
    for (order, expected_boundary, expected_last_page) in [
        // asc 2 3 1 5 4 6 7, per_page 4 -> last page 4 6 7, boundary read from the end.
        ("asc", vec![7, 6, 4, 5], vec![4, 6, 7]),
        // desc 7 6 4 5 1 3 2 -> last page 1 3 2.
        ("desc", vec![2, 3, 1, 5], vec![1, 3, 2]),
    ] {
        let plan = paginate_query(
            &[("sortby", "total"), ("order", order), ("per_page", "4")],
            &schema,
            None,
            DbDialect::Sqlite,
            3,
            false,
            None,
            &CursorOptions::default(),
        )
        .unwrap();
        let rows = seed_two_nulls();
        let boundary = apply_last_boundary(
            &rows,
            &plan.cursor_query,
            &plan.list_query.sort,
            &schema,
            Some(7),
        )
        .unwrap()
        .expect("total 7 > per_page 4 needs a boundary read");
        assert_eq!(ids(&boundary), expected_boundary, "order {order}");

        let first = CursorPaginator::paginate_rows(
            apply_keyset(
                rows.clone(),
                &plan.cursor_query,
                &plan.list_query.sort,
                "id",
            )
            .unwrap(),
            Some(&boundary),
            &plan.cursor_query,
            &schema,
            Some(7),
        )
        .unwrap();
        let last_cursor = first.meta.last_cursor.expect("last_cursor is set");
        assert_eq!(
            page_ids(
                rows,
                &[
                    ("sortby", "total"),
                    ("order", order),
                    ("per_page", "4"),
                    ("cursor", &last_cursor),
                ]
            ),
            expected_last_page,
            "cursor=<last_cursor> opens the last page ({order})"
        );
    }
}
