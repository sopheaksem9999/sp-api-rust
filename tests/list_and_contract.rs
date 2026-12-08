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
    // like: a case-sensitive contains search (`%v%`, PHP parity); `*` is a literal.
    assert_eq!(matching_ids(&[("name", "like.Acme")]), vec![1]);
    assert_eq!(matching_ids(&[("name", "like.cme")]), vec![1, 4]);
    assert_eq!(matching_ids(&[("name", "like.Ac*")]), Vec::<i64>::new());
    assert_eq!(matching_ids(&[("name", "like.%me%")]), vec![1, 4]);
    assert_eq!(matching_ids(&[("name", "like.H_oli")]), vec![6]);
    // ilike: a case-insensitive contains search; `*` is a `%` alias.
    assert_eq!(matching_ids(&[("name", "ilike.ACME")]), vec![1, 4]);
    assert_eq!(matching_ids(&[("name", "ilike.lob")]), vec![2]);
    assert_eq!(matching_ids(&[("name", "ilike.*ACME*")]), vec![1, 4]);
    assert_eq!(matching_ids(&[("name", "ilike.ac*bs")]), vec![4]);
    assert_eq!(
        matching_ids(&[("name", "not.ilike.acme")]),
        vec![2, 3, 5, 6]
    );
    assert_eq!(
        matching_ids(&[("name", "not.ilike.*acme*")]),
        vec![2, 3, 5, 6]
    );
    // SPAPI-71: bare `not_ilike` equals `not.ilike` (case-insensitive, `*` alias).
    assert_eq!(
        matching_ids(&[("name", "not_ilike.acme")]),
        vec![2, 3, 5, 6]
    );
    assert_eq!(
        matching_ids(&[("name", "not_ilike.*acme*")]),
        matching_ids(&[("name", "not.ilike.*acme*")])
    );
    assert_eq!(
        matching_ids(&[("name", "not_ilike.ac*bs")]),
        matching_ids(&[("name", "not.ilike.ac*bs")])
    );
    assert_eq!(
        matching_ids(&[("name", "not_like.Inc")]),
        vec![2, 3, 4, 5, 6]
    );
    assert_eq!(
        matching_ids(&[("name", "not.like.Inc")]),
        vec![2, 3, 4, 5, 6]
    );
    // `*` is literal for (not_)like, so nothing contains `In*`.
    assert_eq!(
        matching_ids(&[("name", "not_like.In*")]),
        vec![1, 2, 3, 4, 5, 6]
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
    // SPAPI-71: no escape character (PHP escapes nothing; SQLite has none), so `\` is a
    // literal and `%` / `_` stay wildcards inside the contains pattern.
    assert_eq!(matching_ids(&[("notes", "like.100%")]), vec![4]);
    assert_eq!(matching_ids(&[("notes", r"like.100\%")]), Vec::<i64>::new());
    assert_eq!(matching_ids(&[("notes", r"like.a\_b")]), Vec::<i64>::new());
    assert_eq!(matching_ids(&[("notes", "like.a_b")]), vec![5]);
    assert_eq!(matching_ids(&[("notes", "like._")]), vec![1, 4, 5, 6]);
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
    assert_eq!(matching_ids(&[("name", "like(any).{Ac,Hoo}")]), vec![1, 6]);
    assert_eq!(
        matching_ids(&[("name", "like(any).{Ac*,Hoo*}")]),
        Vec::<i64>::new()
    );
    assert_eq!(matching_ids(&[("name", "ilike(all).{a,c}")]), vec![1, 4]);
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
        &customers_schema(),
    );
    assert_eq!(ids(&rows), vec![2, 5, 1, 3, 4, 6]);

    sort_rows(
        &mut rows,
        &SortSpec {
            column: "status".to_owned(),
            order: SortOrder::Desc,
        },
        &customers_schema(),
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
        &customers_schema(),
    );
    assert_eq!(ids(&rows), vec![2, 3, 1, 5, 4, 6]);

    sort_rows(
        &mut rows,
        &SortSpec {
            column: "total".to_owned(),
            order: SortOrder::Desc,
        },
        &customers_schema(),
    );
    assert_eq!(ids(&rows), vec![6, 4, 5, 1, 3, 2]);

    // Same-date created_at (rows 2 and 3) tie on the column, then the pk decides.
    sort_rows(
        &mut rows,
        &SortSpec {
            column: "created_at".to_owned(),
            order: SortOrder::Asc,
        },
        &customers_schema(),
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
        let fetched =
            apply_keyset(rows, &plan.cursor_query, &plan.list_query.sort, &schema).unwrap();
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
    let pages = walk_pages(&[("sortby", "id"), ("order", "asc")], "2");
    assert_eq!(pages, vec![vec![1, 2], vec![3, 4], vec![5, 6]]);

    let pages = walk_pages(&[("sortby", "id"), ("order", "desc")], "4");
    assert_eq!(pages, vec![vec![6, 5, 4, 3], vec![2, 1]]);
}

#[test]
fn keyset_on_a_non_pk_column_with_ties_and_nulls_is_lossless() {
    // total asc: 50(2), 100(3), 250(1), 499.5(5), 500(4), NULL(6)
    let pages = walk_pages(&[("sortby", "total"), ("order", "asc")], "2");
    assert_eq!(pages, vec![vec![2, 3], vec![1, 5], vec![4, 6]]);

    let pages = walk_pages(&[("sortby", "total"), ("order", "desc")], "2");
    assert_eq!(pages, vec![vec![6, 4], vec![5, 1], vec![3, 2]]);

    // status has ties: closed(2,5), open(1,3,4,6) -> pk breaks ties.
    let pages = walk_pages(&[("sortby", "status"), ("order", "asc")], "3");
    assert_eq!(pages, vec![vec![2, 5, 1], vec![3, 4, 6]]);
}

#[test]
fn keyset_combines_with_filters() {
    let pages = walk_pages(
        &[("sortby", "id"), ("order", "asc"), ("status", "eq.open")],
        "3",
    );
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
            ("order", "asc"),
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
    let fetched = apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, &schema).unwrap();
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
        &[
            ("sortby", "id"),
            ("order", "asc"),
            ("per_page", "2"),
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
    let fetched = apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, &schema).unwrap();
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
        &[
            ("sortby", "id"),
            ("order", "asc"),
            ("per_page", "10"),
            ("cursor", &token),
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
    let fetched = apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, &schema).unwrap();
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
            ("order", "asc"),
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
    let fetched = apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, &schema).unwrap();
    assert_eq!(ids(&fetched), vec![3, 4, 5, 6]);
}

#[test]
fn last_boundary_mirrors_compile_last_boundary() {
    let schema = customers_schema();
    let plan = paginate_query(
        &[("sortby", "id"), ("order", "asc"), ("per_page", "4")],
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
        apply_keyset(seed(), &plan.cursor_query, &plan.list_query.sort, &schema).unwrap(),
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
    let fetched = apply_keyset(rows, &plan.cursor_query, &plan.list_query.sort, &schema).unwrap();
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
            let mem_err = apply_keyset(seed(), &q, sort, &schema).unwrap_err();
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
    let mem_err = apply_keyset(seed(), &q, &sort_total, &schema).unwrap_err();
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
            &[
                ("sortby", "total"),
                ("order", "asc"),
                ("per_page", "2"),
                ("cursor", &after_6)
            ]
        ),
        vec![7]
    );
    let after_7 = token("total", Value::Null, json!(7));
    assert_eq!(
        page_ids(
            seed_two_nulls(),
            &[
                ("sortby", "total"),
                ("order", "asc"),
                ("per_page", "2"),
                ("cursor", &after_7)
            ]
        ),
        Vec::<i64>::new()
    );
    // A non-null token still reaches the NULL rows ascending.
    let after_4 = token("total", json!(500), json!(4));
    assert_eq!(
        page_ids(
            seed_two_nulls(),
            &[
                ("sortby", "total"),
                ("order", "asc"),
                ("per_page", "5"),
                ("cursor", &after_4)
            ]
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
                ("order", "asc"),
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
                ("order", "asc"),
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
                &schema,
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

// ---------------------------------------------------------------------------
// Task 3: `RecordService::list` and `GET /{table}` over HTTP
// ---------------------------------------------------------------------------

mod http_list {
    use laravel::testing::TestResponse;
    use laravel::testing::prelude::*;
    use serde_json::{Value, json};
    use sp_api_rust::crud::service::RecordService;
    use sp_api_rust::crud::validation::WriteOptions;
    use sp_api_rust::query::cursor::CursorToken;
    use sp_api_rust::schema::{ColumnDef, ColumnType, RelationDef, RelationKind, TableSchema};

    const REQ: &str = "x-request-id";

    fn customers() -> TableSchema {
        TableSchema::new("customers")
            .tenant("tenant_id")
            .soft_deletes(true)
            .searchable(["name"])
            .hidden(["api_token"])
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(true))
            .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
            .column(ColumnDef::new("name", ColumnType::String).nullable(false))
            .column(ColumnDef::new("total", ColumnType::Decimal).nullable(true))
            .column(ColumnDef::new("api_token", ColumnType::String).nullable(true))
            .column(
                ColumnDef::new("secret", ColumnType::String)
                    .nullable(true)
                    .hidden(true),
            )
            .column(ColumnDef::new("created_at", ColumnType::DateTime).nullable(true))
            .column(ColumnDef::new("updated_at", ColumnType::DateTime).nullable(true))
            .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
            .relation(RelationDef::new(
                "orders",
                RelationKind::HasMany,
                "orders",
                "customer_id",
                "id",
            ))
            .relation(RelationDef::new(
                "tags",
                RelationKind::BelongsToMany,
                "tags",
                "customer_id",
                "id",
            ))
            .relation(
                RelationDef::new(
                    "notes",
                    RelationKind::MorphHasMany,
                    "notes",
                    "notable_id",
                    "id",
                )
                .morph_type("notable_type", "customers"),
            )
            .relation(RelationDef::new(
                "any_notes",
                RelationKind::MorphHasMany,
                "notes",
                "notable_id",
                "id",
            ))
    }

    fn notes() -> TableSchema {
        TableSchema::new("notes")
            .tenant("tenant_id")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(true))
            .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
            .column(ColumnDef::new("notable_id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("notable_type", ColumnType::String).nullable(false))
            .column(ColumnDef::new("body", ColumnType::String).nullable(true))
            .column(
                ColumnDef::new("private_body", ColumnType::String)
                    .nullable(true)
                    .hidden(true),
            )
    }

    fn orders() -> TableSchema {
        TableSchema::new("orders")
            .tenant("tenant_id")
            .soft_deletes(true)
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(true))
            .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
            .column(ColumnDef::new("customer_id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("amount", ColumnType::Integer).nullable(true))
            .column(
                ColumnDef::new("internal_code", ColumnType::String)
                    .nullable(true)
                    .hidden(true),
            )
            .column(ColumnDef::new("created_at", ColumnType::DateTime).nullable(true))
            .column(ColumnDef::new("updated_at", ColumnType::DateTime).nullable(true))
            .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
            .relation(RelationDef::new(
                "customer",
                RelationKind::BelongsTo,
                "customers",
                "customer_id",
                "id",
            ))
    }

    fn tags() -> TableSchema {
        TableSchema::new("tags")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(true))
            .column(ColumnDef::new("label", ColumnType::String).nullable(true))
    }

    /// Header that makes a request anonymous; every other request is authenticated.
    const ANONYMOUS: &str = "x-test-anonymous";

    /// Stands in for an auth layer: every request is the principal `lister` unless it sends
    /// [`ANONYMOUS`]. These tests exercise listing, not authentication (SPAPI-31 covers it
    /// in tests/permissions_and_rls.rs).
    struct AuthenticateUnlessAnonymous;

    impl laravel::http::Middleware for AuthenticateUnlessAnonymous {
        async fn handle(
            &self,
            mut request: laravel::http::Request,
            next: laravel::http::Next,
        ) -> laravel::Result<laravel::http::Response> {
            use sp_api_rust::http::handlers::records::AuthenticatedPrincipal;
            if request.header(ANONYMOUS).is_none() {
                request.extensions_mut().insert(AuthenticatedPrincipal {
                    id: "lister".to_owned(),
                });
            }
            Ok(next.run(request).await)
        }
    }

    /// App with tenancy required (`enable_tenant_id`), seeded through the service.
    fn app_with(rpc_prefix: &str) -> Application {
        use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
        use sp_api_rust::http::middleware::RequestIdMiddleware;
        use sp_api_rust::http::router::register_api_routes;
        use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

        let rpc_prefix = rpc_prefix.to_owned();
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(SpApiRustServiceProvider::new(|reg| {
                    reg.register_table(customers())
                        .register_table(orders())
                        .register_table(tags())
                        .register_table(notes());
                }));
            })
            .with_middleware(|middleware, _| {
                middleware.append(RequestIdMiddleware);
                middleware.append(AuthenticateUnlessAnonymous);
                middleware.append(PackageEnvelopeErrorMiddleware);
            })
            .with_routing(move |routing, config| {
                let mut sp_cfg = config.section::<SpRecordConfig>().clone();
                sp_cfg.enable_tenant_id = true;
                sp_cfg.rpc_prefix = rpc_prefix.clone();
                routing.routes(move |route| {
                    register_api_routes(route, &sp_cfg);
                });
            })
            .create()
    }

    fn opts(tenant: &str) -> WriteOptions {
        WriteOptions {
            tenant_enabled: true,
            tenant_id: Some(tenant.to_owned()),
            ..WriteOptions::trusted()
        }
    }

    /// Ids of the seed, by name. t-2 rows are created FIRST so they get the smallest ids:
    /// an unscoped boundary read would then return a t-1 id, which the leak test detects.
    struct Seed {
        ids: std::collections::BTreeMap<&'static str, i64>,
    }

    impl Seed {
        fn id(&self, name: &str) -> i64 {
            self.ids[name]
        }

        fn ids(&self, names: &[&str]) -> Vec<i64> {
            names.iter().map(|n| self.id(n)).collect()
        }
    }

    const T1_LIVE: [&str; 7] = [
        "Acme, Inc.",
        "Globex",
        "Initech",
        "Umbrella",
        "Hooli",
        "Stark",
        "Wayne",
    ];

    async fn seed(app: &Application) -> Seed {
        let service = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        let mut ids = std::collections::BTreeMap::new();
        let rows: [(&str, &'static str, Value); 10] = [
            ("t-2", "Two A", json!(150)),
            ("t-2", "Two B", json!(999)),
            ("t-1", "Acme, Inc.", json!(250)),
            ("t-1", "Globex", json!(50)),
            ("t-1", "Initech", json!(100)),
            ("t-1", "Umbrella", json!(500)),
            ("t-1", "Hooli", json!(499.5)),
            ("t-1", "Stark", json!(1000)),
            ("t-1", "Wayne", json!(20)),
            ("t-1", "Deleted Co", json!(300)),
        ];
        for (tenant, name, total) in rows {
            let created = service
                .create(
                    "customers",
                    json!({"name": name, "total": total, "secret": "s3cr3t", "api_token": "tok"}),
                    &opts(tenant),
                )
                .await
                .expect("seed customer");
            ids.insert(name, created["id"].as_i64().unwrap());
        }
        service
            .delete("customers", &json!(ids["Deleted Co"]), &opts("t-1"), None)
            .await
            .expect("soft delete");

        // Orders: one per tenant on its own customer, plus cross-tenant rows pointing at the
        // other tenant's customer ids (must never be included), plus a soft-deleted order.
        let order = |tenant: &'static str, customer: i64, amount: i64| {
            let service = service.clone();
            async move {
                service
                    .create(
                        "orders",
                        json!({"customer_id": customer, "amount": amount, "internal_code": "x"}),
                        &opts(tenant),
                    )
                    .await
                    .expect("seed order")
            }
        };
        order("t-1", ids["Acme, Inc."], 11).await;
        order("t-2", ids["Acme, Inc."], 666).await; // t-2 row aimed at a t-1 customer
        order("t-2", ids["Two A"], 22).await;
        order("t-1", ids["Two A"], 777).await; // t-1 row aimed at a t-2 customer
        let gone = order("t-1", ids["Acme, Inc."], 99).await;
        service
            .delete("orders", &gone["id"], &opts("t-1"), None)
            .await
            .expect("soft delete order");

        // Notes: a customer note and an order note sharing the same numeric id, plus a t-2
        // customer note aimed at the same id.
        let acme = ids["Acme, Inc."];
        for (tenant, kind, body) in [
            ("t-1", "customers", "customer note"),
            ("t-1", "orders", "order note"),
            ("t-2", "customers", "other tenant note"),
        ] {
            service
                .create(
                    "notes",
                    json!({"notable_id": acme, "notable_type": kind, "body": body, "private_body": "p"}),
                    &opts(tenant),
                )
                .await
                .expect("seed note");
        }

        Seed { ids }
    }

    fn enc(raw: &str) -> String {
        let mut out = String::new();
        for b in raw.bytes() {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    fn url(table: &str, params: &[(&str, &str)]) -> String {
        let qs: Vec<String> = params
            .iter()
            .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
            .collect();
        if qs.is_empty() {
            format!("/api/v1/{table}")
        } else {
            format!("/api/v1/{table}?{}", qs.join("&"))
        }
    }

    async fn list(app: &Application, tenant: &str, params: &[(&str, &str)]) -> TestResponse {
        app.get(url("customers", params))
            .header("X-Tenant-ID", tenant)
            .header(REQ, "req-list")
            .await
    }

    fn data_ids(body: &Value) -> Vec<i64> {
        body["data"]
            .as_array()
            .unwrap_or_else(|| panic!("data must be an array: {body}"))
            .iter()
            .map(|r| r["id"].as_i64().unwrap())
            .collect()
    }

    fn assert_error(res: &TestResponse, status: u16, code: u64, needle: &str) {
        res.assert_status(status);
        let body = res.json();
        assert_eq!(body["success"], false, "{body}");
        assert_eq!(body["error_code"], code, "{body}");
        assert_eq!(body["meta"]["request_id"], "req-list", "{body}");
        assert!(
            body["message"]
                .as_str()
                .unwrap_or_default()
                .contains(needle),
            "message should mention `{needle}`: {body}"
        );
    }

    fn token_id(token: &str) -> i64 {
        CursorToken::decode(token).unwrap().id.as_i64().unwrap()
    }

    #[laravel::test]
    async fn pages_with_per_page_2_until_the_js_stop_condition_without_duplicates() {
        let app = app_with("rpc");
        let seed = seed(&app).await;
        let per_page = 2usize;
        let mut cursor: Option<String> = None;
        let mut seen = Vec::new();
        let mut pages = 0;
        let mut ended = false;
        for _ in 0..50 {
            // The JS client sends `cursor=0` for a first cursor page.
            let c = cursor.clone().unwrap_or_else(|| "0".to_owned());
            let res = list(&app, "t-1", &[("per_page", "2"), ("cursor", &c)]).await;
            res.assert_ok();
            let body = res.json();
            let rows = data_ids(&body);
            assert!(rows.len() <= per_page, "a page holds at most per_page rows");
            pages += 1;
            seen.extend(rows.iter().copied());
            // page.ts: next = rows.length >= perPage ? meta.next_cursor : null
            let next = if rows.len() >= per_page {
                body["meta"]["next_cursor"].as_str().map(str::to_owned)
            } else {
                None
            };
            match next {
                None => {
                    ended = true;
                    break;
                }
                Some(n) => cursor = Some(n),
            }
        }
        assert!(ended, "the loop must end on next === null");
        assert!(pages > 1);
        let mut sorted = seen.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), seen.len(), "no duplicates: {seen:?}");
        let mut expected = seed.ids(&T1_LIVE);
        expected.sort_unstable();
        assert_eq!(sorted, expected, "every live t-1 row, nothing else");
    }

    #[laravel::test]
    async fn cursor_zero_is_the_first_page() {
        let app = app_with("rpc");
        seed(&app).await;
        let with_zero = list(
            &app,
            "t-1",
            &[
                ("cursor", "0"),
                ("per_page", "3"),
                ("sortby", "id"),
                ("order", "asc"),
            ],
        )
        .await;
        with_zero.assert_ok();
        let without = list(
            &app,
            "t-1",
            &[("per_page", "3"), ("sortby", "id"), ("order", "asc")],
        )
        .await;
        without.assert_ok();
        assert_eq!(data_ids(&with_zero.json()).len(), 3);
        assert_eq!(data_ids(&with_zero.json()), data_ids(&without.json()));
        assert_eq!(with_zero.json()["meta"]["direction"], "next");
    }

    /// SPAPI-66: the query strings the JS client builds for `{ name: { ilike: 'cola' } }` and
    /// `{ name: { like: 'Acme' } }` are contains searches, as on the PHP host (`%v%`). The JS
    /// client only allows `not` on contains/starts_with/ends_with/date_*, so `not.ilike` here
    /// stands for what it can send through `raw` (`{ raw: 'name=not.ilike.O' }`).
    #[laravel::test]
    async fn js_client_like_and_ilike_are_contains_searches() {
        let app = app_with("rpc");
        let seed = seed(&app).await;
        let service = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        let cola = service
            .create(
                "customers",
                json!({"name": "Coca-Cola Co", "total": 10, "secret": "s", "api_token": "t"}),
                &opts("t-1"),
            )
            .await
            .expect("seed cola")["id"]
            .as_i64()
            .unwrap();
        // A t-2 row that would match: tenancy still applies.
        service
            .create(
                "customers",
                json!({"name": "Pepsi Cola", "total": 10, "secret": "s", "api_token": "t"}),
                &opts("t-2"),
            )
            .await
            .expect("seed t-2 cola");

        let ids_for = async |params: &[(&str, &str)]| -> Vec<i64> {
            let mut all = params.to_vec();
            all.extend([("per_page", "100"), ("sortby", "id"), ("order", "asc")]);
            let res = list(&app, "t-1", &all).await;
            res.assert_ok();
            let body = res.json();
            assert_eq!(body["success"], true, "{body}");
            data_ids(&body)
        };

        assert_eq!(ids_for(&[("name", "ilike.cola")]).await, vec![cola]);
        assert_eq!(ids_for(&[("name", "ilike.COLA")]).await, vec![cola]);
        assert_eq!(ids_for(&[("name", "ilike.co*co")]).await, vec![cola]);
        // like is case-sensitive.
        assert_eq!(ids_for(&[("name", "like.Cola")]).await, vec![cola]);
        assert_eq!(ids_for(&[("name", "like.cola")]).await, Vec::<i64>::new());
        assert_eq!(
            ids_for(&[("name", "like.Acme")]).await,
            vec![seed.id("Acme, Inc.")]
        );
        assert_eq!(
            ids_for(&[("name", "contains.Acme")]).await,
            vec![seed.id("Acme, Inc.")]
        );
        // not.ilike excludes every name containing `o` in any case.
        let mut expected = seed.ids(&["Acme, Inc.", "Initech", "Umbrella", "Stark", "Wayne"]);
        expected.sort_unstable();
        assert_eq!(ids_for(&[("name", "not.ilike.O")]).await, expected);
        assert_eq!(
            ids_for(&[("name", "ilike(any).{acme,hoo}")]).await,
            seed.ids(&["Acme, Inc.", "Hooli"])
        );
        // starts_with / ends_with are unchanged.
        assert_eq!(
            ids_for(&[("name", "starts_with.Cola")]).await,
            Vec::<i64>::new()
        );
        assert_eq!(ids_for(&[("name", "ends_with.Co")]).await, vec![cola]);
    }

    #[laravel::test]
    async fn review_focus_filters() {
        let app = app_with("rpc");
        let seed = seed(&app).await;

        let res = list(&app, "t-1", &[("name", "in.()"), ("per_page", "5")]).await;
        res.assert_ok();
        assert_eq!(data_ids(&res.json()), Vec::<i64>::new());
        res.assert_header("X-Cursor", "");
        assert_eq!(res.json()["meta"]["next_cursor"], Value::Null);

        let res = list(
            &app,
            "t-1",
            &[
                ("and", "(total.gte.100,total.lt.500)"),
                ("per_page", "1000"),
                ("sortby", "id"),
                ("order", "asc"),
            ],
        )
        .await;
        res.assert_ok();
        // 250, 100, 499.5 (500 excluded; the soft-deleted 300 and t-2 rows never appear).
        assert_eq!(
            data_ids(&res.json()),
            seed.ids(&["Acme, Inc.", "Initech", "Hooli"])
        );
        for row in res.json()["data"].as_array().unwrap() {
            let t = row["total"].as_f64().unwrap();
            assert!((100.0..500.0).contains(&t), "{row}");
        }

        let res = list(
            &app,
            "t-1",
            &[("name", "eq.\"Acme, Inc.\""), ("per_page", "5")],
        )
        .await;
        res.assert_ok();
        assert_eq!(data_ids(&res.json()), vec![seed.id("Acme, Inc.")]);
        assert_eq!(res.json()["data"][0]["name"], "Acme, Inc.");

        // `total=gte.100` is a filter on the `total` column, not the count flag.
        let res = list(
            &app,
            "t-1",
            &[
                ("total", "gte.500"),
                ("sortby", "id"),
                ("order", "asc"),
                ("per_page", "10"),
            ],
        )
        .await;
        res.assert_ok();
        assert_eq!(data_ids(&res.json()), seed.ids(&["Umbrella", "Stark"]));
        assert_eq!(res.json()["meta"]["total"], 2);
    }

    #[laravel::test]
    async fn page_param_and_bad_per_page_are_422_envelopes() {
        let app = app_with("rpc");
        seed(&app).await;
        let res = list(&app, "t-1", &[("page", "2")]).await;
        assert_error(&res, 422, 10004, "Offset pagination");
        let res = list(&app, "t-1", &[("per_page", "0")]).await;
        assert_error(&res, 422, 10004, "per_page");
        let res = list(&app, "t-1", &[("per_page", "10001")]).await;
        assert_error(&res, 422, 10004, "per_page");
        let res = list(&app, "t-1", &[("per_page", "-1")]).await;
        assert_error(&res, 422, 10004, "per_page");
        // An unsupported operator 422s even when no row would be evaluated.
        let res = list(&app, "t-2", &[("name", "fts.acme"), ("total", "gt.100000")]).await;
        assert_error(&res, 422, 10004, "fts");
    }

    #[laravel::test]
    async fn tenant_isolation_including_with_relations() {
        let app = app_with("rpc");
        let seed = seed(&app).await;

        let res = list(
            &app,
            "t-2",
            &[("sortby", "id"), ("order", "asc"), ("per_page", "100")],
        )
        .await;
        res.assert_ok();
        assert_eq!(data_ids(&res.json()), seed.ids(&["Two A", "Two B"]));
        assert_eq!(res.json()["meta"]["total"], 2);
        res.assert_header("X-Total-Count", "2");

        let res = list(
            &app,
            "t-1",
            &[("sortby", "id"), ("order", "asc"), ("per_page", "100")],
        )
        .await;
        let t1 = data_ids(&res.json());
        assert!(!t1.contains(&seed.id("Two A")) && !t1.contains(&seed.id("Two B")));

        // with=orders: only the caller tenant's live orders, never the cross-tenant ones.
        let res = list(
            &app,
            "t-1",
            &[
                ("with", "orders"),
                ("sortby", "id"),
                ("order", "asc"),
                ("per_page", "100"),
            ],
        )
        .await;
        res.assert_ok();
        let body = res.json();
        let acme = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "Acme, Inc.")
            .unwrap()
            .clone();
        let amounts: Vec<i64> = acme["orders"]
            .as_array()
            .unwrap_or_else(|| panic!("orders must be an array: {acme}"))
            .iter()
            .map(|o| o["amount"].as_i64().unwrap())
            .collect();
        assert_eq!(amounts, vec![11], "no t-2 order, no soft-deleted order");
        for o in acme["orders"].as_array().unwrap() {
            assert!(o.get("internal_code").is_none(), "hidden child column: {o}");
            assert!(o.get("deleted_at").is_none());
        }
        let globex = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "Globex")
            .unwrap();
        assert_eq!(globex["orders"], json!([]));

        let res = list(
            &app,
            "t-2",
            &[
                ("with", "orders"),
                ("sortby", "id"),
                ("order", "asc"),
                ("per_page", "100"),
            ],
        )
        .await;
        res.assert_ok();
        let body = res.json();
        let two_a = &body["data"][0];
        assert_eq!(two_a["name"], "Two A");
        let amounts: Vec<i64> = two_a["orders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["amount"].as_i64().unwrap())
            .collect();
        assert_eq!(
            amounts,
            vec![22],
            "the t-1 order aimed at a t-2 customer stays hidden"
        );

        // BelongsTo: a t-2 order pointing at a t-1 customer resolves to null for t-2.
        let res = app
            .get(url(
                "orders",
                &[
                    ("with", "customer"),
                    ("sortby", "id"),
                    ("order", "asc"),
                    ("per_page", "100"),
                ],
            ))
            .header("X-Tenant-ID", "t-2")
            .await;
        res.assert_ok();
        let body = res.json();
        let rows = body["data"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let cross = rows.iter().find(|o| o["amount"] == 666).unwrap();
        assert_eq!(cross["customer"], Value::Null, "{cross}");
        let own = rows.iter().find(|o| o["amount"] == 22).unwrap();
        assert_eq!(own["customer"]["name"], "Two A");
        assert!(own["customer"].get("secret").is_none());
        assert!(own["customer"].get("api_token").is_none());
    }

    #[laravel::test]
    async fn hidden_columns_and_deleted_at_never_in_rows() {
        let app = app_with("rpc");
        seed(&app).await;
        for trashed in ["", "with", "only"] {
            let res = list(&app, "t-1", &[("trashed", trashed), ("per_page", "100")]).await;
            res.assert_ok();
            for row in res.json()["data"].as_array().unwrap() {
                assert!(row.get("secret").is_none(), "{row}");
                assert!(row.get("api_token").is_none(), "{row}");
                assert!(row.get("deleted_at").is_none(), "{row}");
                assert!(row.get("name").is_some(), "{row}");
            }
        }
    }

    #[laravel::test]
    async fn trashed_modes() {
        let app = app_with("rpc");
        let seed = seed(&app).await;
        let deleted = seed.id("Deleted Co");

        let res = list(&app, "t-1", &[("per_page", "100")]).await;
        assert!(!data_ids(&res.json()).contains(&deleted));
        assert_eq!(res.json()["meta"]["total"], 7);

        let res = list(&app, "t-1", &[("trashed", "with"), ("per_page", "100")]).await;
        assert!(data_ids(&res.json()).contains(&deleted));
        assert_eq!(res.json()["meta"]["total"], 8);

        let res = list(&app, "t-1", &[("trashed", "only"), ("per_page", "100")]).await;
        assert_eq!(data_ids(&res.json()), vec![deleted]);
        assert_eq!(res.json()["meta"]["total"], 1);

        // t-2 has no trashed rows: `only` never reaches t-1's deleted row.
        let res = list(&app, "t-2", &[("trashed", "only")]).await;
        assert_eq!(data_ids(&res.json()), Vec::<i64>::new());

        let res = list(&app, "t-1", &[("trashed", "maybe")]).await;
        assert_error(&res, 422, 10004, "trashed");
    }

    #[laravel::test]
    async fn unknown_table_missing_tenant_and_reserved_names_are_envelopes() {
        let app = app_with("rpc");
        seed(&app).await;
        let res = app
            .get("/api/v1/ghosts?per_page=2")
            .header("X-Tenant-ID", "t-1")
            .header(REQ, "req-list")
            .await;
        assert_error(&res, 404, 10009, "Dynamic Table [ghosts] not found.");

        // Tenancy is on and the header is missing: same 422 / 10001 as the CRUD handlers.
        let res = app.get("/api/v1/customers").header(REQ, "req-list").await;
        assert_error(&res, 422, 10001, "Tenant ID is required");
        let show = app.get("/api/v1/customers/3").header(REQ, "req-list").await;
        assert_error(&show, 422, 10001, "Tenant ID is required");

        // No authenticated principal: list and show are 401 / 10002 (`auth_read`, SPAPI-31),
        // checked before the tenant context as in PHP.
        let res = app
            .get("/api/v1/customers")
            .header("X-Tenant-ID", "t-1")
            .header(ANONYMOUS, "1")
            .header(REQ, "req-list")
            .await;
        assert_error(&res, 401, 10002, "Unauthenticated");
        let res = app
            .get("/api/v1/customers/3")
            .header(ANONYMOUS, "1")
            .header(REQ, "req-list")
            .await;
        assert_error(&res, 401, 10002, "Unauthenticated");
        list(&app, "t-1", &[]).await.assert_ok();

        let res = app.get("/api/v1/rpc").header("X-Tenant-ID", "t-1").await;
        res.assert_status(404);
    }

    #[laravel::test]
    async fn total_count_and_cursor_headers() {
        let app = app_with("rpc");
        seed(&app).await;
        let res = list(
            &app,
            "t-1",
            &[("per_page", "2"), ("sortby", "id"), ("order", "asc")],
        )
        .await;
        res.assert_ok();
        let body = res.json();
        res.assert_header("X-Total-Count", "7");
        let next = body["meta"]["next_cursor"].as_str().unwrap().to_owned();
        res.assert_header("X-Cursor", &next);
        assert_eq!(body["meta"]["cursor"], next.as_str());
        assert_eq!(body["success"], true);
        assert_eq!(body["meta"]["request_id"], "req-list");

        // Exactly PHP's cursor meta keys (plus the envelope's request_id / timestamp).
        let meta = body["meta"].as_object().unwrap();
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
            assert!(meta.contains_key(key), "meta.{key} missing: {body}");
        }
        assert_eq!(meta["first_cursor"], Value::Null);
        assert_eq!(meta["cursor_column"], "id");
        assert_eq!(meta["total"], 7);

        // total=false: no count, no header, no `total` key, no last_cursor.
        let res = list(
            &app,
            "t-1",
            &[
                ("per_page", "2"),
                ("sortby", "id"),
                ("order", "asc"),
                ("total", "false"),
            ],
        )
        .await;
        res.assert_ok();
        res.assert_header_missing("X-Total-Count");
        assert!(res.json()["meta"].get("total").is_none());
        assert_eq!(res.json()["meta"]["last_cursor"], Value::Null);
    }

    #[laravel::test]
    async fn last_cursor_opens_the_last_page() {
        let app = app_with("rpc");
        let seed = seed(&app).await;
        // 7 live rows by id, per_page 2 -> last page is the single last row.
        let res = list(
            &app,
            "t-1",
            &[("per_page", "2"), ("sortby", "id"), ("order", "asc")],
        )
        .await;
        let last = res.json()["meta"]["last_cursor"]
            .as_str()
            .expect("last_cursor")
            .to_owned();
        assert_eq!(token_id(&last), seed.id("Stark"));
        let res = list(
            &app,
            "t-1",
            &[
                ("per_page", "2"),
                ("sortby", "id"),
                ("order", "asc"),
                ("cursor", &last),
            ],
        )
        .await;
        res.assert_ok();
        assert_eq!(data_ids(&res.json()), vec![seed.id("Wayne")]);

        // Filtered + descending: the boundary is over the same filtered rows `total` counts.
        let params = [
            ("total", "gte.100"),
            ("per_page", "2"),
            ("sortby", "total"),
            ("order", "desc"),
        ];
        let res = list(&app, "t-1", &params).await;
        // desc totals: 1000 Stark, 500 Umbrella, 499.5 Hooli, 250 Acme, 100 Initech.
        assert_eq!(res.json()["meta"]["total"], 5);
        let last = res.json()["meta"]["last_cursor"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(token_id(&last), seed.id("Acme, Inc."));
        let mut with_cursor = params.to_vec();
        with_cursor.push(("cursor", &last));
        let res = list(&app, "t-1", &with_cursor).await;
        assert_eq!(data_ids(&res.json()), vec![seed.id("Initech")]);

        // Exact multiple: total 7 with per_page 7 fits one page -> no last_cursor.
        let res = list(&app, "t-1", &[("per_page", "7")]).await;
        assert_eq!(res.json()["meta"]["last_cursor"], Value::Null);
    }

    #[laravel::test]
    async fn last_cursor_never_leaks_another_tenants_row() {
        let app = app_with("rpc");
        let seed = seed(&app).await;
        // t-2 rows have the smallest ids, so an unscoped boundary read (desc by id) would
        // return t-1 ids; the scoped one must return a t-2 row.
        let res = list(
            &app,
            "t-2",
            &[("per_page", "1"), ("sortby", "id"), ("order", "asc")],
        )
        .await;
        res.assert_ok();
        let body = res.json();
        assert_eq!(body["meta"]["total"], 2);
        let last = body["meta"]["last_cursor"].as_str().expect("last_cursor");
        assert_eq!(token_id(last), seed.id("Two A"));
        for cursor_key in ["cursor", "next_cursor", "prev_cursor"] {
            let tok = body["meta"][cursor_key].as_str().unwrap();
            assert!(seed.ids(&["Two A", "Two B"]).contains(&token_id(tok)));
        }
        let res = list(
            &app,
            "t-2",
            &[
                ("per_page", "1"),
                ("sortby", "id"),
                ("order", "asc"),
                ("cursor", last),
            ],
        )
        .await;
        assert_eq!(data_ids(&res.json()), vec![seed.id("Two B")]);
    }

    #[laravel::test]
    async fn search_aggregate_and_unloadable_relations_are_rejected_not_ignored() {
        let app = app_with("rpc");
        seed(&app).await;
        let res = list(&app, "t-1", &[("search", "acme")]).await;
        assert_error(&res, 422, 10004, "`search`");
        let res = list(&app, "t-1", &[("s", "acme")]).await;
        assert_error(&res, 422, 10004, "`s`");
        let res = list(&app, "t-1", &[("aggregate", "count")]).await;
        assert_error(&res, 422, 10004, "aggregate");
        let res = list(&app, "t-1", &[("group_by", "name")]).await;
        assert_error(&res, 422, 10004, "group_by");
        let res = list(&app, "t-1", &[("distinct", "true")]).await;
        assert_error(&res, 422, 10004, "distinct");
        let res = list(&app, "t-1", &[("with", "tags")]).await;
        assert_error(&res, 422, 10004, "tags");
        let res = list(&app, "t-1", &[("with", "nope")]).await;
        assert_error(&res, 422, 10004, "nope");
        // Relation filters cannot be evaluated in memory either.
        let res = list(&app, "t-1", &[("orders.amount", "gt.1")]).await;
        assert_error(&res, 422, 10004, "orders.amount");
        // Empty values are no-ops, as in the SQL path.
        list(&app, "t-1", &[("search", ""), ("s", "")])
            .await
            .assert_ok();
    }

    #[laravel::test]
    async fn select_projects_columns() {
        let app = app_with("rpc");
        let seed = seed(&app).await;
        let res = list(
            &app,
            "t-1",
            &[
                ("select", "name,total,secret"),
                ("sortby", "id"),
                ("order", "asc"),
                ("per_page", "1"),
            ],
        )
        .await;
        res.assert_ok();
        let body = res.json();
        assert_eq!(body["data"], json!([{"name": "Acme, Inc.", "total": 250}]));
        // Cursors are still built from the full row.
        assert_eq!(
            token_id(body["meta"]["next_cursor"].as_str().unwrap()),
            seed.id("Acme, Inc.")
        );

        let res = list(
            &app,
            "t-1",
            &[
                ("select", "name,orders(amount)"),
                ("sortby", "id"),
                ("order", "asc"),
                ("per_page", "1"),
            ],
        )
        .await;
        res.assert_ok();
        assert_eq!(
            res.json()["data"],
            json!([{"name": "Acme, Inc.", "orders": [{"amount": 11}]}])
        );

        let res = list(&app, "t-1", &[("select", "nope")]).await;
        assert_error(&res, 422, 10004, "nope");
    }

    #[laravel::test]
    async fn list_works_without_an_rpc_prefix_and_show_still_works() {
        let app = app_with("");
        let bare = seed(&app).await;
        let res = list(
            &app,
            "t-1",
            &[("per_page", "2"), ("sortby", "id"), ("order", "asc")],
        )
        .await;
        res.assert_ok();
        assert_eq!(data_ids(&res.json()), bare.ids(&["Acme, Inc.", "Globex"]));
        res.assert_header("X-Total-Count", "7");

        let res = app
            .get(format!("/api/v1/customers/{}", bare.id("Globex")))
            .header("X-Tenant-ID", "t-1")
            .await;
        res.assert_ok();
        assert_eq!(res.json()["data"]["name"], "Globex");
        assert!(res.json()["data"].get("secret").is_none());

        let app = app_with("rpc");
        let seeded = seed(&app).await;
        let res = app
            .get(format!("/api/v1/customers/{}", seeded.id("Globex")))
            .header("X-Tenant-ID", "t-1")
            .await;
        res.assert_ok();
        assert_eq!(res.json()["data"]["name"], "Globex");
    }

    const HIDDEN_VALUES: [&str; 2] = ["s3cr3t", "tok"];

    #[laravel::test]
    async fn hidden_columns_and_deleted_at_cannot_be_filtered_sorted_or_used_as_cursor() {
        let app = app_with("rpc");
        seed(&app).await;
        for (params, needle) in [
            (vec![("cursor_column", "secret")], "secret"),
            (vec![("cursor_column", "api_token")], "api_token"),
            (
                vec![("cursor_column", "deleted_at"), ("trashed", "with")],
                "deleted_at",
            ),
            (vec![("secret", "eq.s3cr3t")], "secret"),
            (vec![("api_token", "like.t*")], "api_token"),
            (vec![("deleted_at", "is.null")], "deleted_at"),
            (vec![("or", "(name.eq.x,secret.eq.s3cr3t)")], "secret"),
            (vec![("sortby", "secret")], "secret"),
            (vec![("sortby", "api_token")], "api_token"),
            (vec![("sortby", "deleted_at")], "deleted_at"),
        ] {
            let res = list(&app, "t-1", &params).await;
            assert_error(&res, 422, 10004, needle);
        }
    }

    #[laravel::test]
    async fn no_cursor_token_or_row_carries_a_hidden_value() {
        let app = app_with("rpc");
        seed(&app).await;
        for params in [
            vec![("per_page", "2")],
            vec![("per_page", "2"), ("trashed", "with")],
            vec![("per_page", "2"), ("sortby", "name"), ("order", "asc")],
            vec![("per_page", "2"), ("select", "name,secret,api_token")],
            vec![
                ("per_page", "2"),
                ("select", "name,orders(amount,internal_code)"),
            ],
            vec![("per_page", "2"), ("with", "notes")],
        ] {
            let res = list(&app, "t-1", &params).await;
            res.assert_ok();
            let body = res.json();
            let mut texts = vec![body["data"].to_string()];
            for key in ["cursor", "next_cursor", "prev_cursor", "last_cursor"] {
                if let Some(tok) = body["meta"][key].as_str() {
                    let decoded = CursorToken::decode(tok).unwrap();
                    assert!(
                        !["secret", "api_token", "deleted_at"].contains(&decoded.col.as_str()),
                        "{params:?}: {decoded:?}"
                    );
                    texts.push(serde_json::to_string(&decoded).unwrap());
                }
            }
            texts.push(res.header("X-Cursor").unwrap_or_default().to_owned());
            for text in texts {
                for hidden in HIDDEN_VALUES {
                    assert!(
                        !text.contains(hidden),
                        "{params:?} leaks `{hidden}`: {text}"
                    );
                }
                assert!(!text.contains("internal_code"), "{params:?}: {text}");
                assert!(!text.contains("private_body"), "{params:?}: {text}");
            }
        }
    }

    #[laravel::test]
    async fn a_plain_list_is_newest_first_and_a_desc_walk_terminates_without_duplicates() {
        let app = app_with("rpc");
        let seed = seed(&app).await;

        // Default order is desc (PHP): sortby=id without order is descending ids.
        let res = list(&app, "t-1", &[("sortby", "id"), ("per_page", "100")]).await;
        let mut expected = seed.ids(&T1_LIVE);
        expected.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(data_ids(&res.json()), expected);
        // An explicit asc still works.
        let res = list(
            &app,
            "t-1",
            &[("sortby", "id"), ("order", "asc"), ("per_page", "100")],
        )
        .await;
        expected.reverse();
        assert_eq!(data_ids(&res.json()), expected);
        // An invalid order stays a 422 (PHP falls back to desc).
        let res = list(&app, "t-1", &[("order", "sideways")]).await;
        assert_error(&res, 422, 10004, "order");

        // A plain list pages on created_at, descending.
        let res = list(&app, "t-1", &[("per_page", "100")]).await;
        let body = res.json();
        assert_eq!(body["meta"]["cursor_column"], "created_at");
        let stamps: Vec<&str> = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["created_at"].as_str().unwrap())
            .collect();
        assert!(stamps.windows(2).all(|w| w[0] >= w[1]), "{stamps:?}");

        // Full walk with the JS stop rule under the default (desc) order.
        let mut cursor = "0".to_owned();
        let mut seen = Vec::new();
        let mut ended = false;
        for _ in 0..50 {
            let res = list(&app, "t-1", &[("per_page", "2"), ("cursor", &cursor)]).await;
            res.assert_ok();
            let body = res.json();
            let rows = data_ids(&body);
            seen.extend(rows.iter().copied());
            if rows.len() < 2 {
                ended = true;
                break;
            }
            cursor = body["meta"]["next_cursor"].as_str().unwrap().to_owned();
        }
        assert!(ended);
        let ordered = data_ids(&list(&app, "t-1", &[("per_page", "100")]).await.json());
        assert_eq!(
            seen, ordered,
            "the walk visits every row once, in list order"
        );
    }

    #[laravel::test]
    async fn exact_multiple_of_per_page_terminates_and_last_cursor_is_right() {
        let app = app_with("rpc");
        let seed = seed(&app).await;
        // 6 rows (Wayne filtered out), per_page 2.
        let base = [
            ("total", "neq.20"),
            ("per_page", "2"),
            ("sortby", "id"),
            ("order", "asc"),
        ];
        let first = list(&app, "t-1", &base).await;
        let body = first.json();
        assert_eq!(body["meta"]["total"], 6);
        first.assert_header("X-Total-Count", "6");
        // Last page is [Hooli, Stark], so last_cursor is the row before it: Umbrella.
        let last = body["meta"]["last_cursor"].as_str().unwrap().to_owned();
        assert_eq!(token_id(&last), seed.id("Umbrella"));
        let mut with_last = base.to_vec();
        with_last.push(("cursor", &last));
        let res = list(&app, "t-1", &with_last).await;
        assert_eq!(data_ids(&res.json()), seed.ids(&["Hooli", "Stark"]));

        // page.ts stop rule: three full pages, then an empty one ends the loop.
        let mut cursor = "0".to_owned();
        let mut seen = Vec::new();
        let mut pages = 0;
        let mut ended = false;
        for _ in 0..50 {
            let mut params = base.to_vec();
            params.push(("cursor", &cursor));
            let res = list(&app, "t-1", &params).await;
            let body = res.json();
            let rows = data_ids(&body);
            pages += 1;
            seen.extend(rows.iter().copied());
            let next = if rows.len() >= 2 {
                body["meta"]["next_cursor"].as_str().map(str::to_owned)
            } else {
                None
            };
            match next {
                Some(n) => cursor = n,
                None => {
                    ended = true;
                    break;
                }
            }
        }
        assert!(ended);
        assert_eq!(
            pages, 4,
            "3 full pages and the empty page that ends the loop"
        );
        assert_eq!(
            seen,
            seed.ids(&[
                "Acme, Inc.",
                "Globex",
                "Initech",
                "Umbrella",
                "Hooli",
                "Stark"
            ])
        );
    }

    #[laravel::test]
    async fn morph_has_many_include_honors_the_morph_type_and_the_tenant() {
        let app = app_with("rpc");
        seed(&app).await;
        let res = list(
            &app,
            "t-1",
            &[("with", "notes,any_notes"), ("name", "eq.\"Acme, Inc.\"")],
        )
        .await;
        res.assert_ok();
        let acme = &res.json()["data"][0];
        let bodies = |key: &str| -> Vec<String> {
            let mut v: Vec<String> = acme[key]
                .as_array()
                .unwrap_or_else(|| panic!("{key} must be an array: {acme}"))
                .iter()
                .map(|n| n["body"].as_str().unwrap().to_owned())
                .collect();
            v.sort();
            v
        };
        // With a morph type only that type's rows; never the other tenant's note.
        assert_eq!(bodies("notes"), vec!["customer note"]);
        // A MorphHasMany without a morph type has nothing to filter on: every type loads
        // (still tenant-scoped).
        assert_eq!(bodies("any_notes"), vec!["customer note", "order note"]);
        for n in acme["notes"].as_array().unwrap() {
            assert!(n.get("private_body").is_none(), "{n}");
        }
    }
}

// ---------------------------------------------------------------------------
// Task 4: the contract harness (`examples/contract_server.rs`) app builder
// ---------------------------------------------------------------------------

mod contract_harness {
    use laravel::testing::prelude::*;
    use serde_json::{Value, json};
    use sp_api_rust::testing::{CONTRACT_SEED, contract_app, seed_contract_data};

    const BEARER: &str = "Bearer test";

    fn names(body: &Value) -> Vec<String> {
        body["data"]
            .as_array()
            .unwrap_or_else(|| panic!("data must be an array: {body}"))
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn seed_satisfies_the_core_contract_suite_preconditions() {
        // contract/seed/README.md: > 2 rows (so paging with perPage=2 spans pages), < 1000,
        // an `Acme, Inc.` row, totals both inside and outside [100, 500).
        assert!(CONTRACT_SEED.len() >= 6);
        assert!(CONTRACT_SEED.iter().any(|(n, _)| *n == "Acme, Inc."));
        assert!(CONTRACT_SEED.iter().any(|(_, t)| (100..500).contains(t)));
        assert!(CONTRACT_SEED.iter().any(|(_, t)| !(100..500).contains(t)));
    }

    #[laravel::test]
    async fn lists_the_seed_at_the_root_prefix() {
        let app = contract_app();
        seed_contract_data(&app).await;

        let res = app
            .get("/customers?per_page=1000")
            .header("Authorization", BEARER)
            .await;
        res.assert_ok();
        let body = res.json();
        assert_eq!(body["success"], true, "{body}");
        let mut got = names(&body);
        got.sort();
        let mut want: Vec<String> = CONTRACT_SEED.iter().map(|(n, _)| (*n).to_owned()).collect();
        want.sort();
        assert_eq!(got, want);
        // Totals are JSON numbers (the JS suite compares them with toBeGreaterThanOrEqual).
        for row in body["data"].as_array().unwrap() {
            assert!(row["total"].is_number(), "{row}");
        }

        // The JS suite's filters, through the same router.
        let filtered = app
            .get("/customers?per_page=1000&and=(total.gte.100,total.lt.500)")
            .header("Authorization", BEARER)
            .await;
        filtered.assert_ok();
        let in_range = CONTRACT_SEED
            .iter()
            .filter(|(_, t)| (100..500).contains(t))
            .count();
        assert_eq!(names(&filtered.json()).len(), in_range);

        let acme = app
            .get("/customers?per_page=5&name=eq.%22Acme%2C%20Inc.%22")
            .header("Authorization", BEARER)
            .await;
        acme.assert_ok();
        assert_eq!(names(&acme.json()), vec!["Acme, Inc."]);

        // Paging with per_page=2 from cursor=0 spans more than one page.
        let first = app
            .get("/customers?per_page=2&cursor=0")
            .header("Authorization", BEARER)
            .await;
        first.assert_ok();
        let first = first.json();
        assert_eq!(names(&first).len(), 2);
        assert!(first["meta"]["next_cursor"].is_string(), "{first}");
    }

    #[laravel::test]
    async fn creates_then_gets_a_row() {
        let app = contract_app();
        seed_contract_data(&app).await;

        let created = app
            .post("/customers")
            .header("Authorization", BEARER)
            .json(json!({ "name": "Contract Co" }))
            .await;
        created.assert_status(201);
        let id = created.json()["data"]["id"].clone();
        assert!(id.is_number(), "{}", created.json());

        let got = app
            .get(format!("/customers/{id}"))
            .header("Authorization", BEARER)
            .await;
        got.assert_ok();
        let got = got.json();
        assert_eq!(got["data"]["id"], id);
        assert_eq!(got["data"]["name"], "Contract Co");
    }

    #[laravel::test]
    async fn any_bearer_token_is_a_signed_in_principal() {
        let app = contract_app();
        seed_contract_data(&app).await;

        // RPC is auth-first: without a principal it answers 401 before the function lookup.
        app.post("/rpc/nope")
            .json(json!({}))
            .await
            .assert_status(401);
        app.post("/rpc/nope")
            .header("Authorization", "Bearer ")
            .json(json!({}))
            .await
            .assert_status(401);
        // With any bearer token the caller is signed in, so the unknown function is a 404.
        app.post("/rpc/nope")
            .header("Authorization", BEARER)
            .json(json!({}))
            .await
            .assert_status(404);
    }
}
