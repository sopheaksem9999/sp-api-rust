use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::query::catalog::{
    DbDialect, FilterOperator, FilterOperatorCatalog, ResolvedOperator,
};
use sp_api_rust::query::compiler::{BindValue, CompileContext, compile_where};
use sp_api_rust::query::parser::{
    FilterCondition, FilterExpr, Quantifier, parse_filter_param, parse_query_filters,
};
use sp_api_rust::schema::{
    ColumnDef, ColumnType, RelationDef, RelationKind, TableRegistry, TableSchema,
};

#[test]
fn parses_all_catalog_operators_on_postgres_and_round_trips() {
    let all = FilterOperatorCatalog::all_operators();
    assert_eq!(all.len(), 44);

    for &op in all {
        let token = op.as_str();
        let resolved = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .unwrap_or_else(|e| panic!("expected `{token}` to parse on postgres: {e}"));
        assert_eq!(
            resolved,
            ResolvedOperator {
                operator: op,
                negated: false,
            }
        );
        assert!(op.supports_dialect(DbDialect::Postgres));
    }
}

#[test]
fn normalizes_negated_pairs_and_sets_negated_flag_for_others() {
    let normalized = [
        ("not.eq", FilterOperator::Neq),
        ("not.in", FilterOperator::NotIn),
        ("not.is", FilterOperator::IsNot),
        ("not.empty", FilterOperator::NotEmpty),
        ("not.like", FilterOperator::NotLike),
        ("not.starts_with", FilterOperator::NotStartsWith),
        ("not.ends_with", FilterOperator::NotEndsWith),
        ("not.between", FilterOperator::NotBetween),
        ("not.date_eq", FilterOperator::DateNeq),
    ];

    for (token, expected) in normalized {
        let resolved = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .unwrap_or_else(|e| panic!("expected `{token}` to normalize: {e}"));
        assert_eq!(
            resolved,
            ResolvedOperator {
                operator: expected,
                negated: false,
            },
            "for token `{token}`"
        );
    }

    let negated_flag = [
        ("not.gt", FilterOperator::Gt),
        ("not.gte", FilterOperator::Gte),
        ("not.lt", FilterOperator::Lt),
        ("not.lte", FilterOperator::Lte),
        ("not.ilike", FilterOperator::Ilike),
        ("not.contains", FilterOperator::Contains),
        ("not.date_gt", FilterOperator::DateGt),
        ("not.date_gte", FilterOperator::DateGte),
        ("not.date_lt", FilterOperator::DateLt),
        ("not.date_lte", FilterOperator::DateLte),
        ("not.regex", FilterOperator::Regex),
        ("not.match", FilterOperator::Match),
        ("not.imatch", FilterOperator::Imatch),
        ("not.fts", FilterOperator::Fts),
        ("not.cs", FilterOperator::Cs),
    ];

    for (token, expected) in negated_flag {
        let resolved = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .unwrap_or_else(|e| panic!("expected `{token}` to parse with negated=true: {e}"));
        assert_eq!(
            resolved,
            ResolvedOperator {
                operator: expected,
                negated: true,
            },
            "for token `{token}`"
        );
    }
}

#[test]
fn rejects_double_negation_with_422_naming_the_operator() {
    let invalid = [
        ("not.not_like", "not_like"),
        ("not.not_ilike", "not_ilike"),
        ("not.neq", "neq"),
        ("not.not_in", "not_in"),
        ("not.is_not", "is_not"),
        ("not.not_empty", "not_empty"),
        ("not.not_starts_with", "not_starts_with"),
        ("not.not_ends_with", "not_ends_with"),
        ("not.not_between", "not_between"),
        ("not.date_neq", "date_neq"),
    ];

    for (token, op_name) in invalid {
        let err = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .expect_err(&format!("expected `{token}` to be rejected"));
        assert_eq!(err.status_code(), 422, "for token `{token}`");
        assert_eq!(
            err.error_code(),
            HttpErrorCode::InvalidRequest,
            "for token `{token}`"
        );
        let msg = err.to_string();
        assert!(
            msg.contains(op_name),
            "expected error message `{msg}` for `{token}` to name `{op_name}`"
        );
    }
}

#[test]
fn rejects_unknown_operators_with_422() {
    for token in ["", "unknown", "not.", "not.unknown", "eq "] {
        let err = FilterOperatorCatalog::parse(token, DbDialect::Postgres)
            .expect_err(&format!("expected `{token}` to be rejected"));
        assert_eq!(err.status_code(), 422);
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }
}

#[test]
fn enforces_dialect_restrictions_with_422() {
    let pg_only = [
        "fts", "plfts", "phfts", "wfts", "cs", "cd", "ov", "sl", "sr", "nxl", "nxr", "adj",
    ];
    for token in pg_only {
        assert!(FilterOperatorCatalog::parse(token, DbDialect::Postgres).is_ok());

        for dialect in [DbDialect::Mysql, DbDialect::Sqlite] {
            let err = FilterOperatorCatalog::parse(token, dialect)
                .expect_err(&format!("expected `{token}` to fail on {dialect:?}"));
            assert_eq!(err.status_code(), 422);
            assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
        }

        let err = FilterOperatorCatalog::parse(&format!("not.{token}"), DbDialect::Sqlite)
            .expect_err(&format!("expected `not.{token}` to fail on Sqlite"));
        assert_eq!(err.status_code(), 422);
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }

    let regex_ops = ["regex", "match", "imatch"];
    for token in regex_ops {
        assert!(FilterOperatorCatalog::parse(token, DbDialect::Postgres).is_ok());
        assert!(FilterOperatorCatalog::parse(token, DbDialect::Mysql).is_ok());

        let err = FilterOperatorCatalog::parse(token, DbDialect::Sqlite)
            .expect_err(&format!("expected `{token}` to fail on Sqlite"));
        assert_eq!(err.status_code(), 422);
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }

    assert!(FilterOperatorCatalog::parse("eq", DbDialect::Sqlite).is_ok());
    assert!(FilterOperatorCatalog::parse("ilike", DbDialect::Mysql).is_ok());
    assert!(FilterOperatorCatalog::parse("between", DbDialect::Sqlite).is_ok());
}

fn sample_registry_and_schema() -> (TableRegistry, TableSchema) {
    let vendors = TableSchema::new("vendors")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("display_name", ColumnType::String))
        .column(ColumnDef::new("tenant_id", ColumnType::String))
        .tenant("tenant_id")
        .filterable(["id", "display_name"]);

    let invoices = TableSchema::new("invoices")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("balance_due", ColumnType::Decimal))
        .column(ColumnDef::new("status", ColumnType::String))
        .column(ColumnDef::new("display_name", ColumnType::String))
        .column(ColumnDef::new("notes", ColumnType::Text))
        .column(ColumnDef::new("vendor_id", ColumnType::Integer))
        .column(ColumnDef::new("tags", ColumnType::Json))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .tenant("tenant_id")
        .filterable([
            "id",
            "balance_due",
            "status",
            "display_name",
            "notes",
            "tags",
            "created_at",
        ])
        .relation(RelationDef::new(
            "vendor",
            RelationKind::BelongsTo,
            "vendors",
            "vendor_id",
            "id",
        ));

    let mut registry = TableRegistry::default();
    registry.register_table(vendors);
    registry.register_table(invoices.clone());
    (registry, invoices)
}

#[test]
fn parses_postgrest_quoting_escapes_and_curly_literals() {
    let expr = parse_filter_param(
        "display_name",
        r#"in.("Acme, Inc.",B)"#,
        DbDialect::Postgres,
    )
    .expect("quoted comma inside in.() should parse");
    assert_eq!(
        expr,
        FilterExpr::Condition(FilterCondition {
            relation: None,
            column: "display_name".to_owned(),
            operator: FilterOperator::In,
            negated: false,
            quantifier: None,
            values: vec!["Acme, Inc.".to_owned(), "B".to_owned()],
        })
    );

    let escaped = parse_filter_param(
        "display_name",
        r#"eq."Acme \"Corp\", \\ Inc.""#,
        DbDialect::Postgres,
    )
    .expect("escaped quotes and backslashes should parse");
    assert_eq!(
        escaped,
        FilterExpr::Condition(FilterCondition {
            relation: None,
            column: "display_name".to_owned(),
            operator: FilterOperator::Eq,
            negated: false,
            quantifier: None,
            values: vec![r#"Acme "Corp", \ Inc."#.to_owned()],
        })
    );

    let paren_literal = parse_filter_param("status", r#"eq."(draft)""#, DbDialect::Postgres)
        .expect("quoted parens should parse");
    assert_eq!(
        paren_literal,
        FilterExpr::Condition(FilterCondition {
            relation: None,
            column: "status".to_owned(),
            operator: FilterOperator::Eq,
            negated: false,
            quantifier: None,
            values: vec!["(draft)".to_owned()],
        })
    );

    let curly_literal = parse_filter_param("display_name", "eq.{A,B,C}", DbDialect::Postgres)
        .expect("curly-brace literal should not split on commas");
    assert_eq!(
        curly_literal,
        FilterExpr::Condition(FilterCondition {
            relation: None,
            column: "display_name".to_owned(),
            operator: FilterOperator::Eq,
            negated: false,
            quantifier: None,
            values: vec!["A,B,C".to_owned()],
        })
    );

    let err = parse_filter_param("balance_due", "between.10", DbDialect::Postgres)
        .expect_err("between with 1 value must fail with 422");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
}

#[test]
fn parses_and_compiles_nested_or_and_groups_with_parameterized_sql() {
    let expr = parse_query_filters(
        &[("or", "(balance_due.gt.0,and(id.in.(5,6),status.eq.open))")],
        DbDialect::Postgres,
    )
    .expect("nested or/and should parse")
    .expect("should produce Some(FilterExpr)");

    let (registry, schema) = sample_registry_and_schema();

    let pg_ctx = CompileContext {
        schema: &schema,
        registry: Some(&registry),
        dialect: DbDialect::Postgres,
        tenant_enabled: false,
        tenant_id: None,
        table_alias: None,
        own_records: None,
    };
    let pg = compile_where(&expr, &pg_ctx).expect("pg compile should succeed");
    assert_eq!(
        pg.sql,
        "(balance_due > $1 OR (id IN ($2, $3) AND status = $4))"
    );
    assert_eq!(
        pg.binds,
        vec![
            BindValue::Float(0.0),
            BindValue::Int(5),
            BindValue::Int(6),
            BindValue::String("open".to_owned()),
        ]
    );
    assert!(!pg.sql.contains("open"));

    let sqlite_ctx = CompileContext {
        schema: &schema,
        registry: Some(&registry),
        dialect: DbDialect::Sqlite,
        tenant_enabled: false,
        tenant_id: None,
        table_alias: None,
        own_records: None,
    };
    let sqlite = compile_where(&expr, &sqlite_ctx).expect("sqlite compile should succeed");
    assert_eq!(
        sqlite.sql,
        "(balance_due > ? OR (id IN (?, ?) AND status = ?))"
    );
    assert_eq!(sqlite.binds, pg.binds);
}

#[test]
fn parses_and_compiles_quantifiers_and_dialect_ilike() {
    let any_expr = parse_filter_param("display_name", "like(any).{ACME,SHOP}", DbDialect::Postgres)
        .expect("like(any) should parse");
    assert_eq!(
        any_expr,
        FilterExpr::Condition(FilterCondition {
            relation: None,
            column: "display_name".to_owned(),
            operator: FilterOperator::Like,
            negated: false,
            quantifier: Some(Quantifier::Any),
            values: vec!["ACME".to_owned(), "SHOP".to_owned()],
        })
    );

    let all_neg = parse_filter_param("display_name", "not.ilike(all).{a,b}", DbDialect::Sqlite)
        .expect("not.ilike(all) should parse");

    let (registry, schema) = sample_registry_and_schema();
    let sqlite_ctx = CompileContext {
        schema: &schema,
        registry: Some(&registry),
        dialect: DbDialect::Sqlite,
        tenant_enabled: false,
        tenant_id: None,
        table_alias: None,
        own_records: None,
    };
    let compiled_sqlite = compile_where(&all_neg, &sqlite_ctx).expect("sqlite compile");
    assert_eq!(
        compiled_sqlite.sql,
        "NOT ((LOWER(display_name) LIKE LOWER(?) AND LOWER(display_name) LIKE LOWER(?)))"
    );
    assert_eq!(
        compiled_sqlite.binds,
        vec![
            BindValue::String("%a%".to_owned()),
            BindValue::String("%b%".to_owned()),
        ]
    );

    let pg_ctx = CompileContext {
        dialect: DbDialect::Postgres,
        ..sqlite_ctx
    };
    let compiled_pg = compile_where(&all_neg, &pg_ctx).expect("pg compile");
    assert_eq!(
        compiled_pg.sql,
        "NOT ((display_name ILIKE $1 AND display_name ILIKE $2))"
    );
}

#[test]
fn relation_filter_enforces_nesting_limit_and_tenant_guard() {
    let deep_err = parse_filter_param("a.b.c", "eq.1", DbDialect::Postgres)
        .expect_err(">1-level relation nesting must return 422");
    assert_eq!(deep_err.status_code(), 422);
    assert_eq!(deep_err.error_code(), HttpErrorCode::InvalidRequest);

    let deep_group_err = parse_filter_param("and", "(a.b.c.eq.1)", DbDialect::Postgres)
        .expect_err(">1-level relation nesting inside group must return 422");
    assert_eq!(deep_group_err.status_code(), 422);

    let expr = parse_filter_param("vendor.display_name", "like.Acme", DbDialect::Postgres)
        .expect("one-level relation filter should parse");

    let (registry, schema) = sample_registry_and_schema();

    let missing_tenant_ctx = CompileContext {
        schema: &schema,
        registry: Some(&registry),
        dialect: DbDialect::Postgres,
        tenant_enabled: true,
        tenant_id: None,
        table_alias: None,
        own_records: None,
    };
    let tenant_err = compile_where(&expr, &missing_tenant_ctx)
        .expect_err("relation filter with missing tenant_id must fail with 422");
    assert_eq!(tenant_err.status_code(), 422);
    assert_eq!(tenant_err.error_code(), HttpErrorCode::InvalidRequest);

    let scoped_ctx = CompileContext {
        schema: &schema,
        registry: Some(&registry),
        dialect: DbDialect::Postgres,
        tenant_enabled: true,
        tenant_id: Some("tenant-42"),
        table_alias: None,
        own_records: None,
    };
    let compiled = compile_where(&expr, &scoped_ctx).expect("scoped relation filter compiles");
    assert!(compiled.sql.starts_with("EXISTS (SELECT 1 FROM vendors"));
    assert!(compiled.sql.contains("tenant_id = $2"));
    assert_eq!(
        compiled.binds,
        vec![
            BindValue::String("%Acme%".to_owned()),
            BindValue::String("tenant-42".to_owned()),
        ]
    );
}

#[test]
fn rejects_unknown_column_with_422_and_handles_empty_by_column_type() {
    let (registry, schema) = sample_registry_and_schema();
    let ctx = CompileContext {
        schema: &schema,
        registry: Some(&registry),
        dialect: DbDialect::Postgres,
        tenant_enabled: false,
        tenant_id: None,
        table_alias: None,
        own_records: None,
    };

    let bad_col = parse_filter_param("secret_col", "eq.1", DbDialect::Postgres).unwrap();
    let err = compile_where(&bad_col, &ctx).expect_err("non-filterable column must fail");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);

    let text_empty = parse_filter_param("notes", "empty", DbDialect::Postgres).unwrap();
    let text_compiled = compile_where(&text_empty, &ctx).unwrap();
    assert_eq!(text_compiled.sql, "(notes IS NULL OR notes = '')");
    assert!(text_compiled.binds.is_empty());

    let num_empty = parse_filter_param("balance_due", "not_empty", DbDialect::Postgres).unwrap();
    let num_compiled = compile_where(&num_empty, &ctx).unwrap();
    assert_eq!(num_compiled.sql, "balance_due IS NOT NULL");
    assert!(num_compiled.binds.is_empty());
}

fn compile_for_dialect(column: &str, value: &str, dialect: DbDialect) -> (String, Vec<BindValue>) {
    let (registry, schema) = sample_registry_and_schema();
    let expr = parse_filter_param(column, value, dialect)
        .unwrap_or_else(|e| panic!("failed to parse `{column}={value}` on {dialect:?}: {e}"));
    let ctx = CompileContext {
        schema: &schema,
        registry: Some(&registry),
        dialect,
        tenant_enabled: false,
        tenant_id: None,
        table_alias: None,
        own_records: None,
    };
    let compiled = compile_where(&expr, &ctx)
        .unwrap_or_else(|e| panic!("failed to compile `{column}={value}` on {dialect:?}: {e}"));
    (compiled.sql, compiled.binds)
}

#[test]
fn compiles_ilike_across_dialects() {
    // PHP `applyCaseInsensitiveLike`: `'%' . str_replace('*', '%', $value) . '%'`.
    let (pg_sql, pg_binds) =
        compile_for_dialect("display_name", "ilike.*acme*", DbDialect::Postgres);
    assert_eq!(pg_sql, "display_name ILIKE $1");
    assert_eq!(pg_binds, vec![BindValue::String("%%acme%%".to_owned())]);

    for dialect in [DbDialect::Mysql, DbDialect::Sqlite] {
        let (sql, binds) = compile_for_dialect("display_name", "ilike.*acme*", dialect);
        assert_eq!(
            sql, "LOWER(display_name) LIKE LOWER(?)",
            "for dialect {dialect:?}"
        );
        assert_eq!(binds, vec![BindValue::String("%%acme%%".to_owned())]);
    }
}

fn one_string_bind(binds: &[BindValue]) -> &str {
    match binds {
        [BindValue::String(s)] => s,
        other => panic!("expected one string bind, got {other:?}"),
    }
}

/// SPAPI-66: `like`/`ilike` are contains searches, as in PHP `QueryBuilderFiltersUtils`:
/// `like`/`contains`/`not_like` bind `'%' . $value . '%'` (value as given: `*` is a literal,
/// `%`/`_` stay wildcards, nothing is escaped); `ilike`/`not.ilike` bind
/// `'%' . str_replace('*', '%', $value) . '%'`.
#[test]
fn like_and_ilike_wrap_the_value_as_a_contains_pattern_like_php() {
    for dialect in [DbDialect::Postgres, DbDialect::Mysql, DbDialect::Sqlite] {
        let p = if dialect == DbDialect::Postgres {
            "$1"
        } else {
            "?"
        };
        for (value, sql, bind) in [
            // JS client: `{ name: { like: 'Acme' } }` -> `name=like.Acme`.
            ("like.Acme", format!("display_name LIKE {p}"), "%Acme%"),
            // `*` is not a wildcard for `like` in PHP: it stays literal.
            ("like.Ac*me", format!("display_name LIKE {p}"), "%Ac*me%"),
            // User wildcards and backslash escapes pass through untouched.
            ("like.%me%", format!("display_name LIKE {p}"), "%%me%%"),
            ("like.H_oli", format!("display_name LIKE {p}"), "%H_oli%"),
            (r"like.100\%", format!("display_name LIKE {p}"), r"%100\%%"),
            ("contains.Acme", format!("display_name LIKE {p}"), "%Acme%"),
            ("not_like.x", format!("display_name NOT LIKE {p}"), "%x%"),
            ("not.like.x", format!("display_name NOT LIKE {p}"), "%x%"),
            (
                "not.like.a*b",
                format!("display_name NOT LIKE {p}"),
                "%a*b%",
            ),
            (
                "not.contains.x",
                format!("NOT (display_name LIKE {p})"),
                "%x%",
            ),
            // starts_with / ends_with keep their one-sided patterns.
            ("starts_with.Ac", format!("display_name LIKE {p}"), "Ac%"),
            ("ends_with.me", format!("display_name LIKE {p}"), "%me"),
            (
                "not.starts_with.Ac",
                format!("display_name NOT LIKE {p}"),
                "Ac%",
            ),
            (
                "not_ends_with.me",
                format!("display_name NOT LIKE {p}"),
                "%me",
            ),
        ] {
            let (got_sql, binds) = compile_for_dialect("display_name", value, dialect);
            assert_eq!(got_sql, sql, "`{value}` on {dialect:?}");
            assert_eq!(one_string_bind(&binds), bind, "`{value}` on {dialect:?}");
        }

        let (ilike, neg_ilike) = if dialect == DbDialect::Postgres {
            (
                "display_name ILIKE $1".to_owned(),
                "NOT (display_name ILIKE $1)".to_owned(),
            )
        } else {
            (
                "LOWER(display_name) LIKE LOWER(?)".to_owned(),
                "NOT (LOWER(display_name) LIKE LOWER(?))".to_owned(),
            )
        };
        for (value, sql, bind) in [
            // JS client: `{ name: { ilike: 'cola' } }` -> `name=ilike.cola`.
            ("ilike.cola", &ilike, "%cola%"),
            ("ilike.co*la", &ilike, "%co%la%"),
            ("ilike.%cola", &ilike, "%%cola%"),
            // JS client: `{ name: { not: { ilike: 'x' } } }` -> `name=not.ilike.x`.
            ("not.ilike.x", &neg_ilike, "%x%"),
            ("not.ilike.a*b", &neg_ilike, "%a%b%"),
            // SPAPI-71: bare `not_ilike` equals `not.ilike` exactly.
            ("not_ilike.x", &neg_ilike, "%x%"),
            ("not_ilike.a*b", &neg_ilike, "%a%b%"),
            ("not_ilike.100\\%", &neg_ilike, "%100\\%%"),
        ] {
            let (got_sql, binds) = compile_for_dialect("display_name", value, dialect);
            assert_eq!(&got_sql, sql, "`{value}` on {dialect:?}");
            assert_eq!(one_string_bind(&binds), bind, "`{value}` on {dialect:?}");
        }
    }
}

#[test]
fn like_quantifiers_wrap_each_item() {
    let (sql, binds) =
        compile_for_dialect("display_name", "like(any).{Ac*,SHOP}", DbDialect::Postgres);
    assert_eq!(sql, "(display_name LIKE $1 OR display_name LIKE $2)");
    assert_eq!(
        binds,
        vec![
            BindValue::String("%Ac*%".to_owned()),
            BindValue::String("%SHOP%".to_owned()),
        ]
    );

    let (sql, binds) = compile_for_dialect("display_name", "ilike(all).{a*b,c}", DbDialect::Sqlite);
    assert_eq!(
        sql,
        "(LOWER(display_name) LIKE LOWER(?) AND LOWER(display_name) LIKE LOWER(?))"
    );
    assert_eq!(
        binds,
        vec![
            BindValue::String("%a%b%".to_owned()),
            BindValue::String("%c%".to_owned()),
        ]
    );
}

#[test]
fn compiles_empty_and_not_empty_by_column_type_across_dialects() {
    for dialect in [DbDialect::Postgres, DbDialect::Mysql, DbDialect::Sqlite] {
        let (str_empty, b1) = compile_for_dialect("status", "empty", dialect);
        assert_eq!(str_empty, "(status IS NULL OR status = '')");
        assert!(b1.is_empty());

        let (text_not_empty, b2) = compile_for_dialect("notes", "not_empty", dialect);
        assert_eq!(text_not_empty, "(notes IS NOT NULL AND notes <> '')");
        assert!(b2.is_empty());

        let (int_empty, b3) = compile_for_dialect("id", "empty", dialect);
        assert_eq!(int_empty, "id IS NULL");
        assert!(b3.is_empty());

        let (dec_not_empty, b4) = compile_for_dialect("balance_due", "not_empty", dialect);
        assert_eq!(dec_not_empty, "balance_due IS NOT NULL");
        assert!(b4.is_empty());
    }
}

#[test]
fn compiles_between_and_not_between_across_dialects() {
    let (pg_sql, pg_binds) =
        compile_for_dialect("balance_due", "between.(10.5,99.25)", DbDialect::Postgres);
    assert_eq!(pg_sql, "balance_due BETWEEN $1 AND $2");
    assert_eq!(
        pg_binds,
        vec![BindValue::Float(10.5), BindValue::Float(99.25)]
    );

    let (pg_not_sql, pg_not_binds) =
        compile_for_dialect("id", "not_between.(1,5)", DbDialect::Postgres);
    assert_eq!(pg_not_sql, "id NOT BETWEEN $1 AND $2");
    assert_eq!(pg_not_binds, vec![BindValue::Int(1), BindValue::Int(5)]);

    for dialect in [DbDialect::Mysql, DbDialect::Sqlite] {
        let (sql, binds) = compile_for_dialect("balance_due", "between.(10.5,99.25)", dialect);
        assert_eq!(sql, "balance_due BETWEEN ? AND ?");
        assert_eq!(binds, pg_binds);

        let (not_sql, not_binds) = compile_for_dialect("id", "not_between.(1,5)", dialect);
        assert_eq!(not_sql, "id NOT BETWEEN ? AND ?");
        assert_eq!(not_binds, pg_not_binds);
    }
}

#[test]
fn compiles_date_operators_and_negation_across_dialects() {
    let (pg_eq, pg_binds) =
        compile_for_dialect("created_at", "date_eq.2026-01-15", DbDialect::Postgres);
    assert_eq!(pg_eq, "DATE(created_at) = DATE($1)");
    assert_eq!(pg_binds, vec![BindValue::String("2026-01-15".to_owned())]);

    let (pg_gt, _) = compile_for_dialect("created_at", "date_gt.2026-01-15", DbDialect::Postgres);
    assert_eq!(pg_gt, "DATE(created_at) > DATE($1)");

    let (pg_not_gt, _) =
        compile_for_dialect("created_at", "not.date_gt.2026-01-15", DbDialect::Postgres);
    assert_eq!(pg_not_gt, "NOT (DATE(created_at) > DATE($1))");

    for dialect in [DbDialect::Mysql, DbDialect::Sqlite] {
        let (eq_sql, eq_binds) = compile_for_dialect("created_at", "date_eq.2026-01-15", dialect);
        assert_eq!(eq_sql, "DATE(created_at) = DATE(?)");
        assert_eq!(eq_binds, pg_binds);

        let (gt_sql, _) = compile_for_dialect("created_at", "date_gt.2026-01-15", dialect);
        assert_eq!(gt_sql, "DATE(created_at) > DATE(?)");

        let (not_gt_sql, _) = compile_for_dialect("created_at", "not.date_gt.2026-01-15", dialect);
        assert_eq!(not_gt_sql, "NOT (DATE(created_at) > DATE(?))");
    }
}

#[test]
fn compiles_regex_match_imatch_on_postgres_and_mysql() {
    let (pg_regex, pg_b1) = compile_for_dialect("status", "regex.^open$", DbDialect::Postgres);
    assert_eq!(pg_regex, "status ~ $1");
    assert_eq!(pg_b1, vec![BindValue::String("^open$".to_owned())]);

    let (pg_match, _) = compile_for_dialect("status", "match.^open$", DbDialect::Postgres);
    assert_eq!(pg_match, "status ~ $1");

    let (pg_imatch, _) = compile_for_dialect("status", "imatch.^open$", DbDialect::Postgres);
    assert_eq!(pg_imatch, "status ~* $1");

    let (my_regex, my_b1) = compile_for_dialect("status", "regex.^open$", DbDialect::Mysql);
    assert_eq!(my_regex, "status REGEXP ?");
    assert_eq!(my_b1, pg_b1);

    let (my_match, _) = compile_for_dialect("status", "match.^open$", DbDialect::Mysql);
    assert_eq!(my_match, "status REGEXP ?");

    let (my_imatch, _) = compile_for_dialect("status", "imatch.^open$", DbDialect::Mysql);
    assert_eq!(my_imatch, "LOWER(status) REGEXP LOWER(?)");
}

#[test]
fn compiles_postgres_fts_and_array_range_operators() {
    let fts_cases = [
        ("fts", "to_tsquery"),
        ("plfts", "plainto_tsquery"),
        ("phfts", "phraseto_tsquery"),
        ("wfts", "websearch_to_tsquery"),
    ];
    for (op, ts_fn) in fts_cases {
        let (sql, binds) = compile_for_dialect(
            "notes",
            &format!("{op}.overdue invoice"),
            DbDialect::Postgres,
        );
        assert_eq!(sql, format!("to_tsvector(notes) @@ {ts_fn}($1)"));
        assert_eq!(binds, vec![BindValue::String("overdue invoice".to_owned())]);
    }

    let infix_cases = [("cs", "@>"), ("ov", "&&"), ("adj", "-|-")];
    for (op, sql_op) in infix_cases {
        let (sql, binds) =
            compile_for_dialect("tags", &format!("{op}.{{vip,b2b}}"), DbDialect::Postgres);
        assert_eq!(sql, format!("tags {sql_op} $1"));
        assert_eq!(binds, vec![BindValue::String("vip,b2b".to_owned())]);
    }
}

#[test]
fn rejects_non_finite_float_literals_with_422() {
    let (registry, schema) = sample_registry_and_schema();
    let ctx = CompileContext {
        schema: &schema,
        registry: Some(&registry),
        dialect: DbDialect::Postgres,
        tenant_enabled: false,
        tenant_id: None,
        table_alias: None,
        own_records: None,
    };

    for raw in ["NaN", "inf", "-inf", "Infinity", "-Infinity"] {
        let expr = parse_filter_param("balance_due", &format!("gt.{raw}"), DbDialect::Postgres)
            .expect("parser accepts raw token");
        let err = compile_where(&expr, &ctx)
            .expect_err(&format!("non-finite float `{raw}` must fail compilation"));
        assert_eq!(err.status_code(), 422, "for `{raw}`");
        assert_eq!(
            err.error_code(),
            HttpErrorCode::InvalidRequest,
            "for `{raw}`"
        );
    }
}

/// SPAPI-71: `not_ilike` parses bare, equals `not.ilike` once compiled, and cannot be negated.
#[test]
fn not_ilike_is_a_bare_operator_equal_to_not_dot_ilike() {
    for dialect in [DbDialect::Postgres, DbDialect::Mysql, DbDialect::Sqlite] {
        let resolved = FilterOperatorCatalog::parse("not_ilike", dialect).expect("parses");
        assert_eq!(resolved.operator, FilterOperator::NotIlike);
        assert!(!resolved.negated);
        assert_eq!(FilterOperator::NotIlike.as_str(), "not_ilike");
        for value in ["x", "a*b", "%_", "O'Brien'; DROP TABLE t;--"] {
            let bare = compile_for_dialect("display_name", &format!("not_ilike.{value}"), dialect);
            let dotted =
                compile_for_dialect("display_name", &format!("not.ilike.{value}"), dialect);
            assert_eq!(bare, dotted, "`{value}` on {dialect:?}");
            assert!(
                !bare.0.contains("DROP"),
                "value must stay a bound parameter"
            );
        }
    }
    assert!(FilterOperator::ALL.contains(&FilterOperator::NotIlike));
}
