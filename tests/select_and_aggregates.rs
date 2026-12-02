use serde_json::json;
use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::helpers::apply_request_filters;
use sp_api_rust::query::aggregates::{
    AggregateFunc, SearchSpec, TrashedMode, compile_aggregate_select, parse_aggregate,
    parse_trashed,
};
use sp_api_rust::query::catalog::DbDialect;
use sp_api_rust::query::compiler::BindValue;
use sp_api_rust::query::relations::{RelationLoader, TenantScopedIncludes};
use sp_api_rust::query::select::{SelectParser, SortOrder, SortSpec, parse_sort};
use sp_api_rust::schema::{
    ColumnDef, ColumnType, RelationDef, RelationKind, TableRegistry, TableSchema,
};

fn build_registry() -> TableRegistry {
    let mut registry = TableRegistry::default();

    let customers = TableSchema::new("customers")
        .tenant("tenant_id")
        .soft_deletes(true)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(false))
        .column(ColumnDef::new("name", ColumnType::String).nullable(false))
        .column(ColumnDef::new("secret_notes", ColumnType::Text).hidden(true))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime))
        .searchable(["name"])
        .hidden(["internal_token"])
        .relation(RelationDef::new(
            "orders",
            RelationKind::HasMany,
            "orders",
            "customer_id",
            "id",
        ));

    let orders = TableSchema::new("orders")
        .tenant("tenant_id")
        .soft_deletes(true)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(false))
        .column(ColumnDef::new("customer_id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("status", ColumnType::String).nullable(false))
        .column(ColumnDef::new("total", ColumnType::Decimal))
        .column(ColumnDef::new("audit_secret", ColumnType::String).hidden(true))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime))
        .searchable(["status", "customer.name"])
        .sortable(["total", "created_at"])
        .relation(RelationDef::new(
            "customer",
            RelationKind::BelongsTo,
            "customers",
            "customer_id",
            "id",
        ))
        .relation(RelationDef::new(
            "items",
            RelationKind::HasMany,
            "order_items",
            "order_id",
            "id",
        ));

    let order_items = TableSchema::new("order_items")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("order_id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("sku", ColumnType::String).nullable(false))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime))
        .hidden(["cost_price"]);

    registry.register_table(customers);
    registry.register_table(orders);
    registry.register_table(order_items);
    registry
}

#[test]
fn parses_nested_select_and_merges_with_param() {
    let tree = SelectParser::parse(
        Some("*,customer(*,orders(id,total))"),
        Some("items.product,customer(name)"),
        10,
    )
    .expect("valid select + with");

    assert!(tree.include_all);
    assert!(tree.columns.is_empty());

    let customer = tree.relations.get("customer").expect("customer relation");
    assert!(customer.include_all);
    assert_eq!(customer.columns, vec!["name".to_owned()]);
    let orders = customer.relations.get("orders").expect("orders relation");
    assert!(!orders.include_all);
    assert_eq!(orders.columns, vec!["id".to_owned(), "total".to_owned()]);

    let items = tree.relations.get("items").expect("items relation");
    assert!(items.include_all);
    let product = items.relations.get("product").expect("product relation");
    assert!(product.include_all);
}

#[test]
fn rejects_select_exceeding_max_depth_with_422() {
    let err = SelectParser::parse(Some("*,a(b(c(*)))"), None, 2)
        .expect_err("depth 3 should exceed max_depth 2");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);

    let err_with = SelectParser::parse(None, Some("a.b.c"), 2)
        .expect_err("with depth 3 should exceed max_depth 2");
    assert_eq!(err_with.status_code(), 422);
    assert_eq!(err_with.error_code(), HttpErrorCode::InvalidRequest);
}

#[test]
fn rejects_unbalanced_parens_and_empty_relation_names_with_422() {
    for bad in [
        "customer(*",
        "customer(*))",
        "(*)",
        "customer(orders(*)",
        ",(*)",
    ] {
        let err = SelectParser::parse(Some(bad), None, 10)
            .expect_err(&format!("expected 422 for `{bad}`"));
        assert_eq!(err.status_code(), 422);
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }
}

#[test]
fn tenant_scoped_includes_reject_missing_tenant_with_422() {
    let registry = build_registry();
    let orders_schema = registry.get("orders").expect("orders schema");
    let tree = SelectParser::parse(Some("*,customer(*)"), None, 10).expect("valid tree");

    let err = TenantScopedIncludes::validate(&tree, orders_schema, &registry, true, None)
        .expect_err("missing tenant on tenant-scoped include must fail");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);

    TenantScopedIncludes::validate(&tree, orders_schema, &registry, true, Some("tenant-1"))
        .expect("present tenant should succeed");
}

#[test]
fn sortby_falls_back_to_created_at_or_primary_key_when_undeclared() {
    let registry = build_registry();
    let orders_schema = registry.get("orders").expect("orders schema");
    let items_schema = registry.get("order_items").expect("order_items schema");

    // Declared sortable column works
    let s1 = parse_sort(Some("total"), Some("DESC"), orders_schema).expect("valid sort");
    assert_eq!(
        s1,
        SortSpec {
            column: "total".to_owned(),
            order: SortOrder::Desc,
        }
    );

    // Undeclared / non-sortable column falls back to created_at when present; an omitted
    // order is desc (PHP default, newest first).
    let s2 = parse_sort(Some("customer_id"), None, orders_schema).expect("fallback sort");
    assert_eq!(
        s2,
        SortSpec {
            column: "created_at".to_owned(),
            order: SortOrder::Desc,
        }
    );

    // Table without created_at falls back to primary_key
    let s3 = parse_sort(Some("nonexistent"), Some("asc"), items_schema).expect("pk fallback");
    assert_eq!(
        s3,
        SortSpec {
            column: "id".to_owned(),
            order: SortOrder::Asc,
        }
    );

    // Invalid order returns 422
    let err = parse_sort(Some("total"), Some("sideways"), orders_schema)
        .expect_err("invalid order must fail");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
}

#[test]
fn relation_loader_compiles_batch_query_and_strips_hidden_and_deleted_at_recursively() {
    let registry = build_registry();
    let customers_schema = registry.get("customers").expect("customers schema");
    let orders_schema = registry.get("orders").expect("orders schema");
    let rel = customers_schema
        .relations
        .get("orders")
        .expect("orders rel");

    let tree = SelectParser::parse(Some("*,orders(*,items(*))"), None, 10).expect("valid tree");
    let orders_tree = tree.relations.get("orders").expect("orders tree");

    let compiled = RelationLoader::compile_batch_query(
        rel,
        orders_schema,
        orders_tree,
        &[BindValue::Int(1), BindValue::Int(2)],
        DbDialect::Postgres,
        Some("tenant-1"),
    )
    .expect("batch query");

    assert_eq!(
        compiled.sql,
        "SELECT * FROM orders WHERE customer_id IN ($1, $2) AND tenant_id = $3 AND deleted_at IS NULL"
    );
    assert_eq!(
        compiled.binds,
        vec![
            BindValue::Int(1),
            BindValue::Int(2),
            BindValue::String("tenant-1".to_owned()),
        ]
    );

    let payload = json!({
        "id": 1,
        "name": "Acme",
        "secret_notes": "vip",
        "internal_token": "tok-123",
        "deleted_at": null,
        "orders": [
            {
                "id": 10,
                "customer_id": 1,
                "total": 99.5,
                "audit_secret": "hidden-audit",
                "deleted_at": null,
                "items": [
                    {
                        "id": 100,
                        "order_id": 10,
                        "sku": "SKU-1",
                        "cost_price": 12.0,
                        "deleted_at": null
                    }
                ]
            }
        ]
    });

    let stripped = RelationLoader::strip_record_tree(payload, customers_schema, &tree, &registry);
    assert_eq!(
        stripped,
        json!({
            "id": 1,
            "name": "Acme",
            "orders": [
                {
                    "id": 10,
                    "customer_id": 1,
                    "total": 99.5,
                    "items": [
                        {
                            "id": 100,
                            "order_id": 10,
                            "sku": "SKU-1"
                        }
                    ]
                }
            ]
        })
    );
}

#[test]
fn rejects_unknown_aggregate_function_and_missing_column_with_422() {
    let registry = build_registry();
    let orders = registry.get("orders").expect("orders schema");

    let err_fn = parse_aggregate(Some("median:total"), None, orders)
        .expect_err("unknown aggregate function must fail");
    assert_eq!(err_fn.status_code(), 422);
    assert_eq!(err_fn.error_code(), HttpErrorCode::InvalidRequest);

    for bad in ["sum", "sum:", "avg", "min:", "max", "sum:nonexistent"] {
        let err = parse_aggregate(Some(bad), None, orders)
            .expect_err(&format!("expected 422 for `{bad}`"));
        assert_eq!(err.status_code(), 422);
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }

    let err_gb = parse_aggregate(Some("count"), Some("nonexistent"), orders)
        .expect_err("unknown group_by column must fail");
    assert_eq!(err_gb.status_code(), 422);
    assert_eq!(err_gb.error_code(), HttpErrorCode::InvalidRequest);
}

#[test]
fn parses_and_compiles_aggregate_select_with_group_by() {
    let registry = build_registry();
    let orders = registry.get("orders").expect("orders schema");

    let spec = parse_aggregate(Some("count,sum:total,avg:total"), Some("status"), orders)
        .expect("valid aggregate")
        .expect("some spec");

    assert_eq!(spec.group_by, vec!["status".to_owned()]);
    assert_eq!(spec.items.len(), 3);
    assert_eq!(spec.items[0].func, AggregateFunc::Count);
    assert_eq!(spec.items[0].column, None);
    assert_eq!(spec.items[0].alias, "count");
    assert_eq!(spec.items[1].func, AggregateFunc::Sum);
    assert_eq!(spec.items[1].column.as_deref(), Some("total"));
    assert_eq!(spec.items[1].alias, "sum_total");

    let where_clause = sp_api_rust::query::compiler::CompiledWhere {
        sql: "tenant_id = $1 AND deleted_at IS NULL".to_owned(),
        binds: vec![BindValue::String("t-1".to_owned())],
    };
    let compiled =
        compile_aggregate_select(&spec, "orders", Some(&where_clause), DbDialect::Postgres);
    assert_eq!(
        compiled.sql,
        "SELECT status, COUNT(*) AS count, SUM(total) AS sum_total, AVG(total) AS avg_total FROM orders WHERE tenant_id = $1 AND deleted_at IS NULL GROUP BY status"
    );
    assert_eq!(compiled.binds, vec![BindValue::String("t-1".to_owned())]);
}

#[test]
fn parses_trashed_modes_and_rejects_invalid_values() {
    let registry = build_registry();
    let orders = registry.get("orders").expect("orders schema");

    assert_eq!(
        parse_trashed(None, orders).expect("default"),
        TrashedMode::Active
    );
    assert_eq!(
        parse_trashed(Some("with"), orders).expect("with"),
        TrashedMode::With
    );
    assert_eq!(
        parse_trashed(Some("only"), orders).expect("only"),
        TrashedMode::Only
    );

    let err = parse_trashed(Some("foo"), orders).expect_err("unknown trashed value must fail");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
}

#[test]
fn compiles_search_and_fulltext_across_dialects_with_relation_tenant_guard() {
    let registry = build_registry();
    let orders = registry.get("orders").expect("orders schema");
    let customers = registry.get("customers").expect("customers schema");

    // Relation searchable column without tenant_id when tenant_enabled = true -> 422
    let err = SearchSpec::compile_search(
        Some("acme"),
        None,
        orders,
        Some(&registry),
        DbDialect::Postgres,
        true,
        None,
    )
    .expect_err("missing tenant for relation search must fail");
    assert_eq!(err.status_code(), 422);

    // Postgres search with direct + relation column
    let pg_search = SearchSpec::compile_search(
        Some("acme"),
        None,
        orders,
        Some(&registry),
        DbDialect::Postgres,
        true,
        Some("t-1"),
    )
    .expect("pg search")
    .expect("some compiled where");
    assert!(pg_search.sql.contains("ILIKE $"));
    assert!(
        pg_search
            .sql
            .contains("EXISTS (SELECT 1 FROM customers AS _rel_customer")
    );
    assert!(pg_search.sql.contains("_rel_customer.tenant_id = $"));

    // Postgres `s` uses to_tsvector / websearch_to_tsquery
    let pg_fts = SearchSpec::compile_search(
        None,
        Some("acme corp"),
        customers,
        Some(&registry),
        DbDialect::Postgres,
        true,
        Some("t-1"),
    )
    .expect("pg fts")
    .expect("some compiled where");
    assert!(pg_fts.sql.contains("to_tsvector"));
    assert!(pg_fts.sql.contains("websearch_to_tsquery"));

    // SQLite `s` falls back to LIKE
    let sqlite_fts = SearchSpec::compile_search(
        None,
        Some("acme corp"),
        customers,
        Some(&registry),
        DbDialect::Sqlite,
        true,
        Some("t-1"),
    )
    .expect("sqlite fts")
    .expect("some compiled where");
    assert!(sqlite_fts.sql.contains("LOWER(name) LIKE LOWER(?)"));
}

#[test]
fn apply_request_filters_extracts_reserved_keys_merges_where_and_handles_distinct_and_trashed() {
    let registry = build_registry();
    let orders = registry.get("orders").expect("orders schema");

    let params = [
        ("select", "id,total,customer(name)"),
        ("with", "items"),
        ("search", "paid"),
        ("sortby", "total"),
        ("order", "desc"),
        ("distinct", "true"),
        ("trashed", "only"),
        ("aggregate", "sum:total"),
        ("group_by", "status"),
        ("cursor", "abc"),
        ("per_page", "25"),
        ("page", "2"),
        ("status", "eq.paid"),
    ];

    let parsed = apply_request_filters(
        &params,
        orders,
        Some(&registry),
        DbDialect::Postgres,
        5,
        true,
        Some("t-1"),
    )
    .expect("apply_request_filters should succeed");

    assert!(parsed.distinct);
    assert_eq!(parsed.trashed, TrashedMode::Only);
    assert_eq!(
        parsed.sort,
        SortSpec {
            column: "total".to_owned(),
            order: SortOrder::Desc,
        }
    );
    assert!(parsed.select.relations.contains_key("customer"));
    assert!(parsed.select.relations.contains_key("items"));
    assert!(parsed.aggregate.is_some());

    let wc = parsed.where_clause.expect("merged where clause");
    assert!(wc.sql.contains("status = $1"));
    assert!(wc.sql.contains("deleted_at IS NOT NULL"));
    assert!(wc.sql.contains("tenant_id = $"));
    // Ensure Postgres placeholders are sequentially numbered $1..$N
    assert_eq!(wc.binds.len(), 5);
    assert!(wc.sql.contains("$5"));
    assert!(!wc.sql.contains("$6"));

    // `trashed=with` omits deleted_at filter
    let with_params = [("trashed", "with")];
    let parsed_with = apply_request_filters(
        &with_params,
        orders,
        Some(&registry),
        DbDialect::Postgres,
        5,
        false,
        None,
    )
    .expect("trashed=with");
    assert_eq!(parsed_with.trashed, TrashedMode::With);
    assert!(parsed_with.where_clause.is_none());
}

#[test]
fn with_relation_column_selection_preserves_include_all_false() {
    let tree =
        SelectParser::parse(None, Some("customer(name)"), 10).expect("valid with=customer(name)");
    let customer = tree.relations.get("customer").expect("customer relation");
    assert!(!customer.include_all);
    assert_eq!(customer.columns, vec!["name".to_owned()]);
}

#[test]
fn apply_request_filters_rejects_unknown_root_select_column_with_422() {
    let registry = build_registry();
    let orders = registry.get("orders").expect("orders schema");
    let params = [("select", "nonexistent_col")];

    let err = apply_request_filters(
        &params,
        orders,
        Some(&registry),
        DbDialect::Postgres,
        5,
        false,
        None,
    )
    .expect_err("unknown root select column should fail with 422");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
}
