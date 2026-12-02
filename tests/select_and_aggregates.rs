use serde_json::json;
use sp_api_rust::error::HttpErrorCode;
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
        .column(ColumnDef::new("total", ColumnType::Decimal))
        .column(ColumnDef::new("audit_secret", ColumnType::String).hidden(true))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime))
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
    for bad in ["customer(*", "customer(*))", "(*)", "customer(orders(*)", ",(*)"] {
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

    // Undeclared / non-sortable column falls back to created_at when present
    let s2 = parse_sort(Some("customer_id"), None, orders_schema).expect("fallback sort");
    assert_eq!(
        s2,
        SortSpec {
            column: "created_at".to_owned(),
            order: SortOrder::Asc,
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
    let rel = customers_schema.relations.get("orders").expect("orders rel");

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
