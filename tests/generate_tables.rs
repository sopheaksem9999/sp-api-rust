//! `sp-api:generate-tables` against a real (SQLite) database: the schema inspector feeds the generator.

use laravel::prelude::*;
use sp_api_rust::SpApiRustServiceProvider;
use sp_api_rust::console::generate_tables::{introspect, plan, render};
use sp_api_rust::schema::ColumnType;

fn app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DATABASE_URL", "sqlite::memory:")])
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
        .refresh_database()
        .create()
}

#[laravel::test(app = app)]
async fn tables_are_read_from_the_database_and_rendered(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    for sql in [
        "CREATE TABLE customers (id INTEGER PRIMARY KEY AUTOINCREMENT, name VARCHAR(255) NOT NULL, password VARCHAR(255))",
        "CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id INTEGER NOT NULL REFERENCES customers(id), reference VARCHAR(64) NOT NULL, total NUMERIC, placed_at DATETIME, deleted_at DATETIME)",
        "CREATE TABLE order_tags (order_id INTEGER NOT NULL, tag VARCHAR(20) NOT NULL, PRIMARY KEY (order_id, tag))",
    ] {
        db.query(laravel::db::sqlx::AssertSqlSafe(sql.to_owned()))
            .statement()
            .await
            .unwrap();
    }
    let tables = introspect(&db).await.unwrap();
    let plan = plan(&tables, &Default::default(), &[], "tenant_id");

    let names: Vec<&str> = plan.schemas.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["customers", "orders"], "package tables are ignored");
    assert_eq!(
        plan.skipped,
        [("order_tags".to_owned(), "composite primary key".to_owned())]
    );

    let orders = plan.schemas.iter().find(|s| s.name == "orders").unwrap();
    assert!(orders.soft_deletes);
    assert_eq!(orders.columns["total"].col_type, ColumnType::Decimal);
    assert_eq!(orders.columns["placed_at"].col_type, ColumnType::DateTime);
    assert_eq!(orders.relations["customer"].target_table, "customers");
    let customers = plan.schemas.iter().find(|s| s.name == "customers").unwrap();
    assert!(customers.hidden.contains("password"));

    let source = render(&plan.schemas, "tenant_id");
    assert!(source.contains("TableSchema::new(\"orders\")"));
    assert!(!source.contains("sp_audit_logs"));
}
