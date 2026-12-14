//! `sp-api:make-table` and `sp-api:generate-tables --dir` through the real console,
//! including the PHP `sp-laravel-api:` names.

use laravel::prelude::*;
use laravel::testing::prelude::*;
use sp_api_rust::SpApiRustServiceProvider;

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

fn parses(path: &std::path::Path) {
    let source = std::fs::read_to_string(path).unwrap();
    syn::parse_file(&source).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
}

#[laravel::test(app = app)]
async fn make_table_writes_the_folder_layout(app: Application) {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    app.command(&format!(
        "sp-api:make-table invoices --tenant --soft-deletes --dir {d}"
    ))
    .await
    .assert_successful()
    .assert_error_output_contains("invoices_table.rs");
    let file = dir.path().join("invoices/invoices_table.rs");
    parses(&file);
    let source = std::fs::read_to_string(&file).unwrap();
    assert!(source.contains(".tenant(\"tenant_id\")") && source.contains(".soft_deletes(true)"));

    // No overwrite without --force.
    std::fs::write(&file, "// mine").unwrap();
    app.command(&format!("sp-api:make-table invoices --dir {d}"))
        .await
        .assert_failed()
        .assert_error_output_contains("--force");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "// mine");
    app.command(&format!("sp-api:make-table invoices --force --dir {d}"))
        .await
        .assert_successful();
    parses(&file);

    // Invalid name; aliases.
    app.command(&format!("sp-api:make-table Bad-Name --dir {d}"))
        .await
        .assert_failed();
    for alias in [
        "sp-api:record",
        "sp-api:make-record-table",
        "sp-laravel-api:make-table",
    ] {
        let name = alias.replace([':', '-'], "_");
        app.command(&format!("{alias} {name} --dir {d}"))
            .await
            .assert_successful();
        parses(&dir.path().join(format!("{name}/{name}_table.rs")));
    }
}

#[laravel::test(app = app)]
async fn generate_tables_dir_writes_one_file_per_table(app: Application) {
    let db = laravel::db::default_connection().unwrap();
    for sql in [
        "CREATE TABLE customers (id INTEGER PRIMARY KEY AUTOINCREMENT, name VARCHAR(255) NOT NULL)",
        "CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id INTEGER NOT NULL REFERENCES customers(id), total NUMERIC)",
    ] {
        db.query(laravel::db::AssertSqlSafe(sql.to_owned()))
            .statement()
            .await
            .unwrap();
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    app.command(&format!("sp-laravel-api:generate-all-configs --dir {d}"))
        .await
        .assert_successful();
    let orders = dir.path().join("orders/orders_table.rs");
    parses(&orders);
    parses(&dir.path().join("customers/customers_table.rs"));

    std::fs::write(&orders, "// edited").unwrap();
    app.command(&format!("sp-api:generate-tables --dir {d}"))
        .await
        .assert_successful()
        .assert_output_contains("skipped");
    assert_eq!(std::fs::read_to_string(&orders).unwrap(), "// edited");
    app.command(&format!("sp-api:generate-tables --dir {d} --force"))
        .await
        .assert_successful();
    parses(&orders);

    // --output and --dir are exclusive.
    app.command(&format!("sp-api:generate-tables --dir {d} --output x.rs"))
        .await
        .assert_failed();
}
