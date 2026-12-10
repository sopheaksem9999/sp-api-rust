//! SPAPI-113: package migrations against both an empty database and a database whose
//! `sp_permissions` / `sp_audit_logs` / `sp_webhooks` / `sp_attachments` tables were already
//! created by the PHP `sp-laravel-api` package.

use laravel::db::sqlx::AssertSqlSafe;
use laravel::foundation::Application;
use laravel::testing::prelude::*;
use sp_api_rust::SpApiRustServiceProvider;

fn app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
        .create()
}

const ALL_TABLES: &[&str] = &[
    "sp_permissions",
    "sp_roles",
    "sp_role_permissions",
    "sp_model_has_roles",
    "sp_model_permissions",
    #[cfg(feature = "audit")]
    "sp_audit_logs",
    #[cfg(feature = "webhooks")]
    "sp_webhook_endpoints",
    #[cfg(feature = "webhooks")]
    "sp_webhook_subscriptions",
    #[cfg(feature = "webhooks")]
    "sp_webhook_deliveries",
    #[cfg(feature = "attachments")]
    "sp_attachment_folders",
    #[cfg(feature = "attachments")]
    "sp_attachments",
    #[cfg(feature = "attachments")]
    "sp_attachment_links",
];

#[laravel::test(app = app)]
async fn migrate_on_empty_database_creates_all_package_tables(app: Application) {
    app.command("migrate").await.assert_successful();

    let conn = laravel::db::default_connection().unwrap();
    for table in ALL_TABLES {
        let row = conn
            .query(AssertSqlSafe(format!(
                "SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = '{table}'"
            )))
            .select_one()
            .await
            .unwrap();
        assert!(row.is_some(), "expected table `{table}` to be created");
    }
}

#[laravel::test(app = app)]
async fn migrate_on_php_database_is_idempotent_and_preserves_existing_rows(app: Application) {
    let conn = laravel::db::default_connection().unwrap();

    // Simulate a database already migrated by PHP `sp-laravel-api` (without Rust `2026_12_02_*`
    // entries in `migrations`).
    conn.query(AssertSqlSafe(
        "CREATE TABLE migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, migration TEXT NOT NULL, batch INTEGER NOT NULL)".to_owned(),
    ))
    .statement()
    .await
    .unwrap();
    conn.query(AssertSqlSafe(
        "INSERT INTO migrations (migration, batch) VALUES ('2026_06_11_000001_create_sp_permissions_tables', 1)".to_owned(),
    ))
    .statement()
    .await
    .unwrap();

    for table in ALL_TABLES {
        let ddl = match *table {
            "sp_permissions" => {
                "CREATE TABLE sp_permissions (id TEXT PRIMARY KEY, name TEXT NOT NULL)"
            }
            other => &format!("CREATE TABLE {other} (id TEXT PRIMARY KEY)"),
        };
        conn.query(AssertSqlSafe(ddl.to_owned()))
            .statement()
            .await
            .unwrap();
    }

    conn.query(AssertSqlSafe(
        "INSERT INTO sp_permissions (id, name) VALUES ('perm-1', 'view:tasks')".to_owned(),
    ))
    .statement()
    .await
    .unwrap();

    // Running `migrate` must succeed without error and leave the existing row untouched.
    app.command("migrate").await.assert_successful();

    let row = conn
        .query(AssertSqlSafe(
            "SELECT name FROM sp_permissions WHERE id = 'perm-1'".to_owned(),
        ))
        .select_one()
        .await
        .unwrap()
        .expect("existing row must be preserved");
    let name: String = row.try_get("name").unwrap();
    assert_eq!(name, "view:tasks");
}
