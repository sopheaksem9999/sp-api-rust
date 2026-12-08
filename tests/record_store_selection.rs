//! `SP_API_RECORD_STORE` selection and its startup errors (SPAPI-109), without a database server.

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

fn configure(envs: Vec<(&'static str, &'static str)>) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(envs)
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
}

#[laravel::test]
async fn the_record_store_defaults_to_memory_with_validation_on() {
    let app = configure(vec![]).create();
    let cfg = app.config().section::<SpRecordConfig>();
    assert_eq!(cfg.store, "memory");
    assert!(cfg.validate_store_schema);
    app.boot().await.expect("memory boots on any connection");
}

#[laravel::test]
async fn an_unknown_store_is_a_startup_error() {
    let err = configure(vec![("SP_API_RECORD_STORE", "mongo")])
        .create()
        .boot()
        .await
        .expect_err("not a store")
        .to_string();
    assert!(err.contains("SP_API_RECORD_STORE"), "{err}");
    assert!(err.contains("mongo"), "{err}");
}

#[laravel::test]
async fn config_postgres_on_sqlite_connection_is_a_startup_error() {
    let err = configure(vec![
        ("DATABASE_URL", "sqlite::memory:"),
        ("SP_API_RECORD_STORE", "postgres"),
    ])
    .create()
    .boot()
    .await
    .expect_err("postgres on a SQLite connection")
    .to_string();
    assert!(err.contains("SP_API_RECORD_STORE=postgres"), "{err}");
    // Both sides are named: the connection and the driver it actually uses.
    #[cfg(feature = "postgres")]
    {
        assert!(err.to_lowercase().contains("sqlite"), "{err}");
        assert!(err.contains("default database connection"), "{err}");
    }
    #[cfg(not(feature = "postgres"))]
    assert!(err.contains("postgres` feature"), "{err}");
}

#[laravel::test]
async fn memory_selected_explicitly_boots_without_acknowledgement() {
    configure(vec![
        ("DATABASE_URL", "sqlite::memory:"),
        ("SP_API_RECORD_STORE", "memory"),
    ])
    .create()
    .boot()
    .await
    .expect("memory store");
}
