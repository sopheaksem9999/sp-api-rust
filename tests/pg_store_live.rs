//! SPAPI-109: `PgRecordStore` against a live PostgreSQL, as a role that owns nothing.
//!
//! Ignored by default. Set `SP_API_TEST_PG_URL` to a throwaway database (each test creates and
//! drops its own `sp_store_*` schema and shares the `sp_store_test_role` role) for a superuser or
//! a role with CREATEROLE, then run:
//!
//! ```bash
//! SP_API_TEST_PG_URL=postgres://... cargo test --features "postgres permissions" \
//!     --test pg_store_live -- --ignored
//! ```
//!
//! See `pg_store_live/mod.rs` (module `harness`) for the harness and `SP_API_TEST_PG_SNAPSHOT`.

#[path = "pg_store_live/mod.rs"]
mod harness;

use harness::{UUID_A, UUID_B, fresh_database};
use laravel::db::sqlx::Row;
use serde_json::{Map, Value, json};
use sp_api_rust::crud::service::RecordStore;

fn keys(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn fixture_loads_and_role_sees_only_its_tenant() {
    let db = fresh_database().await;

    // The role must be subject to row-level security.
    let mut role = db.role_conn().await;
    let superuser: bool =
        laravel::db::sqlx::query("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&mut role)
            .await
            .unwrap()
            .get("rolsuper");
    assert!(
        !superuser,
        "the test role must not bypass row-level security"
    );

    // Two tenants of data, all visible while no tenant is set (RLS is defence in depth).
    let all: i64 = laravel::db::sqlx::query("SELECT count(*) AS n FROM store_orders")
        .fetch_one(&mut role)
        .await
        .unwrap()
        .get("n");
    assert_eq!(all, 6);
    laravel::db::sqlx::query("SELECT set_config('app.tenant_id', '1', false)")
        .execute(&mut role)
        .await
        .unwrap();
    let own: i64 = laravel::db::sqlx::query("SELECT count(*) AS n FROM store_orders")
        .fetch_one(&mut role)
        .await
        .unwrap()
        .get("n");
    assert_eq!(own, 3, "tenant 1 owns three orders (one trashed)");
}
