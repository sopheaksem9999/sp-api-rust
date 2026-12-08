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

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn find_by_id_returns_only_own_tenant_row() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let docs = registry.get("store_docs").unwrap();
    let store = db.store();

    let mut tx = store.begin_tx().await.unwrap();
    let own = store
        .find_by_id(&mut tx, orders, &json!(1), Some("1"), false)
        .await
        .unwrap()
        .expect("tenant 1 reads its own order");
    assert_eq!(own["number"], "A-001");
    // Values keep the database's own text/JSON forms.
    assert_eq!(own["total"], "120.50");
    assert_eq!(own["payload"], json!({"b": 1, "a": [1, 2, 3]}));
    assert_eq!(own["placed_at"], "2026-12-03T10:00:00.123456+00:00");
    assert_eq!(own["shipped_at"], "2026-12-04T08:30:00.5");
    // Another tenant's row is invisible, by number or by numeric string id.
    for id in [json!(4), json!("4")] {
        assert!(
            store
                .find_by_id(&mut tx, orders, &id, Some("1"), false)
                .await
                .unwrap()
                .is_none(),
            "tenant 1 must not read tenant 2's order {id}"
        );
    }
    store.rollback(tx).await.unwrap();

    // uuid id, uuid tenant.
    let mut tx = store.begin_tx().await.unwrap();
    let doc = json!("aaaaaaaa-0000-4000-8000-000000000001");
    let other = json!("bbbbbbbb-0000-4000-8000-000000000001");
    assert!(
        store
            .find_by_id(&mut tx, docs, &doc, Some(UUID_A), false)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .find_by_id(&mut tx, docs, &other, Some(UUID_A), false)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_by_id(&mut tx, docs, &other, Some(UUID_B), false)
            .await
            .unwrap()
            .is_some()
    );
    // Not an id at all: no row, no database error.
    assert!(
        store
            .find_by_id(&mut tx, docs, &json!("nope"), Some(UUID_A), false)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_by_id(&mut tx, orders, &json!("nope"), Some("1"), false)
            .await
            .unwrap()
            .is_none()
    );
    store.rollback(tx).await.unwrap();
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn find_by_id_hides_trashed_unless_asked() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();

    let mut tx = store.begin_tx().await.unwrap();
    assert!(
        store
            .find_by_id(&mut tx, orders, &json!(3), Some("1"), false)
            .await
            .unwrap()
            .is_none()
    );
    let trashed = store
        .find_by_id(&mut tx, orders, &json!(3), Some("1"), true)
        .await
        .unwrap()
        .expect("trashed row with include_trashed");
    assert_eq!(trashed["status"], "void");
    // find_by_keys never returns trashed rows.
    let by_keys = store
        .find_by_keys(
            &mut tx,
            orders,
            &keys(&[("number", json!("A-003"))]),
            &["number".to_owned()],
            Some("1"),
        )
        .await
        .unwrap();
    assert!(by_keys.is_none());
    let live = store
        .find_by_keys(
            &mut tx,
            orders,
            &keys(&[("number", json!("A-001"))]),
            &["number".to_owned()],
            Some("1"),
        )
        .await
        .unwrap()
        .expect("live row by its key");
    assert_eq!(live["id"], 1);
    // The same number belongs to tenant 2's row 5: tenant scoping picks the right one.
    let theirs = store
        .find_by_keys(
            &mut tx,
            orders,
            &keys(&[("number", json!("A-001"))]),
            &["number".to_owned()],
            Some("2"),
        )
        .await
        .unwrap()
        .expect("tenant 2's own A-001");
    assert_eq!(theirs["id"], 5);
    store.rollback(tx).await.unwrap();
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn no_tenant_after_tenant_request_on_reused_connection_sees_all_rows() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let docs = registry.get("store_docs").unwrap();
    let store = db.store();

    // The pool holds ONE connection: the second transaction reuses the first one's.
    for (table, tenant) in [(orders, "1"), (orders, "2"), (docs, UUID_A)] {
        let mut tx = store.begin_tx().await.unwrap();
        let id = if table.name == "store_docs" {
            json!("aaaaaaaa-0000-4000-8000-000000000001")
        } else {
            json!(1)
        };
        store
            .find_by_id(&mut tx, table, &id, Some(tenant), false)
            .await
            .unwrap();
        store.commit(tx).await.unwrap();

        // No tenant afterwards: every row, no 22P02 cast error (`''::bigint`/`''::uuid`).
        let mut tx = store.begin_tx().await.unwrap();
        let rows = store
            .find_all_by_keys(
                &mut tx,
                table,
                &keys(&[("id", id.clone())]),
                &["id".to_owned()],
                None,
                true,
            )
            .await
            .expect("no tenant after a tenant request must not raise a cast error");
        assert_eq!(rows.len(), 1);
        let other = if table.name == "store_docs" {
            json!("bbbbbbbb-0000-4000-8000-000000000001")
        } else {
            json!(4)
        };
        let seen = store
            .find_by_id(&mut tx, table, &other, None, false)
            .await
            .unwrap();
        assert!(seen.is_some(), "no tenant means all tenants' rows");
        store.rollback(tx).await.unwrap();
    }
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn find_all_by_keys_sees_other_tenants_and_trashed_in_one_query() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();

    let mut tx = store.begin_tx().await.unwrap();
    // The own-records upsert probe: no tenant filter, trashed rows included.
    let rows = store
        .find_all_by_keys(
            &mut tx,
            orders,
            &keys(&[("number", json!("A-001"))]),
            &["number".to_owned()],
            None,
            true,
        )
        .await
        .unwrap();
    let mut ids: Vec<i64> = rows.iter().map(|r| r["id"].as_i64().unwrap()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec![1, 5], "both tenants' A-001");
    // A trashed row matches only when trashed rows are asked for.
    let trashed = keys(&[("number", json!("A-003"))]);
    let n = ["number".to_owned()];
    assert_eq!(
        store
            .find_all_by_keys(&mut tx, orders, &trashed, &n, None, true)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .find_all_by_keys(&mut tx, orders, &trashed, &n, None, false)
            .await
            .unwrap()
            .len(),
        0
    );
    // A composite key matches on every column.
    let composite = keys(&[("tenant_id", json!(2)), ("number", json!("A-001"))]);
    let c = ["tenant_id".to_owned(), "number".to_owned()];
    assert_eq!(
        store
            .find_all_by_keys(&mut tx, orders, &composite, &c, None, true)
            .await
            .unwrap()
            .len(),
        1
    );
    // A missing key value matches nothing.
    assert!(
        store
            .find_all_by_keys(&mut tx, orders, &keys(&[]), &n, None, true)
            .await
            .unwrap()
            .is_empty()
    );

    store.rollback(tx).await.unwrap();

    // Exactly one data statement per probe, and the tenant context ran first.
    let mut tx2 = store.begin_tx().await.unwrap();
    store
        .find_all_by_keys(
            &mut tx2,
            orders,
            &keys(&[("number", json!("A-001"))]),
            &n,
            None,
            true,
        )
        .await
        .unwrap();
    let log = tx2.statements();
    assert!(
        log[0].contains("set_config"),
        "tenant context is the first statement: {log:?}"
    );
    assert_eq!(
        log.iter().filter(|s| s.contains("store_orders")).count(),
        1,
        "one probe query: {log:?}"
    );
    store.rollback(tx2).await.unwrap();
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn the_tenant_context_is_the_first_statement_and_timestamps_are_utc() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();

    let mut tx = store.begin_tx().await.unwrap();
    store
        .find_by_id(&mut tx, orders, &json!(1), Some("1"), false)
        .await
        .unwrap();
    store
        .find_by_id(&mut tx, orders, &json!(4), Some("2"), false)
        .await
        .unwrap();
    let log = tx.statements().to_vec();
    assert!(log[0].contains("set_config"), "{log:?}");
    // The connection's session zone is `Asia/Phnom_Penh`; the store renders UTC regardless.
    let row = store
        .find_by_id(&mut tx, orders, &json!(1), Some("1"), false)
        .await
        .unwrap()
        .unwrap();
    assert!(
        row["placed_at"].as_str().unwrap().ends_with("+00:00"),
        "{row}"
    );
    store.rollback(tx).await.unwrap();
}
