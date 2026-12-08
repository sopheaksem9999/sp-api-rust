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
use sp_api_rust::crud::service::{InMemoryRecordStore, RecordStore};
use sp_api_rust::helpers::paginate_query_scoped;
use sp_api_rust::query::catalog::DbDialect;
use sp_api_rust::query::cursor::{CursorMeta, CursorOptions, CursorPaginator};
use sp_api_rust::schema::{
    ColumnDef, ColumnType, RelationDef, RelationKind, TableRegistry, TableSchema,
};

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

// ---- Task 4: list and load_related ---------------------------------------------------------

/// Eight more tenant 1 orders (ids 7..=14): tied and NULL `placed_at`, one more trashed, so the
/// walks below cross several pages of three with ties on the cursor column.
async fn add_tenant_one_orders(db: &harness::LiveDb) {
    let mut conn = db.owner_conn().await;
    laravel::db::sqlx::raw_sql(laravel::db::sqlx::AssertSqlSafe(
        "INSERT INTO store_orders (tenant_id, number, status, total, placed_at, created_by, version, deleted_at) VALUES
          (1, 'A-010', 'paid',  1.50, '2026-12-03 10:00:00+00', 7, 1, NULL),
          (1, 'A-011', 'paid',  2.00, '2026-12-03 10:00:00+00', 7, 1, NULL),
          (1, 'A-012', 'draft', 3.00, NULL,                     8, 1, NULL),
          (1, 'A-013', 'paid',  4.00, '2026-12-02 01:02:03.5+00', 8, 1, NULL),
          (1, 'A-014', 'paid',  5.00, NULL,                     8, 1, NULL),
          (1, 'A-015', 'void',  6.00, '2026-12-09 23:59:59.999999+00', 7, 1, '2026-12-10 00:00:00+00'),
          (1, 'A-016', 'paid',  7.00, '2026-12-03 10:00:00.000001+00', 7, 1, NULL),
          (1, 'A-017', 'draft', 8.00, '2026-11-30 12:00:00+00', 7, 1, NULL)"
            .to_owned(),
    ))
    .execute(&mut conn)
    .await
    .unwrap();
}

/// The same rows in an in-memory store (tenant ids as text, which is how it compares them).
async fn memory_copy(pg: &harness::LiveDb, schema: &TableSchema) -> InMemoryRecordStore {
    let source = pg.store();
    let memory = InMemoryRecordStore::new();
    let mut read = source.begin_tx().await.unwrap();
    let mut write = memory.begin_tx().await.unwrap();
    for id in 1..=14 {
        let row = source
            .find_by_id(&mut read, schema, &json!(id), None, true)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("row {id}"));
        let mut row = row.as_object().unwrap().clone();
        let tenant = row["tenant_id"].to_string();
        row.insert("tenant_id".to_owned(), Value::String(tenant));
        memory.insert(&mut write, schema, row).await.unwrap();
    }
    source.rollback(read).await.unwrap();
    memory.commit(write).await.unwrap();
    memory
}

type Page = (Vec<Value>, CursorMeta);

/// Pages through a list request until the last page, as the list endpoint does.
async fn walk<S: RecordStore>(
    store: &S,
    registry: &TableRegistry,
    schema: &TableSchema,
    params: &[(&str, &str)],
    tenant: Option<&str>,
    plan_tenant: bool,
) -> Vec<Page> {
    let mut pages = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..12 {
        let mut all: Vec<(&str, &str)> = params.to_vec();
        if let Some(c) = cursor.as_deref() {
            all.push(("cursor", c));
        }
        let plan = paginate_query_scoped(
            &all,
            schema,
            Some(registry),
            DbDialect::Postgres,
            3,
            plan_tenant,
            tenant.filter(|_| plan_tenant),
            &CursorOptions::default(),
            None,
        )
        .unwrap();
        let mut tx = store.begin_tx().await.unwrap();
        let fetched = store.list(&mut tx, schema, &plan, tenant).await.unwrap();
        store.rollback(tx).await.unwrap();
        let per_page = plan.cursor_query.per_page as usize;
        let more = fetched.rows.len() > per_page;
        let page = CursorPaginator::paginate_rows(
            fetched.rows,
            fetched.boundary_rows.as_deref(),
            &plan.cursor_query,
            schema,
            fetched.total,
        )
        .unwrap();
        let ids = page.rows.iter().map(|r| r["id"].clone()).collect();
        cursor = page.meta.next_cursor.clone();
        pages.push((ids, page.meta));
        if !more {
            break;
        }
    }
    pages
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn list_pages_by_cursor_over_pg_matches_in_memory_store() {
    let db = fresh_database().await;
    add_tenant_one_orders(&db).await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let memory = memory_copy(&db, orders).await;
    let pg = db.store();

    let requests: [&[(&str, &str)]; 6] = [
        &[("per_page", "3"), ("total", "true")],
        &[("per_page", "3"), ("total", "true"), ("trashed", "with")],
        &[("per_page", "3"), ("total", "true"), ("trashed", "only")],
        &[
            ("per_page", "3"),
            ("total", "true"),
            ("sortby", "placed_at"),
            ("order", "desc"),
        ],
        &[
            ("per_page", "3"),
            ("total", "true"),
            ("sortby", "placed_at"),
            ("order", "asc"),
            ("trashed", "with"),
        ],
        &[
            ("per_page", "3"),
            ("total", "true"),
            ("status", "eq.paid"),
            ("sortby", "number"),
        ],
    ];
    for params in requests {
        let want = walk(&memory, &registry, orders, params, Some("1"), true).await;
        let got = walk(&pg, &registry, orders, params, Some("1"), true).await;
        assert_eq!(got, want, "pages differ for {params:?}");
        assert!(
            got.len() >= 2 || params.contains(&("trashed", "only")),
            "{params:?}"
        );
    }
    // A `numeric` cursor column pages by numeric value (the in-memory store compares the text
    // form `"120.50"` as a string, so this one is checked against known values, not against it).
    let by_total = walk(
        &pg,
        &registry,
        orders,
        &[
            ("per_page", "3"),
            ("status", "eq.paid"),
            ("sortby", "total"),
        ],
        Some("1"),
        true,
    )
    .await;
    let ids: Vec<Value> = by_total.iter().flat_map(|(ids, _)| ids.clone()).collect();
    assert_eq!(
        ids,
        vec![
            json!(1),
            json!(13),
            json!(11),
            json!(10),
            json!(8),
            json!(7)
        ]
    );
    // Sanity on the data: tenant 1 has 9 live orders, so 3 pages of three.
    let live = walk(&pg, &registry, orders, requests[0], Some("1"), true).await;
    assert_eq!(live.len(), 3);
    assert_eq!(live[0].1.total, Some(9));
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn list_total_and_boundary_share_the_scoped_base_set() {
    let db = fresh_database().await;
    add_tenant_one_orders(&db).await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let pg = db.store();

    // The plan is compiled WITHOUT a tenant: the store scopes the read itself.
    let pages = walk(
        &pg,
        &registry,
        orders,
        &[("per_page", "3"), ("total", "true")],
        Some("1"),
        false,
    )
    .await;
    let ids: Vec<i64> = pages
        .iter()
        .flat_map(|(ids, _)| ids.iter().map(|v| v.as_i64().unwrap()))
        .collect();
    let own: Vec<i64> = vec![14, 13, 11, 10, 9, 8, 7, 2, 1];
    assert_eq!(
        ids, own,
        "only tenant 1's live rows, newest id first (the default order)"
    );
    for (_, meta) in &pages {
        assert_eq!(
            meta.total,
            Some(9),
            "the total counts tenant 1's live rows only"
        );
    }
    // `last_cursor` comes from the same base set: it names tenant 1's last page boundary.
    let last = pages[0]
        .1
        .last_cursor
        .clone()
        .expect("last_cursor on a multi-page list");
    let token = sp_api_rust::query::cursor::CursorToken::decode(&last).unwrap();
    assert!(own.contains(&token.id.as_i64().unwrap()), "{token:?}");
    // The other tenant sees its own two live rows.
    let theirs = walk(
        &pg,
        &registry,
        orders,
        &[("per_page", "3"), ("total", "true")],
        Some("2"),
        false,
    )
    .await;
    assert_eq!(theirs[0].1.total, Some(2));
    assert_eq!(theirs[0].0, vec![json!(5), json!(4)]);
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn include_child_never_returns_other_tenants_children() {
    let db = fresh_database().await;
    let registry = db.registry();
    let lines = registry.get("store_order_lines").unwrap();
    let relation = RelationDef::new(
        "lines",
        RelationKind::HasMany,
        "store_order_lines",
        "order_id",
        "id",
    );
    let store = db.store();

    let mut tx = store.begin_tx().await.unwrap();
    // Tenant 1 asks for the children of its own order 1 AND of tenant 2's order 4.
    let rows = store
        .load_related(&mut tx, &relation, lines, &[json!(1), json!(4)], Some("1"))
        .await
        .unwrap();
    let mut ids: Vec<i64> = rows.iter().map(|r| r["id"].as_i64().unwrap()).collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        vec![1, 2],
        "tenant 2's lines never come back, trashed lines neither"
    );
    // Tenant 2 gets only its live line.
    let rows = store
        .load_related(&mut tx, &relation, lines, &[json!(1), json!(4)], Some("2"))
        .await
        .unwrap();
    assert_eq!(
        rows.iter().map(|r| r["id"].clone()).collect::<Vec<_>>(),
        vec![json!(3)]
    );
    // No keys, or only null keys: nothing, and no query.
    assert!(
        store
            .load_related(&mut tx, &relation, lines, &[Value::Null], Some("1"))
            .await
            .unwrap()
            .is_empty()
    );
    store.rollback(tx).await.unwrap();
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn an_own_records_probe_with_no_tenant_inside_a_tenant_transaction_sees_every_tenants_rows() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();
    let number = ["number".to_owned()];

    let mut tx = store.begin_tx().await.unwrap();
    assert!(
        store
            .find_by_id(&mut tx, orders, &json!(1), Some("1"), false)
            .await
            .unwrap()
            .is_some()
    );
    // The probe passes no tenant: it must see tenant 2's A-001 (id 5) as well as tenant 1's.
    let probe = store
        .find_all_by_keys(
            &mut tx,
            orders,
            &keys(&[("number", json!("A-001"))]),
            &number,
            None,
            true,
        )
        .await
        .unwrap();
    let mut ids: Vec<i64> = probe.iter().map(|r| r["id"].as_i64().unwrap()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec![1, 5]);
    // A later call with the tenant is filtered again: the context followed the call.
    assert!(
        store
            .find_by_id(&mut tx, orders, &json!(4), Some("1"), false)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_by_id(&mut tx, orders, &json!(1), Some("1"), false)
            .await
            .unwrap()
            .is_some()
    );
    let contexts = tx
        .statements()
        .iter()
        .filter(|s| s.starts_with("SELECT set_config($1"))
        .count();
    assert_eq!(contexts, 3, "1 -> none -> 1: {:?}", tx.statements());
    store.rollback(tx).await.unwrap();
}

/// Pins the timestamp text the store returns, so QA and clients see it: PostgreSQL's own
/// `to_jsonb` ISO form (`T` separator; `timestamptz` with `+00:00` in UTC; `timestamp` without
/// an offset; fractions only when present). It is NOT the space-separated `Y-m-d H:i:s` text PHP's
/// PDO returns for the same columns. A change here is a contract change.
#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn timestamp_text_form_is_pinned() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();
    let mut tx = store.begin_tx().await.unwrap();
    let row = store
        .find_by_id(&mut tx, orders, &json!(1), Some("1"), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row["placed_at"], "2026-12-03T10:00:00.123456+00:00"); // timestamptz(6)
    assert_eq!(row["shipped_at"], "2026-12-04T08:30:00.5"); // timestamp(3), no offset
    assert_eq!(row["created_at"], "2026-12-01T09:00:00"); // timestamp(0)
    assert_eq!(row["deleted_at"], Value::Null);
    let whole = store
        .find_by_id(&mut tx, orders, &json!(2), Some("1"), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(whole["placed_at"], "2026-12-03T10:00:00+00:00"); // no fraction when there is none
    store.rollback(tx).await.unwrap();
}

// ---- Task 5: writes -------------------------------------------------------------------------

/// Columns of one row as the database prints them (`::text`), read as the owner (RLS bypassed).
async fn raw(db: &harness::LiveDb, sql: &str) -> Vec<Vec<Option<String>>> {
    let mut conn = db.owner_conn().await;
    let rows = laravel::db::sqlx::query(laravel::db::sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_all(&mut conn)
        .await
        .unwrap();
    rows.iter()
        .map(|row| {
            (0..row.len())
                .map(|i| row.get::<Option<String>, _>(i))
                .collect()
        })
        .collect()
}

const FROZEN: &str = "SELECT payload::text, placed_at::text, shipped_at::text, total::text, created_at::text, number, external_ref, created_by::text, tenant_id::text FROM store_orders WHERE id = 1";

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn insert_fills_defaults_ids_timestamps_and_version() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let docs = registry.get("store_docs").unwrap();
    let store = db.store();

    let mut tx = store.begin_tx().await.unwrap();
    let order = store
        .insert(
            &mut tx,
            orders,
            keys(&[
                ("tenant_id", json!(1)),
                ("number", json!("N-100")),
                ("status", json!("draft")),
                ("total", json!("10.50")),
                ("payload", json!({"k": [1, 2]})),
                ("placed_at", json!("2026-12-07T01:02:03.250Z")),
            ]),
        )
        .await
        .unwrap();
    assert_eq!(order["id"], 7, "the sequence generated the id");
    assert_eq!(order["version"], 1);
    assert_eq!(order["total"], "10.50");
    assert_eq!(order["payload"], json!({"k": [1, 2]}));
    assert_eq!(order["placed_at"], "2026-12-07T01:02:03.25+00:00");
    assert!(
        order["created_at"].is_string() && order["updated_at"].is_string(),
        "{order}"
    );
    assert_eq!(order["deleted_at"], Value::Null);

    // One tenant id type per transaction: the uuid tenant table gets its own.
    store.commit(tx).await.unwrap();
    let mut tx = store.begin_tx().await.unwrap();
    let doc = store
        .insert(
            &mut tx,
            docs,
            keys(&[("tenant_id", json!(UUID_A)), ("title", json!("Fresh"))]),
        )
        .await
        .unwrap();
    let id = doc["id"].as_str().expect("a uuid was generated");
    assert_eq!(id.len(), 36);
    assert_eq!(doc["version"], 1);
    // The caller's own id and version are kept.
    let kept = store
        .insert(
            &mut tx,
            docs,
            keys(&[
                ("id", json!("cccccccc-0000-4000-8000-000000000001")),
                ("tenant_id", json!(UUID_A)),
                ("title", json!("Kept")),
                ("version", json!(5)),
            ]),
        )
        .await
        .unwrap();
    assert_eq!(kept["id"], "cccccccc-0000-4000-8000-000000000001");
    assert_eq!(kept["version"], 5);
    store.commit(tx).await.unwrap();
    assert_eq!(
        raw(&db, "SELECT count(*)::text FROM store_orders").await[0][0].as_deref(),
        Some("7")
    );

    // A unique violation is an error, and the transaction rolls back.
    let mut tx = store.begin_tx().await.unwrap();
    let dup = store
        .insert(
            &mut tx,
            orders,
            keys(&[
                ("tenant_id", json!(1)),
                ("number", json!("N-100")),
                ("status", json!("x")),
                ("total", json!(1)),
            ]),
        )
        .await;
    assert!(dup.is_err());
    store.rollback(tx).await.unwrap();
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn update_changes_only_sent_columns_and_leaves_json_and_timestamps_byte_equal() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();
    let before = raw(&db, FROZEN).await;
    assert_eq!(before[0][0].as_deref(), Some(r#"{"a": [1, 2, 3], "b": 1}"#));

    let mut tx = store.begin_tx().await.unwrap();
    let updated = store
        .update(
            &mut tx,
            orders,
            &json!(1),
            keys(&[("status", json!("shipped"))]),
            Some("1"),
        )
        .await
        .unwrap()
        .expect("own order");
    assert_eq!(updated["status"], "shipped");
    assert_eq!(updated["version"], 4, "3 + 1");
    assert_ne!(
        updated["updated_at"], "2026-12-02T09:00:00",
        "updated_at moved"
    );
    assert_eq!(updated["total"], "120.50");
    store.commit(tx).await.unwrap();

    // Every other column prints exactly as before: jsonb text, both timestamp kinds, numeric.
    assert_eq!(raw(&db, FROZEN).await, before);
    let after = raw(
        &db,
        "SELECT status, version::text FROM store_orders WHERE id = 1",
    )
    .await;
    assert_eq!(
        after[0],
        vec![Some("shipped".to_owned()), Some("4".to_owned())]
    );
    // A sent jsonb value and a sent timestamp are stored as sent.
    let mut tx = store.begin_tx().await.unwrap();
    store
        .update(
            &mut tx,
            orders,
            &json!(1),
            keys(&[
                ("payload", json!({"z": null})),
                ("placed_at", json!("2026-12-08T00:00:00Z")),
            ]),
            Some("1"),
        )
        .await
        .unwrap()
        .unwrap();
    store.commit(tx).await.unwrap();
    let sent = raw(
        &db,
        "SELECT payload::text, placed_at::text FROM store_orders WHERE id = 1",
    )
    .await;
    assert_eq!(sent[0][0].as_deref(), Some(r#"{"z": null}"#));
    assert_eq!(sent[0][1].as_deref(), Some("2026-12-08 00:00:00+00"));
    // A trashed row is not updated.
    let mut tx = store.begin_tx().await.unwrap();
    assert!(
        store
            .update(
                &mut tx,
                orders,
                &json!(3),
                keys(&[("status", json!("x"))]),
                Some("1")
            )
            .await
            .unwrap()
            .is_none()
    );
    store.rollback(tx).await.unwrap();
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn update_with_stale_version_changes_nothing() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();
    let before = raw(
        &db,
        "SELECT status, version::text, updated_at::text FROM store_orders WHERE id = 1",
    )
    .await;

    let mut tx = store.begin_tx().await.unwrap();
    // The row is at version 3: an expected version of 2 matches nothing.
    let stale = store
        .update_if_version(
            &mut tx,
            orders,
            &json!(1),
            keys(&[("status", json!("x"))]),
            Some("1"),
            Some(&json!(2)),
        )
        .await
        .unwrap();
    assert!(stale.is_none());
    store.commit(tx).await.unwrap();
    assert_eq!(
        raw(
            &db,
            "SELECT status, version::text, updated_at::text FROM store_orders WHERE id = 1"
        )
        .await,
        before
    );

    let mut tx = store.begin_tx().await.unwrap();
    // The digit-string form a header carries matches version 3.
    let ok = store
        .update_if_version(
            &mut tx,
            orders,
            &json!(1),
            keys(&[("status", json!("x"))]),
            Some("1"),
            Some(&json!("3")),
        )
        .await
        .unwrap()
        .expect("the current version matches");
    assert_eq!(ok["version"], 4);
    store.commit(tx).await.unwrap();
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn tenant_a_cannot_update_delete_restore_or_force_delete_tenant_b_row() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let docs = registry.get("store_docs").unwrap();
    let store = db.store();
    let snapshot =
        "SELECT id::text, status, version::text, deleted_at::text FROM store_orders ORDER BY id";
    let before = raw(&db, snapshot).await;

    let mut tx = store.begin_tx().await.unwrap();
    // Tenant 2 owns orders 4 (live), 5 (live), 6 (trashed).
    assert!(
        store
            .update(
                &mut tx,
                orders,
                &json!(4),
                keys(&[("status", json!("hacked"))]),
                Some("1")
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .soft_delete(&mut tx, orders, &json!(4), Some("7"), Some("1"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .restore(&mut tx, orders, &json!(6), Some("7"), Some("1"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .force_delete(&mut tx, orders, &json!(4), Some("1"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .force_delete(&mut tx, orders, &json!(6), Some("1"))
            .await
            .unwrap()
            .is_none()
    );
    // The same by a numeric-string id, and on the uuid table.
    assert!(
        store
            .update(
                &mut tx,
                orders,
                &json!("4"),
                keys(&[("status", json!("hacked"))]),
                Some("1")
            )
            .await
            .unwrap()
            .is_none()
    );
    let other = json!("bbbbbbbb-0000-4000-8000-000000000001");
    assert!(
        store
            .update(
                &mut tx,
                docs,
                &other,
                keys(&[("title", json!("hacked"))]),
                Some(UUID_A)
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .force_delete(&mut tx, docs, &other, Some(UUID_A))
            .await
            .unwrap()
            .is_none()
    );
    // Writing a row INTO another tenant's scope is refused by row-level security.
    let foreign = store
        .insert(
            &mut tx,
            orders,
            keys(&[
                ("tenant_id", json!(2)),
                ("number", json!("X-1")),
                ("status", json!("x")),
                ("total", json!(1)),
            ]),
        )
        .await;
    assert!(
        foreign.is_err(),
        "an insert for tenant 2 inside tenant 1's context must fail"
    );
    store.rollback(tx).await.unwrap();

    assert_eq!(
        raw(&db, snapshot).await,
        before,
        "nothing of tenant 2 changed"
    );
    assert_eq!(
        raw(&db, "SELECT count(*)::text FROM store_docs").await[0][0].as_deref(),
        Some("3")
    );

    // Tenant 2 itself can do all four.
    let mut tx = store.begin_tx().await.unwrap();
    assert!(
        store
            .update(
                &mut tx,
                orders,
                &json!(4),
                keys(&[("status", json!("ok"))]),
                Some("2")
            )
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .soft_delete(&mut tx, orders, &json!(5), Some("9"), Some("2"))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .restore(&mut tx, orders, &json!(6), Some("9"), Some("2"))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .force_delete(&mut tx, orders, &json!(5), Some("2"))
            .await
            .unwrap()
            .is_some()
    );
    store.commit(tx).await.unwrap();
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn upsert_uses_declared_conflict_keys_and_reports_created_vs_updated() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();
    let composite = ["tenant_id".to_owned(), "number".to_owned()];

    let mut tx = store.begin_tx().await.unwrap();
    // Existing (tenant 1, A-001): updated, same id, version bumped, other columns kept.
    let (row, created) = store
        .upsert(
            &mut tx,
            orders,
            keys(&[
                ("tenant_id", json!(1)),
                ("number", json!("A-001")),
                ("status", json!("upserted")),
                ("total", json!("1.00")),
            ]),
            &composite,
            Some("1"),
        )
        .await
        .unwrap();
    assert!(!created);
    assert_eq!(
        (
            row["id"].clone(),
            row["version"].clone(),
            row["status"].clone()
        ),
        (json!(1), json!(4), json!("upserted"))
    );
    assert_eq!(
        row["payload"],
        json!({"b": 1, "a": [1, 2, 3]}),
        "an unsent column is untouched"
    );
    // A new key is inserted.
    let (row, created) = store
        .upsert(
            &mut tx,
            orders,
            keys(&[
                ("tenant_id", json!(1)),
                ("number", json!("A-NEW")),
                ("status", json!("n")),
                ("total", json!(2)),
            ]),
            &composite,
            Some("1"),
        )
        .await
        .unwrap();
    assert!(created);
    assert_eq!(row["version"], 1);
    // The same number under tenant 2 is a different row (the composite key includes the tenant).
    let (row, created) = store
        .upsert(
            &mut tx,
            orders,
            keys(&[
                ("tenant_id", json!(2)),
                ("number", json!("A-001")),
                ("status", json!("t2")),
                ("total", json!(2)),
            ]),
            &composite,
            Some("2"),
        )
        .await
        .unwrap();
    assert!(!created);
    assert_eq!(row["id"], 5);
    // A conflict key without the tenant can collide with another tenant's row: refused, and
    // that row is untouched.
    let external = ["external_ref".to_owned()];
    let foreign = store
        .upsert(
            &mut tx,
            orders,
            keys(&[
                ("tenant_id", json!(1)),
                ("number", json!("Q-1")),
                ("external_ref", json!("ext-b-1")),
                ("status", json!("steal")),
                ("total", json!(1)),
            ]),
            &external,
            Some("1"),
        )
        .await;
    assert!(
        foreign.is_err(),
        "a collision with tenant 2's row must be refused"
    );
    store.rollback(tx).await.unwrap();
    assert_eq!(
        raw(&db, "SELECT status FROM store_orders WHERE id = 4").await[0][0].as_deref(),
        Some("paid")
    );

    // A null conflict key never collides (as in a unique index): both rows are new.
    let mut tx = store.begin_tx().await.unwrap();
    for number in ["N-1", "N-2"] {
        let (_, created) = store
            .upsert(
                &mut tx,
                orders,
                keys(&[
                    ("tenant_id", json!(1)),
                    ("number", json!(number)),
                    ("external_ref", Value::Null),
                    ("status", json!("n")),
                    ("total", json!(1)),
                ]),
                &external,
                Some("1"),
            )
            .await
            .unwrap();
        assert!(created, "{number}");
    }
    store.commit(tx).await.unwrap();
    assert_eq!(
        raw(
            &db,
            "SELECT count(*)::text FROM store_orders WHERE external_ref IS NULL AND tenant_id = 1"
        )
        .await[0][0]
            .as_deref(),
        Some("3")
    );
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn soft_delete_sets_deleted_at_and_deleted_by() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let lines = registry.get("store_order_lines").unwrap();
    let store = db.store();

    let mut tx = store.begin_tx().await.unwrap();
    let gone = store
        .soft_delete(&mut tx, orders, &json!(2), Some("42"), Some("1"))
        .await
        .unwrap()
        .expect("own order");
    assert!(gone["deleted_at"].is_string(), "{gone}");
    assert_eq!(gone["deleted_by"], 42);
    // Already trashed: nothing more to delete.
    assert!(
        store
            .soft_delete(&mut tx, orders, &json!(2), Some("42"), Some("1"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_by_id(&mut tx, orders, &json!(2), Some("1"), false)
            .await
            .unwrap()
            .is_none()
    );
    // Restore clears it, bumps the version and stamps the restorer.
    let back = store
        .restore(&mut tx, orders, &json!(2), Some("43"), Some("1"))
        .await
        .unwrap()
        .expect("trashed order");
    assert_eq!(back["deleted_at"], Value::Null);
    assert_eq!(back["updated_by"], 43);
    assert_eq!(back["version"], 2);
    // A table without userstamps ignores the actor.
    let line = store
        .soft_delete(&mut tx, lines, &json!(1), Some("42"), Some("1"))
        .await
        .unwrap()
        .unwrap();
    assert!(line["deleted_at"].is_string());
    store.commit(tx).await.unwrap();
    assert_eq!(
        raw(
            &db,
            "SELECT deleted_by::text FROM store_orders WHERE id = 2"
        )
        .await[0][0]
            .as_deref(),
        Some("42"),
        "restore leaves the deleted_by it was given"
    );
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn force_delete_removes_the_row_and_returns_it() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();

    let mut tx = store.begin_tx().await.unwrap();
    // Trashed or not, own tenant: removed and returned.
    let removed = store
        .force_delete(&mut tx, orders, &json!(3), Some("1"))
        .await
        .unwrap()
        .expect("trashed row");
    assert_eq!(removed["number"], "A-003");
    assert!(
        store
            .force_delete(&mut tx, orders, &json!(3), Some("1"))
            .await
            .unwrap()
            .is_none()
    );
    store.commit(tx).await.unwrap();
    assert_eq!(
        raw(&db, "SELECT count(*)::text FROM store_orders").await[0][0].as_deref(),
        Some("5")
    );

    // A row with children is refused by the foreign key, and nothing is deleted.
    let mut tx = store.begin_tx().await.unwrap();
    assert!(
        store
            .force_delete(&mut tx, orders, &json!(1), Some("1"))
            .await
            .is_err()
    );
    store.rollback(tx).await.unwrap();
    assert_eq!(
        raw(&db, "SELECT count(*)::text FROM store_orders").await[0][0].as_deref(),
        Some("5")
    );
}

// ---------------------------------------------------------------------------
// Task 6: startup validation, selection and the HTTP routes on the PostgreSQL store
// ---------------------------------------------------------------------------

use laravel::testing::prelude::*;
use sp_api_rust::crud::pg_validate::validate_pg_schema;
use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn validation_passes_for_the_declared_fixture_and_unique_conflict_keys() {
    let db = fresh_database().await;
    let mut registry = TableRegistry::default();
    registry
        .register_table(
            harness::orders()
                .conflict_key(["tenant_id", "number"])
                .conflict_key(["external_ref"]),
        )
        .register_table(harness::order_lines())
        .register_table(harness::docs().conflict_key(["tenant_id", "title"]));
    validate_pg_schema(&db.store(), &registry)
        .await
        .expect("the fixture matches its declaration");
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn declared_conflict_key_without_unique_index_fails_validation() {
    let db = fresh_database().await;
    let mut registry = TableRegistry::default();
    // `(status)` and `(number, status)` have no unique index; the column order of a real one
    // does not matter, `(number, tenant_id)` is backed by the `(tenant_id, number)` index.
    registry
        .register_table(
            harness::orders()
                .conflict_key(["status"])
                .conflict_key(["number", "status"])
                .conflict_key(["number", "tenant_id"]),
        )
        .register_table(harness::order_lines())
        .register_table(harness::docs());
    let err = validate_pg_schema(&db.store(), &registry)
        .await
        .expect_err("a conflict key needs a unique index")
        .to_string();
    assert!(err.contains("store_orders"), "{err}");
    assert!(err.contains("status"), "{err}");
    assert!(err.contains("number, status"), "{err}");
    assert!(err.contains("unique index"), "{err}");
    assert!(
        !err.contains("number, tenant_id") && !err.contains("tenant_id, number"),
        "the backed key must not be reported: {err}"
    );
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn missing_table_or_column_fails_validation_naming_it() {
    let db = fresh_database().await;
    let mut registry = TableRegistry::default();
    registry
        .register_table(harness::orders().column(ColumnDef::new("nickname", ColumnType::String)))
        .register_table(harness::order_lines())
        .register_table(
            TableSchema::new("store_ghosts")
                .column(ColumnDef::new("id", ColumnType::BigInt).nullable(false)),
        );
    let err = validate_pg_schema(&db.store(), &registry)
        .await
        .expect_err("a missing table and column are errors")
        .to_string();
    assert!(err.contains("store_ghosts"), "{err}");
    assert!(err.contains("store_orders"), "{err}");
    assert!(err.contains("nickname"), "{err}");
    assert_eq!(err.matches("store_order_lines").count(), 0, "{err}");
}

/// The app's default connection is the throwaway schema, as the non-owner role (so row-level
/// security applies), taken from the connection URL's startup options.
fn pg_url(db: &harness::LiveDb) -> String {
    let base = harness::url();
    let sep = if base.contains('?') { '&' } else { '?' };
    format!(
        "{base}{sep}options=-c%20search_path%3D{}%20-c%20role%3D{}",
        db.schema,
        harness::ROLE
    )
}

fn pg_app(db: &harness::LiveDb, envs: &[(&str, &str)], ack: bool) -> Application {
    let url = pg_url(db);
    let mut all: Vec<(String, String)> = vec![
        ("DATABASE_URL".into(), url),
        ("SP_API_RECORD_STORE".into(), "postgres".into()),
        ("SP_ENABLE_TENANT_ID".into(), "true".into()),
    ];
    all.extend(envs.iter().map(|(k, v)| ((*k).into(), (*v).into())));
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(all)
        .with_providers(move |providers| {
            providers.add(SpApiRustServiceProvider::new(move |reg| {
                reg.register_table(
                    harness::orders()
                        .auth_read(false)
                        .auth_write(false)
                        .conflict_key(["tenant_id", "number"]),
                );
                reg.register_table(harness::order_lines().auth_read(false).auth_write(false));
                reg.register_table(
                    harness::docs()
                        .auth_read(false)
                        .auth_write(false)
                        .conflict_key(["tenant_id", "title"]),
                );
                if ack {
                    reg.acknowledge_in_memory_store();
                }
            }));
        })
        .with_middleware(|middleware, _| {
            middleware.append(sp_api_rust::http::middleware::RequestIdMiddleware);
            middleware.append(sp_api_rust::http::PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let sp_cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| {
                sp_api_rust::http::router::register_api_routes(route, &sp_cfg);
            });
        })
        .create()
}

/// The modules whose gate does not apply, so the tests below isolate one module at a time.
/// The fixture has none of the package's own tables (`sp_roles`, `sp_audit_logs`, ...), so these
/// tests also switch the schema check off; `boot_validates_the_schema_and_can_skip_it` covers it.
const NO_GATED: [(&str, &str); 3] = [
    ("SP_AUDIT_ENABLED", "false"),
    ("SP_ATTACHMENTS_ENABLED", "false"),
    ("SP_WEBHOOKS_ENABLED", "false"),
];

#[laravel::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn http_record_routes_serve_from_pg_store() {
    let db = fresh_database().await;
    let mut envs = NO_GATED.to_vec();
    envs.push(("SP_API_RECORD_STORE_VALIDATE", "false"));
    let app = pg_app(&db, &envs, false);
    app.boot().await.expect("boots on the PostgreSQL store");

    // Seeded by the fixture: tenant 1 owns A-001.. rows; the routes see only that tenant.
    let list = app
        .get("/api/v1/store_orders")
        .header("X-Tenant-ID", "1")
        .await;
    list.assert_ok();
    let rows = list.json()["data"].as_array().unwrap().clone();
    assert!(!rows.is_empty());
    assert!(rows.iter().all(|r| r["tenant_id"] == 1), "{rows:?}");

    // Writes go through a UUID-tenant table: the request validator takes the tenant header as a
    // string, which an integer tenant column does not accept (the same on the in-memory store).
    let created = app
        .post("/api/v1/store_docs")
        .header("X-Tenant-ID", UUID_A)
        .json(json!({"title": "HTTP-1", "body": {"k": "v"}}))
        .await;
    created.assert_status(201);
    let id = created.json()["data"]["id"].as_str().unwrap().to_owned();

    // It is in the database, not in process memory.
    let stored = raw(
        &db,
        &format!("SELECT title, tenant_id::text, version::text FROM store_docs WHERE id = '{id}'"),
    )
    .await;
    assert_eq!(stored[0][0].as_deref(), Some("HTTP-1"));
    assert_eq!(stored[0][1].as_deref(), Some(UUID_A));
    assert_eq!(stored[0][2].as_deref(), Some("1"));

    let shown = app
        .get(format!("/api/v1/store_docs/{id}"))
        .header("X-Tenant-ID", UUID_A)
        .await;
    shown.assert_ok();
    assert_eq!(shown.json()["data"]["title"], "HTTP-1");
    // Another tenant does not see it.
    app.get(format!("/api/v1/store_docs/{id}"))
        .header("X-Tenant-ID", UUID_B)
        .await
        .assert_status(404);

    app.patch(format!("/api/v1/store_docs/{id}"))
        .header("X-Tenant-ID", UUID_A)
        .json(json!({"title": "HTTP-2"}))
        .await
        .assert_ok();
    assert_eq!(
        raw(
            &db,
            &format!("SELECT title, version::text FROM store_docs WHERE id = '{id}'")
        )
        .await[0],
        vec![Some("HTTP-2".to_owned()), Some("2".to_owned())]
    );

    app.delete(format!("/api/v1/store_docs/{id}"))
        .header("X-Tenant-ID", UUID_A)
        .await
        .assert_successful();
    assert!(
        raw(
            &db,
            &format!("SELECT deleted_at::text FROM store_docs WHERE id = '{id}'")
        )
        .await[0][0]
            .is_some()
    );
}

#[laravel::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn boot_validates_the_schema_and_can_skip_it() {
    let db = fresh_database().await;
    // An unknown column in a declared table: the boot names it.
    let url = pg_url(&db);
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(
            NO_GATED
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .chain([
                    ("DATABASE_URL".to_owned(), url),
                    ("SP_API_RECORD_STORE".to_owned(), "postgres".to_owned()),
                ])
                .collect::<Vec<_>>(),
        )
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                reg.register_table(
                    harness::orders().column(ColumnDef::new("nickname", ColumnType::String)),
                );
            }));
        })
        .create();
    let err = app
        .boot()
        .await
        .expect_err("nickname is not a column")
        .to_string();
    assert!(
        err.contains("store_orders") && err.contains("nickname"),
        "{err}"
    );

    // The same declaration boots with the check switched off.
    let url = pg_url(&db);
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(
            NO_GATED
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .chain([
                    ("DATABASE_URL".to_owned(), url),
                    ("SP_API_RECORD_STORE".to_owned(), "postgres".to_owned()),
                    (
                        "SP_API_RECORD_STORE_VALIDATE".to_owned(),
                        "false".to_owned(),
                    ),
                ])
                .collect::<Vec<_>>(),
        )
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                reg.register_table(
                    harness::orders().column(ColumnDef::new("nickname", ColumnType::String)),
                );
            }));
        })
        .create();
    app.boot().await.expect("validation is off");
}

// Task 7: gating of the modules that keep an in-memory store.

fn without(skip: &str) -> Vec<(&'static str, &'static str)> {
    NO_GATED
        .iter()
        .map(|(k, v)| if *k == skip { (*k, "true") } else { (*k, *v) })
        .chain([("SP_API_RECORD_STORE_VALIDATE", "false")])
        .collect()
}

#[cfg(feature = "audit")]
#[laravel::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn postgres_store_with_audit_enabled_requires_acknowledgement() {
    let db = fresh_database().await;
    let err = pg_app(&db, &without("SP_AUDIT_ENABLED"), false)
        .boot()
        .await
        .expect_err("audit is in memory")
        .to_string();
    assert!(err.contains("audit"), "{err}");
    assert!(err.contains("acknowledge_in_memory_store"), "{err}");
    pg_app(&db, &without("SP_AUDIT_ENABLED"), true)
        .boot()
        .await
        .expect("acknowledged");
}

#[cfg(feature = "attachments")]
#[laravel::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn postgres_store_with_attachments_enabled_requires_acknowledgement() {
    let db = fresh_database().await;
    let err = pg_app(&db, &without("SP_ATTACHMENTS_ENABLED"), false)
        .boot()
        .await
        .expect_err("attachments are gated")
        .to_string();
    assert!(err.contains("attachments"), "{err}");
    pg_app(&db, &without("SP_ATTACHMENTS_ENABLED"), true)
        .boot()
        .await
        .expect("acknowledged");
}

#[cfg(feature = "webhooks")]
#[laravel::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn postgres_store_with_webhooks_enabled_requires_acknowledgement() {
    let db = fresh_database().await;
    let err = pg_app(&db, &without("SP_WEBHOOKS_ENABLED"), false)
        .boot()
        .await
        .expect_err("webhooks are in memory")
        .to_string();
    assert!(err.contains("webhooks"), "{err}");
    pg_app(&db, &without("SP_WEBHOOKS_ENABLED"), true)
        .boot()
        .await
        .expect("acknowledged");
}

#[laravel::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn acknowledged_boot_warns_listing_gated_modules() {
    // The warning text is built by the same function the boot prints; the gated list of an
    // all-enabled boot names every compiled module.
    let db = fresh_database().await;
    let app = pg_app(
        &db,
        &[
            ("SP_API_RECORD_STORE_VALIDATE", "false"),
            ("SP_AUDIT_ENABLED", "true"),
            ("SP_WEBHOOKS_ENABLED", "true"),
        ],
        true,
    );
    app.boot().await.expect("acknowledged");
    let gated = sp_api_rust::provider::gated_modules(app.config(), true);
    let warning = gated.warning();
    assert!(warning.starts_with("warning:"), "{warning}");
    for (name, _) in &gated.listed {
        assert!(warning.contains(name), "{warning}");
    }
    #[cfg(feature = "audit")]
    assert!(warning.contains("audit"), "{warning}");
    #[cfg(feature = "webhooks")]
    assert!(warning.contains("webhooks"), "{warning}");
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn find_by_id_for_update_holds_the_row_until_the_transaction_ends() {
    use std::time::Duration;
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let store = db.store();

    let mut first = store.begin_tx().await.unwrap();
    store
        .find_by_id_for_update(&mut first, orders, &json!(1), Some("1"), false)
        .await
        .unwrap()
        .expect("locked");

    // A second transaction's locking read of the same row waits (a plain read does not).
    let mut second = store.begin_tx().await.unwrap();
    store
        .find_by_id(&mut second, orders, &json!(1), Some("1"), false)
        .await
        .unwrap()
        .expect("a plain read is not blocked");
    let waited = tokio::time::timeout(
        Duration::from_millis(300),
        store.find_by_id_for_update(&mut second, orders, &json!(1), Some("1"), false),
    )
    .await;
    assert!(waited.is_err(), "the locking read must wait for the first");
    // The abandoned statement leaves `second` unusable; the first commit frees the row.
    drop(second);
    store.commit(first).await.unwrap();

    let mut third = store.begin_tx().await.unwrap();
    assert!(
        store
            .find_by_id_for_update(&mut third, orders, &json!(1), Some("1"), false)
            .await
            .unwrap()
            .is_some()
    );
    store.rollback(third).await.unwrap();
}
