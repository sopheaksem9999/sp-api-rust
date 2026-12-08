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
use sp_api_rust::schema::{RelationDef, RelationKind, TableRegistry, TableSchema};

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
