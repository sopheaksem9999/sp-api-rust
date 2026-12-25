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
use laravel::db::AssertSqlSafe;
use serde_json::{Map, Value, json};
use sp_api_rust::crud::pg_store::PgRecordStore;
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
    let role = db.role_conn().await;
    let superuser: bool = role
        .conn
        .query(AssertSqlSafe(
            "SELECT rolsuper FROM pg_roles WHERE rolname = current_user".to_owned(),
        ))
        .select_one()
        .await
        .unwrap()
        .unwrap()
        .try_get("rolsuper")
        .unwrap();
    assert!(
        !superuser,
        "the test role must not bypass row-level security"
    );

    // Two tenants of data, all visible while no tenant is set (RLS is defence in depth).
    let all: i64 = role
        .conn
        .query(AssertSqlSafe(
            "SELECT count(*) AS n FROM store_orders".to_owned(),
        ))
        .select_one()
        .await
        .unwrap()
        .unwrap()
        .try_get("n")
        .unwrap();
    assert_eq!(all, 6);
    role.conn
        .query(AssertSqlSafe(
            "SELECT set_config('app.tenant_id', '1', false)".to_owned(),
        ))
        .statement()
        .await
        .unwrap();
    let own: i64 = role
        .conn
        .query(AssertSqlSafe(
            "SELECT count(*) AS n FROM store_orders".to_owned(),
        ))
        .select_one()
        .await
        .unwrap()
        .unwrap()
        .try_get("n")
        .unwrap();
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
    let conn = db.owner_conn().await;
    conn.conn
        .query(AssertSqlSafe(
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
        .statement()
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
    let conn = db.owner_conn().await;
    let rows = conn
        .conn
        .query(AssertSqlSafe(sql.to_owned()))
        .select()
        .await
        .unwrap();
    rows.iter()
        .map(|row| {
            (0..row.len())
                .map(|i| row.try_get::<Option<String>>(i).unwrap())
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
async fn postgres_store_with_audit_enabled_boots_without_acknowledgement() {
    let db = fresh_database().await;
    pg_app(&db, &without("SP_AUDIT_ENABLED"), false)
        .boot()
        .await
        .expect("audit persists to PostgreSQL without acknowledge_in_memory_store");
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
    assert!(!warning.contains("audit"), "{warning}");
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

// ---------------------------------------------------------------------------
// Task 8: concurrency, isolation, scale, restart and round trips through RecordService
// ---------------------------------------------------------------------------

use sp_api_rust::auth::{AccessControl, Action, AuthenticatedPrincipal};
use sp_api_rust::crud::active::ActiveRecordStore;
use sp_api_rust::crud::service::RecordService;
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::modules::bulk::BulkService;

fn service_on(store: PgRecordStore, registry: TableRegistry) -> RecordService<ActiveRecordStore> {
    RecordService::new(ActiveRecordStore::from(store), registry)
}

fn service(db: &harness::LiveDb) -> RecordService<ActiveRecordStore> {
    service_on(PgRecordStore::new(db.connection.clone()), db_registry(db))
}

fn db_registry(db: &harness::LiveDb) -> TableRegistry {
    db.registry()
}

fn tenant(id: &str) -> WriteOptions {
    WriteOptions {
        tenant_enabled: true,
        tenant_id: Some(id.to_owned()),
        ..WriteOptions::trusted()
    }
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn bigint_tenant_orders_create_and_update_through_the_service() {
    let db = fresh_database().await;
    let service = service(&db);
    let opts = WriteOptions {
        actor_id: Some("7".to_owned()),
        ..tenant("1")
    };
    let created = service
        .create(
            "store_orders",
            json!({"number": "BIG-1", "status": "new", "total": 12.5}),
            &opts,
        )
        .await
        .expect("a bigint tenant column takes the numeric header");
    assert_eq!(created["tenant_id"], json!(1));
    assert_eq!(created["created_by"], json!(7));
    let id = created["id"].clone();
    let patched = service
        .patch(
            "store_orders",
            &id,
            json!({"status": "paid", "tenant_id": 2}),
            &opts,
            None,
        )
        .await
        .expect("patch");
    assert_eq!(patched["status"], "paid");
    assert_eq!(patched["version"], json!(2));
    // The tenant column cannot be moved by a payload.
    assert_eq!(
        raw(
            &db,
            &format!("SELECT tenant_id::text, total::text FROM store_orders WHERE id = {id}")
        )
        .await[0],
        vec![Some("1".to_owned()), Some("12.50".to_owned())]
    );
    // Another tenant can neither read nor change it.
    for result in [
        service
            .show("store_orders", &id, &tenant("2"), false)
            .await
            .map(|_| ()),
        service
            .patch(
                "store_orders",
                &id,
                json!({"status": "x"}),
                &tenant("2"),
                None,
            )
            .await
            .map(|_| ()),
        service
            .delete("store_orders", &id, &tenant("2"), None)
            .await
            .map(|_| ()),
    ] {
        assert_eq!(result.expect_err("cross-tenant").status_code(), 404);
    }
    // A non-numeric tenant is refused before any SQL.
    let err = service
        .create(
            "store_orders",
            json!({"number": "BIG-2", "status": "new", "total": 1}),
            &tenant("acme"),
        )
        .await
        .expect_err("acme is not a bigint");
    assert_eq!(err.status_code(), 422);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn two_concurrent_updates_same_expected_version_one_wins() {
    let db = fresh_database().await;
    let service = service(&db);
    for round in 0..8 {
        let created = service
            .create(
                "store_orders",
                json!({"number": format!("RACE-{round}"), "status": "new", "total": 1}),
                &tenant("1"),
            )
            .await
            .unwrap();
        let id = created["id"].clone();
        let version = created["version"].clone();
        let opts = tenant("1");
        let (a, b) = tokio::join!(
            service.patch(
                "store_orders",
                &id,
                json!({"status": "a", "expected_version": version}),
                &opts,
                None
            ),
            service.patch(
                "store_orders",
                &id,
                json!({"status": "b", "expected_version": version}),
                &opts,
                None
            ),
        );
        let outcomes = [a, b];
        let wins = outcomes.iter().filter(|r| r.is_ok()).count();
        assert_eq!(wins, 1, "round {round}: exactly one update wins");
        let loser = outcomes.iter().find_map(|r| r.as_ref().err()).unwrap();
        assert_eq!(loser.status_code(), 409, "round {round}");
        assert_eq!(
            raw(
                &db,
                &format!("SELECT version::text FROM store_orders WHERE id = {id}")
            )
            .await[0][0]
                .as_deref(),
            Some("2"),
            "the version moved once"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn concurrent_upserts_of_same_key_create_one_row() {
    let db = fresh_database().await;
    let service = service(&db);
    let keys = ["tenant_id".to_owned(), "number".to_owned()];
    let run = |status: &'static str| {
        let service = &service;
        let keys = &keys;
        async move {
            service
                .upsert(
                    "store_orders",
                    json!({"number": "UP-1", "status": status, "total": 1}),
                    keys,
                    &tenant("1"),
                )
                .await
        }
    };
    let (a, b, c, d) = tokio::join!(run("a"), run("b"), run("c"), run("d"));
    let results = [a, b, c, d];
    for result in &results {
        assert!(result.is_ok(), "{:?}", result.as_ref().err());
    }
    let created: usize = results
        .iter()
        .map(|r| r.as_ref().unwrap().created_count)
        .sum();
    assert_eq!(created, 1, "exactly one upsert inserts");
    assert_eq!(
        raw(
            &db,
            "SELECT count(*)::text FROM store_orders WHERE tenant_id = 1 AND number = 'UP-1'"
        )
        .await[0][0]
            .as_deref(),
        Some("1")
    );
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn bulk_across_tenants_stays_isolated() {
    let db = fresh_database().await;
    let service = service(&db);
    let bulk = BulkService::new(&service, 100);
    let items = |n: usize| {
        Value::Array(
            (0..n)
                .map(|i| json!({"title": format!("doc-{i}")}))
                .collect(),
        )
    };
    let a = bulk
        .create("store_docs", items(3), &tenant(UUID_A))
        .await
        .expect("tenant A");
    let before_a = raw(
        &db,
        &format!("SELECT count(*)::text FROM store_docs WHERE tenant_id = '{UUID_A}'"),
    )
    .await[0][0]
        .clone();
    let b = bulk
        .create("store_docs", items(2), &tenant(UUID_B))
        .await
        .expect("the same titles in another tenant");
    assert_eq!((a.records.len(), b.records.len()), (3, 2));
    assert!(a.records.iter().all(|r| r["tenant_id"] == UUID_A));
    assert!(b.records.iter().all(|r| r["tenant_id"] == UUID_B));

    // Tenant B updating tenant A's ids fails the whole batch and changes nothing.
    let foreign = json!([
        {"id": b.records[0]["id"], "title": "mine"},
        {"id": a.records[0]["id"], "title": "stolen"},
    ]);
    assert!(
        bulk.update("store_docs", foreign, &tenant(UUID_B))
            .await
            .is_err()
    );
    let titles = raw(
        &db,
        "SELECT title FROM store_docs ORDER BY title, tenant_id",
    )
    .await;
    assert!(titles.iter().all(|t| t[0].as_deref() != Some("stolen")));
    assert!(titles.iter().all(|t| t[0].as_deref() != Some("mine")));
    // An upsert in B on a title A owns creates B's own row.
    bulk.upsert(
        "store_docs",
        json!([{"title": "doc-0", "body": {"x": 1}}]),
        Some("title"),
        &tenant(UUID_B),
    )
    .await
    .expect("upsert in B");
    assert_eq!(
        raw(
            &db,
            &format!("SELECT count(*)::text FROM store_docs WHERE tenant_id = '{UUID_A}'")
        )
        .await[0][0]
            .as_deref(),
        before_a.as_deref(),
        "A's rows are untouched"
    );
    // The upsert changed B's own "doc-0" and left A's.
    let bodies = raw(
        &db,
        "SELECT tenant_id::text, (body IS NOT NULL)::text AS has_body FROM store_docs WHERE title = 'doc-0' ORDER BY tenant_id",
    )
    .await;
    assert_eq!(
        bodies,
        vec![
            vec![Some(UUID_A.to_owned()), Some("false".to_owned())],
            vec![Some(UUID_B.to_owned()), Some("true".to_owned())],
        ]
    );
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn cursor_walk_over_10k_rows_visits_each_row_once() {
    let db = fresh_database().await;
    {
        // 10 000 rows for tenant 1: every 7th trashed, ties on `status` (3 values).
        let conn = db.owner_conn().await;
        conn.conn
            .query(AssertSqlSafe(
                "INSERT INTO store_orders (tenant_id, number, status, total, created_at, deleted_at) \
                 SELECT 1, 'G-' || g, (ARRAY['a','b','c'])[1 + g % 3], g, now(), \
                 CASE WHEN g % 7 = 0 THEN now() END FROM generate_series(1, 10000) g"
                    .to_owned(),
            ))
            .statement()
            .await
            .unwrap();
    }
    let registry = db.registry();
    let orders = registry.get("store_orders").unwrap();
    let pg = PgRecordStore::new(db.connection.clone());
    let sizes = ["1000", "7", "250", "999", "3000", "64"];

    for (params, expect_trashed) in [
        (vec![("sortby", "status")], false),
        (vec![("sortby", "total"), ("order", "desc")], false),
        (vec![("sortby", "status"), ("trashed", "with")], true),
    ] {
        let mut seen: Vec<i64> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut page_no = 0usize;
        loop {
            let per_page = sizes[page_no % sizes.len()];
            let mut all: Vec<(&str, &str)> = params.clone();
            all.push(("per_page", per_page));
            if let Some(c) = cursor.as_deref() {
                all.push(("cursor", c));
            }
            let plan = paginate_query_scoped(
                &all,
                orders,
                Some(&registry),
                DbDialect::Postgres,
                3,
                true,
                Some("1"),
                &CursorOptions::default(),
                None,
            )
            .unwrap();
            let mut tx = pg.begin_tx().await.unwrap();
            let fetched = pg.list(&mut tx, orders, &plan, Some("1")).await.unwrap();
            pg.rollback(tx).await.unwrap();
            let more = fetched.rows.len() > plan.cursor_query.per_page as usize;
            let page = CursorPaginator::paginate_rows(
                fetched.rows,
                fetched.boundary_rows.as_deref(),
                &plan.cursor_query,
                orders,
                fetched.total,
            )
            .unwrap();
            seen.extend(page.rows.iter().map(|r| r["id"].as_i64().unwrap()));
            cursor = page.meta.next_cursor.clone();
            page_no += 1;
            if !more || cursor.is_none() {
                break;
            }
            assert!(page_no < 5_000, "the walk does not end");
        }
        let unique: std::collections::BTreeSet<i64> = seen.iter().copied().collect();
        assert_eq!(unique.len(), seen.len(), "{params:?}: a row came twice");
        // Fixture: 2 live + 1 trashed tenant-1 orders, plus the 10 000 generated.
        let expected = if expect_trashed {
            10_000 + 3
        } else {
            10_000 - 1_428 + 2
        };
        assert_eq!(seen.len(), expected, "{params:?}: every row once");
    }
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn restart_rebuilds_store_and_keeps_rows_and_counts() {
    let db = fresh_database().await;
    let registry = db.registry();
    let before_counts;
    let written_id;
    {
        let service = service(&db);
        let created = service
            .create(
                "store_orders",
                json!({"number": "KEEP-1", "status": "new", "total": 3.25, "payload": {"k": [1, 2]}}),
                &tenant("1"),
            )
            .await
            .unwrap();
        written_id = created["id"].clone();
        service
            .delete("store_orders", &json!(2), &tenant("1"), None)
            .await
            .unwrap();
        before_counts = (
            service.store().count("store_orders").await,
            service.store().count("store_order_lines").await,
            service.store().count("store_docs").await,
        );
    }
    let before_row = {
        let service = service(&db);
        service
            .show("store_orders", &written_id, &tenant("1"), false)
            .await
            .unwrap()
    };
    // A new pool, a new store, a new service: nothing is carried over in process memory.
    let (store, _manager) = db.reconnect();
    let service = service_on(store, registry);
    let after_counts = (
        service.store().count("store_orders").await,
        service.store().count("store_order_lines").await,
        service.store().count("store_docs").await,
    );
    assert_eq!(after_counts, before_counts);
    assert!(after_counts.0 > 0);
    assert_eq!(
        service
            .show("store_orders", &written_id, &tenant("1"), false)
            .await
            .unwrap(),
        before_row
    );
    let deleted = service
        .show("store_orders", &json!(2), &tenant("1"), true)
        .await
        .unwrap();
    assert!(!deleted["deleted_at"].is_null(), "the soft delete survived");
    assert!(
        service
            .show("store_orders", &json!(2), &tenant("1"), false)
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn foreign_key_values_and_uuids_round_trip_equal_to_snapshot() {
    let db = fresh_database().await;
    let registry = db.registry();
    let store = PgRecordStore::new(db.connection.clone());
    let lines = registry.get("store_order_lines").unwrap();
    let docs = registry.get("store_docs").unwrap();

    // Every snapshot row reads back as the database prints it.
    let mut tx = store.begin_tx().await.unwrap();
    for id in 1..=4 {
        let row = store
            .find_by_id(&mut tx, lines, &json!(id), None, true)
            .await
            .unwrap()
            .unwrap();
        let want = raw(
            &db,
            &format!("SELECT order_id::text, tenant_id::text, sku, qty::text FROM store_order_lines WHERE id = {id}"),
        )
        .await;
        let got = (
            row["order_id"].to_string(),
            row["tenant_id"].to_string(),
            row["sku"].as_str().unwrap().to_owned(),
            row["qty"].to_string(),
        );
        let want = want[0]
            .iter()
            .map(|v| v.clone().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(vec![got.0, got.1, got.2, got.3], want, "line {id}");
    }
    store.rollback(tx).await.unwrap();

    // A UUID primary key, tenant and owner survive a write and a read unchanged (lowercase, no
    // re-formatting), and a foreign key to a real parent is accepted.
    let service = service_on(store, registry.clone());
    let doc_id = "AAAAAAAA-1111-4111-8111-AAAAAAAAAAAA";
    let created = service
        .create(
            "store_docs",
            json!({"id": doc_id, "title": "uuid", "owner_id": UUID_B}),
            &tenant(UUID_A),
        )
        .await
        .unwrap();
    let stored = raw(
        &db,
        "SELECT id::text, tenant_id::text, owner_id::text FROM store_docs WHERE title = 'uuid'",
    )
    .await;
    assert_eq!(
        stored[0],
        vec![
            Some(doc_id.to_lowercase()),
            Some(UUID_A.to_owned()),
            Some(UUID_B.to_owned())
        ]
    );
    assert_eq!(created["id"], doc_id.to_lowercase());
    assert_eq!(created["owner_id"], UUID_B);
    let line = service
        .create(
            "store_order_lines",
            json!({"order_id": 1, "sku": "FK-1", "qty": 2}),
            &tenant("1"),
        )
        .await
        .unwrap();
    assert_eq!(line["order_id"], json!(1));
    let _ = docs;

    // A dangling foreign key and a duplicate unique value are `422`, not a generic 500.
    let dangling = service
        .create(
            "store_order_lines",
            json!({"order_id": 999_999, "sku": "FK-2", "qty": 1}),
            &tenant("1"),
        )
        .await
        .expect_err("the parent does not exist");
    assert_eq!(dangling.status_code(), 422);
    assert!(
        dangling
            .to_json_body("t")
            .to_string()
            .contains("related record"),
        "{:?}",
        dangling.to_json_body("t")
    );
    let duplicate = service
        .create("store_docs", json!({"title": "uuid"}), &tenant(UUID_A))
        .await
        .expect_err("(tenant, title) is unique");
    assert_eq!(duplicate.status_code(), 422);
    assert!(
        duplicate.to_json_body("t").to_string().contains("unique"),
        "{:?}",
        duplicate.to_json_body("t")
    );
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn own_records_user_cannot_update_or_delete_another_users_row_in_the_same_tenant() {
    let db = fresh_database().await;
    // Fixture, tenant 1: order 1 was created by user 7, order 2 by user 8.
    let access = AccessControl::new().with_authorizer(
        |_: &AuthenticatedPrincipal, perm: &str, _: &str, _: Action| perm.starts_with("viewOwn"),
    );
    // The table declares the permission resource its `viewOwn` permission is named after.
    let mut registry = TableRegistry::default();
    registry
        .register_table(harness::orders().pms_name("store_order"))
        .register_table(harness::order_lines())
        .register_table(harness::docs());
    let service = RecordService::new(
        ActiveRecordStore::from(PgRecordStore::new(db.connection.clone())),
        registry,
    )
    .with_access_control(access);
    let mine = WriteOptions {
        actor_id: Some("7".to_owned()),
        scope_own_records: true,
        ..tenant("1")
    };

    assert_eq!(
        service
            .show("store_orders", &json!(1), &mine, false)
            .await
            .unwrap()["number"],
        "A-001"
    );
    for result in [
        service
            .show("store_orders", &json!(2), &mine, false)
            .await
            .map(|_| ()),
        service
            .patch(
                "store_orders",
                &json!(2),
                json!({"status": "hacked"}),
                &mine,
                None,
            )
            .await
            .map(|_| ()),
        service
            .delete("store_orders", &json!(2), &mine, None)
            .await
            .map(|_| ()),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            result.1.is_err(),
            "operation {} on another user's row is out of reach",
            result.0
        );
    }
    assert_eq!(
        raw(
            &db,
            "SELECT status, deleted_at::text FROM store_orders WHERE id = 2"
        )
        .await[0],
        vec![Some("draft".to_owned()), None],
        "nothing was written"
    );
    // The same user changes its own row.
    let patched = service
        .patch(
            "store_orders",
            &json!(1),
            json!({"status": "mine"}),
            &mine,
            None,
        )
        .await
        .unwrap();
    assert_eq!(patched["status"], "mine");
}

#[ignore = "needs SP_API_TEST_PG_URL"]
#[tokio::test]
async fn pg_store_host_record_trigger_rejects_invalid_plan_and_rolls_back() {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use sp_api_rust::crud::service::RecordService;
    use sp_api_rust::error::SpApiError;
    use sp_api_rust::triggers::{RecordTrigger, TriggerContext, TriggerFuture};

    struct PlanTrigger;

    impl RecordTrigger for PlanTrigger {
        fn before_create_with_context<'a>(
            &'a self,
            _table: &'a str,
            data: &'a mut Map<String, Value>,
            _ctx: TriggerContext<'a>,
        ) -> TriggerFuture<'a> {
            Box::pin(async move {
                if data.get("number").and_then(Value::as_str) == Some("INVALID") {
                    return Err(SpApiError::validation(
                        "Order validation failed.",
                        BTreeMap::from([(
                            "number".to_owned(),
                            vec!["number cannot be INVALID".to_owned()],
                        )]),
                    ));
                }
                Ok(())
            })
        }
    }

    let db = fresh_database().await;

    let mut registry = TableRegistry::default();
    registry.register_table(harness::orders().auth_read(false).auth_write(false));

    let mut service = RecordService::new(PgRecordStore::new(db.connection.clone()), registry);
    service.register_trigger("store_orders", Arc::new(PlanTrigger));

    let err = service
        .create(
            "store_orders",
            json!({"number": "INVALID", "status": "draft", "total_cents": 100}),
            &tenant("1"),
        )
        .await
        .expect_err("invalid order must be rejected");
    assert_eq!(err.status_code(), 422);
    assert_eq!(
        raw(
            &db,
            "SELECT count(*)::text FROM store_orders WHERE number = 'INVALID'"
        )
        .await[0][0],
        Some("0".to_owned()),
        "rejected trigger must roll back the transaction on PostgreSQL"
    );
}

#[cfg(feature = "audit")]
#[laravel::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn audit_module_persists_crud_rows_to_pg_sp_audit_logs() {
    use std::time::Duration;

    let db = fresh_database().await;
    {
        let owner = db.owner_conn().await;
        owner
            .conn
            .query(AssertSqlSafe(
                "CREATE TABLE sp_audit_logs (
                    id bigserial PRIMARY KEY,
                    tenant_id varchar(191),
                    entity_name varchar(255),
                    entity_type varchar(255),
                    entity_id varchar(255),
                    user_id varchar(255),
                    event varchar(255),
                    title varchar(255),
                    subject varchar(255),
                    recap text,
                    old_data jsonb,
                    new_data jsonb,
                    metadata jsonb,
                    ip_address varchar(255),
                    user_agent varchar(255),
                    request_id varchar(255),
                    created_at timestamptz,
                    updated_at timestamptz
                );
                GRANT SELECT, INSERT, UPDATE, DELETE ON sp_audit_logs TO sp_store_test_role;
                GRANT USAGE, SELECT ON SEQUENCE sp_audit_logs_id_seq TO sp_store_test_role;"
                    .to_owned(),
            ))
            .statement()
            .await
            .expect("create sp_audit_logs table");
    }

    let url = pg_url(&db);
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL".to_owned(), url),
            ("SP_API_RECORD_STORE".to_owned(), "postgres".to_owned()),
            ("SP_API_RECORD_STORE_VALIDATE".to_owned(), "true".to_owned()),
            ("SP_ENABLE_TENANT_ID".to_owned(), "true".to_owned()),
            ("SP_AUDIT_ENABLED".to_owned(), "true".to_owned()),
            ("SP_AUDIT_QUEUE_ENABLED".to_owned(), "false".to_owned()),
            ("SP_ATTACHMENTS_ENABLED".to_owned(), "false".to_owned()),
            ("SP_WEBHOOKS_ENABLED".to_owned(), "false".to_owned()),
        ])
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                reg.register_table(
                    harness::docs()
                        .auth_read(false)
                        .auth_write(false)
                        .conflict_key(["tenant_id", "title"]),
                );
                // Override sp_audit_logs auth so the test can also verify HTTP reads without
                // needing a permission store table in the snapshot.
                reg.register_table(
                    sp_api_rust::modules::audit::audit_logs_table(
                        sp_api_rust::schema::IdType::Integer,
                        Some("tenant_id"),
                    )
                    .auth_read(false),
                );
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
        .create();
    app.boot()
        .await
        .expect("boots with audit enabled and no acknowledge_in_memory_store");

    // 1. Create
    let created = app
        .post("/api/v1/store_docs")
        .header("X-Tenant-ID", UUID_A)
        .header("User-Agent", "sp-api-test/1.0")
        .header("X-Request-ID", "req-audit-1")
        .json(json!({"title": "Audit Doc v1", "body": {"k": "v1"}}))
        .await;
    created.assert_status(201);
    let doc_id = created.json()["data"]["id"].as_str().unwrap().to_owned();

    // 2. Update
    app.put(format!("/api/v1/store_docs/{doc_id}"))
        .header("X-Tenant-ID", UUID_A)
        .header("User-Agent", "sp-api-test/1.0")
        .header("X-Request-ID", "req-audit-2")
        .json(json!({"title": "Audit Doc v2", "body": {"k": "v2"}}))
        .await
        .assert_ok();

    // 3. Soft delete
    app.delete(format!("/api/v1/store_docs/{doc_id}"))
        .header("X-Tenant-ID", UUID_A)
        .header("User-Agent", "sp-api-test/1.0")
        .header("X-Request-ID", "req-audit-3")
        .await
        .assert_successful();

    // 4. Restore
    app.post(format!("/api/v1/store_docs/{doc_id}/restore"))
        .header("X-Tenant-ID", UUID_A)
        .header("User-Agent", "sp-api-test/1.0")
        .header("X-Request-ID", "req-audit-4")
        .await
        .assert_ok();

    // The audit observer runs on a detached task after commit; wait briefly for all 4 rows.
    let mut rows = Vec::new();
    for _ in 0..40 {
        rows = raw(
            &db,
            &format!(
                "SELECT event, tenant_id, entity_type, entity_id, \
                 old_data::text, new_data::text, metadata::text, \
                 user_agent, request_id, created_at::text, updated_at::text \
                 FROM sp_audit_logs WHERE entity_id = '{doc_id}' ORDER BY id ASC"
            ),
        )
        .await;
        if rows.len() == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(rows.len(), 4, "expected 4 persisted audit rows: {rows:?}");
    let events: Vec<Option<&str>> = rows.iter().map(|r| r[0].as_deref()).collect();
    assert_eq!(
        events,
        vec![
            Some("created"),
            Some("updated"),
            Some("deleted"),
            Some("updated"),
        ]
    );
    for row in &rows {
        assert_eq!(row[1].as_deref(), Some(UUID_A));
        assert_eq!(row[2].as_deref(), Some("store_docs"));
        assert_eq!(row[3].as_deref(), Some(doc_id.as_str()));
        assert_eq!(row[7].as_deref(), Some("sp-api-test/1.0"));
        assert!(row[9].is_some(), "created_at must be populated");
        assert!(row[10].is_some(), "updated_at must be populated");
    }
    assert_eq!(rows[0][8].as_deref(), Some("req-audit-1"));
    assert_eq!(rows[1][8].as_deref(), Some("req-audit-2"));
    assert_eq!(rows[2][8].as_deref(), Some("req-audit-3"));
    assert_eq!(rows[3][8].as_deref(), Some("req-audit-4"));
    assert!(
        rows[3][6]
            .as_deref()
            .is_some_and(|m| m.contains("\"restored\":true")),
        "restore row must mark metadata.restored=true: {:?}",
        rows[3][6]
    );

    // Reading via the REST endpoint returns the persisted rows from PostgreSQL.
    let list = app
        .get(format!("/api/v1/sp_audit_logs?entity_id=eq.{doc_id}"))
        .header("X-Tenant-ID", UUID_A)
        .await;
    list.assert_ok();
    assert_eq!(list.json()["data"].as_array().unwrap().len(), 4);
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn deleted_by_column_is_written_with_deleted_at_and_cleared_on_restore() {
    let db = fresh_database().await;
    let registry = db.registry();
    let orders = registry
        .get("store_orders")
        .unwrap()
        .clone()
        .userstamps(false)
        .deleted_by_column(ColumnDef::new("deleted_by", ColumnType::BigInt));
    let store = db.store();

    let mut tx = store.begin_tx().await.unwrap();
    let gone = store
        .soft_delete(&mut tx, &orders, &json!(2), Some("42"), Some("1"))
        .await
        .unwrap()
        .expect("own order");
    assert!(gone["deleted_at"].is_string(), "{gone}");
    assert_eq!(gone["deleted_by"], 42);
    let back = store
        .restore(&mut tx, &orders, &json!(2), Some("43"), Some("1"))
        .await
        .unwrap()
        .expect("trashed order");
    assert_eq!(back["deleted_at"], Value::Null);
    assert_eq!(back["deleted_by"], Value::Null);

    store.commit(tx).await.unwrap();

    // A uuid column takes the actor id as a uuid.
    let docs = registry
        .get("store_docs")
        .unwrap()
        .clone()
        .deleted_by_column(ColumnDef::new("trashed_by", ColumnType::Uuid));
    raw(&db, "ALTER TABLE store_docs ADD COLUMN trashed_by uuid").await;
    let mut tx = store.begin_tx().await.unwrap();
    let id = store
        .insert(
            &mut tx,
            &docs,
            Map::from_iter([
                ("tenant_id".to_owned(), json!(UUID_A)),
                ("title".to_owned(), json!("a")),
                ("version".to_owned(), json!(1)),
            ]),
        )
        .await
        .unwrap()["id"]
        .clone();
    let gone = store
        .soft_delete(&mut tx, &docs, &id, Some(UUID_B), Some(UUID_A))
        .await
        .unwrap()
        .expect("doc");
    assert_eq!(gone["trashed_by"], UUID_B);
    store.commit(tx).await.unwrap();
}
