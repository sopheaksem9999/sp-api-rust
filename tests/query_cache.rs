//! SPAPI-32: query cache (`cache::QueryCacheService`) and its invalidation
//! (`cache::InvalidateRecordCacheListener`).
//!
//! PHP contract: `QueryCacheService`, `RecordCacheService`, `InvalidateRecordCacheListener`
//! and `config('record.cache')` (`enabled`, `ttl`, `prefix`, `per_table`, `per_table_ttl`,
//! `admission.{only,except}_{tables,actions}`, `admission.skip_query_params`). Caching is
//! opt-in per table (`disableCache` defaults to `true`), only `GET` list / show reads are
//! cached, and every committed write bumps the table's namespace version.
//!
//! Security (binding): keys are scoped by tenant, by the caller's own-records restriction,
//! by authenticated vs anonymous, by the full query, and by the schema; authorization runs
//! before any lookup; errors are never cached; only sanitized output is cached.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use sp_api_rust::SpCacheConfig;
use sp_api_rust::auth::{AccessControl, InMemoryPermissionStore, PermissionService};
use sp_api_rust::cache::{
    CacheAction, CacheAdmission, CacheRequestContext, CacheStoreError, CacheStoreFuture,
    InvalidateRecordCacheListener, ManualClock, MemoryQueryCacheStore, QueryCacheService,
    QueryCacheStore,
};
use sp_api_rust::crud::service::{BatchOp, InMemoryRecordStore, ListOptions, RecordService};
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::schema::{
    ColumnDef, ColumnType, RelationDef, RelationKind, TableRegistry, TableSchema,
};
use sp_api_rust::triggers::RecordEvent;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn customers() -> TableSchema {
    TableSchema::new("customers")
        .tenant("tenant_id")
        .soft_deletes(true)
        .disable_cache(false)
        .pms_name("customer")
        .hidden(["secret"])
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
        .column(ColumnDef::new("name", ColumnType::String).nullable(false))
        .column(ColumnDef::new("secret", ColumnType::String).nullable(true))
        .column(ColumnDef::new("created_by_id", ColumnType::String).nullable(true))
        .column(ColumnDef::new("created_at", ColumnType::DateTime).nullable(true))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime).nullable(true))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
        .relation(RelationDef::new(
            "orders",
            RelationKind::HasMany,
            "orders",
            "customer_id",
            "id",
        ))
}

fn orders() -> TableSchema {
    TableSchema::new("orders")
        .tenant("tenant_id")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
        .column(ColumnDef::new("customer_id", ColumnType::Integer).nullable(true))
        .column(ColumnDef::new("total", ColumnType::Integer).nullable(true))
}

/// A table nothing reads together with `customers`.
fn notes() -> TableSchema {
    TableSchema::new("notes")
        .disable_cache(false)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("body", ColumnType::String).nullable(true))
}

fn registry() -> TableRegistry {
    let mut registry = TableRegistry::default();
    registry.register_table(customers());
    registry.register_table(orders());
    registry.register_table(notes());
    registry
}

fn enabled_config() -> SpCacheConfig {
    SpCacheConfig {
        enabled: true,
        ..SpCacheConfig::default()
    }
}

struct Harness {
    /// Service with the query cache (reads cache, writes invalidate).
    cached: RecordService<InMemoryRecordStore>,
    /// Same rows, no cache: its writes bypass invalidation, so a stale read proves a hit.
    raw: RecordService<InMemoryRecordStore>,
    cache_store: MemoryQueryCacheStore,
    clock: ManualClock,
}

fn harness_with(config: SpCacheConfig, access: AccessControl) -> Harness {
    let clock = ManualClock::new();
    let cache_store = MemoryQueryCacheStore::new().with_clock(clock.clone());
    let query_cache = QueryCacheService::new(config, cache_store.clone());
    let store = InMemoryRecordStore::new();
    let cached = RecordService::new(store.clone(), registry())
        .with_access_control(access.clone())
        .with_query_cache(query_cache);
    let raw = RecordService::new(store, registry()).with_access_control(access);
    Harness {
        cached,
        raw,
        cache_store,
        clock,
    }
}

fn harness() -> Harness {
    harness_with(enabled_config(), AccessControl::new())
}

fn seed_opts(tenant: &str, owner: &str) -> WriteOptions {
    WriteOptions {
        tenant_enabled: true,
        tenant_id: Some(tenant.to_owned()),
        actor_id: Some(owner.to_owned()),
        ..WriteOptions::trusted()
    }
}

fn http(tenant: Option<&str>, actor: Option<&str>) -> WriteOptions {
    WriteOptions::for_http(true, tenant.map(str::to_owned), actor.map(str::to_owned))
}

async fn seed(h: &Harness, tenant: &str, owner: &str, name: &str) -> Value {
    h.raw
        .create(
            "customers",
            json!({"name": name, "secret": format!("TOPSECRET-{name}")}),
            &seed_opts(tenant, owner),
        )
        .await
        .unwrap_or_else(|e| panic!("seed {name}: {e:?}"))
}

fn names(rows: &[Value]) -> Vec<String> {
    let mut names: Vec<String> = rows
        .iter()
        .map(|r| r["name"].as_str().unwrap_or_default().to_owned())
        .collect();
    names.sort();
    names
}

async fn list(
    h: &Harness,
    params: &[(&str, &str)],
    opts: &WriteOptions,
) -> (Vec<String>, CacheRequestContext) {
    let ctx = CacheRequestContext::default();
    let page = h
        .cached
        .list_cached("customers", params, opts, &ListOptions::default(), &ctx)
        .await
        .unwrap_or_else(|e| panic!("list {params:?}: {e:?}"));
    (names(&page.rows), ctx)
}

// ---------------------------------------------------------------------------
// Task 1: admission (PHP RecordCacheService::isCacheableRequest / passesAdmissionRules)
// ---------------------------------------------------------------------------

fn service(config: SpCacheConfig) -> QueryCacheService {
    QueryCacheService::new(config, MemoryQueryCacheStore::new())
}

#[test]
fn caching_is_off_unless_enabled_and_opted_in_per_table() {
    let schema = customers();
    assert!(
        !service(SpCacheConfig::default()).is_cacheable(&schema, CacheAction::List, &[]),
        "record.cache.enabled defaults to false"
    );
    let on = service(enabled_config());
    assert!(on.is_cacheable(&schema, CacheAction::List, &[]));
    assert!(on.is_cacheable(&schema, CacheAction::Show, &[]));
    assert!(
        !on.is_cacheable(&TableSchema::new("plain"), CacheAction::List, &[]),
        "a table caches only with disable_cache(false) (PHP disableCache defaults to true)"
    );
    assert!(TableSchema::new("plain").disable_cache);
}

#[test]
fn per_table_false_disables_a_table() {
    let mut config = enabled_config();
    config.per_table.insert("customers".to_owned(), false);
    config.per_table.insert("notes".to_owned(), true);
    let svc = service(config);
    assert!(!svc.is_cacheable(&customers(), CacheAction::List, &[]));
    assert!(svc.is_cacheable(&notes(), CacheAction::List, &[]));
}

#[test]
fn search_filter_and_where_requests_are_never_cached() {
    let svc = service(enabled_config());
    for param in ["search", "filter", "where"] {
        assert!(
            !svc.is_cacheable(&customers(), CacheAction::List, &[(param, "x")]),
            "`{param}` must bypass the cache"
        );
    }
    assert!(svc.is_cacheable(&customers(), CacheAction::List, &[("name", "eq.x")]));
}

#[test]
fn admission_only_and_except_tables() {
    let mut config = enabled_config();
    config.admission.only_tables = vec!["notes".to_owned()];
    let svc = service(config);
    assert!(!svc.is_cacheable(&customers(), CacheAction::List, &[]));
    assert!(svc.is_cacheable(&notes(), CacheAction::List, &[]));

    let mut config = enabled_config();
    config.admission.except_tables = vec!["customers".to_owned()];
    let svc = service(config);
    assert!(!svc.is_cacheable(&customers(), CacheAction::List, &[]));
    assert!(svc.is_cacheable(&notes(), CacheAction::List, &[]));
}

#[test]
fn admission_only_and_except_actions() {
    let mut config = enabled_config();
    config.admission.only_actions = vec!["show".to_owned()];
    let svc = service(config);
    assert!(!svc.is_cacheable(&customers(), CacheAction::List, &[]));
    assert!(svc.is_cacheable(&customers(), CacheAction::Show, &[]));

    let mut config = enabled_config();
    config.admission.except_actions = vec!["show".to_owned()];
    let svc = service(config);
    assert!(svc.is_cacheable(&customers(), CacheAction::List, &[]));
    assert!(!svc.is_cacheable(&customers(), CacheAction::Show, &[]));
    assert_eq!(CacheAction::List.as_str(), "list");
    assert_eq!(CacheAction::Show.as_str(), "show");
}

#[test]
fn admission_skip_query_params() {
    let mut config = enabled_config();
    config.admission.skip_query_params = vec!["cursor".to_owned(), "nocache".to_owned()];
    let svc = service(config);
    assert!(svc.is_cacheable(&customers(), CacheAction::List, &[("name", "eq.a")]));
    assert!(!svc.is_cacheable(&customers(), CacheAction::List, &[("cursor", "abc")]));
    assert!(!svc.is_cacheable(&customers(), CacheAction::Show, &[("nocache", "")]));
}

#[test]
fn admission_enabled_false_switches_the_rules_off() {
    let mut config = enabled_config();
    config.admission = CacheAdmission {
        enabled: Some(false),
        except_tables: vec!["customers".to_owned()],
        ..CacheAdmission::default()
    };
    assert!(service(config).is_cacheable(&customers(), CacheAction::List, &[]));
}

#[test]
fn ttl_follows_php_calculate_optimal_cache_ttl() {
    let mut per_table_ttl = BTreeMap::new();
    per_table_ttl.insert("customers".to_owned(), 600);
    per_table_ttl.insert("notes".to_owned(), 120);
    let svc = service(SpCacheConfig {
        ttl: 3600,
        per_table_ttl,
        ..enabled_config()
    });
    assert_eq!(svc.ttl_for("orders", 1, false), Duration::from_secs(3600));
    assert_eq!(svc.ttl_for("orders", 101, false), Duration::from_secs(1800));
    assert_eq!(svc.ttl_for("orders", 1, true), Duration::from_secs(2520));
    assert_eq!(svc.ttl_for("orders", 101, true), Duration::from_secs(1260));
    assert_eq!(
        svc.ttl_for("customers", 500, true),
        Duration::from_secs(600),
        "per_table_ttl wins over the base and its factors"
    );
    assert_eq!(
        svc.ttl_for("notes", 1, false),
        Duration::from_secs(300),
        "PHP floors every TTL at 300 seconds"
    );
}

// ---------------------------------------------------------------------------
// Task 1: cached reads and key scoping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn second_identical_list_is_a_hit_until_ttl_expires() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let opts = http(Some("A"), Some("u1"));

    let (first, ctx) = list(&h, &[], &opts).await;
    assert_eq!(first, ["Acme"]);
    assert_eq!(ctx.stats().misses, 1);
    assert_eq!(ctx.stats().puts, 1);

    // A write that bypasses invalidation: a hit still answers the old page.
    seed(&h, "A", "u1", "Bolt").await;
    let (second, ctx) = list(&h, &[], &opts).await;
    assert_eq!(second, ["Acme"], "served from the cache");
    assert_eq!(ctx.stats().hits, 1);

    h.clock.advance(Duration::from_secs(3601));
    let (third, ctx) = list(&h, &[], &opts).await;
    assert_eq!(third, ["Acme", "Bolt"], "expired after the TTL");
    assert_eq!(ctx.stats().misses, 1);
}

#[tokio::test]
async fn per_table_ttl_controls_expiry() {
    let mut config = enabled_config();
    config.per_table_ttl.insert("customers".to_owned(), 600);
    let h = harness_with(config, AccessControl::new());
    seed(&h, "A", "u1", "Acme").await;
    let opts = http(Some("A"), Some("u1"));
    list(&h, &[], &opts).await;
    seed(&h, "A", "u1", "Bolt").await;

    h.clock.advance(Duration::from_secs(599));
    assert_eq!(list(&h, &[], &opts).await.0, ["Acme"]);
    h.clock.advance(Duration::from_secs(2));
    assert_eq!(list(&h, &[], &opts).await.0, ["Acme", "Bolt"]);
}

#[tokio::test]
async fn keys_are_isolated_per_tenant() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    seed(&h, "B", "u1", "Bolt").await;

    assert_eq!(
        list(&h, &[], &http(Some("A"), Some("u1"))).await.0,
        ["Acme"]
    );
    let (b, ctx) = list(&h, &[], &http(Some("B"), Some("u1"))).await;
    assert_eq!(b, ["Bolt"], "tenant B never sees tenant A's cached page");
    assert_eq!(ctx.stats().hits, 0);
}

#[tokio::test]
async fn keys_cover_the_full_query() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    seed(&h, "A", "u1", "Bolt").await;
    let opts = http(Some("A"), Some("u1"));

    assert_eq!(list(&h, &[("name", "eq.Acme")], &opts).await.0, ["Acme"]);
    assert_eq!(list(&h, &[("name", "eq.Bolt")], &opts).await.0, ["Bolt"]);
    let (page, ctx) = list(&h, &[("per_page", "1")], &opts).await;
    assert_eq!(page.len(), 1);
    assert_eq!(ctx.stats().hits, 0);
    // Parameter order does not split an entry.
    list(&h, &[("name", "eq.Acme"), ("per_page", "5")], &opts).await;
    let (_, ctx) = list(&h, &[("per_page", "5"), ("name", "eq.Acme")], &opts).await;
    assert_eq!(ctx.stats().hits, 1);
}

fn own_records_access() -> AccessControl {
    let store = Arc::new(InMemoryPermissionStore::new());
    store.grant("member", "view:customer");
    store.grant("member", "viewOwn:customer");
    store.assign_role("u1", "member");
    store.assign_role("u2", "member");
    store.grant("boss", "view:customer");
    store.assign_role("boss-1", "boss");
    AccessControl::new().with_permission_service(PermissionService::new(store))
}

#[tokio::test]
async fn own_records_callers_get_their_own_cache_entries() {
    let h = harness_with(enabled_config(), own_records_access());
    seed(&h, "A", "u1", "Mine-1").await;
    seed(&h, "A", "u2", "Mine-2").await;

    assert_eq!(
        list(&h, &[], &http(Some("A"), Some("u1"))).await.0,
        ["Mine-1"]
    );
    let (u2, ctx) = list(&h, &[], &http(Some("A"), Some("u2"))).await;
    assert_eq!(
        u2,
        ["Mine-2"],
        "user B never gets user A's own-records page"
    );
    assert_eq!(ctx.stats().hits, 0);
    let (boss, _) = list(&h, &[], &http(Some("A"), Some("boss-1"))).await;
    assert_eq!(
        boss,
        ["Mine-1", "Mine-2"],
        "an unrestricted caller sees every row"
    );

    // Show is scoped the same way.
    let ctx = CacheRequestContext::default();
    let row = h
        .cached
        .show_cached(
            "customers",
            &json!(1),
            &[],
            &http(Some("A"), Some("u1")),
            &ctx,
        )
        .await
        .expect("u1 owns row 1");
    assert_eq!(row["name"], "Mine-1");
    let err = h
        .cached
        .show_cached(
            "customers",
            &json!(1),
            &[],
            &http(Some("A"), Some("u2")),
            &CacheRequestContext::default(),
        )
        .await
        .expect_err("u2 must not get u1's cached row");
    assert_eq!(err.status_code(), 404);
}

#[tokio::test]
async fn anonymous_and_authenticated_callers_do_not_share_entries() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    list(&h, &[], &http(Some("A"), Some("u3"))).await;
    seed(&h, "A", "u1", "Bolt").await;
    let (anon, ctx) = list(&h, &[], &http(Some("A"), None)).await;
    assert_eq!(anon, ["Acme", "Bolt"]);
    assert_eq!(ctx.stats().hits, 0);
}

#[tokio::test]
async fn errors_are_never_cached() {
    let h = harness();
    let opts = http(Some("A"), Some("u1"));
    for _ in 0..2 {
        let ctx = CacheRequestContext::default();
        let err = h
            .cached
            .list_cached(
                "customers",
                &[("sortby", "secret")],
                &opts,
                &ListOptions::default(),
                &ctx,
            )
            .await
            .expect_err("hidden sort column is refused");
        assert_eq!(err.status_code(), 422);
        assert_eq!(ctx.stats().puts, 0);
    }

    let ctx = CacheRequestContext::default();
    let missing = h
        .cached
        .show_cached("customers", &json!(1), &[], &opts, &ctx)
        .await
        .expect_err("no row yet");
    assert_eq!(missing.status_code(), 404);
    assert_eq!(ctx.stats().puts, 0, "a 404 is not cached");
    seed(&h, "A", "u1", "Acme").await;
    let found = h
        .cached
        .show_cached(
            "customers",
            &json!(1),
            &[],
            &opts,
            &CacheRequestContext::default(),
        )
        .await
        .expect("the row exists now");
    assert_eq!(found["name"], "Acme");
}

#[tokio::test]
async fn hidden_columns_never_reach_the_cache() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let opts = http(Some("A"), Some("u1"));
    list(&h, &[], &opts).await;
    let shown = h
        .cached
        .show_cached(
            "customers",
            &json!(1),
            &[],
            &opts,
            &CacheRequestContext::default(),
        )
        .await
        .expect("row 1");
    assert!(shown.get("secret").is_none());
    assert!(shown.get("deleted_at").is_none());

    let stored = h.cache_store.values();
    assert!(stored.len() >= 2, "list and show were stored: {stored:?}");
    for value in stored {
        assert!(!value.contains("TOPSECRET"), "hidden value cached: {value}");
        assert!(
            !value.contains("\"secret\""),
            "hidden column cached: {value}"
        );
        assert!(!value.contains("deleted_at"), "deleted_at cached: {value}");
    }
}

#[tokio::test]
async fn show_hits_and_includes_meta_on_list_hits() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    seed(&h, "A", "u1", "Bolt").await;
    let opts = http(Some("A"), Some("u1"));
    let params = [("per_page", "1"), ("total", "true")];

    let ctx = CacheRequestContext::default();
    let miss = h
        .cached
        .list_cached("customers", &params, &opts, &ListOptions::default(), &ctx)
        .await
        .expect("page");
    let ctx = CacheRequestContext::default();
    let hit = h
        .cached
        .list_cached("customers", &params, &opts, &ListOptions::default(), &ctx)
        .await
        .expect("page");
    assert_eq!(ctx.stats().hits, 1);
    assert_eq!(
        hit, miss,
        "rows, cursor meta, total and X-Cursor all come back"
    );
    assert!(!hit.x_cursor.is_empty());

    let ctx = CacheRequestContext::default();
    h.cached
        .show_cached("customers", &json!(1), &[], &opts, &ctx)
        .await
        .expect("row");
    h.raw
        .patch(
            "customers",
            &json!(1),
            json!({"name": "Renamed"}),
            &seed_opts("A", "u1"),
            None,
        )
        .await
        .expect("raw patch");
    let ctx = CacheRequestContext::default();
    let cached = h
        .cached
        .show_cached("customers", &json!(1), &[], &opts, &ctx)
        .await
        .expect("row");
    assert_eq!(cached["name"], "Acme");
    assert_eq!(ctx.stats().hits, 1);
}

// ---------------------------------------------------------------------------
// Task 2: invalidation (PHP InvalidateRecordCacheListener + RecordService bumps)
// ---------------------------------------------------------------------------

/// Warms tenant A's and tenant B's list, runs `write` (as tenant A), and asserts A's next
/// read is a miss showing `expected_a` while B's is still a hit.
async fn assert_write_invalidates_only_tenant_a<F, Fut>(label: &str, write: F, expected_a: &[&str])
where
    F: FnOnce(Harness) -> Fut,
    Fut: std::future::Future<Output = Harness>,
{
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    seed(&h, "B", "u1", "Bolt").await;
    let a = http(Some("A"), Some("u1"));
    let b = http(Some("B"), Some("u1"));
    list(&h, &[("trashed", "with")], &a).await;
    list(&h, &[("trashed", "with")], &b).await;

    let h = write(h).await;

    let (rows, ctx) = list(&h, &[("trashed", "with")], &a).await;
    assert_eq!(rows, expected_a, "{label}: tenant A sees the write");
    assert_eq!(
        ctx.stats().hits,
        0,
        "{label}: tenant A's entry was invalidated"
    );
    let (rows, ctx) = list(&h, &[("trashed", "with")], &b).await;
    assert_eq!(rows, ["Bolt"], "{label}");
    assert_eq!(ctx.stats().hits, 1, "{label}: tenant B's entry survives");
}

fn writer() -> WriteOptions {
    http(Some("A"), Some("u1"))
}

#[tokio::test]
async fn create_invalidates_that_table_and_tenant_only() {
    assert_write_invalidates_only_tenant_a(
        "create",
        |h| async move {
            h.cached
                .create("customers", json!({"name": "Cobalt"}), &writer())
                .await
                .expect("create");
            h
        },
        &["Acme", "Cobalt"],
    )
    .await;
}

#[tokio::test]
async fn update_and_patch_invalidate() {
    assert_write_invalidates_only_tenant_a(
        "update",
        |h| async move {
            h.cached
                .update(
                    "customers",
                    &json!(1),
                    json!({"name": "Apex"}),
                    &writer(),
                    None,
                )
                .await
                .expect("update");
            h
        },
        &["Apex"],
    )
    .await;
    assert_write_invalidates_only_tenant_a(
        "patch",
        |h| async move {
            h.cached
                .patch(
                    "customers",
                    &json!(1),
                    json!({"name": "Apex"}),
                    &writer(),
                    None,
                )
                .await
                .expect("patch");
            h
        },
        &["Apex"],
    )
    .await;
}

#[tokio::test]
async fn delete_restore_and_force_delete_invalidate() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    list(&h, &[], &a).await;
    h.cached
        .delete("customers", &json!(1), &a, None)
        .await
        .expect("soft delete");
    assert!(
        list(&h, &[], &a).await.0.is_empty(),
        "soft delete invalidates"
    );
    h.cached
        .restore("customers", &json!(1), &a)
        .await
        .expect("restore");
    assert_eq!(list(&h, &[], &a).await.0, ["Acme"], "restore invalidates");
    h.cached
        .force_delete("customers", &json!(1), &a)
        .await
        .expect("force delete");
    assert!(
        list(&h, &[], &a).await.0.is_empty(),
        "force delete invalidates"
    );
}

#[tokio::test]
async fn soft_delete_invalidates_only_tenant_a() {
    assert_write_invalidates_only_tenant_a(
        "delete",
        |h| async move {
            h.cached
                .delete("customers", &json!(1), &writer(), None)
                .await
                .expect("delete");
            h
        },
        // `trashed=with` keeps the soft-deleted row; the read is still a miss.
        &["Acme"],
    )
    .await;
}

#[tokio::test]
async fn upsert_invalidates() {
    assert_write_invalidates_only_tenant_a(
        "upsert",
        |h| async move {
            h.cached
                .upsert(
                    "customers",
                    json!([{"id": 1, "name": "Apex"}, {"name": "Cobalt"}]),
                    &[],
                    &writer(),
                )
                .await
                .expect("upsert");
            h
        },
        &["Apex", "Cobalt"],
    )
    .await;
}

#[tokio::test]
async fn bulk_batch_invalidates() {
    assert_write_invalidates_only_tenant_a(
        "batch",
        |h| async move {
            h.cached
                .batch(
                    "customers",
                    vec![
                        BatchOp::Create(json!({"name": "Cobalt"})),
                        BatchOp::Patch {
                            id: json!(1),
                            payload: json!({"name": "Apex"}),
                        },
                    ],
                    &writer(),
                    |_, _| None,
                )
                .await
                .expect("batch");
            h
        },
        &["Apex", "Cobalt"],
    )
    .await;
}

#[tokio::test]
async fn failed_writes_do_not_invalidate() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    list(&h, &[], &a).await;
    h.cached
        .patch("customers", &json!(99), json!({"name": "Nope"}), &a, None)
        .await
        .expect_err("missing row");
    let (_, ctx) = list(&h, &[], &a).await;
    assert_eq!(ctx.stats().hits, 1, "a rolled-back write bumps nothing");
}

#[tokio::test]
async fn writes_to_other_tables_leave_the_entry_alone() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    list(&h, &[], &a).await;
    h.cached
        .create(
            "notes",
            json!({"body": "unrelated"}),
            &WriteOptions::trusted(),
        )
        .await
        .expect("note");
    let (_, ctx) = list(&h, &[], &a).await;
    assert_eq!(ctx.stats().hits, 1);
}

#[tokio::test]
async fn included_tables_invalidate_the_parent_entry() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    let params = [("with", "orders")];
    let ctx = CacheRequestContext::default();
    let before = h
        .cached
        .list_cached("customers", &params, &a, &ListOptions::default(), &ctx)
        .await
        .expect("list with orders");
    assert_eq!(before.rows[0]["orders"], json!([]));

    h.cached
        .create("orders", json!({"customer_id": 1, "total": 7}), &a)
        .await
        .expect("order");
    let ctx = CacheRequestContext::default();
    let after = h
        .cached
        .list_cached("customers", &params, &a, &ListOptions::default(), &ctx)
        .await
        .expect("list with orders");
    assert_eq!(
        ctx.stats().hits,
        0,
        "a write to an included table is a miss"
    );
    assert_eq!(after.rows[0]["orders"][0]["total"], 7);
}

#[tokio::test]
async fn nested_child_writes_invalidate_the_child_table() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    let ctx = CacheRequestContext::default();
    let orders_page = h
        .cached
        .list_cached("orders", &[], &a, &ListOptions::default(), &ctx)
        .await
        .expect("orders");
    assert!(orders_page.rows.is_empty());
    h.cached
        .create(
            "customers",
            json!({"name": "Nested", "orders": [{"total": 3}]}),
            &a,
        )
        .await
        .expect("nested create");
    let ctx = CacheRequestContext::default();
    let orders_page = h
        .cached
        .list_cached("orders", &[], &a, &ListOptions::default(), &ctx)
        .await
        .expect("orders");
    assert_eq!(orders_page.rows.len(), 1);
}

#[tokio::test]
async fn listener_bumps_only_the_events_table_and_tenant() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    seed(&h, "B", "u1", "Bolt").await;
    list(&h, &[], &http(Some("A"), Some("u1"))).await;
    list(&h, &[], &http(Some("B"), Some("u1"))).await;

    let query_cache = h.cached.query_cache().expect("configured").clone();
    let listener = InvalidateRecordCacheListener::new(query_cache, registry());
    listener
        .handle(&RecordEvent::RecordUpdated {
            table: "customers".to_owned(),
            id: json!(2),
            record: json!({"id": 2, "tenant_id": "B"}),
            tenant_id: Some("B".to_owned()),
            previous: None,
        })
        .await;
    assert_eq!(
        list(&h, &[], &http(Some("A"), Some("u1")))
            .await
            .1
            .stats()
            .hits,
        1
    );
    assert_eq!(
        list(&h, &[], &http(Some("B"), Some("u1")))
            .await
            .1
            .stats()
            .hits,
        0
    );

    // An event without any tenant clears every tenant of the table.
    listener
        .handle(&RecordEvent::RecordDeleted {
            table: "customers".to_owned(),
            id: json!(1),
            record: json!({"id": 1}),
            tenant_id: None,
        })
        .await;
    assert_eq!(
        list(&h, &[], &http(Some("A"), Some("u1")))
            .await
            .1
            .stats()
            .hits,
        0
    );
    assert_eq!(
        list(&h, &[], &http(Some("B"), Some("u1")))
            .await
            .1
            .stats()
            .hits,
        0
    );
}

#[tokio::test]
async fn tenant_writes_invalidate_tenantless_readers_of_the_table() {
    // Without a tenant header the store reads every tenant's rows, so that entry must die
    // with any tenant's write too.
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let all = WriteOptions::for_http(false, None, Some("u1".to_owned()));
    let (rows, _) = list(&h, &[], &all).await;
    assert_eq!(rows, ["Acme"]);
    h.cached
        .create("customers", json!({"name": "Bolt"}), &seed_opts("B", "u1"))
        .await
        .expect("create in B");
    assert_eq!(list(&h, &[], &all).await.0, ["Acme", "Bolt"]);
}

#[tokio::test]
async fn disabled_cache_reads_through_and_stores_nothing() {
    let h = harness_with(SpCacheConfig::default(), AccessControl::new());
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    list(&h, &[], &a).await;
    seed(&h, "A", "u1", "Bolt").await;
    assert_eq!(list(&h, &[], &a).await.0, ["Acme", "Bolt"]);
    assert!(h.cache_store.values().is_empty());
}

// ---------------------------------------------------------------------------
// Fix round 1: store failures, lost counters, cancellation, key growth, disabled bumps
// ---------------------------------------------------------------------------

/// Wraps the memory store with switchable faults.
#[derive(Clone, Default)]
struct FaultyStore {
    inner: MemoryQueryCacheStore,
    /// Fails every `get` of a namespace counter.
    fail_namespace_reads: Arc<AtomicBool>,
    /// Returns entries with a value that is not a cached page.
    corrupt_entry_values: Arc<AtomicBool>,
    /// Sleeps this many milliseconds before every counter write.
    write_delay_ms: Arc<AtomicU64>,
}

impl FaultyStore {
    async fn delay(&self) {
        let ms = self.write_delay_ms.load(Ordering::SeqCst);
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }
}

impl QueryCacheStore for FaultyStore {
    fn get<'a>(&'a self, key: &'a str) -> CacheStoreFuture<'a, Option<String>> {
        if key.contains(":ns:") && self.fail_namespace_reads.load(Ordering::SeqCst) {
            return Box::pin(async { Err(CacheStoreError("namespace read failed".to_owned())) });
        }
        if !key.contains(":ns:") && self.corrupt_entry_values.load(Ordering::SeqCst) {
            return Box::pin(async move {
                Ok(self.inner.get(key).await?.map(|raw| {
                    let mut entry: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                    entry["v"] = json!("not a page");
                    entry.to_string()
                }))
            });
        }
        self.inner.get(key)
    }

    fn put<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheStoreFuture<'a, ()> {
        self.inner.put(key, value, ttl)
    }

    fn add<'a>(&'a self, key: &'a str, value: i64, ttl: Duration) -> CacheStoreFuture<'a, bool> {
        Box::pin(async move {
            self.delay().await;
            self.inner.add(key, value, ttl).await
        })
    }

    fn increment<'a>(&'a self, key: &'a str, ttl: Duration) -> CacheStoreFuture<'a, i64> {
        Box::pin(async move {
            self.delay().await;
            self.inner.increment(key, ttl).await
        })
    }
}

fn harness_over(store: FaultyStore) -> Harness {
    let clock = ManualClock::new();
    let query_cache = QueryCacheService::new(enabled_config(), store.clone());
    let rows = InMemoryRecordStore::new();
    let cached = RecordService::new(rows.clone(), registry()).with_query_cache(query_cache);
    let raw = RecordService::new(rows, registry());
    Harness {
        cached,
        raw,
        cache_store: store.inner,
        clock,
    }
}

#[tokio::test]
async fn namespace_read_failure_bypasses_the_cache_instead_of_reusing_version_zero() {
    let store = FaultyStore::default();
    let h = harness_over(store.clone());
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    // Stored before any write moved the counters.
    list(&h, &[], &a).await;
    h.cached
        .create("customers", json!({"name": "Bolt"}), &seed_opts("A", "u1"))
        .await
        .expect("write through the cached service bumps the namespace");

    store.fail_namespace_reads.store(true, Ordering::SeqCst);
    let before = h.cache_store.values().len();
    let (rows, ctx) = list(&h, &[], &a).await;
    assert_eq!(
        rows,
        ["Acme", "Bolt"],
        "must read through, never a pre-write entry"
    );
    assert_eq!(ctx.stats().hits, 0);
    assert_eq!(h.cache_store.values().len(), before, "and store nothing");
}

#[tokio::test]
async fn a_lost_namespace_counter_does_not_resurrect_old_entries() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    list(&h, &[], &a).await;
    h.cached
        .create("customers", json!({"name": "Bolt"}), &seed_opts("A", "u1"))
        .await
        .expect("create");
    assert_eq!(list(&h, &[], &a).await.0, ["Acme", "Bolt"]);
    // Counters evicted while the entries live on; then a change nobody invalidated.
    h.cache_store.remove_matching(":ns:");
    h.raw
        .create("customers", json!({"name": "Cargo"}), &seed_opts("A", "u1"))
        .await
        .expect("raw create");
    assert_eq!(
        list(&h, &[], &a).await.0,
        ["Acme", "Bolt", "Cargo"],
        "a reset counter must not return to a version old entries were stored under"
    );
}

#[tokio::test]
async fn laravel_store_outside_the_application_fails_without_panicking() {
    use sp_api_rust::cache::{LaravelCacheStore, QueryCacheStore};
    let store = LaravelCacheStore::new(None);
    assert!(store.get("k").await.is_err());
    assert!(
        store
            .put("k", "v".to_owned(), Duration::from_secs(5))
            .await
            .is_err()
    );
    assert!(store.add("k", 1, Duration::from_secs(5)).await.is_err());
    assert!(store.increment("k", Duration::from_secs(5)).await.is_err());
}

#[tokio::test]
async fn a_write_outside_the_application_still_commits_and_fires_the_sink() {
    use sp_api_rust::cache::LaravelCacheStore;
    let fired = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&fired);
    let query_cache = QueryCacheService::new(enabled_config(), LaravelCacheStore::new(None));
    let service = RecordService::new(InMemoryRecordStore::new(), registry())
        .with_query_cache(query_cache.clone())
        .with_event_sink(Arc::new(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
    let created = service
        .create("customers", json!({"name": "Acme"}), &seed_opts("A", "u1"))
        .await
        .expect("the write must not panic after the commit");
    assert_eq!(created["name"], "Acme");
    assert_eq!(
        fired.load(Ordering::SeqCst),
        1,
        "the event sink still fires"
    );
    assert!(
        query_cache.invalidation_failures() > 0,
        "the failed bump is counted"
    );
    // Reads bypass the unusable store.
    let page = service
        .list_cached(
            "customers",
            &[],
            &writer(),
            &ListOptions::default(),
            &CacheRequestContext::new(),
        )
        .await
        .expect("list");
    assert_eq!(page.rows.len(), 1);
}

#[tokio::test]
async fn invalidation_survives_a_request_future_dropped_after_the_commit() {
    let store = FaultyStore::default();
    let h = harness_over(store.clone());
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    assert_eq!(list(&h, &[], &a).await.0, ["Acme"]);

    store.write_delay_ms.store(80, Ordering::SeqCst);
    let dropped = tokio::time::timeout(
        Duration::from_millis(20),
        h.cached
            .create("customers", json!({"name": "Bolt"}), &seed_opts("A", "u1")),
    )
    .await;
    assert!(
        dropped.is_err(),
        "the request future was dropped mid-invalidation"
    );
    store.write_delay_ms.store(0, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        list(&h, &[], &a).await.0,
        ["Acme", "Bolt"],
        "the committed row must not hide behind a stale entry"
    );
}

#[tokio::test]
async fn show_ignores_query_parameters_for_its_key_but_not_for_admission() {
    let h = harness();
    let created = seed(&h, "A", "u1", "Acme").await;
    let id = created["id"].clone();
    let a = http(Some("A"), Some("u1"));
    let show = |params: Vec<(&'static str, &'static str)>| {
        let h = &h;
        let id = id.clone();
        let a = a.clone();
        async move {
            let ctx = CacheRequestContext::new();
            h.cached
                .show_cached("customers", &id, &params, &a, &ctx)
                .await
                .expect("show");
            ctx.stats()
        }
    };
    assert_eq!(show(vec![]).await.hits, 0);
    let before = h.cache_store.values().len();
    for junk in ["a", "b", "c"] {
        assert_eq!(
            show(vec![("x", junk)]).await.hits,
            1,
            "junk must not split the entry"
        );
    }
    assert_eq!(h.cache_store.values().len(), before, "and add no entry");
}

#[tokio::test]
async fn ignored_page_and_unknown_params_do_not_multiply_list_entries() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let a = http(Some("A"), Some("u1"));
    let ignoring = ListOptions {
        cursor: sp_api_rust::query::cursor::CursorOptions {
            ignore_page_param: true,
            ..Default::default()
        },
        ..ListOptions::default()
    };
    let list_with = |params: Vec<(&'static str, &'static str)>| {
        let h = &h;
        let a = a.clone();
        let opts = ignoring.clone();
        async move {
            let ctx = CacheRequestContext::new();
            let result = h
                .cached
                .list_cached("customers", &params, &a, &opts, &ctx)
                .await;
            (result.is_ok(), ctx.stats())
        }
    };
    list_with(vec![]).await;
    let before = h.cache_store.values().len();
    for page in ["1", "2", "3"] {
        let (ok, stats) = list_with(vec![("page", page)]).await;
        assert!(ok);
        assert_eq!(stats.hits, 1, "an ignored `page` shares the entry");
    }
    for junk in ["a", "b"] {
        let (ok, _) = list_with(vec![("nonsense", junk)]).await;
        assert!(!ok, "unknown parameters are rejected, never cached");
    }
    assert_eq!(h.cache_store.values().len(), before);
}

#[tokio::test]
async fn oversized_queries_bypass_the_cache() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let a = http(Some("A"), Some("u1"));
    let long = format!("eq.{}", "x".repeat(4096));
    let before = h.cache_store.values().len();
    let ctx = CacheRequestContext::new();
    let page = h
        .cached
        .list_cached(
            "customers",
            &[("name", &long)],
            &a,
            &ListOptions::default(),
            &ctx,
        )
        .await
        .expect("list");
    assert!(page.rows.is_empty());
    assert_eq!(ctx.stats().puts, 0);
    // Only namespace counters may have been created.
    let entries = h
        .cache_store
        .values()
        .iter()
        .filter(|v| v.parse::<i64>().is_err())
        .count();
    assert_eq!(entries, 0);
    assert!(h.cache_store.values().len() >= before);
}

#[tokio::test]
async fn a_disabled_cache_makes_no_store_calls_on_write_and_runs_the_sink_inline() {
    let shared = MemoryQueryCacheStore::new();
    let fired = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&fired);
    let service = RecordService::new(InMemoryRecordStore::new(), registry())
        .with_query_cache(QueryCacheService::new(
            SpCacheConfig::default(),
            shared.clone(),
        ))
        .with_event_sink(Arc::new(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
    // No spawn-capable runtime needed and nothing deferred: the sink has run when create returns.
    service
        .create("customers", json!({"name": "Acme"}), &seed_opts("A", "u1"))
        .await
        .expect("create");
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert!(
        shared.values().is_empty(),
        "a disabled cache touches the store never"
    );
}

#[tokio::test]
async fn the_key_depends_on_the_ignore_page_option() {
    let h = harness();
    seed(&h, "A", "u1", "Acme").await;
    let a = http(Some("A"), Some("u1"));
    let with = |ignore: bool| ListOptions {
        cursor: sp_api_rust::query::cursor::CursorOptions {
            ignore_page_param: ignore,
            ..Default::default()
        },
        ..ListOptions::default()
    };
    let run = |ignore: bool| {
        let (h, a) = (&h, a.clone());
        async move {
            let ctx = CacheRequestContext::new();
            let r = h
                .cached
                .list_cached("customers", &[("page", "2")], &a, &with(ignore), &ctx)
                .await;
            (r.is_ok(), ctx.stats().hits)
        }
    };
    assert_eq!(run(true).await, (true, 0));
    assert_eq!(run(true).await, (true, 1));
    // Without the option `page` is refused, and must never be answered from the entry above.
    assert!(!run(false).await.0);
    // The page-less read under the other option set is a different key.
    let ctx = CacheRequestContext::new();
    h.cached
        .list_cached("customers", &[], &a, &with(false), &ctx)
        .await
        .expect("list");
    assert_eq!(ctx.stats().hits, 0);
}

#[tokio::test]
async fn an_undecodable_entry_is_a_miss_not_a_hit() {
    let store = FaultyStore::default();
    let h = harness_over(store.clone());
    seed(&h, "A", "u1", "Acme").await;
    let a = writer();
    list(&h, &[], &a).await;
    // Entries come back with their key material intact but a value that is not a page.
    store.corrupt_entry_values.store(true, Ordering::SeqCst);
    let (rows, ctx) = list(&h, &[], &a).await;
    assert_eq!(rows, ["Acme"]);
    assert_eq!(
        ctx.stats().hits,
        0,
        "an entry that does not decode is not a hit"
    );
    assert_eq!(ctx.stats().misses, 1);
}

// ---------------------------------------------------------------------------
// HTTP: the provider wires the cache and the listener; authorization runs first.
// ---------------------------------------------------------------------------

mod http_layer {
    use super::*;
    use laravel::testing::prelude::*;
    use laravel::time::ToSpan;

    const PRINCIPAL_HEADER: &str = "X-Test-Principal";

    struct TestAuthMiddleware;

    impl laravel::http::Middleware for TestAuthMiddleware {
        async fn handle(
            &self,
            mut request: laravel::http::Request,
            next: laravel::http::Next,
        ) -> laravel::Result<laravel::http::Response> {
            if let Some(id) = request.header(PRINCIPAL_HEADER).map(str::to_owned) {
                request
                    .extensions_mut()
                    .insert(sp_api_rust::auth::AuthenticatedPrincipal { id });
            }
            Ok(next.run(request).await)
        }
    }

    fn bulletins() -> TableSchema {
        TableSchema::new("bulletins")
            .disable_cache(false)
            .auth_read(false)
            .hidden(["secret"])
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String).nullable(true))
            .column(ColumnDef::new("secret", ColumnType::String).nullable(true))
    }

    fn invoices() -> TableSchema {
        TableSchema::new("invoices")
            .disable_cache(false)
            .pms_name("invoice")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("number", ColumnType::String).nullable(true))
    }

    fn app(enabled: bool) -> Application {
        use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
        use sp_api_rust::http::middleware::RequestIdMiddleware;
        use sp_api_rust::http::router::register_api_routes;
        use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

        let store = Arc::new(InMemoryPermissionStore::new());
        store.grant("viewer", "view:invoice");
        store.assign_role("v-1", "viewer");
        let access = AccessControl::new().with_permission_service(PermissionService::new(store));

        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_config(move |config, _| {
                config.section_mut::<SpCacheConfig>().enabled = enabled;
            })
            .with_providers(move |providers| {
                providers.add(SpApiRustServiceProvider::new(move |reg| {
                    reg.register_table(bulletins());
                    reg.register_table(invoices());
                    reg.register_table_fn(
                        "bulletins",
                        "publish",
                        sp_api_rust::modules::rpc::RpcFunction::new(
                            |ctx: sp_api_rust::modules::rpc::RpcContext| async move {
                                ctx.records()
                                    .create(
                                        "bulletins",
                                        json!({"title": "Rpc"}),
                                        &ctx.write_options(),
                                    )
                                    .await
                            },
                        )
                        .methods([laravel::http::Method::POST]),
                    );
                    reg.access_control(access);
                }));
            })
            .with_middleware(|middleware, _| {
                middleware.append(RequestIdMiddleware);
                middleware.append(TestAuthMiddleware);
                middleware.append(PackageEnvelopeErrorMiddleware);
            })
            .with_routing(|routing, config| {
                let cfg = config.section::<SpRecordConfig>().clone();
                routing.routes(move |route| register_api_routes(route, &cfg));
            })
            .create()
    }

    /// A service over the app's rows without the cache: its writes never invalidate.
    async fn raw(app: &Application) -> RecordService<sp_api_rust::crud::active::ActiveRecordStore> {
        let service = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        RecordService::new(service.store().clone(), service.registry().clone())
    }

    async fn raw_create(app: &Application, table: &str, payload: Value) {
        raw(app)
            .await
            .create(table, payload, &WriteOptions::trusted())
            .await
            .expect("raw create");
    }

    fn titles(res: &laravel::testing::TestResponse) -> Vec<String> {
        let body = res.json();
        let mut titles: Vec<String> = body["data"]
            .as_array()
            .expect("data array")
            .iter()
            .map(|r| r["title"].as_str().unwrap_or_default().to_owned())
            .collect();
        titles.sort();
        titles
    }

    #[laravel::test]
    async fn the_provider_caches_list_and_show_with_headers_and_meta() {
        let app = app(true);
        raw_create(&app, "bulletins", json!({"title": "One", "secret": "S1"})).await;
        raw_create(&app, "bulletins", json!({"title": "Two", "secret": "S2"})).await;

        let first = app
            .get("/api/v1/bulletins?per_page=1&total=true")
            .header("X-Request-ID", "req-1")
            .await;
        first.assert_status(200);
        raw_create(&app, "bulletins", json!({"title": "Three"})).await;
        let hit = app
            .get("/api/v1/bulletins?per_page=1&total=true")
            .header("X-Request-ID", "req-2")
            .await;
        hit.assert_status(200);
        let (a, b) = (first.json(), hit.json());
        assert_eq!(a["data"], b["data"], "served from the cache");
        assert_eq!(b["meta"]["total"], 2, "the cached total");
        assert_eq!(
            b["meta"]["request_id"], "req-2",
            "request id is per response"
        );
        for key in [
            "cursor",
            "next_cursor",
            "prev_cursor",
            "direction",
            "cursor_column",
        ] {
            assert_eq!(a["meta"][key], b["meta"][key], "meta.{key}");
        }
        assert_eq!(first.header("x-total-count"), Some("2"));
        assert_eq!(hit.header("x-total-count"), Some("2"));
        assert_eq!(first.header("x-cursor"), hit.header("x-cursor"));
        assert!(b["data"][0].get("secret").is_none());

        let show = app.get("/api/v1/bulletins/1").await;
        show.assert_status(200);
        assert!(show.json()["data"].get("secret").is_none());
    }

    #[laravel::test]
    async fn http_writes_invalidate_and_disabled_cache_reads_through() {
        let app = app(true);
        raw_create(&app, "bulletins", json!({"title": "One"})).await;
        app.get("/api/v1/bulletins").await.assert_status(200);
        app.post("/api/v1/bulletins")
            .header(PRINCIPAL_HEADER, "u-1")
            .json(json!({"title": "Two"}))
            .await
            .assert_status(201);
        let res = app.get("/api/v1/bulletins").await;
        assert_eq!(titles(&res), ["One", "Two"]);

        let off = self::app(false);
        raw_create(&off, "bulletins", json!({"title": "One"})).await;
        off.get("/api/v1/bulletins").await.assert_status(200);
        raw_create(&off, "bulletins", json!({"title": "Two"})).await;
        assert_eq!(titles(&off.get("/api/v1/bulletins").await), ["One", "Two"]);
    }

    #[laravel::test]
    async fn rpc_handler_writes_invalidate() {
        let app = app(true);
        raw_create(&app, "bulletins", json!({"title": "One"})).await;
        app.get("/api/v1/bulletins").await.assert_status(200);
        app.post("/api/v1/bulletins/rpc/publish")
            .header(PRINCIPAL_HEADER, "u-1")
            .await
            .assert_status(200);
        assert_eq!(titles(&app.get("/api/v1/bulletins").await), ["One", "Rpc"]);
    }

    #[laravel::test]
    async fn anonymous_and_authenticated_http_callers_have_separate_entries() {
        let app = app(true);
        raw_create(&app, "bulletins", json!({"title": "One"})).await;
        app.get("/api/v1/bulletins")
            .header(PRINCIPAL_HEADER, "u-1")
            .await
            .assert_status(200);
        raw_create(&app, "bulletins", json!({"title": "Two"})).await;
        assert_eq!(titles(&app.get("/api/v1/bulletins").await), ["One", "Two"]);
    }

    #[laravel::test]
    async fn authorization_runs_before_the_cache_and_is_never_cached() {
        let app = app(true);
        raw_create(&app, "invoices", json!({"number": "INV-1"})).await;
        let warm = app
            .get("/api/v1/invoices")
            .header(PRINCIPAL_HEADER, "v-1")
            .await;
        warm.assert_status(200);
        app.get("/api/v1/invoices/1")
            .header(PRINCIPAL_HEADER, "v-1")
            .await
            .assert_status(200);

        for path in ["/api/v1/invoices", "/api/v1/invoices/1"] {
            let anon = app.get(path).await;
            anon.assert_status(401);
            assert_eq!(anon.json()["error_code"], 10002);
            let denied = app.get(path).header(PRINCIPAL_HEADER, "x-1").await;
            denied.assert_status(403);
            assert_eq!(denied.json()["error_code"], 10008);
        }
        // And the denials did not poison the entry for the permitted caller.
        app.get("/api/v1/invoices")
            .header(PRINCIPAL_HEADER, "v-1")
            .await
            .assert_status(200);
    }

    #[laravel::test]
    async fn entries_expire_on_the_application_clock() {
        let app = app(true);
        raw_create(&app, "bulletins", json!({"title": "One"})).await;
        app.get("/api/v1/bulletins").await.assert_status(200);
        raw_create(&app, "bulletins", json!({"title": "Two"})).await;
        assert_eq!(titles(&app.get("/api/v1/bulletins").await), ["One"]);
        app.travel(61.minutes());
        assert_eq!(titles(&app.get("/api/v1/bulletins").await), ["One", "Two"]);
    }
}

// ---------------------------------------------------------------------------
// SPAPI-73 follow-ups
// ---------------------------------------------------------------------------

/// A store written against the pre-SPAPI-73 trait: `get`, `put` and `increment` only.
#[derive(Clone, Default)]
struct MinimalStore {
    inner: MemoryQueryCacheStore,
}

impl QueryCacheStore for MinimalStore {
    fn get<'a>(&'a self, key: &'a str) -> CacheStoreFuture<'a, Option<String>> {
        self.inner.get(key)
    }

    fn put<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheStoreFuture<'a, ()> {
        self.inner.put(key, value, ttl)
    }

    fn increment<'a>(&'a self, key: &'a str, ttl: Duration) -> CacheStoreFuture<'a, i64> {
        self.inner.increment(key, ttl)
    }
}

#[tokio::test]
async fn a_store_without_add_still_works_through_the_default_implementation() {
    let store = MinimalStore::default();
    assert!(store.add("k", 7, Duration::from_secs(60)).await.unwrap());
    assert!(!store.add("k", 9, Duration::from_secs(60)).await.unwrap());
    assert_eq!(store.get("k").await.unwrap().as_deref(), Some("7"));
    // And the whole service runs over it.
    let cache = QueryCacheService::new(enabled_config(), store);
    let version = cache.inspect_namespace_version("customers", None).await;
    assert!(version.is_some());
    cache.invalidate_table("customers").await;
    assert!(cache.inspect_namespace_version("customers", None).await > version);
    assert_eq!(cache.invalidation_failures(), 0);
}

/// Drops the counter just before `increment` when armed: the eviction window between the
/// seed and the increment.
#[derive(Clone, Default)]
struct EvictingStore {
    inner: MemoryQueryCacheStore,
    armed: Arc<AtomicBool>,
}

impl QueryCacheStore for EvictingStore {
    fn get<'a>(&'a self, key: &'a str) -> CacheStoreFuture<'a, Option<String>> {
        self.inner.get(key)
    }

    fn put<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheStoreFuture<'a, ()> {
        self.inner.put(key, value, ttl)
    }

    fn increment<'a>(&'a self, key: &'a str, ttl: Duration) -> CacheStoreFuture<'a, i64> {
        if self.armed.load(Ordering::SeqCst) {
            self.inner.remove_matching(key);
        }
        self.inner.increment(key, ttl)
    }
}

#[tokio::test]
async fn a_counter_evicted_between_seed_and_increment_never_restarts_at_one() {
    let store = EvictingStore::default();
    let cache = QueryCacheService::new(enabled_config(), store.clone());
    let read = |cache: &QueryCacheService| {
        let cache = cache.clone();
        async move {
            cache
                .inspect_namespace_version("customers", None)
                .await
                .unwrap()
        }
    };
    let before = read(&cache).await;
    store.armed.store(true, Ordering::SeqCst);
    cache.invalidate_table("customers").await;
    store.armed.store(false, Ordering::SeqCst);
    let after = read(&cache).await;
    assert!(after > before, "{before} -> {after}");
    assert!(
        after > 1_000_000,
        "a recreated counter must not be a small number: {after}"
    );
    assert_eq!(cache.invalidation_failures(), 0);
    // A second eviction cannot land on the same value either.
    store.armed.store(true, Ordering::SeqCst);
    cache.invalidate_table("customers").await;
    store.armed.store(false, Ordering::SeqCst);
    assert!(read(&cache).await > after);
}

#[tokio::test]
async fn flush_all_invalidates_every_table_even_while_the_cache_was_off() {
    // The cache was off: a write bumped nothing, so entries from before may be stale.
    let store = MemoryQueryCacheStore::new();
    let on = QueryCacheService::new(enabled_config(), store.clone());
    let off = QueryCacheService::new(SpCacheConfig::default(), store.clone());
    let before = on.inspect_namespace_version("customers", None).await;
    off.invalidate_table("customers").await;
    assert_eq!(
        on.inspect_namespace_version("customers", None).await,
        before
    );
    // Flushing from either service moves every namespace.
    let failures = off.flush_all(&registry()).await;
    assert_eq!(failures, 0);
    assert!(on.inspect_namespace_version("customers", None).await > before);
}

/// Yields at every read and write, so concurrent callers interleave deterministically on
/// the single-threaded test runtime.
#[derive(Clone, Default)]
struct YieldingStore {
    inner: MemoryQueryCacheStore,
}

impl QueryCacheStore for YieldingStore {
    fn get<'a>(&'a self, key: &'a str) -> CacheStoreFuture<'a, Option<String>> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            self.inner.get(key).await
        })
    }

    fn put<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheStoreFuture<'a, ()> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            self.inner.put(key, value, ttl).await
        })
    }

    fn add<'a>(&'a self, key: &'a str, value: i64, ttl: Duration) -> CacheStoreFuture<'a, bool> {
        self.inner.add(key, value, ttl)
    }

    fn increment<'a>(&'a self, key: &'a str, ttl: Duration) -> CacheStoreFuture<'a, i64> {
        self.inner.increment(key, ttl)
    }
}

async fn go(
    cached: &RecordService<InMemoryRecordStore>,
    opts: &WriteOptions,
    ctx: &CacheRequestContext,
) -> sp_api_rust::crud::service::ListResult {
    cached
        .list_cached("customers", &[], opts, &ListOptions::default(), ctx)
        .await
        .unwrap()
}

fn yielding_harness() -> (
    RecordService<InMemoryRecordStore>,
    RecordService<InMemoryRecordStore>,
) {
    let query_cache = QueryCacheService::new(enabled_config(), YieldingStore::default());
    let store = InMemoryRecordStore::new();
    let cached = RecordService::new(store.clone(), registry()).with_query_cache(query_cache);
    let raw = RecordService::new(store, registry());
    (cached, raw)
}

#[tokio::test]
async fn concurrent_misses_of_one_key_fill_it_once() {
    let (cached, raw) = yielding_harness();
    raw.create("customers", json!({"name": "Acme"}), &seed_opts("A", "u1"))
        .await
        .unwrap();
    let opts = http(Some("A"), Some("u1"));
    let contexts: Vec<CacheRequestContext> =
        (0..4).map(|_| CacheRequestContext::default()).collect();
    let pages = tokio::join!(
        go(&cached, &opts, &contexts[0]),
        go(&cached, &opts, &contexts[1]),
        go(&cached, &opts, &contexts[2]),
        go(&cached, &opts, &contexts[3])
    );
    for page in [&pages.0, &pages.1, &pages.2, &pages.3] {
        assert_eq!(names(&page.rows), ["Acme"]);
    }
    let puts: u64 = contexts.iter().map(|c| c.stats().puts).sum();
    let hits: u64 = contexts.iter().map(|c| c.stats().hits).sum();
    assert_eq!(puts, 1, "one caller fills the entry");
    assert_eq!(hits, 3, "the others re-read it");
}

async fn key_for(
    cache: &QueryCacheService,
    schema: &TableSchema,
    tenant: &str,
    authenticated: bool,
    own: &[&str],
) -> sp_api_rust::cache::CacheKey {
    let spec = sp_api_rust::cache::CacheKeySpec {
        action: CacheAction::List,
        table: schema,
        id: None,
        params: &[],
        tenant_enabled: true,
        tenant_id: Some(tenant),
        authenticated,
        own_scopes: own.iter().map(|s| (*s).to_owned()).collect(),
        ignore_page_param: false,
        dependencies: Vec::new(),
    };
    cache
        .key(&CacheRequestContext::default(), &spec)
        .await
        .expect("key")
}

#[tokio::test]
async fn flights_are_per_full_key_so_scopes_never_share_one() {
    let cache = QueryCacheService::new(enabled_config(), MemoryQueryCacheStore::new());
    let schema = customers();
    let a = key_for(&cache, &schema, "A", true, &[]).await;
    let leader = cache.single_flight(&a).await;
    assert!(!leader.waited());
    // Different tenant, anonymous, other own-records scope: each is its own leader and must
    // not wait for A (a coarser flight key would make these `waited`).
    for other in [
        key_for(&cache, &schema, "B", true, &[]).await,
        key_for(&cache, &schema, "A", false, &[]).await,
        key_for(&cache, &schema, "A", true, &["customers.created_by_id=u9"]).await,
    ] {
        assert_ne!(other.storage_key(), a.storage_key());
        let guard = cache.single_flight(&other).await;
        assert!(!guard.waited(), "scope shared a flight");
    }
    // The same key does wait.
    let same = tokio::spawn({
        let cache = cache.clone();
        let a = a.clone();
        async move { cache.single_flight(&a).await.waited() }
    });
    tokio::task::yield_now().await;
    drop(leader);
    assert!(same.await.unwrap());
}

#[tokio::test]
async fn a_cancelled_waiter_and_a_dropped_leader_leave_no_flight_behind() {
    let cache = QueryCacheService::new(enabled_config(), MemoryQueryCacheStore::new());
    let key = key_for(&cache, &customers(), "A", true, &[]).await;
    let leader = cache.single_flight(&key).await;
    let waiter = tokio::spawn({
        let cache = cache.clone();
        let key = key.clone();
        async move { cache.single_flight(&key).await.waited() }
    });
    tokio::task::yield_now().await; // the waiter is queued behind the leader
    drop(leader);
    waiter.abort(); // cancelled before it is polled again
    let _ = waiter.await;
    assert_eq!(cache.flights_in_progress(), 0);
    // And the ordinary case.
    drop(cache.single_flight(&key).await);
    assert_eq!(cache.flights_in_progress(), 0);
}

/// Entries can be read but never stored (a store that is down for writes).
#[derive(Clone, Default)]
struct NoStoreStore {
    inner: YieldingStore,
}

impl QueryCacheStore for NoStoreStore {
    fn get<'a>(&'a self, key: &'a str) -> CacheStoreFuture<'a, Option<String>> {
        self.inner.get(key)
    }

    fn put<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheStoreFuture<'a, ()> {
        if key.contains(":ns:") {
            return self.inner.put(key, value, ttl);
        }
        Box::pin(async { Err(CacheStoreError("down".to_owned())) })
    }

    fn increment<'a>(&'a self, key: &'a str, ttl: Duration) -> CacheStoreFuture<'a, i64> {
        self.inner.increment(key, ttl)
    }
}

#[tokio::test]
async fn failed_leader_puts_and_cancelled_leaders_do_not_stall_or_strand_waiters() {
    let query_cache = QueryCacheService::new(enabled_config(), NoStoreStore::default());
    let store = InMemoryRecordStore::new();
    let cached =
        RecordService::new(store.clone(), registry()).with_query_cache(query_cache.clone());
    RecordService::new(store, registry())
        .create("customers", json!({"name": "Acme"}), &seed_opts("A", "u1"))
        .await
        .unwrap();
    let opts = http(Some("A"), Some("u1"));
    let ctxs: Vec<CacheRequestContext> = (0..4).map(|_| CacheRequestContext::default()).collect();
    // Put failure: every caller still gets its rows, none is left waiting on a flight.
    let pages = tokio::join!(
        go(&cached, &opts, &ctxs[0]),
        go(&cached, &opts, &ctxs[1]),
        go(&cached, &opts, &ctxs[2]),
        go(&cached, &opts, &ctxs[3])
    );
    for page in [&pages.0, &pages.1, &pages.2, &pages.3] {
        assert_eq!(names(&page.rows), ["Acme"]);
    }
    assert_eq!(query_cache.flights_in_progress(), 0);
    // A leader cancelled mid-fill: the waiter still answers.
    let c1 = CacheRequestContext::default();
    let c2 = CacheRequestContext::default();
    let mut leader = Box::pin(go(&cached, &opts, &c1));
    let waiter = go(&cached, &opts, &c2);
    // Poll the leader a few times so it holds the flight, then drop it.
    for _ in 0..3 {
        let _ = futures_poll_once(&mut leader).await;
    }
    drop(leader);
    assert_eq!(names(&waiter.await.rows), ["Acme"]);
    assert_eq!(query_cache.flights_in_progress(), 0);
}

/// Polls `fut` once (yielding to the runtime afterwards).
async fn futures_poll_once<F: std::future::Future + Unpin>(mut fut: F) -> bool {
    let ready = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::pin::Pin::new(&mut fut).poll(cx).is_ready())
    })
    .await;
    tokio::task::yield_now().await;
    ready
}

#[tokio::test]
async fn a_waiter_that_still_misses_does_not_hold_the_flight() {
    let cache = QueryCacheService::new(enabled_config(), MemoryQueryCacheStore::new());
    let key = key_for(&cache, &customers(), "A", true, &[]).await;
    let leader = cache.single_flight(&key).await;
    assert!(!leader.waited());
    let waiter = tokio::spawn({
        let cache = cache.clone();
        let key = key.clone();
        async move { cache.single_flight(&key).await }
    });
    tokio::task::yield_now().await;
    drop(leader); // failed without storing
    let guard = waiter.await.unwrap();
    assert!(
        guard.waited(),
        "a waiter is told it waited, so it reads through"
    );
}

#[tokio::test]
async fn show_supports_select_nested_relations_and_cache_splitting() {
    let h = harness();
    let customer = h
        .cached
        .create("customers", json!({"name": "Acme"}), &seed_opts("A", "u1"))
        .await
        .unwrap();
    let cid = customer["id"].clone();
    h.cached
        .create(
            "orders",
            json!({"customer_id": cid, "total": 120}),
            &seed_opts("A", "u1"),
        )
        .await
        .unwrap();
    h.cached
        .create(
            "orders",
            json!({"customer_id": cid, "total": 80}),
            &seed_opts("A", "u1"),
        )
        .await
        .unwrap();

    let opts = http(Some("A"), Some("u1"));

    // 1. Plain show (no select) returns full record without `orders`.
    let ctx0 = CacheRequestContext::default();
    let plain = h
        .cached
        .show_cached("customers", &cid, &[], &opts, &ctx0)
        .await
        .unwrap();
    assert_eq!(plain["name"], "Acme");
    assert!(plain.get("orders").is_none());

    // 2. Show with `select=id,orders(*)` returns projected columns + hydrated `orders` (different cache key!).
    let ctx1 = CacheRequestContext::default();
    let with_orders = h
        .cached
        .show_cached(
            "customers",
            &cid,
            &[("select", "id,orders(*)")],
            &opts,
            &ctx1,
        )
        .await
        .unwrap();
    assert_eq!(
        ctx1.stats().hits,
        0,
        "different select must not hit plain entry"
    );
    assert!(
        with_orders.get("name").is_none(),
        "column projection applied"
    );
    let orders = with_orders["orders"].as_array().expect("orders hydrated");
    assert_eq!(orders.len(), 2);

    // 3. Second identical `select` hits cache.
    let ctx2 = CacheRequestContext::default();
    let hit = h
        .cached
        .show_cached(
            "customers",
            &cid,
            &[("select", "id,orders(*)")],
            &opts,
            &ctx2,
        )
        .await
        .unwrap();
    assert_eq!(ctx2.stats().hits, 1);
    assert_eq!(hit, with_orders);

    // 4. Writing to child `orders` invalidates the parent `show_cached` entry.
    h.cached
        .create(
            "orders",
            json!({"customer_id": cid, "total": 50}),
            &seed_opts("A", "u1"),
        )
        .await
        .unwrap();
    let ctx3 = CacheRequestContext::default();
    let refreshed = h
        .cached
        .show_cached(
            "customers",
            &cid,
            &[("select", "id,orders(*)")],
            &opts,
            &ctx3,
        )
        .await
        .unwrap();
    assert_eq!(ctx3.stats().hits, 0, "child write invalidated show entry");
    assert_eq!(refreshed["orders"].as_array().unwrap().len(), 3);

    // 5. Invalid column in `select` returns 422.
    let err = h
        .cached
        .show_cached(
            "customers",
            &cid,
            &[("select", "id,nonexistent_col")],
            &opts,
            &CacheRequestContext::default(),
        )
        .await
        .expect_err("unknown column must return 422");
    assert_eq!(err.status_code(), 422);
}
