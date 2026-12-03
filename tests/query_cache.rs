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
use std::time::Duration;

use serde_json::{Value, json};
use sp_api_rust::SpCacheConfig;
use sp_api_rust::auth::{AccessControl, InMemoryPermissionStore, PermissionService};
use sp_api_rust::cache::{
    CacheAction, CacheAdmission, CacheRequestContext, InvalidateRecordCacheListener, ManualClock,
    MemoryQueryCacheStore, QueryCacheService,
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
    async fn raw(app: &Application) -> RecordService<InMemoryRecordStore> {
        let service = app.resolve::<RecordService<InMemoryRecordStore>>().await;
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
