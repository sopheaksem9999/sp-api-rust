//! Query cache and its invalidation (PHP `QueryCacheService`, `RecordCacheService`,
//! `CacheRequestContext` and `InvalidateRecordCacheListener`).
//!
//! # What is cached
//!
//! Only `GET /{table}` (list) and `GET /{table}/{id}` (show) reads, and only when
//! [`SpCacheConfig::enabled`] is on **and** the table opts in with
//! `TableSchema::disable_cache(false)` (PHP `disableCache` defaults to `true`). A request is
//! also refused when `per_table[table] == false`, when it carries `search`, `filter` or
//! `where`, or when [`CacheAdmission`] rejects it. What is stored is the **sanitized** result
//! (hidden columns and `deleted_at` already stripped): a list page's rows, cursor meta, total
//! and `X-Cursor`; a show's record. Errors (`401`/`403`/`404`/`422`/...) are never stored, and
//! the HTTP handlers authorize the caller before
//! [`crate::crud::service::RecordService`] looks anything up.
//!
//! # Keys
//!
//! A key covers everything that changes what a caller may see: the action, table, record id,
//! the tenant header and whether tenancy is on, authenticated vs anonymous, the caller's
//! own-records restrictions (`viewOwn`: table, owner column and principal id, like PHP
//! `OwnRecordsScope::cacheToken`), the full query (parameter order normalized), a fingerprint
//! of every schema involved, the crate version and the namespace version of every table the
//! read depends on. The stored entry carries that material and a read compares it, so a hash
//! collision is a miss, never someone else's data.
//!
//! # Invalidation
//!
//! Namespace versioning, as in PHP: every table has a global namespace and one per tenant,
//! and a read's key embeds their current versions. A committed write bumps a namespace
//! ([`InvalidateRecordCacheListener`], run by the record service after every commit: create,
//! update, patch, delete, restore, force delete, upsert, batch/bulk and nested children, RPC
//! handler writes through `RpcContext::records`). Old entries become unreachable and age out.
//! A list also depends on every table it includes and every relation target of its table
//! (relation filters), so a write to an included table invalidates the parent's entries.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use serde_json::{Value, json};

use crate::config::SpCacheConfig;
use crate::schema::{TableRegistry, TableSchema};
use crate::triggers::RecordEvent;

/// Lifetime of a namespace version counter: ten years, as PHP `NAMESPACE_SEED_TTL`.
pub const NAMESPACE_TTL: Duration = Duration::from_secs(315_360_000);

/// PHP `calculateOptimalCacheTTL` never caches for less than this many seconds.
pub const MIN_TTL_SECONDS: u64 = 300;

/// Bumped when the shape of a stored entry changes, so old entries are never read.
const ENTRY_FORMAT: u32 = 1;

/// Request parameters that make a read uncacheable (PHP `hasAny(['search','filter','where'])`).
const DYNAMIC_QUERY_PARAMS: [&str; 3] = ["search", "filter", "where"];

/// Tenant segment of a table without a tenant column: only its global namespace applies.
const NO_TENANT_SEGMENT: &str = "-";
/// Tenant segment of a tenant-scoped table read without a tenant (every tenant's rows).
const ALL_TENANTS_SEGMENT: &str = "*";

/// The cached read (PHP `RecordCacheService::resolveCacheAction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheAction {
    List,
    Show,
    TableFunction,
    GlobalFunction,
}

impl CacheAction {
    /// The name `only_actions` / `except_actions` use.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Show => "show",
            Self::TableFunction => "table_function",
            Self::GlobalFunction => "global_function",
        }
    }
}

/// Admission rules (PHP `record.cache.admission`), to keep low-hit dynamic reads out of the
/// cache. Inactive while every list is empty, unless [`Self::enabled`] says otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheAdmission {
    /// Explicit switch (PHP `admission.enabled`); `None`: active when any list is non-empty.
    pub enabled: Option<bool>,
    /// Only these tables are cached.
    pub only_tables: Vec<String>,
    /// These tables are never cached.
    pub except_tables: Vec<String>,
    /// Only these actions ([`CacheAction::as_str`]) are cached.
    pub only_actions: Vec<String>,
    /// These actions are never cached.
    pub except_actions: Vec<String>,
    /// A request carrying any of these query parameters is not cached.
    pub skip_query_params: Vec<String>,
}

fn non_blank(list: &[String]) -> impl Iterator<Item = &str> {
    list.iter().map(|s| s.trim()).filter(|s| !s.is_empty())
}

impl CacheAdmission {
    /// PHP `RecordConfigService::cacheAdmissionEnabled`.
    pub fn is_active(&self) -> bool {
        self.enabled.unwrap_or_else(|| {
            [
                &self.only_tables,
                &self.except_tables,
                &self.only_actions,
                &self.except_actions,
                &self.skip_query_params,
            ]
            .into_iter()
            .any(|list| non_blank(list).next().is_some())
        })
    }

    /// PHP `RecordCacheService::passesAdmissionRules`.
    pub fn admits(&self, table: &str, action: CacheAction, params: &[(&str, &str)]) -> bool {
        if !self.is_active() {
            return true;
        }
        let listed = |list: &[String], value: &str| non_blank(list).any(|item| item == value);
        let restricted = |list: &[String]| non_blank(list).next().is_some();

        if restricted(&self.only_tables) && !listed(&self.only_tables, table) {
            return false;
        }
        if listed(&self.except_tables, table) {
            return false;
        }
        if restricted(&self.only_actions) && !listed(&self.only_actions, action.as_str()) {
            return false;
        }
        if listed(&self.except_actions, action.as_str()) {
            return false;
        }
        !params
            .iter()
            .any(|(key, _)| listed(&self.skip_query_params, key))
    }
}

/// A clock tests can move (for [`MemoryQueryCacheStore`] TTLs). Clones share the time.
#[derive(Debug, Clone)]
pub struct ManualClock {
    now: Arc<Mutex<SystemTime>>,
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl ManualClock {
    /// A clock stopped at the current system time.
    pub fn new() -> Self {
        Self {
            now: Arc::new(Mutex::new(SystemTime::now())),
        }
    }

    pub fn now(&self) -> SystemTime {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn advance(&self, by: Duration) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        *now += by;
    }
}

/// A query cache store failure. Reads degrade to a miss, writes are skipped, and a failed
/// invalidation is counted in [`QueryCacheService::invalidation_failures`].
#[derive(Debug, Clone, thiserror::Error)]
#[error("query cache store: {0}")]
pub struct CacheStoreError(pub String);

/// Boxed future returned by [`QueryCacheStore`] operations.
pub type CacheStoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, CacheStoreError>> + Send + 'a>>;

/// Backend of the [`QueryCacheService`]: [`LaravelCacheStore`] (the application's
/// `laravel::cache` store) in the provider, [`MemoryQueryCacheStore`] for tests and
/// stand-alone services.
pub trait QueryCacheStore: Send + Sync {
    /// The live value of `key`.
    fn get<'a>(&'a self, key: &'a str) -> CacheStoreFuture<'a, Option<String>>;
    /// Stores `value` under `key` for `ttl`.
    fn put<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheStoreFuture<'a, ()>;
    /// Atomically adds one to the integer at `key` (a missing key counts as `0`, kept for
    /// `ttl`) and returns the new value.
    fn increment<'a>(&'a self, key: &'a str, ttl: Duration) -> CacheStoreFuture<'a, i64>;
}

/// In-process store. Clones share their entries. Expires on [`ManualClock`] when given one.
#[derive(Debug, Clone, Default)]
pub struct MemoryQueryCacheStore {
    entries: Arc<Mutex<HashMap<String, (String, SystemTime)>>>,
    clock: Option<ManualClock>,
}

impl MemoryQueryCacheStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Expires entries on `clock` instead of the system clock.
    pub fn with_clock(mut self, clock: ManualClock) -> Self {
        self.clock = Some(clock);
        self
    }

    fn now(&self) -> SystemTime {
        self.clock
            .as_ref()
            .map_or_else(SystemTime::now, ManualClock::now)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, (String, SystemTime)>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every live stored value (entries and namespace counters), for inspection.
    pub fn values(&self) -> Vec<String> {
        let now = self.now();
        self.lock()
            .values()
            .filter(|(_, expires)| *expires > now)
            .map(|(value, _)| value.clone())
            .collect()
    }

    fn live(&self, key: &str) -> Option<String> {
        let now = self.now();
        let mut entries = self.lock();
        match entries.get(key) {
            Some((value, expires)) if *expires > now => Some(value.clone()),
            Some(_) => {
                entries.remove(key);
                None
            }
            None => None,
        }
    }
}

impl QueryCacheStore for MemoryQueryCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> CacheStoreFuture<'a, Option<String>> {
        Box::pin(async move { Ok(self.live(key)) })
    }

    fn put<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheStoreFuture<'a, ()> {
        Box::pin(async move {
            let expires = self.now() + ttl;
            self.lock().insert(key.to_owned(), (value, expires));
            Ok(())
        })
    }

    fn increment<'a>(&'a self, key: &'a str, ttl: Duration) -> CacheStoreFuture<'a, i64> {
        Box::pin(async move {
            let now = self.now();
            let mut entries = self.lock();
            let current = entries
                .get(key)
                .filter(|(_, expires)| *expires > now)
                .and_then(|(value, _)| value.parse::<i64>().ok())
                .unwrap_or(0);
            let next = current.saturating_add(1);
            entries.insert(key.to_owned(), (next.to_string(), now + ttl));
            Ok(next)
        })
    }
}

/// The application's `laravel::cache` store (the default store, or [`SpCacheConfig::store`]).
/// Expires on the application clock, so `Application::travel` moves it in tests.
///
/// Only usable inside the application (HTTP requests, commands, jobs): `laravel::cache`
/// panics outside one.
#[derive(Debug, Clone, Default)]
pub struct LaravelCacheStore {
    store: Option<String>,
}

impl LaravelCacheStore {
    pub fn new(store: Option<String>) -> Self {
        Self { store }
    }

    fn repository(&self) -> Result<laravel::cache::Repository, CacheStoreError> {
        let manager = laravel::cache::manager();
        match self.store.as_deref() {
            Some(name) => manager.store(name),
            None => manager.default_store(),
        }
        .map_err(|e| CacheStoreError(e.to_string()))
    }
}

impl QueryCacheStore for LaravelCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> CacheStoreFuture<'a, Option<String>> {
        Box::pin(async move {
            // Entries are JSON strings; namespace counters are integers the store increments.
            let value = self
                .repository()?
                .get::<Value>(key)
                .await
                .map_err(|e| CacheStoreError(e.to_string()))?;
            Ok(value.map(|value| match value {
                Value::String(text) => text,
                other => other.to_string(),
            }))
        })
    }

    fn put<'a>(&'a self, key: &'a str, value: String, ttl: Duration) -> CacheStoreFuture<'a, ()> {
        Box::pin(async move {
            self.repository()?
                .put(key, value, ttl)
                .await
                .map_err(|e| CacheStoreError(e.to_string()))
        })
    }

    fn increment<'a>(&'a self, key: &'a str, ttl: Duration) -> CacheStoreFuture<'a, i64> {
        Box::pin(async move {
            self.repository()?
                .increment_or_add(key, 1, ttl)
                .await
                .map_err(|e| CacheStoreError(e.to_string()))
        })
    }
}

/// Per-request counters (PHP `QueryCacheService::requestStats`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CacheStats {
    #[serde(rename = "cache_hits")]
    pub hits: u64,
    #[serde(rename = "cache_misses")]
    pub misses: u64,
    #[serde(rename = "cache_puts")]
    pub puts: u64,
    pub namespace_reads: u64,
    pub namespace_memo_hits: u64,
}

#[derive(Debug, Default)]
struct ContextState {
    versions: HashMap<String, i64>,
    stats: CacheStats,
}

/// Request-scoped scratch space (PHP `CacheRequestContext`): namespace versions memoized for
/// the request and its [`CacheStats`]. Create one per request; never share it across requests
/// (a memoized version would outlive the write that moved it).
#[derive(Debug, Default)]
pub struct CacheRequestContext {
    state: Mutex<ContextState>,
}

impl CacheRequestContext {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, ContextState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn stats(&self) -> CacheStats {
        self.lock().stats
    }

    pub fn reset(&self) {
        *self.lock() = ContextState::default();
    }

    fn count(&self, stat: impl FnOnce(&mut CacheStats)) {
        stat(&mut self.lock().stats);
    }
}

/// What a cached read depends on; [`QueryCacheService::key`] turns it into a [`CacheKey`].
#[derive(Debug, Clone)]
pub struct CacheKeySpec<'a> {
    pub action: CacheAction,
    pub table: &'a TableSchema,
    /// Record id of a show.
    pub id: Option<&'a Value>,
    /// The request's query parameters, as sent.
    pub params: &'a [(&'a str, &'a str)],
    pub tenant_enabled: bool,
    /// The tenant header.
    pub tenant_id: Option<&'a str>,
    /// Whether the caller is authenticated.
    pub authenticated: bool,
    /// The caller's own-records restrictions, one `table.column=principal` token each.
    pub own_scopes: Vec<String>,
    /// Other tables the result reads (includes, relation filters).
    pub dependencies: Vec<&'a TableSchema>,
}

/// A computed cache key: the store key and the material a stored entry must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKey {
    storage_key: String,
    material: String,
}

impl CacheKey {
    pub fn storage_key(&self) -> &str {
        &self.storage_key
    }
}

fn hash128(material: &str) -> String {
    let half = |salt: u8| {
        let mut hasher = DefaultHasher::new();
        salt.hash(&mut hasher);
        material.hash(&mut hasher);
        hasher.finish()
    };
    format!("{:016x}{:016x}", half(1), half(2))
}

fn tenant_segment<'a>(schema: &TableSchema, tenant_id: Option<&'a str>) -> &'a str {
    if schema.tenant_column.is_none() {
        NO_TENANT_SEGMENT
    } else {
        tenant_id.unwrap_or(ALL_TENANTS_SEGMENT)
    }
}

/// Read caching with namespace-versioned invalidation (PHP `QueryCacheService` with the key
/// and admission logic of `RecordCacheService`). Cheap to clone; clones share the store.
#[derive(Clone)]
pub struct QueryCacheService {
    config: Arc<SpCacheConfig>,
    store: Arc<dyn QueryCacheStore>,
    invalidation_failures: Arc<AtomicU64>,
}

impl fmt::Debug for QueryCacheService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryCacheService")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl QueryCacheService {
    pub fn new(config: SpCacheConfig, store: impl QueryCacheStore + 'static) -> Self {
        Self {
            config: Arc::new(config),
            store: Arc::new(store),
            invalidation_failures: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn config(&self) -> &SpCacheConfig {
        &self.config
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// PHP `RecordCacheService::isCacheableRequest` for a `GET` read of `schema`.
    pub fn is_cacheable(
        &self,
        schema: &TableSchema,
        action: CacheAction,
        params: &[(&str, &str)],
    ) -> bool {
        self.config.enabled
            && self.config.per_table.get(&schema.name) != Some(&false)
            && !schema.disable_cache
            && !params
                .iter()
                .any(|(key, _)| DYNAMIC_QUERY_PARAMS.contains(key))
            && self.config.admission.admits(&schema.name, action, params)
    }

    /// PHP `RecordCacheService::calculateOptimalCacheTTL`: the base TTL, halved over 100
    /// rows and cut to 70% with relationships, replaced by `per_table_ttl[table]`, never under
    /// [`MIN_TTL_SECONDS`].
    pub fn ttl_for(&self, table: &str, row_count: usize, has_relationships: bool) -> Duration {
        let mut ttl = self.config.ttl;
        if row_count > 100 {
            ttl /= 2;
        }
        if has_relationships {
            ttl = ttl.saturating_mul(7) / 10;
        }
        if let Some(per_table) = self.config.per_table_ttl.get(table) {
            ttl = *per_table;
        }
        Duration::from_secs(ttl.max(MIN_TTL_SECONDS))
    }

    fn namespace_key(&self, table: &str, tenant: Option<&str>) -> String {
        match tenant {
            None => format!("{}:ns:table:{table}", self.config.prefix),
            Some(tenant) => format!("{}:ns:table:{table}:tenant:{tenant}", self.config.prefix),
        }
    }

    async fn version(&self, ctx: Option<&CacheRequestContext>, key: &str) -> i64 {
        if let Some(ctx) = ctx {
            let mut state = ctx.lock();
            if let Some(version) = state.versions.get(key).copied() {
                state.stats.namespace_memo_hits += 1;
                return version;
            }
        }
        // A failed read counts as version 0: at worst a miss against stale-free entries.
        let version = match self.store.get(key).await {
            Ok(value) => value.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
            Err(_) => 0,
        };
        if let Some(ctx) = ctx {
            let mut state = ctx.lock();
            state.stats.namespace_reads += 1;
            state.versions.insert(key.to_owned(), version);
        }
        version
    }

    /// The current version of `table`'s namespace (global when `tenant` is `None`), for
    /// inspection (PHP `inspectNamespaceVersion`, used by `cache:status`).
    pub async fn inspect_namespace_version(&self, table: &str, tenant: Option<&str>) -> i64 {
        self.version(None, &self.namespace_key(table, tenant)).await
    }

    async fn bump(&self, key: &str) {
        if self.store.increment(key, NAMESPACE_TTL).await.is_err() {
            // The write already committed: the stale entries stay reachable until their TTL.
            self.invalidation_failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Invalidates every cached read of `table`, in every tenant (PHP `invalidateTable`).
    pub async fn invalidate_table(&self, table: &str) {
        if self.config.enabled {
            self.bump(&self.namespace_key(table, None)).await;
        }
    }

    /// Invalidates `table`'s cached reads in `tenant`, and the reads made without a tenant
    /// (which saw every tenant's rows) (PHP `invalidateTableForTenant`).
    pub async fn invalidate_table_for_tenant(&self, table: &str, tenant: &str) {
        if self.config.enabled {
            self.bump(&self.namespace_key(table, Some(tenant))).await;
            if tenant != ALL_TENANTS_SEGMENT {
                self.bump(&self.namespace_key(table, Some(ALL_TENANTS_SEGMENT)))
                    .await;
            }
        }
    }

    /// Namespace bumps that failed since start-up (each may leave stale entries until TTL).
    pub fn invalidation_failures(&self) -> u64 {
        self.invalidation_failures.load(Ordering::Relaxed)
    }

    /// Computes the key of a read, embedding the current namespace versions of the table
    /// and of every dependency. Compute it once, before reading the data, and pass the same
    /// key to [`Self::put`]: a write that lands in between then only orphans the entry.
    pub async fn key(&self, ctx: &CacheRequestContext, spec: &CacheKeySpec<'_>) -> CacheKey {
        let mut tables: Vec<&TableSchema> = Vec::with_capacity(1 + spec.dependencies.len());
        tables.push(spec.table);
        for dependency in &spec.dependencies {
            if !tables.iter().any(|t| t.name == dependency.name) {
                tables.push(dependency);
            }
        }
        tables[1..].sort_by(|a, b| a.name.cmp(&b.name));

        let mut namespaces = Vec::with_capacity(tables.len());
        let mut schemas = Vec::with_capacity(tables.len());
        for table in tables {
            let segment = tenant_segment(table, spec.tenant_id);
            let global = self
                .version(Some(ctx), &self.namespace_key(&table.name, None))
                .await;
            let tenant = if segment == NO_TENANT_SEGMENT {
                0
            } else {
                self.version(Some(ctx), &self.namespace_key(&table.name, Some(segment)))
                    .await
            };
            namespaces.push(format!("{}:{segment}:{global}.{tenant}", table.name));
            schemas.push(hash128(&format!("{table:?}")));
        }

        // Stable sort by name: the relative order of a repeated parameter is kept.
        let mut params: Vec<(&str, &str)> = spec.params.to_vec();
        params.sort_by(|a, b| a.0.cmp(b.0));

        let material = json!({
            "format": ENTRY_FORMAT,
            "crate": crate::CRATE_VERSION,
            "action": spec.action,
            "table": spec.table.name,
            "id": spec.id,
            "tenant_enabled": spec.tenant_enabled,
            "tenant": spec.tenant_id,
            "authenticated": spec.authenticated,
            "own": spec.own_scopes,
            "params": params,
            "namespaces": namespaces,
            "schemas": schemas,
        })
        .to_string();
        let storage_key = format!(
            "{}:record_{}:table:{}:{}",
            self.config.prefix,
            spec.action.as_str(),
            spec.table.name,
            hash128(&material)
        );
        CacheKey {
            storage_key,
            material,
        }
    }

    /// The cached value of `key`, if any. Store errors and foreign entries are misses.
    pub async fn get(&self, ctx: &CacheRequestContext, key: &CacheKey) -> Option<Value> {
        let stored = self.store.get(&key.storage_key).await.ok().flatten();
        let value = stored
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .filter(|entry| entry.get("k").and_then(Value::as_str) == Some(&key.material))
            .and_then(|mut entry| entry.get_mut("v").map(Value::take));
        ctx.count(|stats| {
            if value.is_some() {
                stats.hits += 1;
            } else {
                stats.misses += 1;
            }
        });
        value
    }

    /// Stores `value` (already sanitized) under `key` for `ttl`. A store error is ignored.
    pub async fn put(
        &self,
        ctx: &CacheRequestContext,
        key: &CacheKey,
        value: &Value,
        ttl: Duration,
    ) {
        if !self.config.enabled {
            return;
        }
        let entry = json!({ "k": key.material, "v": value }).to_string();
        if self
            .store
            .put(&key.storage_key, entry, ttl.max(Duration::from_secs(1)))
            .await
            .is_ok()
        {
            ctx.count(|stats| stats.puts += 1);
        }
    }
}

fn event_parts(event: &RecordEvent) -> (&str, &Value, Option<&str>) {
    match event {
        RecordEvent::RecordCreated {
            table,
            record,
            tenant_id,
            ..
        }
        | RecordEvent::RecordUpdated {
            table,
            record,
            tenant_id,
            ..
        }
        | RecordEvent::RecordDeleted {
            table,
            record,
            tenant_id,
            ..
        }
        | RecordEvent::RecordRestored {
            table,
            record,
            tenant_id,
            ..
        }
        | RecordEvent::RecordForceDeleted {
            table,
            record,
            tenant_id,
            ..
        } => (table, record, tenant_id.as_deref()),
    }
}

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

/// Bumps the namespaces a committed write touched (PHP `InvalidateRecordCacheListener`).
///
/// The record service runs it after every commit, for every event of the transaction. A
/// write to a table without a tenant column invalidates the table everywhere; a write to a
/// tenant-scoped table invalidates that tenant (the event's tenant and the row's tenant
/// column) plus reads made without a tenant; a tenant-scoped write whose tenant is unknown
/// invalidates the whole table.
#[derive(Debug, Clone)]
pub struct InvalidateRecordCacheListener {
    cache: QueryCacheService,
    registry: TableRegistry,
}

impl InvalidateRecordCacheListener {
    pub fn new(cache: QueryCacheService, registry: TableRegistry) -> Self {
        Self { cache, registry }
    }

    pub async fn handle(&self, event: &RecordEvent) {
        self.handle_all(std::slice::from_ref(event)).await;
    }

    /// Handles a transaction's events, bumping each namespace once.
    pub async fn handle_all(&self, events: &[RecordEvent]) {
        if !self.cache.is_enabled() || events.is_empty() {
            return;
        }
        let mut targets: BTreeSet<(String, Option<String>)> = BTreeSet::new();
        for event in events {
            let (table, record, tenant) = event_parts(event);
            let tenant_column = self
                .registry
                .get(table)
                .ok()
                .and_then(|schema| schema.tenant_column.clone());
            let Some(column) = tenant_column else {
                targets.insert((table.to_owned(), None));
                continue;
            };
            let tenants: BTreeSet<String> = tenant
                .map(str::to_owned)
                .into_iter()
                .chain(record.get(&column).and_then(scalar_text))
                .collect();
            if tenants.is_empty() {
                targets.insert((table.to_owned(), None));
            }
            for tenant in tenants {
                targets.insert((table.to_owned(), Some(tenant)));
            }
        }
        for (table, tenant) in targets {
            match tenant {
                None => self.cache.invalidate_table(&table).await,
                Some(tenant) => {
                    self.cache
                        .invalidate_table_for_tenant(&table, &tenant)
                        .await
                }
            }
        }
    }
}
