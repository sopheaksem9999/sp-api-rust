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

/// Largest total size (key + value bytes) of the query parameters a cached read may carry.
pub const MAX_KEY_PARAM_BYTES: usize = 2048;
/// Most query parameters a cached read may carry.
pub const MAX_KEY_PARAMS: usize = 32;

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
    /// Stores the integer `value` at `key` for `ttl` only when `key` has no live value;
    /// returns whether it did.
    ///
    /// The default is a `get` followed by a `put`: correct for one writer, but two callers
    /// can both see a missing key. That is harmless here (the value is only a seed and
    /// `increment` is what must be atomic), yet override it with the backend's atomic
    /// "set if absent" when it has one. Provided so adding this method did not break
    /// existing store implementations.
    fn add<'a>(&'a self, key: &'a str, value: i64, ttl: Duration) -> CacheStoreFuture<'a, bool> {
        Box::pin(async move {
            if self.get(key).await?.is_some() {
                return Ok(false);
            }
            self.put(key, value.to_string(), ttl).await?;
            Ok(true)
        })
    }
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

    /// Drops every entry whose key contains `needle` (simulates an eviction or a flush).
    pub fn remove_matching(&self, needle: &str) {
        self.lock().retain(|key, _| !key.contains(needle));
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

    fn add<'a>(&'a self, key: &'a str, value: i64, ttl: Duration) -> CacheStoreFuture<'a, bool> {
        Box::pin(async move {
            let now = self.now();
            let mut entries = self.lock();
            if entries.get(key).is_some_and(|(_, expires)| *expires > now) {
                return Ok(false);
            }
            entries.insert(key.to_owned(), (value.to_string(), now + ttl));
            Ok(true)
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
/// Only usable inside the application (HTTP requests, commands, jobs, `laravel::task::spawn`).
/// Outside one every operation fails with a [`CacheStoreError`] (a miss, a skipped put, a
/// counted failed bump) instead of panicking like `laravel::cache` does.
#[derive(Debug, Clone, Default)]
pub struct LaravelCacheStore {
    store: Option<String>,
}

impl LaravelCacheStore {
    pub fn new(store: Option<String>) -> Self {
        Self { store }
    }

    fn repository(&self) -> Result<laravel::cache::Repository, CacheStoreError> {
        if laravel::context::Context::current().is_none() {
            return Err(CacheStoreError(
                "laravel::cache is only available inside the application".to_owned(),
            ));
        }
        // `manager()` panics when the cache is not set up; a cache problem must never take
        // down the request or skip the work after a commit.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let manager = laravel::cache::manager();
            match self.store.as_deref() {
                Some(name) => manager.store(name),
                None => manager.default_store(),
            }
        }))
        .map_err(|_| CacheStoreError("laravel::cache manager is unavailable".to_owned()))?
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

    fn add<'a>(&'a self, key: &'a str, value: i64, ttl: Duration) -> CacheStoreFuture<'a, bool> {
        Box::pin(async move {
            self.repository()?
                .add(key, value, ttl)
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
    /// Whether the cursor options ignore a `page` parameter (the list key drops it then, so
    /// it must depend on this).
    pub ignore_page_param: bool,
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

/// Any live counter is at least this: seeds are nanoseconds since the epoch (~1.7e18), so a
/// value below it can only be a counter recreated from zero by an eviction.
const COUNTER_FLOOR: i64 = 1_000_000_000_000_000;

/// A fresh counter starts at the current time in nanoseconds, so a counter that was lost
/// never comes back to a value an older entry was keyed with.
fn counter_seed() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_nanos()).ok())
        .unwrap_or(1)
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
    flights: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

/// Held by the one caller that fills a missing entry (see [`QueryCacheService::single_flight`]).
/// Dropping it lets the next waiter proceed and removes the map entry when it is the last
/// holder, also when the caller was cancelled while waiting (the guard exists before the
/// wait starts).
#[must_use = "the guard serializes the fill; dropping it at once defeats single-flight"]
pub struct FlightGuard {
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    /// `None`: the flight table was full, this caller simply reads through.
    entry: Option<Arc<tokio::sync::Mutex<()>>>,
    flights: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    key: String,
    waited: bool,
}

impl FlightGuard {
    /// Whether another caller was filling the key when this one arrived. Such a caller
    /// should re-read, and if it still misses (the leader failed or could not store) read
    /// through **without** keeping the guard, so waiters do not queue behind one another.
    pub fn waited(&self) -> bool {
        self.waited
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        self.guard.take();
        let Some(entry) = self.entry.take() else {
            return;
        };
        let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
        // The map and this guard hold two references; any more is a holder or waiter that
        // still needs the entry. Counted under the map lock, where waiters clone it.
        if Arc::strong_count(&entry) == 2 {
            flights.remove(&self.key);
        }
    }
}

/// Most distinct keys with a flight at once; past it callers read through unserialized.
const MAX_FLIGHTS: usize = 4096;
/// Longest a caller waits for another caller's fill before reading through itself.
const FLIGHT_WAIT: Duration = Duration::from_secs(5);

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
            flights: Arc::new(Mutex::new(HashMap::new())),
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
            && !schema.never_cached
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

    /// The namespace counter at `key`, seeding a missing one. `None` when the store cannot
    /// answer (the read must then bypass the cache: guessing a version could reproduce the
    /// key of an entry stored before a write).
    async fn version(&self, ctx: Option<&CacheRequestContext>, key: &str) -> Option<i64> {
        if let Some(ctx) = ctx {
            let mut state = ctx.lock();
            if let Some(version) = state.versions.get(key).copied() {
                state.stats.namespace_memo_hits += 1;
                return Some(version);
            }
        }
        let version = self.read_counter(key).await?;
        if let Some(ctx) = ctx {
            let mut state = ctx.lock();
            state.stats.namespace_reads += 1;
            state.versions.insert(key.to_owned(), version);
        }
        Some(version)
    }

    async fn read_counter(&self, key: &str) -> Option<i64> {
        match self.store.get(key).await.ok()? {
            Some(raw) => raw.trim().parse::<i64>().ok(),
            None => {
                // A missing counter starts at a time-based seed, never at 0: a counter lost
                // to eviction or a flush must not return to a value that live entries were
                // stored under.
                self.store
                    .add(key, counter_seed(), NAMESPACE_TTL)
                    .await
                    .ok()?;
                self.store.get(key).await.ok()??.trim().parse::<i64>().ok()
            }
        }
    }

    /// The current version of `table`'s namespace (global when `tenant` is `None`), for
    /// inspection (PHP `inspectNamespaceVersion`, used by `cache:status`); `None` when the
    /// store cannot answer.
    pub async fn inspect_namespace_version(
        &self,
        table: &str,
        tenant: Option<&str>,
    ) -> Option<i64> {
        self.version(None, &self.namespace_key(table, tenant)).await
    }

    async fn bump(&self, key: &str) {
        if !self.config.enabled {
            return;
        }
        self.bump_forced(key).await;
    }

    async fn bump_forced(&self, key: &str) {
        // Seed first so a missing counter jumps to a fresh seed instead of starting at 1.
        let bumped = match self.store.add(key, counter_seed(), NAMESPACE_TTL).await {
            Ok(_) => match self.store.increment(key, NAMESPACE_TTL).await {
                // Seeds are nanosecond timestamps. A tiny result means the counter was
                // evicted between the seed and the increment and was recreated from zero:
                // that value could repeat one an old entry was keyed with, so move it to a
                // fresh seed (never below the old one: time only goes forward).
                Ok(next) if next < COUNTER_FLOOR => self
                    .store
                    .put(key, counter_seed().to_string(), NAMESPACE_TTL)
                    .await
                    .is_ok(),
                Ok(_) => true,
                Err(_) => false,
            },
            Err(_) => false,
        };
        if !bumped {
            // The write already committed: the stale entries stay reachable until their TTL.
            self.invalidation_failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Invalidates every cached read of `table`, in every tenant (PHP `invalidateTable`).
    /// Does nothing while the cache is disabled (PHP parity, and a default deployment pays no
    /// store call per write). After switching the cache on against a shared store that other
    /// instances wrote to while it was off, flush the namespaces (or wait out the TTL):
    /// entries stored before the toggle can be stale.
    pub async fn invalidate_table(&self, table: &str) {
        self.bump(&self.namespace_key(table, None)).await;
    }

    /// Invalidates `table`'s cached reads in `tenant`, and the reads made without a tenant
    /// (which saw every tenant's rows) (PHP `invalidateTableForTenant`).
    pub async fn invalidate_table_for_tenant(&self, table: &str, tenant: &str) {
        self.bump(&self.namespace_key(table, Some(tenant))).await;
        if tenant != ALL_TENANTS_SEGMENT {
            self.bump(&self.namespace_key(table, Some(ALL_TENANTS_SEGMENT)))
                .await;
        }
    }

    /// Invalidates every cached read of every table in `registry`, in every tenant, even
    /// while the cache is disabled. Run it when you switch the cache ON against a store that
    /// is shared with other instances (or that outlived a previous run): writes made while it
    /// was off bumped nothing, so entries stored before the toggle may be stale. Returns the
    /// number of namespace bumps that failed (the store was unreachable for them).
    pub async fn flush_all(&self, registry: &TableRegistry) -> u64 {
        let before = self.invalidation_failures();
        for schema in registry.tables() {
            self.bump_forced(&self.namespace_key(&schema.name, None))
                .await;
        }
        self.invalidation_failures() - before
    }

    /// Takes the right to fill `key` after a miss. Callers that miss the same key at the
    /// same time queue behind the first one; once it has stored the entry they re-read it
    /// instead of all running the same query (stampede protection). Call it after a miss,
    /// hold the guard until the entry is stored, then read the key again before querying.
    ///
    /// Safe across callers by construction: a [`CacheKey`] already embeds tenant,
    /// authentication, own-records scope, query and schema, so only callers who would read
    /// and write the very same entry ever share a flight. A caller waits at most 5 s, then
    /// reads through on its own. The flights are per process (instances do not coordinate).
    pub async fn single_flight(&self, key: &CacheKey) -> FlightGuard {
        let entry = {
            let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
            if !flights.contains_key(&key.storage_key) && flights.len() >= MAX_FLIGHTS {
                None
            } else {
                Some(
                    flights
                        .entry(key.storage_key.clone())
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                        .clone(),
                )
            }
        };
        // The guard is built before waiting: if this future is cancelled, its Drop still
        // runs and releases the entry.
        let mut flight = FlightGuard {
            guard: None,
            entry: entry.clone(),
            flights: self.flights.clone(),
            key: key.storage_key.clone(),
            waited: false,
        };
        let Some(entry) = entry else {
            flight.waited = true;
            return flight;
        };
        match entry.clone().try_lock_owned() {
            Ok(guard) => flight.guard = Some(guard),
            Err(_) => {
                flight.waited = true;
                let lock = entry.lock_owned();
                flight.guard = if tokio::runtime::Handle::try_current().is_ok() {
                    tokio::time::timeout(FLIGHT_WAIT, lock).await.ok()
                } else {
                    Some(lock.await)
                };
            }
        }
        flight
    }

    /// Distinct keys with a flight right now (cleanup check, metrics).
    pub fn flights_in_progress(&self) -> usize {
        self.flights
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Reads `key` again after a flight wait: a hit is counted, a miss is not (the first
    /// read already was).
    pub async fn get_after_flight<T: serde::de::DeserializeOwned>(
        &self,
        ctx: &CacheRequestContext,
        key: &CacheKey,
    ) -> Option<T> {
        let value = self.read_entry::<T>(key).await;
        if value.is_some() {
            ctx.count(|stats| {
                stats.misses = stats.misses.saturating_sub(1);
                stats.hits += 1;
            });
        }
        value
    }

    /// Namespace bumps that failed since start-up (each may leave stale entries until TTL).
    pub fn invalidation_failures(&self) -> u64 {
        self.invalidation_failures.load(Ordering::Relaxed)
    }

    /// Computes the key of a read, embedding the current namespace versions of the table
    /// and of every dependency. Compute it once, before reading the data, and pass the same
    /// key to [`Self::put`]: a write that lands in between then only orphans the entry.
    ///
    /// `None` means the read must bypass the cache (and store nothing): a namespace version
    /// could not be read, or the query is larger than [`MAX_KEY_PARAM_BYTES`] /
    /// [`MAX_KEY_PARAMS`].
    pub async fn key(
        &self,
        ctx: &CacheRequestContext,
        spec: &CacheKeySpec<'_>,
    ) -> Option<CacheKey> {
        if spec.params.len() > MAX_KEY_PARAMS
            || spec
                .params
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
                > MAX_KEY_PARAM_BYTES
        {
            return None;
        }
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
                .await?;
            let tenant = if segment == NO_TENANT_SEGMENT {
                0
            } else {
                self.version(Some(ctx), &self.namespace_key(&table.name, Some(segment)))
                    .await?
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
            "ignore_page_param": spec.ignore_page_param,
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
        Some(CacheKey {
            storage_key,
            material,
        })
    }

    /// The cached value of `key`, if any. Store errors and foreign entries are misses.
    pub async fn get(&self, ctx: &CacheRequestContext, key: &CacheKey) -> Option<Value> {
        self.get_as(ctx, key).await
    }

    /// [`Self::get`] decoded as `T`; an entry that does not decode is a miss, not a hit.
    pub async fn get_as<T: serde::de::DeserializeOwned>(
        &self,
        ctx: &CacheRequestContext,
        key: &CacheKey,
    ) -> Option<T> {
        let value = self.read_entry::<T>(key).await;
        ctx.count(|stats| {
            if value.is_some() {
                stats.hits += 1;
            } else {
                stats.misses += 1;
            }
        });
        value
    }

    async fn read_entry<T: serde::de::DeserializeOwned>(&self, key: &CacheKey) -> Option<T> {
        let stored = self.store.get(&key.storage_key).await.ok().flatten();
        stored
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .filter(|entry| entry.get("k").and_then(Value::as_str) == Some(&key.material))
            .and_then(|mut entry| entry.get_mut("v").map(Value::take))
            .and_then(|value| serde_json::from_value::<T>(value).ok())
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
        // The per-row events of the same batch invalidate precisely; this only re-bumps.
        RecordEvent::RecordsUpserted {
            table, tenant_id, ..
        } => {
            static NO_ROW: Value = Value::Null;
            (table, &NO_ROW, tenant_id.as_deref())
        }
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

/// Runs `work` to completion even when the caller's future is dropped (a client that
/// disconnects right after a commit must not skip the invalidation that follows it): as a
/// `laravel::task::spawn` task inside the application, a Tokio task otherwise, inline when
/// there is no runtime. A panic in `work` is contained.
pub(crate) async fn run_detached<F>(work: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    if laravel::context::Context::current().is_some() {
        let _ = laravel::task::spawn(work).await;
    } else if tokio::runtime::Handle::try_current().is_ok() {
        let _ = tokio::spawn(work).await;
    } else {
        work.await;
    }
}

/// Fire and forget (audit, webhooks): spawns `work` like [`run_detached`] but never waits for it, so
/// the caller is not delayed by it. A panic in `work` is contained by the runtime. With no
/// runtime at all it runs inline, as there is nothing to spawn onto.
#[cfg(any(feature = "audit", feature = "webhooks", feature = "realtime"))]
pub(crate) async fn spawn_detached<F>(work: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    if laravel::context::Context::current().is_some() {
        drop(laravel::task::spawn(work));
    } else if tokio::runtime::Handle::try_current().is_ok() {
        drop(tokio::spawn(work));
    } else {
        work.await;
    }
}
