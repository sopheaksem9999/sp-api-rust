//! `audit` module (SPAPI-33, feature `audit`): the `sp_audit_logs` trail.
//!
//! Port of sp-laravel-api `AuditLogService`, `AuditLogFilterService`, `AuditLogJob`,
//! `LogRecordAuditListener`, the `sp_audit_logs` migration and table config
//! (`config/sp-audit.php`) and `AuditLogController`. PHP is the contract owner; deviations
//! are listed in `docs/rust/api-rust/modules-and-cli.md` (audit section).
//!
//! # Write path
//!
//! [`LogRecordAuditListener`] hangs off the post-commit event path of
//! [`crate::crud::service::RecordService`] (the one the query cache invalidation uses). For
//! every committed write it builds an [`AuditLogJob`] and hands it to an [`AuditQueue`]:
//!
//! - **Redaction happens before the job exists.** Hidden columns, `audit.excluded_attributes`,
//!   timestamps and (unless `log_relationships`) relation data never enter the queue payload,
//!   so a secret cannot leak through a jobs table either. [`AuditLogService::persist`] strips
//!   again (defence in depth for jobs dispatched by other code).
//! - **Only changed fields** are kept for an update (`store_diff_only`, on by default here);
//!   an update that changes nothing writes nothing, as in PHP `hasDataChanges`.
//! - **Never blocks, never fails the write.** The observer runs after the commit, detached
//!   (see `RecordService::emit_events`); a failing or panicking queue, filter or store is
//!   contained and counted ([`LogRecordAuditListener::failure_count`]), never returned.
//! - Covered writes: create, update, patch, delete (soft and hard), force delete, restore,
//!   upsert and bulk items, one entry each. Rows written through a parent's nested payload
//!   are not audited on their own (PHP audits the parent; relation data is stripped).
//!
//! # Read path
//!
//! `sp_audit_logs` is a read-only built-in table ([`audit_logs_table`]: authentication
//! required, `view:audit_log`, tenant scoped, own-records aware, create / update / delete /
//! upsert endpoints off). The `stats`, `field-timeline` and `field-stats` functions need the
//! `manage-audit-logs` permission (PHP gate), pin every read to the request tenant and, being
//! stricter than PHP, never answer for an entity the caller could not read itself. See
//! [`register_rpc`].

#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use futures_lite_shim::CatchUnwind;
use laravel::axum::http::Method;
use laravel::container::Inject;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::auth::{Action, AuthenticatedPrincipal, BoxFuture};
use crate::config::SpAuditConfig;
use crate::crud::active::ActiveRecordStore;
use crate::crud::sanitize;
use crate::crud::service::{InMemoryRecordStore, ListOptions, RecordService, RecordStore};
use crate::crud::validation::WriteOptions;
use crate::error::{HttpErrorCode, SpApiError};
use crate::http::handlers::records::parse_path_id;
use crate::http::middleware::ClientContext;
use crate::modules::rpc::{RpcContext, RpcFunction, RpcRegistry};
use crate::schema::{ColumnDef, ColumnType, IdType, TableRegistry, TableSchema};
use crate::triggers::RecordEvent;

/// The built-in table (PHP `audit.audit_log_model`).
pub const AUDIT_LOGS_TABLE: &str = "sp_audit_logs";

/// Permission the `stats` / `field-timeline` / `field-stats` functions need (the PHP
/// `manage-audit-logs` gate). Granted like any permission: super admin, custom authorizer,
/// permission service or the table policy.
pub const MANAGE_AUDIT_LOGS: &str = "manage-audit-logs";

/// Attributes that are never audited, whatever `audit.excluded_attributes` says.
const ALWAYS_EXCLUDED: [&str; 2] = ["password", "remember_token"];

/// PHP `removeTimestampFields`: timestamps are noise in a diff.
const TIMESTAMPS: [&str; 3] = ["created_at", "updated_at", "deleted_at"];

/// `limit` of `field-timeline`: PHP applies none (default 50); this bounds it.
const MAX_TIMELINE_LIMIT: usize = 10_000;
const DEFAULT_TIMELINE_LIMIT: usize = 50;
/// Longest a queue may take to accept one entry; the write has long returned (the observer
/// is spawned, not awaited), this only frees the task.
const DISPATCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const SCAN_PAGE: &str = "500";

/// Tiny local helper so a panicking filter / queue is contained without a new dependency.
mod futures_lite_shim {
    use std::future::Future;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Polls `F`, turning a panic during a poll into `Err(())`.
    pub struct CatchUnwind<F>(pub Pin<Box<F>>);

    impl<F: Future> Future for CatchUnwind<F> {
        type Output = Result<F::Output, ()>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            match catch_unwind(AssertUnwindSafe(|| this.0.as_mut().poll(cx))) {
                Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
                Ok(Poll::Pending) => Poll::Pending,
                Err(_) => Poll::Ready(Err(())),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/// The audit options the listener and the service read (PHP `config('audit.*')`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSettings {
    pub enabled: bool,
    pub table: String,
    pub queue_enabled: bool,
    pub store_diff_only: bool,
    pub excluded_events: Vec<String>,
    pub excluded_attributes: Vec<String>,
    pub log_relationships: bool,
    pub subject_fields: Vec<String>,
    pub recap_max_fields: usize,
    /// Most rows `stats` scans (newest first).
    pub stats_max_rows: usize,
    /// Largest serialized snapshot kept per entry; `0` = unlimited.
    pub max_payload_bytes: usize,
    /// Most audit batches running at once in this process; `0` = unlimited.
    pub max_pending: usize,
    /// How long a batch waits for a slot before it is dropped (and counted), in ms.
    pub enqueue_wait_ms: u64,
    /// Longest one audit entry may take to be written by a queue that is not time boxed
    /// (an inline store write), in seconds; `0` = no bound. The task is detached, so this
    /// only frees its slot when a store hangs.
    pub task_timeout_secs: u64,
    pub entity_labels: BTreeMap<String, String>,
    pub main_field_labels: BTreeMap<String, String>,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self::from_config(&SpAuditConfig::default())
    }
}

impl AuditSettings {
    pub fn from_config(config: &SpAuditConfig) -> Self {
        Self {
            enabled: config.enabled,
            table: config.table.clone(),
            queue_enabled: config.queue_enabled,
            store_diff_only: config.store_diff_only,
            excluded_events: config.excluded_events.clone(),
            excluded_attributes: config.excluded_attributes.clone(),
            log_relationships: config.log_relationships,
            subject_fields: config.subject_fields.clone(),
            recap_max_fields: config.recap_max_fields as usize,
            stats_max_rows: config.stats_max_rows as usize,
            max_payload_bytes: usize::try_from(config.max_payload_bytes).unwrap_or(usize::MAX),
            max_pending: config.max_pending as usize,
            enqueue_wait_ms: config.enqueue_wait_ms,
            task_timeout_secs: config.task_timeout_secs,
            entity_labels: config.entity_labels.clone(),
            main_field_labels: config.main_field_labels.clone(),
        }
    }

    fn excludes_attribute(&self, name: &str) -> bool {
        TIMESTAMPS
            .iter()
            .chain(ALWAYS_EXCLUDED.iter())
            .any(|excluded| excluded.eq_ignore_ascii_case(name))
            || self
                .excluded_attributes
                .iter()
                .any(|excluded| excluded.eq_ignore_ascii_case(name))
    }

    fn excludes_event(&self, name: &str) -> bool {
        self.excluded_events
            .iter()
            .any(|excluded| excluded.eq_ignore_ascii_case(name))
    }
}

// ---------------------------------------------------------------------------
// Table
// ---------------------------------------------------------------------------

/// `sp_audit_logs` (PHP `config/sp-audit.php` `tables`): read only, authentication required,
/// gated by the `audit_log` permission resource (`view:audit_log`), tenant scoped when
/// `tenant_column` is set. The matching DDL is
/// `database/migrations/2026_12_02_000002_create_sp_audit_logs_table.rs`.
///
/// PHP also declares a `user` relation to the host's `users` table; that table is host
/// owned, so declare the relation on the schema you register when you need `select=user(..)`.
pub fn audit_logs_table(id_type: IdType, tenant_column: Option<&str>) -> TableSchema {
    let id_col = match id_type {
        IdType::Integer => ColumnType::BigInt,
        IdType::Uuid => ColumnType::Uuid,
    };
    let mut table = TableSchema::new(AUDIT_LOGS_TABLE)
        // Never an agent tool, even with SP_MCP_MODE=all (secrets, grants, audit).
        .mcp(false)
        .id_type(id_type)
        .pms_name("audit_log")
        .disable_cache(true)
        .never_cached()
        // Audit rows (and their purge, which PHP does with raw queries) are never announced.
        .disable_broadcast(true)
        .auth_read(true)
        .auth_write(false)
        .can_read(true)
        .can_create(false)
        .can_update(false)
        .can_delete(false)
        .can_upsert(false)
        .column(ColumnDef::new("id", id_col).nullable(false));
    for (name, col_type) in [
        ("entity_name", ColumnType::String),
        ("entity_type", ColumnType::String),
        ("entity_id", ColumnType::String),
        ("user_id", ColumnType::String),
        ("event", ColumnType::String),
        ("title", ColumnType::String),
        ("subject", ColumnType::String),
        ("recap", ColumnType::Text),
        ("old_data", ColumnType::Json),
        ("new_data", ColumnType::Json),
        ("metadata", ColumnType::Json),
        ("ip_address", ColumnType::String),
        ("user_agent", ColumnType::String),
        ("request_id", ColumnType::String),
        ("created_at", ColumnType::DateTime),
        ("updated_at", ColumnType::DateTime),
    ] {
        table = table.column(ColumnDef::new(name, col_type).nullable(true));
    }
    if let Some(tenant) = tenant_column {
        table = table
            .tenant(tenant)
            .column(ColumnDef::new(tenant, ColumnType::String).nullable(true));
    }
    table
}

/// [`audit_logs_table`] plus PHP's `user` relation (`BelongsTo`, `user_id` -> `users.id`), so
/// `select=*,user(id,name)` works. The users table is yours: register it too, and its
/// hidden columns and read permission (`view:{users pms_name}`) are what protect it (an
/// include is refused for callers who cannot read it, and its hidden columns are stripped).
/// Nothing about the users table is assumed here beyond its name.
pub fn audit_logs_table_with_user(
    id_type: IdType,
    tenant_column: Option<&str>,
    users_table: &str,
) -> TableSchema {
    audit_logs_table(id_type, tenant_column).relation(crate::schema::RelationDef::new(
        "user",
        crate::schema::RelationKind::BelongsTo,
        users_table,
        "user_id",
        "id",
    ))
}

// ---------------------------------------------------------------------------
// Events, context, job
// ---------------------------------------------------------------------------

/// PHP `AuditLogEventEnum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEvent {
    Created,
    Updated,
    Deleted,
    Get,
    Logout,
    Login,
    FailedLogin,
}

impl AuditEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Deleted => "deleted",
            Self::Get => "get",
            Self::Logout => "logout",
            Self::Login => "login",
            Self::FailedLogin => "failed_login",
        }
    }
}

/// Who made a write and from where: the authenticated caller and tenant of the
/// [`WriteOptions`] plus the request the server saw ([`ClientContext`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditContext {
    pub actor_id: Option<String>,
    pub tenant_id: Option<String>,
    pub request_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

impl AuditContext {
    /// Captured on the request task, before the audit work is detached.
    pub fn capture(opts: &WriteOptions) -> Self {
        let client = ClientContext::current().unwrap_or_default();
        Self {
            actor_id: opts.actor_id.clone(),
            tenant_id: opts.tenant_id.clone(),
            request_id: client.request_id,
            ip_address: client.ip_address,
            user_agent: client.user_agent,
        }
    }
}

/// One audit entry to persist (PHP `AuditLogJob`). Everything is already redacted when the
/// listener builds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, laravel::queue::Queueable)]
pub struct AuditLogJob {
    pub event: AuditEvent,
    pub entity_name: String,
    pub entity_type: String,
    pub entity_id: Option<String>,
    pub old_data: Option<Value>,
    pub new_data: Option<Value>,
    pub subject: Option<String>,
    pub recap: Option<String>,
    pub tenant_id: Option<String>,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
    /// The entry records a restore: no per-field change is derived from it.
    #[serde(default)]
    pub restored: bool,
}

#[laravel::queue::job(name = "sp-api-rust.audit-log", tries = 3, timeout = 60.seconds())]
impl AuditLogJob {
    async fn handle(
        self,
        service: Inject<AuditLogService<ActiveRecordStore>>,
    ) -> laravel::Result<()> {
        service.persist(self).await.map_err(|error| {
            laravel::abort_with(
                500,
                format!("sp-api-rust: failed to process audit log job: {error:?}"),
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Queue
// ---------------------------------------------------------------------------

/// Where [`LogRecordAuditListener`] sends its [`AuditLogJob`]s.
pub trait AuditQueue: Send + Sync {
    fn dispatch(&self, job: AuditLogJob) -> BoxFuture<'_, Result<(), SpApiError>>;

    /// Whether the listener may cancel a dispatch that takes longer than the 5 s limit. A
    /// queue that does the real write inline ([`SyncAuditQueue`]) returns `false`: dropping
    /// its future could cancel an insert mid-flight.
    fn time_boxed(&self) -> bool {
        true
    }
}

/// [`AuditQueue`] over the application's `laravel::queue` (needs an application context).
#[derive(Debug, Clone, Default)]
pub struct LaravelAuditQueue {
    pub connection: Option<String>,
    pub queue: Option<String>,
}

impl AuditQueue for LaravelAuditQueue {
    fn dispatch(&self, job: AuditLogJob) -> BoxFuture<'_, Result<(), SpApiError>> {
        Box::pin(async move {
            let mut pending = job.dispatch();
            if let Some(connection) = &self.connection {
                pending = pending.on_connection(connection.clone());
            }
            if let Some(queue) = &self.queue {
                pending = pending.on_queue(queue.clone());
            }
            pending.await.map(|_| ()).map_err(|error| {
                SpApiError::new(
                    500,
                    HttpErrorCode::InternalServerError,
                    format!("audit queue dispatch failed: {error:?}"),
                )
            })
        })
    }
}

/// `audit.queue_enabled = false`: the entry is written inline, right after the commit.
pub struct SyncAuditQueue<S: RecordStore = InMemoryRecordStore> {
    service: AuditLogService<S>,
}

impl<S: RecordStore> SyncAuditQueue<S> {
    pub fn new(service: AuditLogService<S>) -> Self {
        Self { service }
    }
}

impl<S: RecordStore + Clone + 'static> AuditQueue for SyncAuditQueue<S> {
    fn dispatch(&self, job: AuditLogJob) -> BoxFuture<'_, Result<(), SpApiError>> {
        Box::pin(async move { self.service.persist(job).await })
    }

    fn time_boxed(&self) -> bool {
        false
    }
}

/// In-memory [`AuditQueue`] for tests and the contract harness: records dispatched jobs
/// (`jobs`, `take_jobs`) so a test can assert on them and run them with
/// [`AuditLogService::persist`]. `fail_dispatch` / `panic_on_dispatch` simulate a broken
/// queue.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAuditQueue {
    state: Arc<InMemoryQueueState>,
}

#[derive(Debug, Default)]
struct InMemoryQueueState {
    jobs: Mutex<Vec<AuditLogJob>>,
    fail: std::sync::atomic::AtomicBool,
    panic: std::sync::atomic::AtomicBool,
    delay_ms: std::sync::atomic::AtomicU64,
}

impl InMemoryAuditQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn jobs(&self) -> Vec<AuditLogJob> {
        self.state
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn take_jobs(&self) -> Vec<AuditLogJob> {
        std::mem::take(
            &mut *self
                .state
                .jobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Every following dispatch returns an error.
    pub fn fail_dispatch(&self, fail: bool) {
        self.state.fail.store(fail, Ordering::SeqCst);
    }

    /// Every following dispatch takes this long (a slow queue backend).
    pub fn delay_dispatch(&self, delay: std::time::Duration) {
        self.state.delay_ms.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    /// Every following dispatch panics.
    pub fn panic_on_dispatch(&self, panic: bool) {
        self.state.panic.store(panic, Ordering::SeqCst);
    }
}

impl AuditQueue for InMemoryAuditQueue {
    fn dispatch(&self, job: AuditLogJob) -> BoxFuture<'_, Result<(), SpApiError>> {
        Box::pin(async move {
            let delay = self.state.delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            assert!(
                !self.state.panic.load(Ordering::SeqCst),
                "audit queue panicked"
            );
            if self.state.fail.load(Ordering::SeqCst) {
                return Err(SpApiError::new(
                    500,
                    HttpErrorCode::InternalServerError,
                    "audit queue unavailable",
                ));
            }
            self.state
                .jobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(job);
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// Filter (AuditLogFilterService)
// ---------------------------------------------------------------------------

/// PHP `AuditLogFilterInterface`: an optional admission policy for mutation entries.
pub trait AuditLogFilter: Send + Sync {
    fn should_log(
        &self,
        event: AuditEvent,
        table: &str,
        audit_data: &Value,
        actor_id: Option<&str>,
        context: &AuditContext,
    ) -> bool;
}

/// PHP `AuditLogFilterService`: stateless admission. No filter admits everything; a filter
/// that panics is **retained** (the entry is logged), as PHP retains on an exception.
pub struct AuditLogFilterService;

impl AuditLogFilterService {
    pub fn should_log(
        filter: Option<&Arc<dyn AuditLogFilter>>,
        event: AuditEvent,
        table: &str,
        audit_data: &Value,
        context: &AuditContext,
    ) -> bool {
        let Some(filter) = filter else {
            return true;
        };
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            filter.should_log(
                event,
                table,
                audit_data,
                context.actor_id.as_deref(),
                context,
            )
        }))
        .unwrap_or(true)
    }
}

// ---------------------------------------------------------------------------
// Snapshots and diffs
// ---------------------------------------------------------------------------

/// A single value longer than this is shortened when a snapshot exceeds the payload cap.
const SHORT_VALUE_BYTES: usize = 256;
const TRUNCATION_SUFFIX: &str = "...[truncated]";

fn serialized_len(data: &Map<String, Value>) -> usize {
    // Serializing a `Map` cannot fail; 0 only if it somehow did.
    serde_json::to_string(data).map_or(0, |text| text.len())
}

/// A long string or large nested value shortened (never invents data: a shortened string
/// keeps its prefix, a nested value becomes a size note).
fn shorten_value(value: Value) -> Value {
    match value {
        Value::String(text) if text.len() > SHORT_VALUE_BYTES => {
            let mut end = SHORT_VALUE_BYTES;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            Value::String(format!("{}{TRUNCATION_SUFFIX}", &text[..end]))
        }
        value @ (Value::Array(_) | Value::Object(_))
            if value.to_string().len() > SHORT_VALUE_BYTES =>
        {
            Value::String(format!("[truncated: {} bytes]", value.to_string().len()))
        }
        other => other,
    }
}

/// Keeps `data` within `max` serialized bytes: first every long string / nested value is
/// shortened, and when that is not enough the snapshot becomes
/// `{"_truncated": true, "_original_bytes": n}`. Returns whether anything was cut.
fn cap_snapshot(data: Map<String, Value>, max: usize) -> (Map<String, Value>, bool) {
    let original = serialized_len(&data);
    if max == 0 || original <= max {
        return (data, false);
    }
    let shrunk: Map<String, Value> = data
        .into_iter()
        .map(|(key, value)| (key, shorten_value(value)))
        .collect();
    if serialized_len(&shrunk) <= max {
        return (shrunk, true);
    }
    let mut marker = Map::new();
    marker.insert("_truncated".to_owned(), Value::Bool(true));
    marker.insert("_original_bytes".to_owned(), json!(original));
    (marker, true)
}

/// Old snapshot, new snapshot, whether anything was cut.
type CappedPayloads = (Option<Map<String, Value>>, Option<Map<String, Value>>, bool);

fn cap_payloads(
    old: Option<Map<String, Value>>,
    new: Option<Map<String, Value>>,
    max: usize,
) -> CappedPayloads {
    let mut truncated = false;
    let mut cap = |side: Option<Map<String, Value>>| {
        side.map(|data| {
            let (data, cut) = cap_snapshot(data, max);
            truncated |= cut;
            data
        })
    };
    let old = cap(old);
    let new = cap(new);
    (old, new, truncated)
}

/// `record` without hidden columns, excluded attributes, timestamps and (unless
/// `log_relationships`) relation data.
fn sanitize_snapshot(
    record: &Value,
    schema: Option<&TableSchema>,
    settings: &AuditSettings,
) -> Map<String, Value> {
    let Some(object) = record.as_object() else {
        return Map::new();
    };
    object
        .iter()
        .filter(|(key, _)| {
            if settings.excludes_attribute(key) {
                return false;
            }
            if let Some(schema) = schema {
                if schema.is_hidden_column(key)
                    || schema.hidden.iter().any(|h| h.eq_ignore_ascii_case(key))
                {
                    return false;
                }
                if !settings.log_relationships && schema.relations.contains_key(key.as_str()) {
                    return false;
                }
            }
            !(!settings.log_relationships
                && matches!(key.as_str(), "relationship" | "relationships"))
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// PHP `valuesAreDifferent`.
fn values_differ(old: &Value, new: &Value) -> bool {
    match (old, new) {
        (Value::Null, Value::Null) => false,
        (Value::Null, _) | (_, Value::Null) => true,
        (Value::Number(a), Value::Number(b)) => a.as_f64() != b.as_f64(),
        (a, b) => a != b,
    }
}

fn changed_fields(old: &Map<String, Value>, new: &Map<String, Value>) -> Vec<String> {
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    keys.into_iter()
        .filter(|key| {
            values_differ(
                old.get(key.as_str()).unwrap_or(&Value::Null),
                new.get(key.as_str()).unwrap_or(&Value::Null),
            )
        })
        .cloned()
        .collect()
}

fn value_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        other => other.to_string(),
    }
}

/// The id of an entity as `sp_audit_logs.entity_id` stores it (always a string).
fn entity_id_text(id: &Value) -> Option<String> {
    match id {
        Value::Null => None,
        other => Some(value_text(other)),
    }
}

// ---------------------------------------------------------------------------
// Listener (LogRecordAuditListener)
// ---------------------------------------------------------------------------

/// Receives the committed events of [`RecordService`] with the call's [`AuditContext`].
pub trait AuditObserver: Send + Sync {
    /// The audit table whose reads the record service filters per entity.
    fn table(&self) -> String;

    fn observe(&self, events: Vec<RecordEvent>, context: AuditContext) -> BoxFuture<'static, ()>;
}

struct ListenerInner {
    registry: TableRegistry,
    settings: AuditSettings,
    queue: Arc<dyn AuditQueue>,
    filter: Option<Arc<dyn AuditLogFilter>>,
    failures: AtomicUsize,
    timed_out: Arc<AtomicUsize>,
    dropped: AtomicUsize,
    /// Concurrency slots (`max_pending`); `None` = unlimited.
    slots: Option<Arc<tokio::sync::Semaphore>>,
    /// Batches accepted by `observe` that have not finished yet.
    pending: AtomicUsize,
    idle: tokio::sync::Notify,
}

/// Counters of the audit listener (like `WebhookStats` / `BroadcastStats`): the crate has no
/// logging facade, so failures are exposed for the host's metrics instead of being logged.
/// Per process; contains no ids, tenants or payloads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditStats {
    /// Entries that could not be queued or persisted (includes `timed_out`).
    pub failures: usize,
    /// Dispatches cancelled after the 5 s limit (queue backends only).
    pub timed_out: usize,
    /// Events dropped because `max_pending` batches were already in flight.
    pub dropped: usize,
    /// Batches accepted and not finished.
    pub pending: usize,
}

/// Decrements `pending` when a batch finishes, panics or is dropped unrun.
struct PendingGuard(Arc<ListenerInner>);

impl ListenerInner {
    fn new(
        registry: TableRegistry,
        settings: AuditSettings,
        queue: Arc<dyn AuditQueue>,
        filter: Option<Arc<dyn AuditLogFilter>>,
    ) -> Self {
        let slots = (settings.max_pending > 0)
            .then(|| Arc::new(tokio::sync::Semaphore::new(settings.max_pending)));
        Self {
            registry,
            settings,
            queue,
            filter,
            failures: AtomicUsize::new(0),
            timed_out: Arc::new(AtomicUsize::new(0)),
            dropped: AtomicUsize::new(0),
            slots,
            pending: AtomicUsize::new(0),
            idle: tokio::sync::Notify::new(),
        }
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.0.pending.fetch_sub(1, Ordering::SeqCst);
        self.0.idle.notify_waiters();
    }
}

/// PHP `LogRecordAuditListener`: audits create / update / delete / restore / upsert / bulk
/// writes by dispatching an [`AuditLogJob`] per committed event.
#[derive(Clone)]
pub struct LogRecordAuditListener {
    inner: Arc<ListenerInner>,
}

impl LogRecordAuditListener {
    pub fn new(
        registry: TableRegistry,
        settings: AuditSettings,
        queue: Arc<dyn AuditQueue>,
    ) -> Self {
        Self {
            inner: Arc::new(ListenerInner::new(registry, settings, queue, None)),
        }
    }

    /// Installs the admission policy (PHP `audit.filter`). Call before sharing the listener:
    /// the returned listener has fresh counters, so batches the old one accepted are not
    /// part of its `flush`.
    #[must_use]
    pub fn with_filter(self, filter: Arc<dyn AuditLogFilter>) -> Self {
        let old = &self.inner;
        Self {
            inner: Arc::new(ListenerInner::new(
                old.registry.clone(),
                old.settings.clone(),
                old.queue.clone(),
                Some(filter),
            )),
        }
    }

    /// Entries that could not be queued or persisted (a failure never reaches the write).
    pub fn failure_count(&self) -> usize {
        self.inner.failures.load(Ordering::SeqCst)
    }

    /// Counters for the host's metrics (see [`AuditStats`]).
    pub fn stats(&self) -> AuditStats {
        AuditStats {
            failures: self.inner.failures.load(Ordering::SeqCst),
            timed_out: self.inner.timed_out.load(Ordering::SeqCst),
            dropped: self.inner.dropped.load(Ordering::SeqCst),
            pending: self.inner.pending.load(Ordering::SeqCst),
        }
    }

    /// Waits until every batch accepted so far has finished: call it on graceful shutdown
    /// (after the server stopped accepting writes, before the process exits) so queued audit
    /// entries are not lost, and in tests instead of sleeping. Batches are independent tasks:
    /// the order entries reach the store in is not guaranteed across writes.
    pub async fn flush(&self) {
        loop {
            let notified = self.inner.idle.notified();
            if self.inner.pending.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }

    /// The job for `event`, or `None` when nothing should be audited: the audit table
    /// itself, a table with `disable_audit_log`, a nested child, an excluded event, an
    /// update that changed nothing visible, or a filter that refuses.
    pub fn plan(&self, event: &RecordEvent, context: &AuditContext) -> Option<AuditLogJob> {
        self.inner.plan(event, context)
    }

    async fn dispatch_all(
        inner: Arc<ListenerInner>,
        events: Vec<RecordEvent>,
        context: AuditContext,
    ) {
        for event in events {
            let planned =
                std::panic::catch_unwind(AssertUnwindSafe(|| inner.plan(&event, &context)));
            let job = match planned {
                Ok(Some(job)) => job,
                Ok(None) => continue,
                Err(_) => {
                    inner.failures.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
            };
            let queue = inner.queue.clone();
            let timeouts = inner.timed_out.clone();
            // `timeout` needs a tokio runtime; without one (the inline fallback of
            // `spawn_detached`) the entry is dispatched with no timeout. A queue backend gets
            // the short limit; an inline store write the long task bound (a hung store must
            // free its slot, a slow one must not be cancelled mid-insert).
            let limit = if queue.time_boxed() {
                Some(DISPATCH_TIMEOUT)
            } else {
                (inner.settings.task_timeout_secs > 0)
                    .then(|| std::time::Duration::from_secs(inner.settings.task_timeout_secs))
            }
            .filter(|_| tokio::runtime::Handle::try_current().is_ok());
            let outcome = CatchUnwind(Box::pin(async move {
                match limit {
                    Some(limit) => tokio::time::timeout(limit, queue.dispatch(job))
                        .await
                        .unwrap_or_else(|_| {
                            timeouts.fetch_add(1, Ordering::SeqCst);
                            Err(SpApiError::new(
                                500,
                                HttpErrorCode::InternalServerError,
                                "audit dispatch timed out",
                            ))
                        }),
                    None => queue.dispatch(job).await,
                }
            }))
            .await;
            if !matches!(outcome, Ok(Ok(()))) {
                inner.failures.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

impl ListenerInner {
    fn plan(&self, event: &RecordEvent, context: &AuditContext) -> Option<AuditLogJob> {
        if !self.settings.enabled {
            return None;
        }
        let (table, id, record, tenant_id, kind, previous, restored) = match event {
            // A summary for the realtime broadcast; its rows are audited one by one.
            RecordEvent::RecordsUpserted { .. } => return None,
            RecordEvent::RecordCreated {
                table,
                id,
                record,
                tenant_id,
                nested,
            } => {
                if *nested {
                    return None;
                }
                (
                    table,
                    id,
                    record,
                    tenant_id,
                    AuditEvent::Created,
                    None,
                    false,
                )
            }
            RecordEvent::RecordUpdated {
                table,
                id,
                record,
                tenant_id,
                previous,
            } => (
                table,
                id,
                record,
                tenant_id,
                AuditEvent::Updated,
                previous.as_ref(),
                false,
            ),
            RecordEvent::RecordDeleted {
                table,
                id,
                record,
                tenant_id,
            }
            | RecordEvent::RecordForceDeleted {
                table,
                id,
                record,
                tenant_id,
            } => (
                table,
                id,
                record,
                tenant_id,
                AuditEvent::Deleted,
                None,
                false,
            ),
            // PHP records a restore as an `updated` entry carrying the restored row.
            RecordEvent::RecordRestored {
                table,
                id,
                record,
                tenant_id,
            } => (
                table,
                id,
                record,
                tenant_id,
                AuditEvent::Updated,
                None,
                true,
            ),
        };
        if table == AUDIT_LOGS_TABLE || table == &self.settings.table {
            return None;
        }
        let schema = self.registry.get(table).ok();
        if schema.is_some_and(|schema| schema.disable_audit_log) {
            return None;
        }
        if self.settings.excludes_event(kind.as_str())
            || (restored && self.settings.excludes_event("restored"))
        {
            return None;
        }

        let current = sanitize_snapshot(record, schema, &self.settings);
        let before = previous.map(|row| sanitize_snapshot(row, schema, &self.settings));
        let (old_data, new_data) = match kind {
            AuditEvent::Created => (None, Some(current)),
            AuditEvent::Deleted => (Some(current), None),
            _ => {
                let old = before.unwrap_or_default();
                // PHP `hasDataChanges`: both sides empty is nothing, one side empty is a change.
                if old.is_empty() && current.is_empty() {
                    return None;
                }
                if !old.is_empty() && !current.is_empty() {
                    let changed = changed_fields(&old, &current);
                    if changed.is_empty() {
                        return None;
                    }
                    if self.settings.store_diff_only {
                        let pk = schema.map_or("id", |schema| schema.primary_key.as_str());
                        let keep = |data: &Map<String, Value>| -> Map<String, Value> {
                            data.iter()
                                .filter(|(key, _)| key.as_str() == pk || changed.contains(key))
                                .map(|(key, value)| (key.clone(), value.clone()))
                                .collect()
                        };
                        (Some(keep(&old)), Some(keep(&current)))
                    } else {
                        (Some(old), Some(current))
                    }
                } else {
                    (
                        (!old.is_empty()).then_some(old),
                        (!current.is_empty()).then_some(current),
                    )
                }
            }
        };

        let tenant = tenant_id
            .clone()
            .or_else(|| context.tenant_id.clone())
            .or_else(|| {
                let column = schema?.tenant_column.as_deref()?;
                record
                    .get(column)
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        let mut audit_context = context.clone();
        audit_context.tenant_id.clone_from(&tenant);

        if matches!(
            kind,
            AuditEvent::Created | AuditEvent::Updated | AuditEvent::Deleted
        ) {
            let audit_data = json!({
                "id": id,
                "old_data": old_data,
                "new_data": new_data,
            });
            if !AuditLogFilterService::should_log(
                self.filter.as_ref(),
                kind,
                table,
                &audit_data,
                &audit_context,
            ) {
                return None;
            }
        }

        Some(AuditLogJob {
            event: kind,
            entity_name: table.clone(),
            entity_type: table.clone(),
            entity_id: entity_id_text(id),
            old_data: old_data.map(Value::Object),
            new_data: new_data.map(Value::Object),
            subject: None,
            recap: None,
            tenant_id: tenant,
            user_id: context.actor_id.clone(),
            ip_address: context.ip_address.clone(),
            user_agent: context.user_agent.clone(),
            request_id: context.request_id.clone(),
            restored,
        })
    }
}

impl AuditObserver for LogRecordAuditListener {
    fn table(&self) -> String {
        self.inner.settings.table.clone()
    }

    fn observe(&self, events: Vec<RecordEvent>, context: AuditContext) -> BoxFuture<'static, ()> {
        let inner = self.inner.clone();
        // Accepted synchronously (before the task is spawned) so `flush` sees it.
        inner.pending.fetch_add(1, Ordering::SeqCst);
        let guard = PendingGuard(inner.clone());
        Box::pin(async move {
            // Backpressure: wait (bounded) for one of `max_pending` slots; only a batch that
            // finds none within `enqueue_wait_ms` is dropped, and counted.
            let _slot = match &inner.slots {
                None => None,
                Some(slots) => {
                    let wait = std::time::Duration::from_millis(inner.settings.enqueue_wait_ms);
                    let acquired =
                        if !wait.is_zero() && tokio::runtime::Handle::try_current().is_ok() {
                            tokio::time::timeout(wait, slots.clone().acquire_owned())
                                .await
                                .ok()
                                .and_then(Result::ok)
                        } else {
                            slots.clone().try_acquire_owned().ok()
                        };
                    match acquired {
                        Some(slot) => Some(slot),
                        None => {
                            inner.dropped.fetch_add(events.len(), Ordering::SeqCst);
                            drop(guard);
                            return;
                        }
                    }
                }
            };
            Self::dispatch_all(inner, events, context).await;
            drop(guard);
        })
    }
}

// ---------------------------------------------------------------------------
// Labels (PHP generateLabel / getAuditTitle / getAuditSubject / generateRecap)
// ---------------------------------------------------------------------------

/// PHP `generateLabel`: `invoice_items` / `invoiceItems` => `Invoice Items`.
pub fn generate_label(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let is_upper = |c: char| c.is_ascii_uppercase();
    let is_low = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let mut words: Vec<String> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if is_upper(c) {
            let mut run = 1;
            while i + run < chars.len() && is_upper(chars[i + run]) {
                run += 1;
            }
            let next_is_low = chars.get(i + run).is_some_and(|c| is_low(*c));
            if run >= 2 && next_is_low {
                words.push(chars[i..i + run - 1].iter().collect());
                i += run - 1;
            } else if run == 1 && next_is_low {
                let mut end = i + 1;
                while end < chars.len() && is_low(chars[end]) {
                    end += 1;
                }
                words.push(chars[i..end].iter().collect());
                i = end;
            } else {
                words.push(chars[i..i + run].iter().collect());
                i += run;
            }
        } else if is_low(c) {
            let mut end = i;
            while end < chars.len() && is_low(chars[end]) {
                end += 1;
            }
            words.push(chars[i..end].iter().collect());
            i = end;
        } else {
            i += 1;
        }
    }
    words
        .iter()
        .map(|word| {
            let lower = word.to_ascii_lowercase();
            let mut letters = lower.chars();
            letters
                .next()
                .map(|first| first.to_ascii_uppercase().to_string() + letters.as_str())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn entity_label(settings: &AuditSettings, table: &str) -> String {
    settings
        .entity_labels
        .get(table)
        .cloned()
        .unwrap_or_else(|| generate_label(table))
}

fn event_label(event: AuditEvent) -> &'static str {
    match event {
        AuditEvent::Created => "created",
        AuditEvent::Updated => "updated",
        AuditEvent::Deleted => "deleted",
        AuditEvent::Login => "logged in",
        AuditEvent::Logout => "logged out",
        AuditEvent::FailedLogin => "failed to log in",
        AuditEvent::Get => "",
    }
}

fn audit_title(settings: &AuditSettings, event: AuditEvent, table: &str) -> String {
    let entity = match event {
        AuditEvent::Login | AuditEvent::Logout | AuditEvent::FailedLogin => String::new(),
        _ => entity_label(settings, table),
    };
    format!("{} {entity}", generate_label(event_label(event)))
        .trim()
        .to_owned()
}

fn audit_subject(settings: &AuditSettings, data: &Map<String, Value>) -> String {
    settings
        .subject_fields
        .iter()
        .find_map(|field| data.get(field).filter(|value| !value.is_null()))
        .map(|value| generate_label(&value_text(value)))
        .unwrap_or_default()
}

fn audit_recap(
    settings: &AuditSettings,
    event: AuditEvent,
    table: &str,
    old: &Map<String, Value>,
    new: &Map<String, Value>,
    pk: &str,
) -> String {
    let entity = entity_label(settings, table);
    let action = match event {
        AuditEvent::Created => "Created",
        AuditEvent::Updated => "Updated",
        AuditEvent::Deleted => "Deleted",
        AuditEvent::Login => "Logged in",
        AuditEvent::Logout => "Logged out",
        AuditEvent::FailedLogin => "Failed login",
        AuditEvent::Get => return String::new(),
    };
    if event != AuditEvent::Updated {
        return format!("{action} {entity}").trim().to_owned();
    }
    let mut labels: Vec<String> = Vec::new();
    for (key, new_value) in new {
        let Some(old_value) = old.get(key).filter(|value| !value.is_null()) else {
            continue;
        };
        if key == pk
            || key == "id"
            || settings.excludes_attribute(key)
            || old_value.is_array()
            || old_value.is_object()
            || new_value.is_array()
            || new_value.is_object()
            || !values_differ(old_value, new_value)
        {
            continue;
        }
        let label = settings
            .main_field_labels
            .get(key)
            .cloned()
            .unwrap_or_else(|| generate_label(key));
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    if labels.is_empty() {
        return String::new();
    }
    let max = settings.recap_max_fields;
    if max > 0 && labels.len() > max {
        let remaining = labels.len() - max;
        labels.truncate(max);
        labels.push(format!("and {remaining} more"));
    }
    let details = labels.join(", ");
    if entity.is_empty() {
        format!("{action}: {details}")
    } else {
        format!("{action} {entity}: {details}")
    }
}

fn data_type(old: &Value, new: &Value) -> &'static str {
    let value = if new.is_null() { old } else { new };
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_f64() => "float",
        Value::Number(_) => "integer",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::String(_) => "string",
    }
}

fn change_type(old: &Value, new: &Value) -> &'static str {
    match (old.is_null(), new.is_null()) {
        (true, false) => "created",
        (false, true) => "deleted",
        (false, false) => "updated",
        (true, true) => "unchanged",
    }
}

// ---------------------------------------------------------------------------
// AuditLogService
// ---------------------------------------------------------------------------

/// Filters of `stats` (PHP `getAuditStats`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatsFilters {
    /// Inclusive lower bound on `created_at` (`start_date`).
    pub start_date: Option<String>,
    /// Inclusive upper bound on `created_at` (`end_date`).
    pub end_date: Option<String>,
    pub user_id: Option<String>,
    pub entity_type: Option<String>,
    pub event: Option<String>,
}

/// PHP `AuditLogService`: persists entries and answers the statistics and field-history
/// reads. Reads always go through the audit table's own tenant scope.
#[derive(Clone)]
pub struct AuditLogService<S: RecordStore = InMemoryRecordStore> {
    store: S,
    registry: TableRegistry,
    settings: Arc<AuditSettings>,
    /// Trusted reads of `sp_audit_logs` (no audit observer, no cache).
    reader: RecordService<S>,
}

impl<S: RecordStore + Clone + 'static> AuditLogService<S> {
    pub fn new(store: S, registry: TableRegistry, settings: AuditSettings) -> Self {
        let reader = RecordService::new(store.clone(), registry.clone());
        Self {
            store,
            registry,
            settings: Arc::new(settings),
            reader,
        }
    }

    pub fn settings(&self) -> &AuditSettings {
        &self.settings
    }

    /// The tenant column of `sp_audit_logs`, when tenancy is on.
    pub fn tenant_column(&self) -> Option<String> {
        self.registry
            .get(&self.settings.table)
            .ok()
            .and_then(|schema| schema.tenant_column.clone())
    }

    fn audit_schema(&self) -> Result<TableSchema, SpApiError> {
        self.registry.get(&self.settings.table).cloned()
    }

    /// Writes the entry of `job` (PHP `handleAuditDataEntry` / `createAuditLogEntry`):
    /// redacts again, builds title / subject / recap / metadata and inserts the row.
    pub async fn persist(&self, job: AuditLogJob) -> Result<(), SpApiError> {
        if !self.settings.enabled {
            return Ok(());
        }
        let audit_schema = self.audit_schema()?;
        let entity_schema = self.registry.get(&job.entity_type).ok();
        let old = sanitize_snapshot(
            job.old_data.as_ref().unwrap_or(&Value::Null),
            entity_schema,
            &self.settings,
        );
        let new = sanitize_snapshot(
            job.new_data.as_ref().unwrap_or(&Value::Null),
            entity_schema,
            &self.settings,
        );
        // A job whose snapshots were shortened by the planner can no longer be diffed.
        if job.event == AuditEvent::Updated && old.is_empty() && new.is_empty() {
            return Ok(());
        }
        if job.event == AuditEvent::Updated
            && !old.is_empty()
            && !new.is_empty()
            && changed_fields(&old, &new).is_empty()
        {
            return Ok(());
        }
        let pk = entity_schema.map_or("id", |schema| schema.primary_key.as_str());

        // A restore carries the whole row as `new_data`: that is not a change of every field.
        let changed = if job.restored {
            Vec::new()
        } else {
            changed_fields(&old, &new)
        };
        let now = crate::query::datetime::now_utc();
        let previous = if changed.is_empty() || job.event != AuditEvent::Updated {
            None
        } else {
            self.previous_entry(&job).await
        };
        // The diff, field changes, subject and recap are derived from the full (redacted)
        // snapshots; only what is *stored* is shortened, so truncation can never invent or
        // hide a changed field.
        let (stored_old, stored_new, truncated) = {
            let (old, new, capped) = cap_payloads(
                Some(old.clone()),
                Some(new.clone()),
                self.settings.max_payload_bytes,
            );
            (old.unwrap_or_default(), new.unwrap_or_default(), capped)
        };
        let is_create = job.event == AuditEvent::Created;
        let mut field_changes = Map::new();
        for field in &changed {
            let mut old_value = old.get(field).cloned().unwrap_or(Value::Null);
            let mut new_value = new.get(field).cloned().unwrap_or(Value::Null);
            if truncated {
                old_value = shorten_value(old_value);
                new_value = shorten_value(new_value);
            }
            field_changes.insert(
                field.clone(),
                json!({
                    "old_value": old_value,
                    "new_value": new_value,
                    "data_type": data_type(&old_value, &new_value),
                    "change_type": change_type(&old_value, &new_value),
                    "changed_at": now,
                    "previous_change": if is_create { Value::Null } else {
                        previous_change(previous.as_ref(), field)
                    },
                    "change_count": previous_change_count(previous.as_ref(), field) + 1,
                    "previous_user": previous_user(previous.as_ref(), field),
                }),
            );
        }
        let mut metadata = json!({
            "field_changes": field_changes,
            "change_summary": {
                "total_fields_changed": changed.len(),
                "change_type": job.event.as_str(),
                "user_agent": job.user_agent.clone().unwrap_or_else(|| "unknown".to_owned()),
                "ip_address": job.ip_address.clone().unwrap_or_else(|| "unknown".to_owned()),
            },
            "user_id": job.user_id,
        });
        if job.restored {
            metadata["restored"] = json!(true);
        }
        if truncated {
            metadata["payload_truncated"] = json!(true);
        }

        let title = audit_title(&self.settings, job.event, &job.entity_type);
        let subject = job
            .subject
            .clone()
            .filter(|subject| !subject.trim().is_empty())
            .unwrap_or_else(|| {
                let source = if new.is_empty() { &old } else { &new };
                let subject = audit_subject(&self.settings, source);
                if !subject.is_empty() {
                    return subject;
                }
                let label = entity_label(&self.settings, &job.entity_type);
                match &job.entity_id {
                    Some(id) => format!("{label} #{id}").trim().to_owned(),
                    None => label,
                }
            });
        let recap = job
            .recap
            .clone()
            .filter(|recap| !recap.trim().is_empty())
            .unwrap_or_else(|| {
                if job.restored {
                    return format!(
                        "Restored {}",
                        entity_label(&self.settings, &job.entity_type)
                    )
                    .trim()
                    .to_owned();
                }
                let recap =
                    audit_recap(&self.settings, job.event, &job.entity_type, &old, &new, pk);
                if recap.is_empty() {
                    title.clone()
                } else {
                    recap
                }
            });

        let as_json = |data: Map<String, Value>| {
            if data.is_empty() {
                Value::Null
            } else {
                Value::Object(data)
            }
        };
        let mut row = Map::new();
        row.insert("title".into(), json!(title));
        row.insert("old_data".into(), as_json(stored_old));
        row.insert("new_data".into(), as_json(stored_new));
        row.insert("recap".into(), json!(recap));
        row.insert("subject".into(), json!(subject));
        row.insert("user_id".into(), json!(job.user_id));
        row.insert("entity_type".into(), json!(job.entity_type));
        row.insert("entity_id".into(), json!(job.entity_id));
        row.insert("entity_name".into(), json!(job.entity_name));
        row.insert("event".into(), json!(job.event.as_str()));
        row.insert("metadata".into(), metadata);
        row.insert("ip_address".into(), json!(job.ip_address));
        row.insert("user_agent".into(), json!(job.user_agent));
        row.insert("request_id".into(), json!(job.request_id));
        if let Some(column) = &audit_schema.tenant_column {
            row.insert(column.clone(), json!(job.tenant_id));
        }

        let mut tx = self.store.begin_tx().await?;
        match self.store.insert(&mut tx, &audit_schema, row).await {
            Ok(_) => self.store.commit(tx).await,
            Err(error) => {
                let _ = self.store.rollback(tx).await;
                Err(error)
            }
        }
    }

    /// The newest entry already stored for the job's entity (PHP `getPreviousAuditEntry`),
    /// read inside the job's tenant. A store error is "no previous entry": the history
    /// counters are a convenience and must not stop the entry from being written.
    async fn previous_entry(&self, job: &AuditLogJob) -> Option<Value> {
        let entity_id = job.entity_id.as_deref()?;
        let filters = vec![
            ("entity_type".to_owned(), format!("eq.{}", job.entity_type)),
            ("entity_id".to_owned(), format!("eq.{entity_id}")),
        ];
        let tenant = job.tenant_id.as_deref();
        let opts = WriteOptions {
            tenant_enabled: tenant.is_some() || self.tenant_column().is_some(),
            tenant_id: tenant.map(str::to_owned),
            ..WriteOptions::trusted()
        };
        // One row, newest by `created_at` as PHP orders it (ids are not chronological for
        // UUIDs); the store breaks a tie by primary key.
        let mut params: Vec<(&str, &str)> = vec![
            ("sortby", "created_at"),
            ("order", "desc"),
            ("per_page", "1"),
            ("total", "false"),
            ("select", "id,metadata,created_at,user_id"),
        ];
        for (key, value) in &filters {
            params.push((key.as_str(), value.as_str()));
        }
        let page = self
            .reader
            .list(
                &self.settings.table,
                &params,
                &opts,
                &ListOptions::default(),
            )
            .await
            .ok()?;
        page.rows.into_iter().next()
    }

    /// Every row matching `filters` (newest first), read page by page from the audit table
    /// pinned to `tenant`.
    async fn scan(
        &self,
        tenant: Option<&str>,
        filters: &[(String, String)],
        select: Option<&str>,
        cap: usize,
    ) -> Result<Vec<Value>, SpApiError> {
        let opts = WriteOptions {
            tenant_enabled: tenant.is_some() || self.tenant_column().is_some(),
            tenant_id: tenant.map(str::to_owned),
            ..WriteOptions::trusted()
        };
        let list_opts = ListOptions::default();
        let mut rows: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut params: Vec<(&str, &str)> = vec![
                ("sortby", "id"),
                ("order", "desc"),
                ("per_page", SCAN_PAGE),
                ("total", "false"),
            ];
            if let Some(select) = select {
                params.push(("select", select));
            }
            for (key, value) in filters {
                params.push((key.as_str(), value.as_str()));
            }
            if let Some(cursor) = &cursor {
                params.push(("cursor", cursor.as_str()));
            }
            let page = self
                .reader
                .list(&self.settings.table, &params, &opts, &list_opts)
                .await?;
            rows.extend(page.rows);
            if rows.len() >= cap {
                rows.truncate(cap);
                break;
            }
            match page.meta.next_cursor {
                Some(next) if !next.is_empty() && Some(&next) != cursor.as_ref() => {
                    cursor = Some(next);
                }
                _ => break,
            }
        }
        Ok(rows)
    }

    /// PHP `getAuditStats`: counts by event, user and entity type. Rows of an entity type in
    /// `hidden_entities` are left out (the caller may not read them).
    pub async fn stats(
        &self,
        filters: &StatsFilters,
        tenant: Option<&str>,
        readable_entities: Option<&BTreeSet<String>>,
    ) -> Result<Value, SpApiError> {
        let mut query: Vec<(String, String)> = Vec::new();
        let mut created_at = |op: &str, value: &str| {
            query.push(("created_at".to_owned(), format!("{op}.{value}")));
        };
        if let Some(start) = &filters.start_date {
            created_at("date_gte", start);
        }
        if let Some(end) = &filters.end_date {
            created_at("date_lte", end);
        }
        if let Some(user) = &filters.user_id {
            query.push(("user_id".to_owned(), format!("eq.{user}")));
        }
        if let Some(entity) = &filters.entity_type {
            query.push((
                "entity_type".to_owned(),
                format!("eq.{}", table_name_from_entity_type(entity)),
            ));
        } else if let Some(allowed) = readable_entities {
            // Allow-list pushed into the read, so the row cap counts readable rows only.
            query.push(("entity_type".to_owned(), entity_type_filter(allowed)));
        }
        if let Some(event) = &filters.event {
            query.push(("event".to_owned(), format!("eq.{event}")));
        }
        let cap = self.settings.stats_max_rows.max(1);
        let mut rows = self
            .scan(
                tenant,
                &query,
                Some("id,event,user_id,entity_type"),
                cap + 1,
            )
            .await?;
        let truncated = rows.len() > cap;
        rows.truncate(cap);

        let mut total = 0u64;
        let mut by_event: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_user: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_entity: BTreeMap<String, u64> = BTreeMap::new();
        for row in &rows {
            let entity = row.get("entity_type").and_then(Value::as_str);
            // Allow-list: an unknown, unregistered or null entity type is never counted.
            if readable_entities
                .is_some_and(|allowed| !entity.is_some_and(|entity| allowed.contains(entity)))
            {
                continue;
            }
            total += 1;
            if let Some(event) = row.get("event").and_then(Value::as_str) {
                *by_event.entry(event.to_owned()).or_default() += 1;
            }
            if let Some(user) = row.get("user_id").filter(|user| !user.is_null()) {
                *by_user.entry(value_text(user)).or_default() += 1;
            }
            if let Some(entity) = entity {
                *by_entity.entry(entity.to_owned()).or_default() += 1;
            }
        }
        let mut stats = json!({
            "total": total,
            "by_event": by_event,
            "by_user": by_user,
            "by_entity": by_entity,
        });
        if truncated {
            // Only the newest `stats_max_rows` rows were counted.
            stats["truncated"] = json!(true);
            stats["max_rows"] = json!(cap);
        }
        Ok(stats)
    }

    fn field_is_hidden(&self, entity_type: &str, field: &str) -> bool {
        let table = table_name_from_entity_type(entity_type);
        let schema = self.registry.get(&table).ok();
        self.settings.excludes_attribute(field)
            || schema.is_some_and(|schema| schema.is_hidden_column(field))
    }

    /// PHP `getFieldTimeline`: the changes of one field of one entity, newest first. A hidden
    /// or excluded field has no timeline.
    pub async fn field_timeline(
        &self,
        entity_type: &str,
        entity_id: &str,
        field: &str,
        limit: usize,
        tenant: Option<&str>,
    ) -> Result<Vec<Value>, SpApiError> {
        if self.field_is_hidden(entity_type, field) {
            return Ok(Vec::new());
        }
        let table = table_name_from_entity_type(entity_type);
        let limit = limit.clamp(1, MAX_TIMELINE_LIMIT);
        let filters = vec![
            ("entity_type".to_owned(), format!("eq.{table}")),
            ("entity_id".to_owned(), format!("eq.{entity_id}")),
        ];
        let rows = self
            .scan(tenant, &filters, None, MAX_TIMELINE_LIMIT.saturating_mul(4))
            .await?;
        let mut timeline = Vec::new();
        for row in rows {
            // A row whose snapshots were shortened keeps the real (shortened) values of the
            // changed fields in `field_changes`: the snapshots may be a marker, or have two
            // different long values cut to the same prefix.
            let truncated_row = row.get("metadata").is_some_and(|metadata| {
                metadata.get("payload_truncated") == Some(&Value::Bool(true))
            });
            let truncated_change = row
                .get("metadata")
                .and_then(|metadata| metadata.get("field_changes"))
                .and_then(|changes| changes.get(field))
                .filter(|_| truncated_row);
            if truncated_row && truncated_change.is_none() {
                // Not one of the changed fields (or a marker's own keys): no entry.
                continue;
            }
            let (old, new) = match truncated_change {
                Some(change) => (
                    change.get("old_value").unwrap_or(&Value::Null),
                    change.get("new_value").unwrap_or(&Value::Null),
                ),
                None => (
                    row.get("old_data")
                        .and_then(|data| data.get(field))
                        .unwrap_or(&Value::Null),
                    row.get("new_data")
                        .and_then(|data| data.get(field))
                        .unwrap_or(&Value::Null),
                ),
            };
            // A restore entry carries the whole row, it is not a change of this field.
            if row
                .get("metadata")
                .and_then(|metadata| metadata.get("restored"))
                == Some(&Value::Bool(true))
            {
                continue;
            }
            let created = row.get("event").and_then(Value::as_str) == Some("created");
            if values_differ(old, new) || truncated_change.is_some() || (created && !new.is_null())
            {
                timeline.push(json!({
                    "audit_log_id": row.get("id").cloned().unwrap_or(Value::Null),
                    "event": row.get("event").cloned().unwrap_or(Value::Null),
                    "user_id": row.get("user_id").cloned().unwrap_or(Value::Null),
                    "created_at": row.get("created_at").cloned().unwrap_or(Value::Null),
                    "old_value": old,
                    "new_value": new,
                }));
                if timeline.len() >= limit {
                    break;
                }
            }
        }
        Ok(timeline)
    }

    /// PHP `getFieldStats`: aggregated changes of one field of one entity.
    pub async fn field_stats(
        &self,
        entity_type: &str,
        entity_id: &str,
        field: &str,
        tenant: Option<&str>,
    ) -> Result<Value, SpApiError> {
        let timeline = self
            .field_timeline(entity_type, entity_id, field, MAX_TIMELINE_LIMIT, tenant)
            .await?;
        let mut users: BTreeMap<String, u64> = BTreeMap::new();
        let mut values: BTreeMap<String, u64> = BTreeMap::new();
        for entry in &timeline {
            if let Some(user) = entry.get("user_id").filter(|user| !user.is_null()) {
                *users.entry(value_text(user)).or_default() += 1;
            }
            let new = &entry["new_value"];
            let key = match new {
                Value::Bool(true) => "1".to_owned(),
                Value::Bool(false) => String::new(),
                Value::String(_) | Value::Number(_) => value_text(new),
                other => other.to_string(),
            };
            if !key.is_empty() && key != "null" {
                *values.entry(key).or_default() += 1;
            }
        }
        Ok(json!({
            "total_changes": timeline.len(),
            "changed_by_users": users,
            "value_frequency": values,
            "current_value": timeline.first().map_or(Value::Null, |entry| entry["new_value"].clone()),
            "first_changed_at": timeline.last().map_or(Value::Null, |entry| entry["created_at"].clone()),
            "last_changed_at": timeline.first().map_or(Value::Null, |entry| entry["created_at"].clone()),
        }))
    }
}

fn previous_field_meta<'a>(previous: Option<&'a Value>, field: &str) -> Option<&'a Value> {
    previous?.get("metadata")?.get("field_changes")?.get(field)
}

/// PHP `previous_change`: when the field last changed, else when the entity was last audited.
fn previous_change(previous: Option<&Value>, field: &str) -> Value {
    previous_field_meta(previous, field)
        .and_then(|meta| meta.get("changed_at"))
        .filter(|at| !at.is_null())
        .or_else(|| previous.and_then(|row| row.get("created_at")))
        .cloned()
        .unwrap_or(Value::Null)
}

/// PHP `change_count`: how many entries already changed this field, plus the caller adds one.
fn previous_change_count(previous: Option<&Value>, field: &str) -> u64 {
    previous_field_meta(previous, field)
        .and_then(|meta| meta.get("change_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

/// PHP `previous_user` (`user_{id}` of the previous entry's actor).
fn previous_user(previous: Option<&Value>, field: &str) -> Value {
    previous_field_meta(previous, field)
        .and_then(|meta| meta.get("previous_user"))
        .filter(|user| !user.is_null())
        .cloned()
        .or_else(|| {
            previous
                .and_then(|row| row.get("user_id"))
                .filter(|user| !user.is_null())
                .map(|user| json!(format!("user_{}", value_text(user))))
        })
        .unwrap_or(Value::Null)
}

/// PHP `getTableNameFromEntityType`: a table name stays, a class path (`App\Models\Invoice`)
/// becomes the plural snake case of its basename.
pub fn table_name_from_entity_type(entity_type: &str) -> String {
    use laravel::str::Str;
    match entity_type.rsplit_once('\\') {
        None => entity_type.to_owned(),
        Some((_, basename)) => basename.snake().plural(),
    }
}

// ---------------------------------------------------------------------------
// RPC functions (AuditLogController)
// ---------------------------------------------------------------------------

fn tenant_mismatch() -> SpApiError {
    SpApiError::new(
        403,
        HttpErrorCode::PermissionDenied,
        "Forbidden. The tenant does not match the request tenant.",
    )
}

/// The tenant every audit read is pinned to (PHP `resolveAuditTenantId`): the request tenant;
/// a `tenant_id` parameter may repeat it but never switch it.
fn resolve_tenant<S: RecordStore + Clone + 'static>(
    service: &AuditLogService<S>,
    ctx: &RpcContext,
) -> Result<Option<String>, SpApiError> {
    let Some(column) = service.tenant_column() else {
        return Ok(None);
    };
    let tenant = ctx.tenant.0.clone();
    if let Some(supplied) = ctx.input(&column).map(|value| value_text(&value))
        && !supplied.is_empty()
        && tenant.as_deref() != Some(supplied.as_str())
    {
        return Err(tenant_mismatch());
    }
    Ok(tenant)
}

fn principal_of(ctx: &RpcContext) -> Option<AuthenticatedPrincipal> {
    ctx.user.as_ref().map(|user| AuthenticatedPrincipal {
        id: user.id.clone(),
    })
}

/// The allow-list of entity types whose audit rows `principal` may read: registered tables
/// with `read` enabled and allowed for them and no own-records restriction (the trail cannot
/// tell which entity rows are theirs). Anything else, including an unregistered or null
/// entity type, is not readable. Computed once per call.
pub async fn readable_entity_types(
    access: &crate::auth::AccessControl,
    registry: &TableRegistry,
    principal: Option<&AuthenticatedPrincipal>,
    tenant: Option<&str>,
    audit_table: &str,
) -> Result<BTreeSet<String>, SpApiError> {
    let mut readable = BTreeSet::new();
    for schema in registry.tables() {
        if schema.name == audit_table || !schema.can_read {
            continue;
        }
        if access
            .authorize_action(schema, Action::Read, principal, tenant)
            .await
            .is_ok()
            && access
                .own_records_scope(schema, principal, tenant)
                .await?
                .is_none()
        {
            readable.insert(schema.name.clone());
        }
    }
    Ok(readable)
}

/// The `entity_type` filter that admits exactly `allowed` (matches nothing when empty).
pub fn entity_type_filter(allowed: &BTreeSet<String>) -> String {
    if allowed.is_empty() {
        return "eq.__no_readable_entity__".to_owned();
    }
    format!(
        "in.({})",
        allowed.iter().cloned().collect::<Vec<_>>().join(",")
    )
}

/// Whether the caller may see the audit history of `entity_type` / `entity_id`: the table
/// must be readable for them (`401` / `403` otherwise) and, under an own-records
/// restriction, the entity must be one of their own rows. Anything else answers "no
/// history" so the answer never confirms that a foreign row exists.
async fn may_read_entity(
    ctx: &RpcContext,
    entity_type: &str,
    entity_id: &str,
) -> Result<bool, SpApiError> {
    let Ok(schema) = ctx.records().registry().get(entity_type) else {
        return Ok(false);
    };
    if !schema.can_read {
        return Ok(false);
    }
    let principal = principal_of(ctx);
    let access = ctx.records().access();
    let tenant = ctx.tenant.as_deref();
    access
        .authorize_action(schema, Action::Read, principal.as_ref(), tenant)
        .await?;
    if access
        .own_records_scope(schema, principal.as_ref(), tenant)
        .await?
        .is_none()
    {
        return Ok(true);
    }
    let id = parse_path_id(entity_id, schema);
    // `write_options()` keeps the own-records restriction on: a foreign row is a 404.
    match ctx
        .records()
        .show(&schema.name, &id, &ctx.write_options(), true)
        .await
    {
        Ok(row) => {
            let _ = sanitize::sanitize_record(row, schema, ctx.records().registry());
            Ok(true)
        }
        Err(error) if error.status() == 404 => Ok(false),
        Err(error) => Err(error),
    }
}

fn path_param(ctx: &RpcContext, name: &str) -> String {
    ctx.params.get(name).cloned().unwrap_or_default()
}

async fn stats_fn<S: RecordStore + Clone + 'static>(
    service: AuditLogService<S>,
    ctx: RpcContext,
) -> Result<Value, SpApiError> {
    let tenant = resolve_tenant(&service, &ctx)?;
    let query = |key: &str| {
        ctx.query
            .get(key)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let filters = StatsFilters {
        start_date: query("start_date"),
        end_date: query("end_date"),
        user_id: query("user_id"),
        entity_type: query("entity_type"),
        event: query("event"),
    };
    if let (Some(start), Some(end)) = (&filters.start_date, &filters.end_date)
        && end.as_str() < start.as_str()
    {
        return Err(SpApiError::new(
            422,
            HttpErrorCode::InvalidRequest,
            "end_date must be on or after start_date.",
        ));
    }
    let readable = readable_entity_types(
        ctx.records().access(),
        ctx.records().registry(),
        principal_of(&ctx).as_ref(),
        ctx.tenant.as_deref(),
        &service.settings().table,
    )
    .await?;
    service
        .stats(&filters, tenant.as_deref(), Some(&readable))
        .await
}

async fn timeline_fn<S: RecordStore + Clone + 'static>(
    service: AuditLogService<S>,
    ctx: RpcContext,
) -> Result<Value, SpApiError> {
    let tenant = resolve_tenant(&service, &ctx)?;
    let entity_type = table_name_from_entity_type(&path_param(&ctx, "entityType"));
    let entity_id = path_param(&ctx, "entityId");
    let field = path_param(&ctx, "field");
    let limit = ctx
        .query
        .get("limit")
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_TIMELINE_LIMIT);
    if !may_read_entity(&ctx, &entity_type, &entity_id).await? {
        return Ok(json!([]));
    }
    let timeline = service
        .field_timeline(&entity_type, &entity_id, &field, limit, tenant.as_deref())
        .await?;
    Ok(Value::Array(timeline))
}

async fn field_stats_fn<S: RecordStore + Clone + 'static>(
    service: AuditLogService<S>,
    ctx: RpcContext,
) -> Result<Value, SpApiError> {
    let tenant = resolve_tenant(&service, &ctx)?;
    let entity_type = table_name_from_entity_type(&path_param(&ctx, "entityType"));
    let entity_id = path_param(&ctx, "entityId");
    let field = path_param(&ctx, "field");
    if !may_read_entity(&ctx, &entity_type, &entity_id).await? {
        return Ok(json!({
            "total_changes": 0,
            "changed_by_users": {},
            "value_frequency": {},
            "current_value": null,
            "first_changed_at": null,
            "last_changed_at": null,
        }));
    }
    service
        .field_stats(&entity_type, &entity_id, &field, tenant.as_deref())
        .await
}

/// Registers `stats`, `field-timeline/{entityType}/{entityId}/{field}` and
/// `field-stats/{entityType}/{entityId}/{field}` as functions of `sp_audit_logs`
/// (`GET /{api}/sp_audit_logs/{rpc}/...`). They need authentication (`401` / `10002`) and
/// the [`MANAGE_AUDIT_LOGS`] permission (`403` / `10008`).
pub fn register_rpc<S: RecordStore + Clone + 'static>(
    registry: &mut RpcRegistry,
    service: &AuditLogService<S>,
) {
    let table = service.settings().table.clone();
    let stats = service.clone();
    registry.register_table(
        table.clone(),
        "stats",
        RpcFunction::new(move |ctx| stats_fn(stats.clone(), ctx))
            .methods([Method::GET])
            .pms_name([MANAGE_AUDIT_LOGS])
            .description("Get audit statistics"),
    );
    let timeline = service.clone();
    registry.register_table(
        table.clone(),
        "field-timeline/{entityType}/{entityId}/{field}",
        RpcFunction::new(move |ctx| timeline_fn(timeline.clone(), ctx))
            .methods([Method::GET])
            .pms_name([MANAGE_AUDIT_LOGS])
            .description("Get field timeline"),
    );
    let field_stats = service.clone();
    registry.register_table(
        table,
        "field-stats/{entityType}/{entityId}/{field}",
        RpcFunction::new(move |ctx| field_stats_fn(field_stats.clone(), ctx))
            .methods([Method::GET])
            .pms_name([MANAGE_AUDIT_LOGS])
            .description("Get field statistics"),
    );
}
