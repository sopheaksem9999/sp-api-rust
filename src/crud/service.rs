#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::{OwnedRwLockWriteGuard, RwLock};

use crate::auth::builtin;
use crate::auth::own_records::{CREATE_AUDIT_COLUMNS, stamp_create_audit_columns};
use crate::auth::{
    AccessControl, Action, AuthenticatedPrincipal, OwnRecordsScope, OwnRecordsScopes, forbidden,
};
use crate::cache::{
    CacheAction, CacheKeySpec, CacheRequestContext, InvalidateRecordCacheListener,
    QueryCacheService,
};
use crate::config::SpRecordConfig;
use crate::crud::nested::{NestedChildOp, NestedWriteAuthorizer, NestedWritePlan, WriteAuthorizer};
use crate::crud::sanitize::{sanitize_record, sanitize_row};
use crate::crud::validation::{
    DefaultValidator, RecordPayloadExtractor, RecordValidator, WriteAction, WriteOptions,
    typed_identifier,
};
use crate::error::{HttpErrorCode, SpApiError};
use crate::helpers::{PaginatedQueryPlan, paginate_query_scoped, parse_relation_surface};
use crate::query::aggregates::TrashedMode;
use crate::query::catalog::DbDialect;
use crate::query::cursor::{CursorMeta, CursorOptions, CursorPaginator};
use crate::query::memory_eval::{apply_last_boundary, row_matches, validate_filter};
use crate::query::parser::FilterExpr;
use crate::query::relations::TenantScopedIncludes;
use crate::query::select::{SelectParser, SelectTree};
use crate::schema::{IdType, RelationDef, RelationKind, TableRegistry, TableSchema};
pub use crate::triggers::PublishAction;
use crate::triggers::{RecordEvent, RecordTrigger, TriggerContext, TriggerRegistry};

/// Parsed optimistic concurrency expectation from `If-Match` or the `expected_version` body field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedVersion {
    /// Wildcard `*`: no version check.
    Any,
    /// Exact whole-number version that must match the stored record version.
    Exact(Value),
}

impl ExpectedVersion {
    /// Parses an `If-Match` HTTP header into an [`ExpectedVersion`].
    #[allow(clippy::result_large_err)]
    pub fn from_if_match(header: &str) -> Result<Self, SpApiError> {
        let parsed = parse_if_match(header)?;
        if parsed.as_str() == Some("*") {
            Ok(Self::Any)
        } else {
            Ok(Self::Exact(parsed))
        }
    }
}

/// Parses an `If-Match` header value, matching PHP `HasCrudOperations::payloadWithIfMatch`:
/// only one strong ETag of whole-number digits (`"3"`) or the wildcard `*` is usable.
///
/// Anything else (weak `W/"3"`, unquoted `3`, non-numeric `"abc"`, a list, empty)
/// is a precondition the server cannot honour and is refused with `412 Precondition Failed`.
#[allow(clippy::result_large_err)]
pub fn parse_if_match(header: &str) -> Result<Value, SpApiError> {
    let trimmed = header.trim();
    if trimmed == "*" {
        return Ok(Value::String("*".to_owned()));
    }

    let digits = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .filter(|inner| !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(invalid_if_match)?;
    let version: u64 = digits.parse().map_err(|_| invalid_if_match())?;
    Ok(Value::Number(version.into()))
}

/// Resolves the effective version expectation for a write on `schema`.
///
/// - Tables without a `version_column` skip the check entirely (`Ok(None)`): neither the
///   header nor the body is inspected.
/// - A present `If-Match` must be well-formed (`412` otherwise), even when the body also
///   carries `expected_version`.
/// - A non-null body `expected_version` must be a whole number (integer or digit string),
///   else `422` / `10004`; when valid it takes precedence over the header.
/// - `If-Match: *` adds no check.
#[allow(clippy::result_large_err)]
pub fn resolve_expected_version(
    schema: &TableSchema,
    expected_version: Option<&Value>,
    if_match: Option<&str>,
) -> Result<Option<Value>, SpApiError> {
    if schema.version_column.is_none() {
        return Ok(None);
    }

    let header = if_match.map(ExpectedVersion::from_if_match).transpose()?;

    if let Some(body) = expected_version.filter(|v| !v.is_null()) {
        let whole = match body {
            Value::Number(n) if n.is_i64() || n.is_u64() => Some(body.clone()),
            // Digit strings are normalized to a number so "05" matches a stored 5.
            Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse::<u64>().ok().map(|n| Value::Number(n.into()))
            }
            _ => None,
        };
        return whole.map(Some).ok_or_else(|| {
            SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                "expected_version must be a whole number.",
            )
        });
    }

    Ok(match header {
        Some(ExpectedVersion::Exact(v)) => Some(v),
        Some(ExpectedVersion::Any) | None => None,
    })
}

/// Verifies optimistic concurrency against `current_record` using the body
/// `expected_version` (preferred) or `If-Match`, per [`resolve_expected_version`].
///
/// Returns `412` on malformed `If-Match`, `422` on a non-integer `expected_version`, or
/// `409` (`HttpErrorCode::VersionConflict` `10016`) carrying the sanitized `current_record`
/// (hidden columns and `deleted_at` removed) on version mismatch.
#[allow(clippy::result_large_err)]
pub fn check_optimistic_concurrency(
    current_record: &Value,
    schema: &TableSchema,
    expected_version: Option<&Value>,
    if_match: Option<&str>,
) -> Result<(), SpApiError> {
    let Some(expected) = resolve_expected_version(schema, expected_version, if_match)? else {
        return Ok(());
    };
    ensure_version_matches(current_record, schema, &expected)
}

#[allow(clippy::result_large_err)]
fn ensure_version_matches(
    current_record: &Value,
    schema: &TableSchema,
    expected: &Value,
) -> Result<(), SpApiError> {
    let Some(version_col) = schema.version_column.as_deref() else {
        return Ok(());
    };
    let matches = current_record
        .get(version_col)
        .is_some_and(|actual| versions_match(actual, expected));
    if matches {
        Ok(())
    } else {
        Err(SpApiError::version_conflict(sanitize_row(
            current_record.clone(),
            schema,
        )))
    }
}

fn versions_match(actual: &Value, expected: &Value) -> bool {
    let as_text = |v: &Value| match v {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    };
    matches!((as_text(actual), as_text(expected)), (Some(a), Some(b)) if a == b)
}

fn invalid_if_match() -> SpApiError {
    SpApiError::new(
        412,
        HttpErrorCode::GeneralError,
        "If-Match must be one strong ETag of the form \"3\" (the version you read), or *.",
    )
}

/// Boxed future returned by [`RecordStore`] operations.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SpApiError>> + Send + 'a>>;

/// Callback receiving committed [`RecordEvent`] notifications.
pub type EventSink = Arc<dyn Fn(RecordEvent) + Send + Sync>;

/// Result of an upsert operation (single or batch).
#[derive(Debug, Clone)]
pub struct UpsertResult {
    pub records: Vec<Value>,
    pub created_count: usize,
    pub updated_count: usize,
}

/// One write executed by [`RecordService::batch`] inside the shared transaction.
#[derive(Debug, Clone)]
pub enum BatchOp {
    /// Insert `payload` (nested children allowed), like [`RecordService::create`].
    Create(Value),
    /// Partially update the record `id` with `payload`, like [`RecordService::patch`].
    /// A body `expected_version` is honoured; no `If-Match` applies to a batch item.
    Patch { id: Value, payload: Value },
    /// Delete (soft when the table soft-deletes) the record `id`, like [`RecordService::delete`].
    Delete { id: Value },
    /// Insert or update `payload` matched on `conflict_keys` (primary key when empty).
    Upsert {
        payload: Value,
        conflict_keys: Vec<String>,
    },
}

/// Result of one [`BatchOp`], in the order the operations were given.
#[derive(Debug, Clone)]
pub enum BatchOutcome {
    Created(Value),
    Updated(Value),
    Deleted(Value),
    Upserted {
        record: Value,
        created: bool,
    },
    /// A `Patch` or `Delete` target did not exist and the missing-record policy skipped it.
    Skipped,
}

/// Rows a [`RecordStore::list`] read returns for one page.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StoreListPage {
    /// Up to `per_page + 1` rows after the cursor, in keyset read order: the
    /// [`CursorPaginator::compile_keyset`] read. Pass them to [`CursorPaginator::paginate_rows`].
    pub rows: Vec<Value>,
    /// Count of the scoped, filtered base set (`None` when the plan did not ask for a total).
    pub total: Option<u64>,
    /// The [`CursorPaginator::compile_last_boundary`] read over the same scoped, filtered base
    /// set (`None` when no boundary read is needed).
    pub boundary_rows: Option<Vec<Value>>,
}

/// Paging limits and include depth for [`RecordService::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListOptions {
    pub cursor: CursorOptions,
    pub max_depth: usize,
}

impl Default for ListOptions {
    fn default() -> Self {
        Self {
            cursor: CursorOptions::default(),
            max_depth: 10,
        }
    }
}

impl ListOptions {
    pub fn from_config(config: &SpRecordConfig) -> Self {
        Self {
            cursor: CursorOptions::from_config(config),
            max_depth: config.max_depth as usize,
        }
    }
}

/// One list page produced by [`RecordService::list`] (cached as is by
/// [`RecordService::list_cached`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListResult {
    /// At most `per_page` rows, projected by `select` and sanitized (hidden columns and
    /// `deleted_at` removed, at every relation level).
    pub rows: Vec<Value>,
    /// PHP cursor meta (`cursor`, `next_cursor`, `prev_cursor`, `direction`, `cursor_column`,
    /// `total`, `first_cursor`, `last_cursor`).
    pub meta: CursorMeta,
    /// The total when one was computed (send it as `X-Total-Count`).
    pub total: Option<u64>,
    /// `X-Cursor` header value: the next cursor, or `""`.
    pub x_cursor: String,
}

/// Transactional persistence abstraction for [`RecordService`].
pub trait RecordStore: Send + Sync {
    type Tx: Send;

    fn begin_tx(&self) -> StoreFuture<'_, Self::Tx>;
    fn commit(&self, tx: Self::Tx) -> StoreFuture<'_, ()>;
    fn rollback(&self, tx: Self::Tx) -> StoreFuture<'_, ()>;

    fn find_by_id<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Option<Value>>;

    fn find_by_keys<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>>;

    /// [`Self::find_by_id`] for a read that a write of the same row follows (the optimistic
    /// version check and the own-records owner check run on what it returns). A store whose
    /// reads can interleave with other transactions' writes (PostgreSQL) takes the row lock
    /// here, so the checks see the latest committed row and no other writer changes it before
    /// this transaction's write. The default is the plain read (the in-memory store serializes
    /// its transactions).
    fn find_by_id_for_update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Option<Value>> {
        self.find_by_id(tx, schema, id, tenant_id, include_trashed)
    }

    /// [`Self::find_by_keys`] for a read that a write of the found row follows (the upsert's
    /// update branch); see [`Self::find_by_id_for_update`].
    fn find_by_keys_for_update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        self.find_by_keys(tx, schema, data, conflict_keys, tenant_id)
    }

    /// Every row of `schema` whose `keys` all equal `data`'s values: in any tenant when
    /// `tenant_id` is `None`, soft-deleted rows included when `include_trashed`. The
    /// own-records upsert probe (PHP `assertNoForeignMatches`) reads it with no tenant and
    /// trashed rows included, so one foreign match anywhere refuses the write.
    fn find_all_by_keys<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        keys: &'a [String],
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Vec<Value>>;

    fn insert<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: Map<String, Value>,
    ) -> StoreFuture<'a, Value>;

    fn update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        data: Map<String, Value>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>>;

    fn upsert<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, (Value, bool)>;

    fn soft_delete<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        deleted_by: Option<&'a str>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>>;

    fn restore<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        updated_by: Option<&'a str>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>>;

    fn force_delete<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>>;

    /// Reads one list page of `schema` for `plan`.
    ///
    /// The base set is `schema` scoped to `tenant_id` (when the table is tenant-scoped and a
    /// tenant is given), the plan's trashed mode (soft-deleted rows excluded unless
    /// `trashed=with|only`) and the plan's request filter. From that one base set the store
    /// returns the keyset read, its count (when `plan.cursor_query.include_total`) and the
    /// last-page boundary read, so `total` and `last_cursor` never see rows the page cannot.
    fn list<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        plan: &'a PaginatedQueryPlan,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, StoreListPage>;

    /// Reads the live (not soft-deleted) rows of `target` related through `relation` to the
    /// parent keys `keys`, scoped to `tenant_id` when `target` is tenant-scoped: the in-store
    /// equivalent of [`crate::query::relations::RelationLoader::compile_batch_query`].
    ///
    /// Supports `BelongsTo` (`target.owner_key IN keys`), `HasMany` and `MorphHasMany`
    /// (`target.foreign_key IN keys`, plus the morph type); other kinds are a 422.
    fn load_related<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        relation: &'a RelationDef,
        target: &'a TableSchema,
        keys: &'a [Value],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Vec<Value>>;
}

#[derive(Debug, Default, Clone)]
struct TableBucket {
    next_id: i64,
    rows: Vec<Map<String, Value>>,
}

#[derive(Debug, Default, Clone)]
struct InMemoryState {
    tables: BTreeMap<String, TableBucket>,
}

/// Transaction handle for [`InMemoryRecordStore`].
///
/// Holds the store's write lock for its whole life, so transactions are serialized:
/// a read-check-write sequence (such as the optimistic-concurrency check and version
/// bump) is atomic with respect to every other transaction. Writes go to `snapshot`
/// and are published through the held guard on commit; dropping the handle (rollback)
/// discards them.
#[derive(Debug)]
pub struct InMemoryTx {
    guard: OwnedRwLockWriteGuard<InMemoryState>,
    snapshot: InMemoryState,
}

/// Deterministic in-memory [`RecordStore`] with atomic snapshot/rollback transactions.
#[derive(Debug, Default, Clone)]
pub struct InMemoryRecordStore {
    state: Arc<RwLock<InMemoryState>>,
}

impl InMemoryRecordStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of currently committed rows in `table`.
    pub async fn count(&self, table: &str) -> usize {
        let guard = self.state.read().await;
        guard.tables.get(table).map_or(0, |b| b.rows.len())
    }
}

fn ids_equal(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (Value::Number(n), Value::String(s)) | (Value::String(s), Value::Number(n)) => {
            n.to_string() == *s
        }
        _ => false,
    }
}

fn matches_tenant(row: &Map<String, Value>, schema: &TableSchema, tenant_id: Option<&str>) -> bool {
    let Some(tenant_col) = schema.tenant_column.as_deref() else {
        return true;
    };
    let Some(expected) = tenant_id else {
        return true;
    };
    row.get(tenant_col).and_then(Value::as_str) == Some(expected)
}

fn is_soft_deleted(row: &Map<String, Value>, schema: &TableSchema) -> bool {
    schema.soft_deletes && row.get("deleted_at").is_some_and(|v| !v.is_null())
}

/// Fixed-precision UTC (`YYYY-MM-DDTHH:MM:SS.ffffffZ`), so stamps are canonical text.
fn now_iso() -> String {
    crate::query::datetime::now_utc()
}

impl RecordStore for InMemoryRecordStore {
    type Tx = InMemoryTx;

    fn begin_tx(&self) -> StoreFuture<'_, Self::Tx> {
        Box::pin(async move {
            let guard = Arc::clone(&self.state).write_owned().await;
            let snapshot = guard.clone();
            Ok(InMemoryTx { guard, snapshot })
        })
    }

    fn commit(&self, tx: Self::Tx) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let InMemoryTx {
                mut guard,
                snapshot,
            } = tx;
            *guard = snapshot;
            Ok(())
        })
    }

    fn rollback(&self, _tx: Self::Tx) -> StoreFuture<'_, ()> {
        Box::pin(async move { Ok(()) })
    }

    fn find_by_id<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let Some(bucket) = tx.snapshot.tables.get(&schema.name) else {
                return Ok(None);
            };
            let found = bucket.rows.iter().find(|row| {
                row.get(&schema.primary_key)
                    .is_some_and(|pk| ids_equal(pk, id))
                    && matches_tenant(row, schema, tenant_id)
                    && (include_trashed || !is_soft_deleted(row, schema))
            });
            Ok(found.cloned().map(Value::Object))
        })
    }

    fn find_by_keys<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let Some(bucket) = tx.snapshot.tables.get(&schema.name) else {
                return Ok(None);
            };
            let keys: Vec<String> = if conflict_keys.is_empty() {
                vec![schema.primary_key.clone()]
            } else {
                conflict_keys.to_vec()
            };
            let found = bucket.rows.iter().find(|row| {
                matches_tenant(row, schema, tenant_id)
                    && !is_soft_deleted(row, schema)
                    && keys.iter().all(|k| {
                        data.get(k)
                            .is_some_and(|val| row.get(k).is_some_and(|rv| ids_equal(rv, val)))
                    })
            });
            Ok(found.cloned().map(Value::Object))
        })
    }

    fn find_all_by_keys<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        keys: &'a [String],
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let Some(bucket) = tx.snapshot.tables.get(&schema.name) else {
                return Ok(Vec::new());
            };
            if keys.is_empty() {
                return Ok(Vec::new());
            }
            Ok(bucket
                .rows
                .iter()
                .filter(|row| {
                    matches_tenant(row, schema, tenant_id)
                        && (include_trashed || !is_soft_deleted(row, schema))
                        && keys.iter().all(|k| {
                            data.get(k)
                                .is_some_and(|val| row.get(k).is_some_and(|rv| ids_equal(rv, val)))
                        })
                })
                .cloned()
                .map(Value::Object)
                .collect())
        })
    }

    fn insert<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        mut data: Map<String, Value>,
    ) -> StoreFuture<'a, Value> {
        Box::pin(async move {
            let bucket = tx.snapshot.tables.entry(schema.name.clone()).or_default();
            if !data.contains_key(&schema.primary_key)
                || data.get(&schema.primary_key).is_some_and(Value::is_null)
            {
                let generated = match schema.id_type {
                    IdType::Integer => {
                        bucket.next_id += 1;
                        Value::Number(bucket.next_id.into())
                    }
                    IdType::Uuid => Value::String(laravel::str::uuid().to_string()),
                };
                data.insert(schema.primary_key.clone(), generated);
            } else if let Some(n) = data.get(&schema.primary_key).and_then(Value::as_i64)
                && n > bucket.next_id
            {
                bucket.next_id = n;
            }

            let now = now_iso();
            data.entry("created_at".to_owned())
                .or_insert_with(|| Value::String(now.clone()));
            data.entry("updated_at".to_owned())
                .or_insert_with(|| Value::String(now));

            if let Some(ref version_col) = schema.version_column {
                data.entry(version_col.clone())
                    .or_insert_with(|| Value::Number(1.into()));
            }

            let record = Value::Object(data.clone());
            bucket.rows.push(data);
            Ok(record)
        })
    }

    fn update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        data: Map<String, Value>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let Some(bucket) = tx.snapshot.tables.get_mut(&schema.name) else {
                return Ok(None);
            };
            let Some(row) = bucket.rows.iter_mut().find(|row| {
                row.get(&schema.primary_key)
                    .is_some_and(|pk| ids_equal(pk, id))
                    && matches_tenant(row, schema, tenant_id)
                    && !is_soft_deleted(row, schema)
            }) else {
                return Ok(None);
            };

            for (k, v) in data {
                if k != schema.primary_key {
                    row.insert(k, v);
                }
            }
            row.insert("updated_at".to_owned(), Value::String(now_iso()));
            if let Some(ref version_col) = schema.version_column {
                let next_ver = row.get(version_col).and_then(Value::as_i64).unwrap_or(0) + 1;
                row.insert(version_col.clone(), Value::Number(next_ver.into()));
            }

            Ok(Some(Value::Object(row.clone())))
        })
    }

    fn upsert<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, (Value, bool)> {
        Box::pin(async move {
            let keys: Vec<String> = if conflict_keys.is_empty() {
                vec![schema.primary_key.clone()]
            } else {
                conflict_keys.to_vec()
            };

            let existing_id = tx.snapshot.tables.get(&schema.name).and_then(|bucket| {
                bucket
                    .rows
                    .iter()
                    .find(|row| {
                        matches_tenant(row, schema, tenant_id)
                            && !is_soft_deleted(row, schema)
                            && keys.iter().all(|k| {
                                data.get(k).is_some_and(|val| {
                                    row.get(k).is_some_and(|rv| ids_equal(rv, val))
                                })
                            })
                    })
                    .and_then(|row| row.get(&schema.primary_key).cloned())
            });

            if let Some(id) = existing_id {
                let updated = self
                    .update(tx, schema, &id, data, tenant_id)
                    .await?
                    .ok_or_else(|| not_found_error(&schema.name, &id))?;
                Ok((updated, false))
            } else {
                let inserted = self.insert(tx, schema, data).await?;
                Ok((inserted, true))
            }
        })
    }

    fn soft_delete<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        deleted_by: Option<&'a str>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let Some(bucket) = tx.snapshot.tables.get_mut(&schema.name) else {
                return Ok(None);
            };
            let Some(pos) = bucket.rows.iter().position(|row| {
                row.get(&schema.primary_key)
                    .is_some_and(|pk| ids_equal(pk, id))
                    && matches_tenant(row, schema, tenant_id)
                    && !is_soft_deleted(row, schema)
            }) else {
                return Ok(None);
            };

            if schema.soft_deletes {
                let row = &mut bucket.rows[pos];
                row.insert("deleted_at".to_owned(), Value::String(now_iso()));
                if let Some(column) = schema.deleter_column()
                    && let Some(actor) = deleted_by
                {
                    row.insert(
                        column.to_owned(),
                        typed_identifier(schema, column, actor)
                            .unwrap_or_else(|| Value::String(actor.to_owned())),
                    );
                }
                Ok(Some(Value::Object(row.clone())))
            } else {
                let removed = bucket.rows.remove(pos);
                Ok(Some(Value::Object(removed)))
            }
        })
    }

    fn restore<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        updated_by: Option<&'a str>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let Some(bucket) = tx.snapshot.tables.get_mut(&schema.name) else {
                return Ok(None);
            };
            let Some(row) = bucket.rows.iter_mut().find(|row| {
                row.get(&schema.primary_key)
                    .is_some_and(|pk| ids_equal(pk, id))
                    && matches_tenant(row, schema, tenant_id)
            }) else {
                return Ok(None);
            };

            row.insert("deleted_at".to_owned(), Value::Null);
            if let Some(column) = &schema.deleted_by_column {
                row.insert(column.clone(), Value::Null);
            }
            row.insert("updated_at".to_owned(), Value::String(now_iso()));
            if schema.userstamps
                && let Some(actor) = updated_by
            {
                row.insert("updated_by".to_owned(), Value::String(actor.to_owned()));
            }
            if let Some(ref version_col) = schema.version_column {
                let next_ver = row.get(version_col).and_then(Value::as_i64).unwrap_or(0) + 1;
                row.insert(version_col.clone(), Value::Number(next_ver.into()));
            }

            Ok(Some(Value::Object(row.clone())))
        })
    }

    fn force_delete<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let Some(bucket) = tx.snapshot.tables.get_mut(&schema.name) else {
                return Ok(None);
            };
            let Some(pos) = bucket.rows.iter().position(|row| {
                row.get(&schema.primary_key)
                    .is_some_and(|pk| ids_equal(pk, id))
                    && matches_tenant(row, schema, tenant_id)
            }) else {
                return Ok(None);
            };

            let removed = bucket.rows.remove(pos);
            Ok(Some(Value::Object(removed)))
        })
    }

    fn list<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        plan: &'a PaginatedQueryPlan,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, StoreListPage> {
        Box::pin(async move {
            let query = &plan.list_query;
            let cursor = &plan.cursor_query;

            // The scoped base set: tenant, trashed mode, request filter.
            let mut base = Vec::new();
            if let Some(bucket) = tx.snapshot.tables.get(&schema.name) {
                for row in &bucket.rows {
                    if !matches_tenant(row, schema, tenant_id) {
                        continue;
                    }
                    let trashed = is_soft_deleted(row, schema);
                    let in_mode = match query.trashed {
                        TrashedMode::Active => !trashed,
                        TrashedMode::With => true,
                        TrashedMode::Only => trashed,
                    };
                    if !in_mode {
                        continue;
                    }
                    let value = Value::Object(row.clone());
                    // The caller's own-records restriction (the SQL `WHERE` carries it too).
                    if query
                        .own_records
                        .as_ref()
                        .is_some_and(|scope| !scope.matches(&value))
                    {
                        continue;
                    }
                    if let Some(expr) = &query.filter
                        && !row_matches(expr, &value, schema)?
                    {
                        continue;
                    }
                    base.push(value);
                }
            }

            let total = cursor.include_total.then_some(base.len() as u64);
            let boundary_rows = apply_last_boundary(&base, cursor, &query.sort, schema, total)?;
            let rows = crate::query::memory_eval::apply_keyset_limit(
                base,
                cursor,
                &query.sort,
                schema,
                plan.limit as usize,
            )?;
            Ok(StoreListPage {
                rows,
                total,
                boundary_rows,
            })
        })
    }

    fn load_related<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        relation: &'a RelationDef,
        target: &'a TableSchema,
        keys: &'a [Value],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let join_col = related_join_columns(relation)?.1;
            let morph = match relation.kind {
                RelationKind::MorphHasMany => relation.morph_type.as_ref(),
                _ => None,
            };
            let Some(bucket) = tx.snapshot.tables.get(&target.name) else {
                return Ok(Vec::new());
            };
            Ok(bucket
                .rows
                .iter()
                .filter(|row| {
                    matches_tenant(row, target, tenant_id)
                        && !is_soft_deleted(row, target)
                        && row
                            .get(join_col)
                            .is_some_and(|v| !v.is_null() && keys.iter().any(|k| ids_equal(v, k)))
                        && morph.is_none_or(|(col, val)| {
                            row.get(col).and_then(Value::as_str) == Some(val.as_str())
                        })
                })
                .cloned()
                .map(Value::Object)
                .collect())
        })
    }
}

/// `(parent column, related column)` joining a parent row to its related rows, for the
/// relation kinds a list include can load; other kinds are a 422 naming the relation.
#[allow(clippy::result_large_err)]
pub(crate) fn related_join_columns(relation: &RelationDef) -> Result<(&str, &str), SpApiError> {
    match relation.kind {
        RelationKind::BelongsTo => Ok((&relation.foreign_key, &relation.owner_key)),
        RelationKind::HasMany | RelationKind::MorphHasMany => {
            Ok((&relation.owner_key, &relation.foreign_key))
        }
        RelationKind::BelongsToMany | RelationKind::HasManyThrough | RelationKind::MorphToMany => {
            Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                format!(
                    "Relation `{}` ({:?}) cannot be included in a list: only BelongsTo, HasMany and MorphHasMany are supported",
                    relation.name, relation.kind
                ),
            ))
        }
    }
}

/// Keeps only the columns `tree` selects (all when it selects `*` or names no column),
/// plus the included relations.
fn project_row(row: Value, tree: &SelectTree) -> Value {
    if tree.include_all || tree.columns.is_empty() {
        return row;
    }
    match row {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(key, _)| {
                    tree.columns.iter().any(|c| c == key) || tree.relations.contains_key(key)
                })
                .collect(),
        ),
        other => other,
    }
}

/// Query parameters the in-memory list cannot honour: they are compiled only into SQL, so
/// they are refused (422) rather than silently ignored. Empty values are no-ops, as in SQL.
#[allow(clippy::result_large_err)]
fn reject_unsupported_list_params(params: &[(&str, &str)]) -> Result<(), SpApiError> {
    for &(raw_key, value) in params {
        if value.trim().is_empty() {
            continue;
        }
        let reason = match raw_key.trim() {
            "search" => "full-text `search`",
            "s" => "full-text search `s`",
            "aggregate" => "`aggregate`",
            "group_by" => "`group_by`",
            _ => continue,
        };
        return Err(SpApiError::new(
            422,
            HttpErrorCode::InvalidRequest,
            format!("The {reason} query parameter is not supported by this list endpoint"),
        ));
    }
    Ok(())
}

/// The query parameters that key a cached list: everything the list endpoint interprets.
/// Unknown keys never get here (they are filters on unknown columns and fail with 422); a
/// `page` the cursor options ignore is dropped, so it cannot multiply entries.
fn list_key_params<'p>(
    params: &[(&'p str, &'p str)],
    list_opts: &ListOptions,
) -> Vec<(&'p str, &'p str)> {
    params
        .iter()
        .copied()
        .filter(|(key, _)| !(list_opts.cursor.ignore_page_param && key.trim() == "page"))
        .collect()
}

/// Only `select` and `with` are interpreted by `show`, so only they split a cached entry.
fn show_key_params<'p>(params: &[(&'p str, &'p str)]) -> Vec<(&'p str, &'p str)> {
    params
        .iter()
        .copied()
        .filter(|(key, _)| matches!(key.trim(), "select" | "with"))
        .collect()
}

/// Orchestrates dynamic CRUD reads and transactional writes with validation,
/// optimistic concurrency, nested writes, userstamps, triggers, and events.
#[derive(Clone)]
pub struct RecordService<S: RecordStore = InMemoryRecordStore> {
    store: S,
    registry: TableRegistry,
    validator: Arc<dyn RecordValidator>,
    triggers: TriggerRegistry,
    authorizer: Option<WriteAuthorizer>,
    access: AccessControl,
    event_sink: Option<EventSink>,
    query_cache: Option<QueryCacheService>,
    cache_listener: Option<InvalidateRecordCacheListener>,
    #[cfg(feature = "audit")]
    audit: Option<Arc<dyn crate::modules::audit::AuditObserver>>,
    #[cfg(feature = "webhooks")]
    webhook: Option<Arc<dyn crate::modules::webhooks::WebhookObserver>>,
    #[cfg(feature = "webhooks")]
    webhook_guard: Option<Arc<dyn crate::modules::webhooks::WebhookGuard>>,
    #[cfg(feature = "realtime")]
    realtime: Option<Arc<dyn crate::modules::realtime::RealtimeObserver>>,
}

/// Rows of one bulk upsert sharing a `match_on`: `(match_on, [(id, key row)])`.
type UpsertGroup = (Vec<String>, Vec<(Value, Value)>);

impl<S: RecordStore> RecordService<S> {
    pub fn new(store: S, registry: TableRegistry) -> Self {
        Self {
            store,
            registry,
            validator: Arc::new(DefaultValidator),
            triggers: TriggerRegistry::default(),
            authorizer: None,
            access: AccessControl::new(),
            event_sink: None,
            query_cache: None,
            cache_listener: None,
            #[cfg(feature = "audit")]
            audit: None,
            #[cfg(feature = "webhooks")]
            webhook: None,
            #[cfg(feature = "webhooks")]
            webhook_guard: None,
            #[cfg(feature = "realtime")]
            realtime: None,
        }
    }

    pub fn with_validator(mut self, validator: Arc<dyn RecordValidator>) -> Self {
        self.validator = validator;
        self
    }

    pub fn with_authorizer(mut self, authorizer: WriteAuthorizer) -> Self {
        self.authorizer = Some(authorizer);
        self
    }

    /// The authorization pipeline the HTTP handlers run before calling this service
    /// (`401` / `403`). Calls made directly on the service are trusted and skip it.
    pub fn with_access_control(mut self, access: AccessControl) -> Self {
        self.access = access;
        self
    }

    pub fn access(&self) -> &AccessControl {
        &self.access
    }

    /// Caches `GET` list / show reads made through [`Self::list_cached`] and
    /// [`Self::show_cached`] in `cache`, and installs the [`InvalidateRecordCacheListener`]
    /// that invalidates them after every committed write. Call after the registry is final.
    pub fn with_query_cache(mut self, cache: QueryCacheService) -> Self {
        self.cache_listener = Some(InvalidateRecordCacheListener::new(
            cache.clone(),
            self.registry.clone(),
        ));
        self.query_cache = Some(cache);
        self
    }

    pub fn query_cache(&self) -> Option<&QueryCacheService> {
        self.query_cache.as_ref()
    }

    /// Hangs the audit trail off the post-commit event path (PHP `LogRecordAuditListener`):
    /// after every committed write the observer sees the events together with the caller
    /// ([`WriteOptions::actor_id`], tenant) and the current request
    /// ([`crate::http::middleware::ClientContext`]).
    #[cfg(feature = "audit")]
    pub fn with_audit_observer(
        mut self,
        observer: Arc<dyn crate::modules::audit::AuditObserver>,
    ) -> Self {
        self.audit = Some(observer);
        self
    }

    /// Hangs outgoing webhooks off the post-commit event path (PHP `WebhookTrigger`). The
    /// observer runs detached: a slow, failing or panicking webhook never touches the write.
    #[cfg(feature = "webhooks")]
    pub fn with_webhook_observer(
        mut self,
        observer: Arc<dyn crate::modules::webhooks::WebhookObserver>,
    ) -> Self {
        self.webhook = Some(observer);
        self
    }

    /// Hangs the `RecordMutated` broadcast off the post-commit event path (PHP
    /// `fireBroadcastEvent`). The observer runs detached: a slow, failing or panicking
    /// broadcaster never touches the write.
    #[cfg(feature = "realtime")]
    pub fn with_realtime_observer(
        mut self,
        observer: Arc<dyn crate::modules::realtime::RealtimeObserver>,
    ) -> Self {
        self.realtime = Some(observer);
        self
    }

    /// Validates writes to the `sp_webhook_*` tables (endpoint URLs, subscription scope)
    /// right after payload validation, on every create / update / upsert path.
    #[cfg(feature = "webhooks")]
    pub fn with_webhook_guard(
        mut self,
        guard: Arc<dyn crate::modules::webhooks::WebhookGuard>,
    ) -> Self {
        self.webhook_guard = Some(guard);
        self
    }

    #[cfg(feature = "webhooks")]
    async fn run_webhook_guard(
        &self,
        schema: &TableSchema,
        action: WriteAction,
        data: &mut Map<String, Value>,
        opts: &WriteOptions,
        current: Option<&Value>,
    ) -> Result<(), SpApiError> {
        let Some(guard) = &self.webhook_guard else {
            return Ok(());
        };
        guard
            .check(crate::modules::webhooks::GuardContext {
                schema,
                action,
                data,
                opts,
                current,
                access: &self.access,
                registry: &self.registry,
            })
            .await
    }

    #[cfg(not(feature = "webhooks"))]
    #[allow(clippy::unused_async)]
    async fn run_webhook_guard(
        &self,
        _schema: &TableSchema,
        _action: WriteAction,
        _data: &mut Map<String, Value>,
        _opts: &WriteOptions,
        _current: Option<&Value>,
    ) -> Result<(), SpApiError> {
        Ok(())
    }

    pub fn with_event_sink(mut self, sink: EventSink) -> Self {
        self.event_sink = Some(sink);
        self
    }

    pub fn register_trigger(
        &mut self,
        table: impl Into<String>,
        trigger: Arc<dyn RecordTrigger>,
    ) -> &mut Self {
        self.triggers.register(table, trigger);
        self
    }

    pub fn registry(&self) -> &TableRegistry {
        &self.registry
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// Publishes a record lifecycle event for a write performed outside the CRUD routes (for
    /// example, an RPC function writing via SQL), running permission cache flush, webhook
    /// redaction, query cache invalidation, audit observer, realtime broadcast, and webhooks.
    /// Call this after the application's own transaction has committed.
    pub async fn publish_event(
        &self,
        table: &str,
        action: PublishAction,
        record_before: Option<Value>,
        record_after: Option<Value>,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        self.publish_event_inner(table, action, record_before, record_after, opts, false)
            .await
    }

    /// Like [`Self::publish_event`], but skips the audit observer (for callers that already
    /// wrote their own audit row).
    pub async fn publish_event_without_audit(
        &self,
        table: &str,
        action: PublishAction,
        record_before: Option<Value>,
        record_after: Option<Value>,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        self.publish_event_inner(table, action, record_before, record_after, opts, true)
            .await
    }

    /// Publishes a batch of [`RecordEvent`]s through the same sinks as a CRUD write.
    pub async fn publish_events(
        &self,
        events: Vec<RecordEvent>,
        opts: &WriteOptions,
        skip_audit: bool,
    ) {
        if events.is_empty() {
            return;
        }
        self.emit_events_with_options(events, opts, skip_audit)
            .await;
    }

    async fn publish_event_inner(
        &self,
        table: &str,
        action: PublishAction,
        record_before: Option<Value>,
        record_after: Option<Value>,
        opts: &WriteOptions,
        skip_audit: bool,
    ) -> Result<(), SpApiError> {
        let schema = self.registry.get(table)?.clone();
        let sanitize = |row: Value| sanitize_row(row, &schema);
        let before = record_before.map(sanitize);
        let after = record_after.map(sanitize);
        let primary = match action {
            PublishAction::Deleted | PublishAction::ForceDeleted => after
                .clone()
                .or_else(|| before.clone())
                .unwrap_or_else(|| Value::Object(Map::new())),
            PublishAction::Created | PublishAction::Updated | PublishAction::Restored => after
                .clone()
                .or_else(|| before.clone())
                .unwrap_or_else(|| Value::Object(Map::new())),
        };
        let id = primary
            .get(&schema.primary_key)
            .cloned()
            .unwrap_or(Value::Null);
        let event = match action {
            PublishAction::Created => RecordEvent::RecordCreated {
                table: schema.name.clone(),
                id,
                record: primary,
                tenant_id: opts.tenant_id.clone(),
                nested: false,
            },
            PublishAction::Updated => RecordEvent::RecordUpdated {
                table: schema.name.clone(),
                id,
                record: primary,
                tenant_id: opts.tenant_id.clone(),
                previous: before,
            },
            PublishAction::Deleted => RecordEvent::RecordDeleted {
                table: schema.name.clone(),
                id,
                record: primary,
                tenant_id: opts.tenant_id.clone(),
            },
            PublishAction::Restored => RecordEvent::RecordRestored {
                table: schema.name.clone(),
                id,
                record: primary,
                tenant_id: opts.tenant_id.clone(),
            },
            PublishAction::ForceDeleted => RecordEvent::RecordForceDeleted {
                table: schema.name.clone(),
                id,
                record: primary,
                tenant_id: opts.tenant_id.clone(),
            },
        };
        self.emit_events_with_options(vec![event], opts, skip_audit)
            .await;
        Ok(())
    }

    pub async fn show(
        &self,
        table: &str,
        id: &Value,
        opts: &WriteOptions,
        include_trashed: bool,
    ) -> Result<Value, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.show_with_select_schema(&schema, id, None, opts, include_trashed)
            .await
    }

    /// Reads a single record by primary key, applying `?select=` / `?with=` column projection and
    /// nested relation includes when provided.
    pub async fn show_with_params(
        &self,
        table: &str,
        id: &Value,
        params: &[(&str, &str)],
        opts: &WriteOptions,
        include_trashed: bool,
    ) -> Result<Value, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        let tree = self.parse_show_select(&schema, params, opts).await?;
        self.show_with_select_schema(&schema, id, tree.as_ref(), opts, include_trashed)
            .await
    }

    async fn parse_show_select(
        &self,
        schema: &TableSchema,
        params: &[(&str, &str)],
        opts: &WriteOptions,
    ) -> Result<Option<SelectTree>, SpApiError> {
        let mut select_param: Option<&str> = None;
        let mut with_param: Option<&str> = None;
        for &(raw_key, value) in params {
            match raw_key.trim() {
                "select" => select_param = Some(value),
                "with" => with_param = Some(value),
                _ => {}
            }
        }
        if select_param.is_none() && with_param.is_none() {
            return Ok(None);
        }
        let tree = SelectParser::parse(select_param, with_param, ListOptions::default().max_depth)?;
        if opts.enforce_access {
            self.authorize_access_includes(&tree, schema, opts).await?;
        }
        if !schema.columns.is_empty() {
            for col in &tree.columns {
                if !schema.columns.contains_key(col) {
                    return Err(SpApiError::new(
                        422,
                        HttpErrorCode::InvalidRequest,
                        format!("Unknown column `{col}` on table `{}`", schema.name),
                    ));
                }
            }
        }
        TenantScopedIncludes::validate(
            &tree,
            schema,
            &self.registry,
            opts.tenant_enabled,
            opts.tenant_id.as_deref(),
        )?;
        self.validate_includes(&tree, schema)?;
        Ok(Some(tree))
    }

    async fn show_with_select_schema(
        &self,
        schema: &TableSchema,
        id: &Value,
        tree: Option<&SelectTree>,
        opts: &WriteOptions,
        include_trashed: bool,
    ) -> Result<Value, SpApiError> {
        self.ensure_tenant_if_required(schema, opts)?;
        let scope = self.own_scope(schema, opts).await?;
        #[cfg(feature = "audit")]
        let audit_allowed = self.audit_read_scope(schema, opts).await?;
        #[cfg(feature = "webhooks")]
        let delivery_events = self.webhook_delivery_scope(schema, opts).await?;
        let relation_scopes = match tree {
            Some(t) if !t.relations.is_empty() => Some(self.own_scopes(schema, t, opts).await?),
            _ => None,
        };

        let mut tx = self.store.begin_tx().await?;
        let read = async {
            let found = self
                .store
                .find_by_id(
                    &mut tx,
                    schema,
                    id,
                    opts.tenant_id.as_deref(),
                    include_trashed,
                )
                .await?;
            #[cfg(feature = "audit")]
            let found = found.filter(|record| {
                audit_allowed.as_ref().is_none_or(|allowed| {
                    record
                        .get("entity_type")
                        .and_then(Value::as_str)
                        .is_some_and(|entity| allowed.contains(entity))
                })
            });
            #[cfg(feature = "webhooks")]
            let found = found.filter(|record| {
                delivery_events.as_ref().is_none_or(|allowed| {
                    record
                        .get("event")
                        .and_then(Value::as_str)
                        .is_some_and(|event| allowed.contains(event))
                })
            });
            let mut record = match found {
                Some(record) if scope.as_ref().is_none_or(|s| s.matches(&record)) => record,
                // A row the caller does not own is answered as missing (PHP applies the owner
                // filter to the by-id query).
                _ => return Err(not_found_error(&schema.name, id)),
            };
            if let (Some(t), Some(scopes)) = (tree, relation_scopes.as_ref()) {
                let mut rows = vec![record];
                self.attach_relations(
                    &mut tx,
                    &mut rows,
                    schema,
                    t,
                    opts.tenant_id.as_deref(),
                    scopes,
                )
                .await?;
                record = rows.swap_remove(0);
            }
            Ok::<_, SpApiError>(record)
        }
        .await;
        let rolled_back = self.store.rollback(tx).await;
        let record = read?;
        rolled_back?;
        Ok(match tree {
            Some(t) => project_row(record, t),
            None => record,
        })
    }

    /// Lists one cursor page of `table` (`GET /{table}`).
    ///
    /// `params` is the raw query string (filters, `select`/`with`, `sortby`/`order`,
    /// `trashed`, `cursor`/`direction`/`cursor_column`, `per_page`, `total`/`skip_total`).
    /// The tenant comes only from `opts` (the configured tenant header): with tenancy on and
    /// no tenant this is 422 / `10001`, as for every CRUD action. Rows are read in ONE read
    /// transaction, which is closed before returning; tenant scope and trashed mode are
    /// applied by the store over the same base set `total` and `last_cursor` use. Included
    /// relations (`with=` / `select=rel(...)`) are read in that transaction, scoped to the
    /// same tenant and excluding soft-deleted rows.
    ///
    /// Refused with 422 / `10004` (never silently ignored): `search`, `s`, `aggregate`,
    /// `group_by`, `distinct=true`, `page`, relation filters, database-only operators and
    /// includes of `BelongsToMany` / `HasManyThrough` / `MorphToMany` relations.
    pub async fn list(
        &self,
        table: &str,
        params: &[(&str, &str)],
        opts: &WriteOptions,
        list_opts: &ListOptions,
    ) -> Result<ListResult, SpApiError> {
        self.list_inner(table, params, opts, list_opts, None, false)
            .await
    }

    /// [`Self::list`] through the query cache (`GET /{table}`): when the cache is configured
    /// and admits the read, a page is answered from the cache or stored after the read.
    /// Every validation and include authorization runs before the lookup; errors are never
    /// cached; the cached page is the sanitized one. See [`crate::cache`].
    pub async fn list_cached(
        &self,
        table: &str,
        params: &[(&str, &str)],
        opts: &WriteOptions,
        list_opts: &ListOptions,
        ctx: &CacheRequestContext,
    ) -> Result<ListResult, SpApiError> {
        self.list_inner(table, params, opts, list_opts, Some(ctx), false)
            .await
    }

    /// Read the first bounded set of rows without counting or fetching cursor boundary rows.
    #[cfg(feature = "mcp")]
    pub(crate) async fn list_for_plan(
        &self,
        table: &str,
        params: &[(&str, &str)],
        opts: &WriteOptions,
        list_opts: &ListOptions,
    ) -> Result<ListResult, SpApiError> {
        self.list_inner(table, params, opts, list_opts, None, true)
            .await
    }

    async fn list_inner(
        &self,
        table: &str,
        params: &[(&str, &str)],
        opts: &WriteOptions,
        list_opts: &ListOptions,
        cache: Option<&CacheRequestContext>,
        bounded: bool,
    ) -> Result<ListResult, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        reject_unsupported_list_params(params)?;
        // Row scopes of the built-in tables (audit trail, webhook deliveries): ANDed with
        // whatever filter the client sent.
        #[allow(unused_mut)]
        let mut scope_filters: Vec<(&'static str, String)> = Vec::new();
        #[cfg(feature = "audit")]
        if let Some(allowed) = self.audit_read_scope(&schema, opts).await? {
            scope_filters.push((
                "entity_type",
                crate::modules::audit::entity_type_filter(&allowed),
            ));
        }
        #[cfg(feature = "webhooks")]
        if let Some(filter) = self.webhook_delivery_filter(&schema, opts).await? {
            scope_filters.push(("event", filter));
        }
        let guarded_params: Vec<(&str, &str)>;
        let params: &[(&str, &str)] = if scope_filters.is_empty() {
            params
        } else {
            guarded_params = params
                .iter()
                .copied()
                .chain(scope_filters.iter().map(|(k, v)| (*k, v.as_str())))
                .collect();
            &guarded_params
        };

        let tenant_id = opts.tenant_id.as_deref();
        // Relation targets (includes and relation filters) are authorized before the query
        // is checked against the schema: no `422` shape error for a caller who may not read
        // the target.
        if opts.enforce_access {
            let (select, filter) =
                parse_relation_surface(params, DbDialect::Postgres, list_opts.max_depth)?;
            self.authorize_access_includes(&select, &schema, opts)
                .await?;
            self.authorize_access_relation_filters(filter.as_ref(), &schema, opts)
                .await?;
        }
        // Own-records restrictions of the root and of relation-filter targets, compiled into
        // the plan; included tables join them once the select tree is parsed.
        let scopes = self
            .own_scopes(&schema, &SelectTree::default(), opts)
            .await?;
        let mut plan = paginate_query_scoped(
            params,
            &schema,
            Some(&self.registry),
            DbDialect::Postgres,
            list_opts.max_depth,
            opts.tenant_enabled,
            tenant_id,
            &list_opts.cursor,
            (!scopes.is_empty()).then_some(&scopes),
        )?;
        if bounded {
            plan.cursor_query.include_total = false;
            plan.limit = plan.cursor_query.per_page;
        }
        if plan.list_query.distinct {
            return Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                "The `distinct` query parameter is not supported by this list endpoint",
            ));
        }
        if let Some(expr) = &plan.list_query.filter {
            validate_filter(expr, &schema)?;
        }
        self.validate_includes(&plan.list_query.select, &schema)?;
        let scopes = if plan.list_query.select.relations.is_empty() {
            scopes
        } else {
            self.own_scopes(&schema, &plan.list_query.select, opts)
                .await?
        };

        // The lookup comes after every validation and authorization above. Only parameters
        // the list endpoint interprets key an entry (a bypassed `None` key reads through).
        let key_params = list_key_params(params, list_opts);
        let cached = match (cache, self.query_cache.as_ref()) {
            (Some(ctx), Some(query_cache))
                if query_cache.is_cacheable(&schema, CacheAction::List, params) =>
            {
                let spec = CacheKeySpec {
                    action: CacheAction::List,
                    table: &schema,
                    id: None,
                    params: &key_params,
                    tenant_enabled: opts.tenant_enabled,
                    tenant_id: opts.tenant_id.as_deref(),
                    authenticated: opts.actor_id.is_some(),
                    own_scopes: own_scope_tokens(scopes.iter()),
                    ignore_page_param: list_opts.cursor.ignore_page_param,
                    dependencies: self.cache_dependencies(&schema, &plan.list_query.select),
                };
                match query_cache.key(ctx, &spec).await {
                    Some(key) => {
                        if let Some(hit) = query_cache.get_as::<ListResult>(ctx, &key).await {
                            return Ok(hit);
                        }
                        // One caller per key fills the entry; the rest wait and re-read.
                        let flight = query_cache.single_flight(&key).await;
                        if let Some(hit) =
                            query_cache.get_after_flight::<ListResult>(ctx, &key).await
                        {
                            return Ok(hit);
                        }
                        // A waiter that still misses (the leader failed or could not store)
                        // reads through at once instead of queueing behind other waiters.
                        let flight = (!flight.waited()).then_some(flight);
                        Some((query_cache, ctx, key, flight))
                    }
                    None => None,
                }
            }
            _ => None,
        };

        let mut tx = self.store.begin_tx().await?;
        let read = async {
            let fetched = self.store.list(&mut tx, &schema, &plan, tenant_id).await?;
            let page = CursorPaginator::paginate_rows(
                fetched.rows,
                fetched.boundary_rows.as_deref(),
                &plan.cursor_query,
                &schema,
                fetched.total,
            )?;
            let mut rows = page.rows;
            self.attach_relations(
                &mut tx,
                &mut rows,
                &schema,
                &plan.list_query.select,
                tenant_id,
                &scopes,
            )
            .await?;
            Ok::<_, SpApiError>((rows, page.meta, page.total_count_header, page.x_cursor))
        }
        .await;
        // A failed read is the error to report; a rollback failure only surfaces when the
        // read itself succeeded.
        let rolled_back = self.store.rollback(tx).await;
        let (rows, meta, total, x_cursor) = read?;
        rolled_back?;

        let rows = rows
            .into_iter()
            .map(|row| {
                sanitize_record(
                    project_row(row, &plan.list_query.select),
                    &schema,
                    &self.registry,
                )
            })
            .collect();
        let result = ListResult {
            rows,
            meta,
            total,
            x_cursor,
        };
        if let Some((query_cache, ctx, key, _flight)) = cached
            && let Ok(value) = serde_json::to_value(&result)
        {
            let ttl = query_cache.ttl_for(
                &schema.name,
                result.rows.len(),
                !plan.list_query.select.relations.is_empty(),
            );
            query_cache.put(ctx, &key, &value, ttl).await;
        }
        Ok(result)
    }

    /// [`Self::show`] (without trashed rows) through the query cache (`GET /{table}/{id}`),
    /// returning the **sanitized** record. `params` is the request's query string (key and
    /// admission). The own-records restriction is part of the key; a missing row is never
    /// cached. Without a configured cache this is `show` + sanitize.
    pub async fn show_cached(
        &self,
        table: &str,
        id: &Value,
        params: &[(&str, &str)],
        opts: &WriteOptions,
        ctx: &CacheRequestContext,
    ) -> Result<Value, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        let tree = self.parse_show_select(&schema, params, opts).await?;
        let Some(query_cache) = self
            .query_cache
            .as_ref()
            .filter(|cache| cache.is_cacheable(&schema, CacheAction::Show, params))
        else {
            let record = self
                .show_with_select_schema(&schema, id, tree.as_ref(), opts, false)
                .await?;
            return Ok(sanitize_record(record, &schema, &self.registry));
        };

        let (own_scopes, dependencies, key_params) = match &tree {
            Some(t) => {
                let scopes = if t.relations.is_empty() {
                    let scope = self.own_scope(&schema, opts).await?;
                    own_scope_tokens(scope.iter())
                } else {
                    let scopes = self.own_scopes(&schema, t, opts).await?;
                    own_scope_tokens(scopes.iter())
                };
                (
                    scopes,
                    self.cache_dependencies(&schema, t),
                    show_key_params(params),
                )
            }
            None => {
                let scope = self.own_scope(&schema, opts).await?;
                (own_scope_tokens(scope.iter()), Vec::new(), Vec::new())
            }
        };
        let spec = CacheKeySpec {
            action: CacheAction::Show,
            table: &schema,
            id: Some(id),
            params: &key_params,
            tenant_enabled: opts.tenant_enabled,
            tenant_id: opts.tenant_id.as_deref(),
            authenticated: opts.actor_id.is_some(),
            own_scopes,
            ignore_page_param: false,
            dependencies,
        };
        let key = query_cache.key(ctx, &spec).await;
        if let Some(key) = &key
            && let Some(hit) = query_cache.get(ctx, key).await
        {
            return Ok(hit);
        }
        let mut flight = match &key {
            Some(key) => Some(query_cache.single_flight(key).await),
            None => None,
        };
        if let Some(key) = &key
            && let Some(hit) = query_cache.get_after_flight(ctx, key).await
        {
            return Ok(hit);
        }
        // See `list_cached`: a waiter that missed again does not keep the flight.
        if flight
            .as_ref()
            .is_some_and(crate::cache::FlightGuard::waited)
        {
            drop(flight.take());
        }
        let record = sanitize_record(
            self.show_with_select_schema(&schema, id, tree.as_ref(), opts, false)
                .await?,
            &schema,
            &self.registry,
        );
        if let Some(key) = &key {
            let ttl = query_cache.ttl_for(&schema.name, 1, false);
            query_cache.put(ctx, key, &record, ttl).await;
        }
        Ok(record)
    }

    /// Tables other than `schema` a list result reads: every relation target of `schema`
    /// (relation filters) and every included table, at every depth.
    fn cache_dependencies<'s>(
        &'s self,
        schema: &TableSchema,
        tree: &SelectTree,
    ) -> Vec<&'s TableSchema> {
        let mut dependencies: Vec<&'s TableSchema> = schema
            .relations
            .values()
            .filter_map(|relation| self.registry.get(&relation.target_table).ok())
            .collect();
        let mut pending: Vec<(&SelectTree, &TableSchema)> = vec![(tree, schema)];
        while let Some((tree, parent)) = pending.pop() {
            for (name, child) in &tree.relations {
                if let Some(relation) = parent.relations.get(name)
                    && let Ok(target) = self.registry.get(&relation.target_table)
                {
                    dependencies.push(target);
                    pending.push((child, target));
                }
            }
        }
        dependencies
    }

    /// Every included relation (at every depth) must be loadable and select known columns.
    #[allow(clippy::result_large_err)]
    fn validate_includes(&self, tree: &SelectTree, schema: &TableSchema) -> Result<(), SpApiError> {
        for (name, child) in &tree.relations {
            let relation = schema.relations.get(name).ok_or_else(|| {
                SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!("Unknown relation `{name}` on table `{}`", schema.name),
                )
            })?;
            related_join_columns(relation)?;
            let target = self.registry.get(&relation.target_table)?;
            if !target.columns.is_empty() {
                for col in &child.columns {
                    if !target.columns.contains_key(col) {
                        return Err(SpApiError::new(
                            422,
                            HttpErrorCode::InvalidRequest,
                            format!("Unknown column `{col}` on table `{}`", target.name),
                        ));
                    }
                }
            }
            self.validate_includes(child, target)?;
        }
        Ok(())
    }

    /// Loads the relations `tree` includes onto `rows` (recursively) inside `tx`.
    fn attach_relations<'a>(
        &'a self,
        tx: &'a mut S::Tx,
        rows: &'a mut [Value],
        schema: &'a TableSchema,
        tree: &'a SelectTree,
        tenant_id: Option<&'a str>,
        scopes: &'a OwnRecordsScopes,
    ) -> Pin<Box<dyn Future<Output = Result<(), SpApiError>> + Send + 'a>> {
        Box::pin(async move {
            for (name, child_tree) in &tree.relations {
                let Some(relation) = schema.relations.get(name) else {
                    continue;
                };
                let (parent_col, child_col) = related_join_columns(relation)?;
                let target = self.registry.get(&relation.target_table)?;

                let mut keys: Vec<Value> = Vec::new();
                for row in rows.iter() {
                    if let Some(key) = row.get(parent_col).filter(|v| !v.is_null())
                        && !keys.iter().any(|k| ids_equal(k, key))
                    {
                        keys.push(key.clone());
                    }
                }
                let mut related = if keys.is_empty() {
                    Vec::new()
                } else {
                    self.store
                        .load_related(tx, relation, target, &keys, tenant_id)
                        .await?
                };
                // Included rows of a restricted table: only the caller's own.
                if let Some(scope) = scopes.get(&target.name) {
                    related.retain(|row| scope.matches(row));
                }
                self.attach_relations(tx, &mut related, target, child_tree, tenant_id, scopes)
                    .await?;

                for row in rows.iter_mut() {
                    let key = row.get(parent_col).filter(|v| !v.is_null()).cloned();
                    let mut matched = related
                        .iter()
                        .filter(|child| {
                            key.as_ref().is_some_and(|k| {
                                child.get(child_col).is_some_and(|v| ids_equal(v, k))
                            })
                        })
                        .map(|child| project_row(child.clone(), child_tree));
                    let value = if relation.kind == RelationKind::BelongsTo {
                        matched.next().unwrap_or(Value::Null)
                    } else {
                        Value::Array(matched.collect())
                    };
                    if let Some(obj) = row.as_object_mut() {
                        obj.insert(name.clone(), value);
                    }
                }
            }
            Ok(())
        })
    }

    pub async fn create(
        &self,
        table: &str,
        payload: Value,
        opts: &WriteOptions,
    ) -> Result<Value, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        self.check_table_write_auth(&schema, opts)?;
        self.authorize_access_nested(&schema, &payload, opts)
            .await?;
        NestedWriteAuthorizer::authorize(
            &schema,
            &payload,
            &self.registry,
            opts,
            self.authorizer.as_ref(),
        )?;

        let mut tx = self.store.begin_tx().await?;
        let mut pending_events = Vec::new();
        let result = self
            .create_in_tx(&mut tx, &schema, payload, opts, &mut pending_events)
            .await;

        match result {
            Ok(record) => {
                self.store.commit(tx).await?;
                self.emit_events(pending_events, opts).await;
                Ok(record)
            }
            Err(err) => {
                let _ = self.store.rollback(tx).await;
                Err(err)
            }
        }
    }

    pub async fn update(
        &self,
        table: &str,
        id: &Value,
        payload: Value,
        opts: &WriteOptions,
        if_match: Option<&str>,
    ) -> Result<Value, SpApiError> {
        self.modify(table, id, payload, WriteAction::Update, opts, if_match)
            .await
    }

    pub async fn patch(
        &self,
        table: &str,
        id: &Value,
        payload: Value,
        opts: &WriteOptions,
        if_match: Option<&str>,
    ) -> Result<Value, SpApiError> {
        self.modify(table, id, payload, WriteAction::Patch, opts, if_match)
            .await
    }

    pub async fn delete(
        &self,
        table: &str,
        id: &Value,
        opts: &WriteOptions,
        if_match: Option<&str>,
    ) -> Result<Value, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        self.check_table_write_auth(&schema, opts)?;

        let expected_version = resolve_expected_version(&schema, None, if_match)?;

        let mut tx = self.store.begin_tx().await?;
        let mut pending_events = Vec::new();
        let res = self
            .delete_in_tx(
                &mut tx,
                &schema,
                id,
                opts,
                expected_version.as_ref(),
                &mut pending_events,
            )
            .await
            .and_then(|found| found.ok_or_else(|| not_found_error(&schema.name, id)));
        self.finish_tx(tx, res, pending_events, opts).await
    }

    /// Runs `ops` against `table` inside **one** transaction, reusing the single-write
    /// pipeline per item (tenant injection, payload extraction, validation, optimistic
    /// concurrency, nested children, triggers). Any failing item rolls back every item;
    /// events are emitted only after the commit.
    ///
    /// `on_missing(index, id)` decides what happens when a `Patch`/`Delete` target does
    /// not exist: `None` skips the item ([`BatchOutcome::Skipped`]), `Some(err)` aborts
    /// the batch with `err`.
    pub async fn batch<F>(
        &self,
        table: &str,
        ops: Vec<BatchOp>,
        opts: &WriteOptions,
        on_missing: F,
    ) -> Result<Vec<BatchOutcome>, SpApiError>
    where
        F: Fn(usize, &Value) -> Option<SpApiError> + Send + Sync,
    {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        self.check_table_write_auth(&schema, opts)?;

        let mut tx = self.store.begin_tx().await?;
        let mut pending_events = Vec::new();
        let mut outcomes = Vec::with_capacity(ops.len());
        // One group per distinct `match_on`: (match_on, [(id, key row)]).
        let mut upserted: Vec<UpsertGroup> = Vec::new();
        let res: Result<(), SpApiError> = async {
            for (index, op) in ops.into_iter().enumerate() {
                let outcome = match op {
                    BatchOp::Create(payload) => {
                        self.authorize_access_nested(&schema, &payload, opts)
                            .await?;
                        NestedWriteAuthorizer::authorize(
                            &schema,
                            &payload,
                            &self.registry,
                            opts,
                            self.authorizer.as_ref(),
                        )?;
                        let created = self
                            .create_in_tx(&mut tx, &schema, payload, opts, &mut pending_events)
                            .await?;
                        BatchOutcome::Created(created)
                    }
                    BatchOp::Patch { id, payload } => {
                        let updated = self
                            .modify_in_tx(
                                &mut tx,
                                &schema,
                                &id,
                                payload,
                                WriteAction::Patch,
                                opts,
                                None,
                                &mut pending_events,
                            )
                            .await?;
                        match updated {
                            Some(record) => BatchOutcome::Updated(record),
                            None => match on_missing(index, &id) {
                                Some(err) => return Err(err),
                                None => BatchOutcome::Skipped,
                            },
                        }
                    }
                    BatchOp::Delete { id } => {
                        let deleted = self
                            .delete_in_tx(&mut tx, &schema, &id, opts, None, &mut pending_events)
                            .await?;
                        match deleted {
                            Some(record) => BatchOutcome::Deleted(record),
                            None => match on_missing(index, &id) {
                                Some(err) => return Err(err),
                                None => BatchOutcome::Skipped,
                            },
                        }
                    }
                    BatchOp::Upsert {
                        payload,
                        conflict_keys,
                    } => {
                        validate_conflict_keys(&schema, &conflict_keys)?;
                        let (record, created) = self
                            .upsert_item_in_tx(
                                &mut tx,
                                &schema,
                                payload,
                                &conflict_keys,
                                opts,
                                &mut pending_events,
                            )
                            .await?;
                        let match_on: Vec<String> = if conflict_keys.is_empty() {
                            vec![schema.primary_key.clone()]
                        } else {
                            conflict_keys.clone()
                        };
                        let key_row: serde_json::Map<String, Value> = match_on
                            .iter()
                            .filter_map(|k| record.get(k).map(|v| (k.clone(), v.clone())))
                            .collect();
                        let id = record
                            .get(&schema.primary_key)
                            .cloned()
                            .unwrap_or(Value::Null);
                        match upserted.iter_mut().find(|(m, _)| *m == match_on) {
                            Some((_, rows)) => rows.push((id, Value::Object(key_row))),
                            None => upserted.push((match_on, vec![(id, Value::Object(key_row))])),
                        }
                        BatchOutcome::Upserted { record, created }
                    }
                };
                outcomes.push(outcome);
            }
            Ok(())
        }
        .await;

        if res.is_ok() {
            for (match_on, rows) in upserted {
                let (ids, keys) = rows.into_iter().unzip();
                pending_events.push(RecordEvent::RecordsUpserted {
                    table: schema.name.clone(),
                    ids,
                    match_on,
                    keys,
                    tenant_id: opts.tenant_id.clone(),
                });
            }
        }
        self.finish_tx(tx, res, pending_events, opts).await?;
        Ok(outcomes)
    }

    /// Commits `tx` and emits `events` when `res` is `Ok`; otherwise rolls back and
    /// discards the events.
    async fn finish_tx<T>(
        &self,
        tx: S::Tx,
        res: Result<T, SpApiError>,
        events: Vec<RecordEvent>,
        opts: &WriteOptions,
    ) -> Result<T, SpApiError> {
        match res {
            Ok(value) => {
                self.store.commit(tx).await?;
                self.emit_events(events, opts).await;
                Ok(value)
            }
            Err(err) => {
                let _ = self.store.rollback(tx).await;
                Err(err)
            }
        }
    }

    /// Deletes `id` inside `tx`. Returns `Ok(None)` when no live record matches.
    async fn delete_in_tx(
        &self,
        tx: &mut S::Tx,
        schema: &TableSchema,
        id: &Value,
        opts: &WriteOptions,
        expected_version: Option<&Value>,
        pending_events: &mut Vec<RecordEvent>,
    ) -> Result<Option<Value>, SpApiError> {
        let Some(current) = self
            .store
            .find_by_id_for_update(tx, schema, id, opts.tenant_id.as_deref(), false)
            .await?
        else {
            return Ok(None);
        };
        if !self.owns(schema, &current, opts).await? {
            return Ok(None);
        }

        Self::ensure_role_deletable(schema, &current)?;
        if let Some(expected) = expected_version {
            ensure_version_matches(&current, schema, expected)?;
        }

        let force = !schema.soft_deletes;
        let ctx = TriggerContext {
            actor_id: opts.actor_id.as_deref(),
            tenant_id: opts.tenant_id.as_deref(),
            current: Some(&current),
        };
        for trigger in self.triggers.for_table(&schema.name) {
            trigger
                .before_delete_with_context(&schema.name, id, force, ctx)
                .await?;
        }

        let deleted = self
            .store
            .soft_delete(
                tx,
                schema,
                id,
                opts.actor_id.as_deref(),
                opts.tenant_id.as_deref(),
            )
            .await?
            .ok_or_else(|| not_found_error(&schema.name, id))?;

        #[cfg(feature = "webhooks")]
        self.cascade_webhook_endpoint_delete(tx, schema, id, opts, pending_events)
            .await?;
        let after_ctx = TriggerContext {
            actor_id: opts.actor_id.as_deref(),
            tenant_id: opts.tenant_id.as_deref(),
            current: None,
        };
        for trigger in self.triggers.for_table(&schema.name) {
            trigger
                .after_delete_with_context(&schema.name, &deleted, force, after_ctx)
                .await?;
        }

        let pk = deleted
            .get(&schema.primary_key)
            .cloned()
            .unwrap_or_else(|| id.clone());
        pending_events.push(if force {
            RecordEvent::RecordForceDeleted {
                table: schema.name.clone(),
                id: pk,
                record: deleted.clone(),
                tenant_id: opts.tenant_id.clone(),
            }
        } else {
            RecordEvent::RecordDeleted {
                table: schema.name.clone(),
                id: pk,
                record: deleted.clone(),
                tenant_id: opts.tenant_id.clone(),
            }
        });
        Ok(Some(deleted))
    }

    pub async fn restore(
        &self,
        table: &str,
        id: &Value,
        opts: &WriteOptions,
    ) -> Result<Value, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        self.check_table_write_auth(&schema, opts)?;

        require_soft_deletes(&schema)?;

        let mut tx = self.store.begin_tx().await?;
        let res: Result<(Value, RecordEvent), SpApiError> = async {
            let existing = self
                .store
                .find_by_id_for_update(&mut tx, &schema, id, opts.tenant_id.as_deref(), true)
                .await?
                .ok_or_else(|| not_found_error(&schema.name, id))?;
            if !self.owns(&schema, &existing, opts).await? {
                return Err(not_found_error(&schema.name, id));
            }
            let trashed = existing.get("deleted_at").is_some_and(|v| !v.is_null());
            if !trashed {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!("Record [{id}] in table [{}] is not deleted.", schema.name),
                ));
            }

            let ctx = TriggerContext {
                actor_id: opts.actor_id.as_deref(),
                tenant_id: opts.tenant_id.as_deref(),
                current: Some(&existing),
            };
            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .before_restore_with_context(&schema.name, id, ctx)
                    .await?;
            }

            let restored = self
                .store
                .restore(
                    &mut tx,
                    &schema,
                    id,
                    opts.actor_id.as_deref(),
                    opts.tenant_id.as_deref(),
                )
                .await?
                .ok_or_else(|| not_found_error(&schema.name, id))?;

            let after_ctx = TriggerContext {
                actor_id: opts.actor_id.as_deref(),
                tenant_id: opts.tenant_id.as_deref(),
                current: None,
            };
            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .after_restore_with_context(&schema.name, &restored, after_ctx)
                    .await?;
            }

            let pk = restored
                .get(&schema.primary_key)
                .cloned()
                .unwrap_or_else(|| id.clone());
            let event = RecordEvent::RecordRestored {
                table: schema.name.clone(),
                id: pk,
                record: restored.clone(),
                tenant_id: opts.tenant_id.clone(),
            };
            Ok((restored, event))
        }
        .await;

        match res {
            Ok((record, event)) => {
                self.store.commit(tx).await?;
                self.emit_events(vec![event], opts).await;
                Ok(record)
            }
            Err(err) => {
                let _ = self.store.rollback(tx).await;
                Err(err)
            }
        }
    }

    pub async fn force_delete(
        &self,
        table: &str,
        id: &Value,
        opts: &WriteOptions,
    ) -> Result<Value, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        self.check_table_write_auth(&schema, opts)?;

        require_soft_deletes(&schema)?;

        let mut tx = self.store.begin_tx().await?;
        let res: Result<(Value, RecordEvent), SpApiError> = async {
            let existing = self
                .store
                .find_by_id_for_update(&mut tx, &schema, id, opts.tenant_id.as_deref(), true)
                .await?;
            let existing_row = match existing {
                Some(row) if self.owns(&schema, &row, opts).await? => row,
                _ => return Err(not_found_error(&schema.name, id)),
            };

            let ctx = TriggerContext {
                actor_id: opts.actor_id.as_deref(),
                tenant_id: opts.tenant_id.as_deref(),
                current: Some(&existing_row),
            };
            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .before_delete_with_context(&schema.name, id, true, ctx)
                    .await?;
            }

            let deleted = self
                .store
                .force_delete(&mut tx, &schema, id, opts.tenant_id.as_deref())
                .await?
                .ok_or_else(|| not_found_error(&schema.name, id))?;

            let after_ctx = TriggerContext {
                actor_id: opts.actor_id.as_deref(),
                tenant_id: opts.tenant_id.as_deref(),
                current: None,
            };
            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .after_delete_with_context(&schema.name, &deleted, true, after_ctx)
                    .await?;
            }

            let pk = deleted
                .get(&schema.primary_key)
                .cloned()
                .unwrap_or_else(|| id.clone());
            let event = RecordEvent::RecordForceDeleted {
                table: schema.name.clone(),
                id: pk,
                record: deleted.clone(),
                tenant_id: opts.tenant_id.clone(),
            };
            Ok((deleted, event))
        }
        .await;

        match res {
            Ok((record, event)) => {
                self.store.commit(tx).await?;
                self.emit_events(vec![event], opts).await;
                Ok(record)
            }
            Err(err) => {
                let _ = self.store.rollback(tx).await;
                Err(err)
            }
        }
    }

    pub async fn upsert(
        &self,
        table: &str,
        payload: Value,
        conflict_keys: &[String],
        opts: &WriteOptions,
    ) -> Result<UpsertResult, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        self.check_table_write_auth(&schema, opts)?;

        validate_conflict_keys(&schema, conflict_keys)?;

        let items = match payload {
            Value::Array(arr) => arr,
            obj @ Value::Object(_) => vec![obj],
            _ => {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    "Upsert payload must be a JSON object or array of objects",
                ));
            }
        };

        let mut tx = self.store.begin_tx().await?;
        let mut records = Vec::with_capacity(items.len());
        let mut created_count = 0usize;
        let mut updated_count = 0usize;
        let mut events = Vec::new();

        let res: Result<(), SpApiError> = async {
            for item in items {
                let (record, created) = self
                    .upsert_item_in_tx(&mut tx, &schema, item, conflict_keys, opts, &mut events)
                    .await?;
                if created {
                    created_count += 1;
                } else {
                    updated_count += 1;
                }
                records.push(record);
            }
            Ok(())
        }
        .await;

        self.finish_tx(tx, res, events, opts).await?;
        Ok(UpsertResult {
            records,
            created_count,
            updated_count,
        })
    }

    /// Upserts one item inside `tx`, returning the stored row and whether it was created.
    async fn upsert_item_in_tx(
        &self,
        tx: &mut S::Tx,
        schema: &TableSchema,
        item: Value,
        conflict_keys: &[String],
        opts: &WriteOptions,
        pending_events: &mut Vec<RecordEvent>,
    ) -> Result<(Value, bool), SpApiError> {
        let mut data = RecordPayloadExtractor::extract(item, schema, WriteAction::Upsert, opts)?;
        self.validator
            .validate(&data, schema, WriteAction::Upsert)?;
        self.run_webhook_guard(schema, WriteAction::Upsert, &mut data, opts, None)
            .await?;
        let scope = self.own_scope(schema, opts).await?;
        if let Some(scope) = &scope {
            self.assert_no_foreign_matches(tx, schema, &data, conflict_keys, scope)
                .await?;
        }

        let existing = self
            .store
            .find_by_keys_for_update(tx, schema, &data, conflict_keys, opts.tenant_id.as_deref())
            .await?;

        let mut previous = None;
        let (record, created) = if let Some(existing_row) = existing {
            previous = Some(sanitize_row(existing_row.clone(), schema));
            let existing_id = existing_row
                .get(&schema.primary_key)
                .cloned()
                .unwrap_or(Value::Null);
            // The row actually written must be the caller's (authoritative, whatever the
            // probe saw).
            if scope.as_ref().is_some_and(|s| !s.matches(&existing_row)) {
                return Err(forbidden());
            }
            // An existing row keeps its author (PHP excludes every create-audit column from
            // the upsert's update columns).
            for column in CREATE_AUDIT_COLUMNS {
                data.remove(column);
            }
            let ctx = TriggerContext {
                actor_id: opts.actor_id.as_deref(),
                tenant_id: opts.tenant_id.as_deref(),
                current: Some(&existing_row),
            };
            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .before_update_with_context(&schema.name, &existing_id, &mut data, ctx)
                    .await?;
            }
            let updated = self
                .store
                .update(tx, schema, &existing_id, data, opts.tenant_id.as_deref())
                .await?
                .ok_or_else(|| not_found_error(&schema.name, &existing_id))?;
            let after_ctx = TriggerContext {
                actor_id: opts.actor_id.as_deref(),
                tenant_id: opts.tenant_id.as_deref(),
                current: None,
            };
            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .after_update_with_context(&schema.name, &updated, after_ctx)
                    .await?;
            }
            (updated, false)
        } else {
            Self::stamp_audit(&mut data, schema, opts);
            self.apply_role_create_rules(tx, schema, &mut data).await?;
            let ctx = TriggerContext {
                actor_id: opts.actor_id.as_deref(),
                tenant_id: opts.tenant_id.as_deref(),
                current: None,
            };
            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .before_create_with_context(&schema.name, &mut data, ctx)
                    .await?;
            }
            let inserted = self.store.insert(tx, schema, data).await?;
            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .after_create_with_context(&schema.name, &inserted, ctx)
                    .await?;
            }
            (inserted, true)
        };

        let pk = record
            .get(&schema.primary_key)
            .cloned()
            .unwrap_or(Value::Null);
        pending_events.push(if created {
            RecordEvent::RecordCreated {
                table: schema.name.clone(),
                id: pk,
                record: record.clone(),
                tenant_id: opts.tenant_id.clone(),
                nested: false,
            }
        } else {
            RecordEvent::RecordUpdated {
                table: schema.name.clone(),
                id: pk,
                record: record.clone(),
                tenant_id: opts.tenant_id.clone(),
                previous,
            }
        });
        Ok((record, created))
    }

    async fn modify(
        &self,
        table: &str,
        id: &Value,
        payload: Value,
        action: WriteAction,
        opts: &WriteOptions,
        if_match: Option<&str>,
    ) -> Result<Value, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        self.check_table_write_auth(&schema, opts)?;

        let mut tx = self.store.begin_tx().await?;
        let mut pending_events = Vec::new();
        let res = self
            .modify_in_tx(
                &mut tx,
                &schema,
                id,
                payload,
                action,
                opts,
                if_match,
                &mut pending_events,
            )
            .await
            .and_then(|found| found.ok_or_else(|| not_found_error(&schema.name, id)));
        self.finish_tx(tx, res, pending_events, opts).await
    }

    /// Updates `id` inside `tx` (nested authorization, optimistic concurrency, payload
    /// extraction and validation, triggers, nested children). Returns `Ok(None)` when no
    /// live record matches `id`.
    #[allow(clippy::too_many_arguments)]
    async fn modify_in_tx(
        &self,
        tx: &mut S::Tx,
        schema: &TableSchema,
        id: &Value,
        payload: Value,
        action: WriteAction,
        opts: &WriteOptions,
        if_match: Option<&str>,
        pending_events: &mut Vec<RecordEvent>,
    ) -> Result<Option<Value>, SpApiError> {
        self.authorize_access_nested(schema, &payload, opts).await?;
        NestedWriteAuthorizer::authorize(
            schema,
            &payload,
            &self.registry,
            opts,
            self.authorizer.as_ref(),
        )?;

        let expected_version = resolve_expected_version(
            schema,
            RecordPayloadExtractor::extract_expected_version(&payload).as_ref(),
            if_match,
        )?;
        let NestedWritePlan {
            parent_payload,
            children,
        } = NestedWritePlan::extract(payload, schema)?;
        let mut data = RecordPayloadExtractor::extract(parent_payload, schema, action, opts)?;
        self.validator.validate(&data, schema, action)?;
        // The stored row, for the guard only (an unchanged endpoint url is not a re-point).
        #[cfg(feature = "webhooks")]
        let guard_current = if self.webhook_guard.is_some()
            && crate::modules::webhooks::is_webhook_table(&schema.name)
        {
            self.store
                .find_by_id(tx, schema, id, opts.tenant_id.as_deref(), false)
                .await?
        } else {
            None
        };
        #[cfg(not(feature = "webhooks"))]
        let guard_current: Option<Value> = None;
        self.run_webhook_guard(schema, action, &mut data, opts, guard_current.as_ref())
            .await?;

        let Some(current) = self
            .store
            .find_by_id_for_update(tx, schema, id, opts.tenant_id.as_deref(), false)
            .await?
        else {
            return Ok(None);
        };
        if !self.owns(schema, &current, opts).await? {
            return Ok(None);
        }

        if let Some(ref expected) = expected_version {
            ensure_version_matches(&current, schema, expected)?;
        }

        let ctx = TriggerContext {
            actor_id: opts.actor_id.as_deref(),
            tenant_id: opts.tenant_id.as_deref(),
            current: Some(&current),
        };
        for trigger in self.triggers.for_table(&schema.name) {
            trigger
                .before_update_with_context(&schema.name, id, &mut data, ctx)
                .await?;
        }

        let mut updated = self
            .store
            .update(tx, schema, id, data, opts.tenant_id.as_deref())
            .await?
            .ok_or_else(|| not_found_error(&schema.name, id))?;

        let updated_snapshot = updated.clone();
        self.apply_nested_children(
            tx,
            &updated_snapshot,
            &children,
            opts,
            pending_events,
            &mut updated,
        )
        .await?;

        let after_ctx = TriggerContext {
            actor_id: opts.actor_id.as_deref(),
            tenant_id: opts.tenant_id.as_deref(),
            current: None,
        };
        for trigger in self.triggers.for_table(&schema.name) {
            trigger
                .after_update_with_context(&schema.name, &updated, after_ctx)
                .await?;
        }

        let pk = updated
            .get(&schema.primary_key)
            .cloned()
            .unwrap_or_else(|| id.clone());
        pending_events.push(RecordEvent::RecordUpdated {
            table: schema.name.clone(),
            id: pk,
            record: updated.clone(),
            tenant_id: opts.tenant_id.clone(),
            previous: Some(sanitize_row(current, schema)),
        });

        Ok(Some(updated))
    }

    fn create_in_tx<'a>(
        &'a self,
        tx: &'a mut S::Tx,
        schema: &'a TableSchema,
        payload: Value,
        opts: &'a WriteOptions,
        pending_events: &'a mut Vec<RecordEvent>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, SpApiError>> + Send + 'a>> {
        Box::pin(async move {
            let NestedWritePlan {
                parent_payload,
                children,
            } = NestedWritePlan::extract(payload, schema)?;
            let mut data =
                RecordPayloadExtractor::extract(parent_payload, schema, WriteAction::Create, opts)?;
            // PHP stamps `created_by` / `created_by_id` with the caller on every create.
            Self::stamp_audit(&mut data, schema, opts);
            self.validator
                .validate(&data, schema, WriteAction::Create)?;
            self.run_webhook_guard(schema, WriteAction::Create, &mut data, opts, None)
                .await?;
            #[cfg(feature = "webhooks")]
            self.enforce_webhook_caps(tx, schema, opts).await?;
            self.apply_role_create_rules(tx, schema, &mut data).await?;

            let ctx = TriggerContext {
                actor_id: opts.actor_id.as_deref(),
                tenant_id: opts.tenant_id.as_deref(),
                current: None,
            };
            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .before_create_with_context(&schema.name, &mut data, ctx)
                    .await?;
            }

            let mut created = self.store.insert(tx, schema, data).await?;

            let parent_snapshot = created.clone();
            self.apply_nested_children(
                tx,
                &parent_snapshot,
                &children,
                opts,
                pending_events,
                &mut created,
            )
            .await?;

            for trigger in self.triggers.for_table(&schema.name) {
                trigger
                    .after_create_with_context(&schema.name, &created, ctx)
                    .await?;
            }

            let pk = created
                .get(&schema.primary_key)
                .cloned()
                .unwrap_or(Value::Null);
            pending_events.push(RecordEvent::RecordCreated {
                table: schema.name.clone(),
                id: pk,
                record: created.clone(),
                tenant_id: opts.tenant_id.clone(),
                nested: false,
            });

            Ok(created)
        })
    }

    async fn apply_nested_children(
        &self,
        tx: &mut S::Tx,
        parent: &Value,
        children: &[NestedChildOp],
        opts: &WriteOptions,
        pending_events: &mut Vec<RecordEvent>,
        parent_out: &mut Value,
    ) -> Result<(), SpApiError> {
        for child_op in children {
            if !matches!(
                child_op.relation.kind,
                RelationKind::HasMany | RelationKind::MorphHasMany
            ) {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!(
                        "Nested writes are not supported for relation [{}].",
                        child_op.relation.name
                    ),
                ));
            }
            let child_schema = self.registry.get(&child_op.relation.target_table)?.clone();
            if child_op.items.is_empty() {
                if let Some(obj) = parent_out.as_object_mut() {
                    obj.insert(child_op.relation.name.clone(), Value::Array(Vec::new()));
                }
                continue;
            }
            // The child FK always comes from the saved parent; a missing or null owner key
            // is refused rather than keeping a client-supplied FK.
            let Some(owner_val) = parent
                .get(&child_op.relation.owner_key)
                .filter(|v| !v.is_null())
                .cloned()
            else {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!(
                        "Cannot write nested relation [{}]: parent [{}] has no value.",
                        child_op.relation.name, child_op.relation.owner_key
                    ),
                ));
            };
            let mut created_children = Vec::with_capacity(child_op.items.len());

            for mut item in child_op.items.clone() {
                let Some(map) = item.as_object_mut() else {
                    return Err(SpApiError::new(
                        422,
                        HttpErrorCode::InvalidRequest,
                        format!(
                            "Nested items for relation [{}] must be objects.",
                            child_op.relation.name
                        ),
                    ));
                };
                map.insert(child_op.relation.foreign_key.clone(), owner_val.clone());
                if child_op.relation.kind == RelationKind::MorphHasMany
                    && let Some((col, val)) = &child_op.relation.morph_type
                {
                    map.insert(col.clone(), Value::String(val.clone()));
                }
                let first_event = pending_events.len();
                let child_record = self
                    .create_in_tx(tx, &child_schema, item, opts, pending_events)
                    .await?;
                for event in &mut pending_events[first_event..] {
                    if let RecordEvent::RecordCreated { nested, .. } = event {
                        *nested = true;
                    }
                }
                created_children.push(child_record);
            }

            if let Some(obj) = parent_out.as_object_mut() {
                obj.insert(
                    child_op.relation.name.clone(),
                    Value::Array(created_children),
                );
            }
        }
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn ensure_tenant_if_required(
        &self,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        if opts.tenant_enabled && schema.tenant_column.is_some() && opts.tenant_id.is_none() {
            return Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidTenantId,
                "Tenant ID is required for tenant-scoped operation",
            ));
        }
        Ok(())
    }

    /// PHP `Role::creating` on `sp_roles`: a role naming no guard gets the default one, and
    /// one without a `key` gets the slug of its name, suffixed `-1`, `-2`, ... until it is
    /// unique (within the role's tenant when it has one; a role without a tenant value is
    /// checked against every role, like PHP). An explicit value is kept. An empty slug is an
    /// empty key, as in PHP.
    ///
    /// The rules key on the table name: a host table registered as `sp_roles` replaces the
    /// built-in one and gets them too.
    async fn apply_role_create_rules(
        &self,
        tx: &mut S::Tx,
        schema: &TableSchema,
        data: &mut Map<String, Value>,
    ) -> Result<(), SpApiError> {
        if schema.name != builtin::SP_ROLES {
            return Ok(());
        }
        if schema.columns.contains_key("guard_name")
            && data.get("guard_name").is_none_or(Value::is_null)
        {
            data.insert(
                "guard_name".to_owned(),
                Value::String(builtin::DEFAULT_GUARD_NAME.to_owned()),
            );
        }
        if !schema.columns.contains_key("key") || data.get("key").is_some_and(|k| !k.is_null()) {
            return Ok(());
        }
        let Some(name) = data.get("name").and_then(Value::as_str) else {
            return Ok(());
        };
        let base = laravel::str::Str::slug(name);
        // The tenant value as typed in the row (a number stays a number): matched by value
        // equality, so a non-string tenant never turns the probe global.
        let tenant = schema
            .tenant_column
            .as_deref()
            .and_then(|column| data.get(column).map(|v| (column, v.clone())))
            .filter(|(_, v)| !v.is_null());
        let taken = self
            .role_keys_like(tx, schema, &base, tenant.as_ref())
            .await?;
        let key = match taken {
            // One read gave every candidate: pick the first free suffix in memory.
            Some(taken) => {
                let mut candidate = base.clone();
                let mut suffix = 1u32;
                while taken.contains(&candidate) {
                    candidate = format!("{base}-{suffix}");
                    suffix += 1;
                }
                candidate
            }
            // Too many rows (or an empty base) for one read: probe candidate by candidate.
            None => {
                let mut keys = vec!["key".to_owned()];
                if let Some((column, _)) = &tenant {
                    keys.push((*column).to_owned());
                }
                let mut candidate = base.clone();
                let mut suffix = 1u32;
                loop {
                    let mut probe = Map::new();
                    probe.insert("key".to_owned(), Value::String(candidate.clone()));
                    if let Some((column, value)) = &tenant {
                        probe.insert((*column).to_owned(), value.clone());
                    }
                    if self
                        .store
                        .find_by_keys(tx, schema, &probe, &keys, None)
                        .await?
                        .is_none()
                    {
                        break candidate;
                    }
                    candidate = format!("{base}-{suffix}");
                    suffix += 1;
                }
            }
        };
        data.insert("key".to_owned(), Value::String(key));
        Ok(())
    }

    /// The role keys that contain `base` (one read), restricted to `tenant`'s roles when it
    /// is set. `None` when the read cannot be trusted to be complete (an empty `base`, or a
    /// full page).
    async fn role_keys_like(
        &self,
        tx: &mut S::Tx,
        schema: &TableSchema,
        base: &str,
        tenant: Option<&(&str, Value)>,
    ) -> Result<Option<BTreeSet<String>>, SpApiError> {
        if base.is_empty() {
            return Ok(None);
        }
        let like = format!("like.{base}");
        let plan = paginate_query_scoped(
            &[("key", like.as_str())],
            schema,
            Some(&self.registry),
            DbDialect::Postgres,
            1,
            false,
            None,
            &CursorOptions::default(),
            None,
        )?;
        let page = self.store.list(tx, schema, &plan, None).await?;
        if page.rows.len() >= usize::try_from(plan.limit).unwrap_or(usize::MAX) {
            return Ok(None);
        }
        Ok(Some(
            page.rows
                .iter()
                .filter(|row| tenant.is_none_or(|(column, value)| row.get(*column) == Some(value)))
                .filter_map(|row| row.get("key").and_then(Value::as_str).map(str::to_owned))
                .collect(),
        ))
    }

    /// PHP `Role::deleting`: a system role cannot be deleted. (PHP throws a bare
    /// `RuntimeException`, an unhandled `500`; a refusal is a `403` here.)
    fn ensure_role_deletable(schema: &TableSchema, row: &Value) -> Result<(), SpApiError> {
        if schema.name == builtin::SP_ROLES
            && row.get("is_system").is_some_and(|v| match v {
                Value::Bool(b) => *b,
                Value::Number(n) => n.as_i64().is_some_and(|n| n != 0),
                Value::String(s) => matches!(s.as_str(), "1" | "true"),
                _ => false,
            })
        {
            let name = row.get("name").and_then(Value::as_str).unwrap_or_default();
            return Err(SpApiError::new(
                403,
                HttpErrorCode::PermissionDenied,
                format!("Cannot delete system role: {name}"),
            ));
        }
        Ok(())
    }

    /// The create-audit columns of a new row come from the actor, never the client (see
    /// [`stamp_create_audit_columns`]).
    fn stamp_audit(data: &mut Map<String, Value>, schema: &TableSchema, opts: &WriteOptions) {
        stamp_create_audit_columns(
            data,
            schema,
            opts.actor_id.as_deref(),
            opts.enforce_access || opts.scope_own_records,
        );
    }

    /// The caller of an [`WriteOptions::enforce_access`] call (`None` = anonymous).
    fn access_principal(opts: &WriteOptions) -> Option<AuthenticatedPrincipal> {
        opts.actor_id
            .as_ref()
            .map(|id| AuthenticatedPrincipal { id: id.clone() })
    }

    /// For HTTP callers ([`WriteOptions::enforce_access`]): the nested relation writes of
    /// `payload`, exactly as this service will write them, pass
    /// [`AccessControl::authorize_nested`] (child `can_create`, then `create` on each child
    /// table, at every depth). Trusted calls skip it.
    async fn authorize_access_nested(
        &self,
        schema: &TableSchema,
        payload: &Value,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        if !opts.enforce_access {
            return Ok(());
        }
        let principal = Self::access_principal(opts);
        self.access
            .authorize_nested(
                schema,
                payload,
                &self.registry,
                principal.as_ref(),
                opts.tenant_id.as_deref(),
            )
            .await
    }

    /// With [`WriteOptions::scope_own_records`] (HTTP callers and RPC handlers): the
    /// caller's own-records restriction on `schema` (see
    /// [`AccessControl::own_records_scope`]). Trusted calls are never restricted.
    async fn own_scope(
        &self,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<Option<OwnRecordsScope>, SpApiError> {
        if !opts.scope_own_records {
            return Ok(None);
        }
        let principal = Self::access_principal(opts);
        self.access
            .own_records_scope(schema, principal.as_ref(), opts.tenant_id.as_deref())
            .await
    }

    /// Whether the caller may reach `row` of `schema` under its own-records restriction.
    async fn owns(
        &self,
        schema: &TableSchema,
        row: &Value,
        opts: &WriteOptions,
    ) -> Result<bool, SpApiError> {
        Ok(self
            .own_scope(schema, opts)
            .await?
            .is_none_or(|scope| scope.matches(row)))
    }

    /// The restrictions a list read needs: the root table, every relation target (relation
    /// filters) and every included table, at every depth.
    async fn own_scopes(
        &self,
        schema: &TableSchema,
        tree: &SelectTree,
        opts: &WriteOptions,
    ) -> Result<OwnRecordsScopes, SpApiError> {
        let mut scopes = OwnRecordsScopes::default();
        if !opts.scope_own_records {
            return Ok(scopes);
        }
        let mut tables: Vec<&str> = vec![schema.name.as_str()];
        tables.extend(schema.relations.values().map(|r| r.target_table.as_str()));
        let mut pending: Vec<(&SelectTree, &TableSchema)> = vec![(tree, schema)];
        while let Some((tree, parent)) = pending.pop() {
            for (name, child) in &tree.relations {
                let Some(relation) = parent.relations.get(name) else {
                    continue;
                };
                let Ok(target) = self.registry.get(&relation.target_table) else {
                    continue;
                };
                tables.push(target.name.as_str());
                pending.push((child, target));
            }
        }
        tables.sort_unstable();
        tables.dedup();
        for table in tables {
            let Ok(target) = self.registry.get(table) else {
                continue;
            };
            if let Some(scope) = self.own_scope(target, opts).await? {
                scopes.insert(scope);
            }
        }
        Ok(scopes)
    }

    /// PHP `OwnRecordsScope::assertNoForeignMatches`: an upsert cannot carry the owner filter
    /// on its conflict branch, so an item whose primary key or conflict keys (every value
    /// present and non-null) match a row the caller does not own, in any tenant, trashed or
    /// not, is refused with `403` / `10008`.
    async fn assert_no_foreign_matches(
        &self,
        tx: &mut S::Tx,
        schema: &TableSchema,
        data: &Map<String, Value>,
        conflict_keys: &[String],
        scope: &OwnRecordsScope,
    ) -> Result<(), SpApiError> {
        let pk = std::slice::from_ref(&schema.primary_key);
        let mut key_sets: Vec<&[String]> = Vec::with_capacity(2);
        if !conflict_keys.is_empty() && conflict_keys != pk {
            key_sets.push(conflict_keys);
        }
        key_sets.push(pk);
        for keys in key_sets {
            if keys.iter().any(|k| data.get(k).is_none_or(Value::is_null)) {
                continue;
            }
            // Every match, in any tenant, trashed or not: one foreign row refuses the item.
            let matches = self
                .store
                .find_all_by_keys(tx, schema, data, keys, None, true)
                .await?;
            if matches.iter().any(|row| !scope.matches(row)) {
                return Err(forbidden());
            }
        }
        Ok(())
    }

    /// With the audit trail on, an HTTP caller's read of the audit table is limited to the
    /// entity types it may read itself (an allow-list, see
    /// [`crate::modules::audit::readable_entity_types`]); `None` for every other read.
    #[cfg(feature = "audit")]
    async fn audit_read_scope(
        &self,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<Option<std::collections::BTreeSet<String>>, SpApiError> {
        let Some(audit) = &self.audit else {
            return Ok(None);
        };
        if !opts.enforce_access || schema.name != audit.table() {
            return Ok(None);
        }
        let principal = Self::access_principal(opts);
        crate::modules::audit::readable_entity_types(
            &self.access,
            &self.registry,
            principal.as_ref(),
            opts.tenant_id.as_deref(),
            &schema.name,
        )
        .await
        .map(Some)
    }

    /// With the webhook guard installed, HTTP callers see a `sp_webhook_deliveries` row only
    /// when they can read, in full, the table the event is about (its payload is a copy of a
    /// row of that table): the `{table}.{action}` names they may see. `None` for every other
    /// read and for trusted calls.
    #[cfg(feature = "webhooks")]
    async fn webhook_delivery_scope(
        &self,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<Option<std::collections::BTreeSet<String>>, SpApiError> {
        if self.webhook_guard.is_none()
            || !opts.enforce_access
            || schema.name != crate::modules::webhooks::SP_WEBHOOK_DELIVERIES
        {
            return Ok(None);
        }
        let principal = Self::access_principal(opts);
        crate::modules::webhooks::readable_event_names(
            &self.access,
            &self.registry,
            principal.as_ref(),
            opts.tenant_id.as_deref(),
        )
        .await
        .map(Some)
    }

    /// [`Self::webhook_delivery_scope`] as the `event` filter ANDed into a list.
    #[cfg(feature = "webhooks")]
    async fn webhook_delivery_filter(
        &self,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<Option<String>, SpApiError> {
        Ok(self
            .webhook_delivery_scope(schema, opts)
            .await?
            .map(|events| {
                if events.is_empty() {
                    "eq.__no_readable_event__".to_owned()
                } else {
                    format!("in.({})", events.into_iter().collect::<Vec<_>>().join(","))
                }
            }))
    }

    /// One read of `schema` inside the open transaction (no cursor handling): the page
    /// `params` select, with `total` when asked for.
    #[cfg(feature = "webhooks")]
    async fn webhook_page_in_tx(
        &self,
        tx: &mut S::Tx,
        schema: &TableSchema,
        params: &[(&str, &str)],
        opts: &WriteOptions,
    ) -> Result<StoreListPage, SpApiError> {
        let plan = paginate_query_scoped(
            params,
            schema,
            Some(&self.registry),
            DbDialect::Postgres,
            ListOptions::default().max_depth,
            opts.tenant_enabled,
            opts.tenant_id.as_deref(),
            &ListOptions::default().cursor,
            None,
        )?;
        self.store
            .list(tx, schema, &plan, opts.tenant_id.as_deref())
            .await
    }

    /// Per-tenant caps on endpoints and subscriptions, checked inside the create's
    /// transaction (which serializes concurrent creates on the in-memory store; a SQL store
    /// must take a per-tenant lock, see the SPAPI-74 rulings).
    #[cfg(feature = "webhooks")]
    async fn enforce_webhook_caps(
        &self,
        tx: &mut S::Tx,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        use crate::modules::webhooks::{SP_WEBHOOK_ENDPOINTS, SP_WEBHOOK_SUBSCRIPTIONS};
        let Some(guard) = &self.webhook_guard else {
            return Ok(());
        };
        let limits = guard.limits();
        let (cap, what) = match schema.name.as_str() {
            SP_WEBHOOK_ENDPOINTS => (limits.max_endpoints_per_tenant, "endpoints"),
            SP_WEBHOOK_SUBSCRIPTIONS => (limits.max_subscriptions_per_tenant, "subscriptions"),
            _ => return Ok(()),
        };
        if cap == 0 {
            return Ok(());
        }
        let page = self
            .webhook_page_in_tx(tx, schema, &[("per_page", "1"), ("total", "true")], opts)
            .await?;
        let existing = usize::try_from(page.total.unwrap_or(0)).unwrap_or(usize::MAX);
        if existing >= cap {
            let mut errors = std::collections::BTreeMap::new();
            errors.insert(
                "base".to_owned(),
                vec![format!(
                    "The limit of {cap} webhook {what} per tenant is reached."
                )],
            );
            return Err(SpApiError::validation("Validation failed", errors));
        }
        Ok(())
    }

    /// Deleting a webhook endpoint removes its subscriptions (they would match nothing and
    /// could be taken over by a later endpoint with the same id). Delivery rows stay as
    /// history until the retention sweep.
    #[cfg(feature = "webhooks")]
    async fn cascade_webhook_endpoint_delete(
        &self,
        tx: &mut S::Tx,
        endpoint: &TableSchema,
        endpoint_id: &Value,
        opts: &WriteOptions,
        pending_events: &mut Vec<RecordEvent>,
    ) -> Result<(), SpApiError> {
        use crate::modules::webhooks::{SP_WEBHOOK_ENDPOINTS, SP_WEBHOOK_SUBSCRIPTIONS};
        if self.webhook_guard.is_none() || endpoint.name != SP_WEBHOOK_ENDPOINTS {
            return Ok(());
        }
        let subs = self.registry.get(SP_WEBHOOK_SUBSCRIPTIONS)?.clone();
        let Some(id) = endpoint_id.as_str() else {
            return Ok(());
        };
        let filter = format!("eq.{id}");
        for _ in 0..1000 {
            let page = self
                .webhook_page_in_tx(
                    tx,
                    &subs,
                    &[
                        ("endpoint_id", filter.as_str()),
                        ("per_page", "200"),
                        ("total", "false"),
                    ],
                    opts,
                )
                .await?;
            let mut removed = 0usize;
            for row in page.rows.iter().take(200) {
                let Some(sub_id) = row.get(&subs.primary_key) else {
                    continue;
                };
                if let Some(deleted) = self
                    .store
                    .soft_delete(
                        tx,
                        &subs,
                        sub_id,
                        opts.actor_id.as_deref(),
                        opts.tenant_id.as_deref(),
                    )
                    .await?
                {
                    removed += 1;
                    pending_events.push(RecordEvent::RecordForceDeleted {
                        table: subs.name.clone(),
                        id: sub_id.clone(),
                        record: deleted,
                        tenant_id: opts.tenant_id.clone(),
                    });
                }
            }
            if removed == 0 {
                break;
            }
        }
        Ok(())
    }

    /// For HTTP callers: every included relation's table (at every depth) must allow `read`
    /// for the caller (`401` / `403`). Stricter than PHP, which never authorizes includes.
    async fn authorize_access_includes(
        &self,
        tree: &SelectTree,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        if !opts.enforce_access {
            return Ok(());
        }
        let mut pending: Vec<(&SelectTree, &TableSchema)> = vec![(tree, schema)];
        while let Some((tree, schema)) = pending.pop() {
            for (name, child) in &tree.relations {
                let Some(relation) = schema.relations.get(name) else {
                    continue;
                };
                let target = self.registry.get(&relation.target_table)?;
                self.authorize_relation_target_read(target, opts).await?;
                pending.push((child, target));
            }
        }
        Ok(())
    }

    /// For HTTP callers: a relation filter (`?comments.body=eq.x`) reveals whether related
    /// rows match, so its target table needs the same read check as an include. Without it
    /// a caller could probe a table it may not read, one boolean per request. Stricter than
    /// PHP, which never authorizes relation filters.
    async fn authorize_access_relation_filters(
        &self,
        filter: Option<&FilterExpr>,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        let Some(filter) = filter.filter(|_| opts.enforce_access) else {
            return Ok(());
        };
        let mut names: BTreeSet<&str> = BTreeSet::new();
        let mut pending = vec![filter];
        while let Some(expr) = pending.pop() {
            match expr {
                FilterExpr::And(items) | FilterExpr::Or(items) => pending.extend(items),
                FilterExpr::Condition(condition) => {
                    names.extend(condition.relation.as_deref());
                }
            }
        }
        for name in names {
            let Some(relation) = schema.relations.get(name) else {
                continue;
            };
            let target = self.registry.get(&relation.target_table)?;
            self.authorize_relation_target_read(target, opts).await?;
        }
        Ok(())
    }

    /// `read` on a table reached through a relation (include or relation filter): its
    /// endpoint must be enabled (`can_read`; a table whose `GET` is switched off is not
    /// exposed through its parents either, `403`), the audit trail is never reached this
    /// way (its rows are filtered per entity on direct reads only) and the caller must pass
    /// the pipeline for `read`.
    async fn authorize_relation_target_read(
        &self,
        target: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        #[cfg(feature = "audit")]
        if self
            .audit
            .as_ref()
            .is_some_and(|a| a.table() == target.name)
        {
            return Err(crate::auth::forbidden());
        }
        let principal = Self::access_principal(opts);
        self.access
            .authorize_action(
                target,
                Action::Read,
                principal.as_ref(),
                opts.tenant_id.as_deref(),
            )
            .await?;
        if !target.can_read {
            return Err(crate::auth::forbidden());
        }
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    fn check_table_write_auth(
        &self,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        // The host's WriteAuthorizer callback (403). Authentication (`auth_write`, 401) and
        // permissions (403) are enforced by the HTTP handlers through `crate::auth`
        // before they call the service; direct service calls are trusted.
        let allowed = self
            .authorizer
            .as_ref()
            .is_none_or(|cb| cb(&schema.name, opts));
        if !allowed {
            return Err(SpApiError::new(
                403,
                HttpErrorCode::PermissionDenied,
                format!("Unauthorized write to table [{}].", schema.name),
            ));
        }
        Ok(())
    }

    /// After a commit (cache enabled only; otherwise the sink runs inline): the query cache is invalidated first (awaited, so the response that
    /// reports the write never races a stale read), then the event sink runs.
    ///
    /// With a query cache this runs detached ([`crate::cache::run_detached`]): the commit is
    /// already durable, so a dropped request future (client disconnect, timeout) must not
    /// skip the invalidation or the sink. A failing or panicking invalidation never stops the
    /// sink.
    async fn emit_events(&self, events: Vec<RecordEvent>, opts: &WriteOptions) {
        self.emit_events_with_options(events, opts, false).await;
    }

    async fn emit_events_with_options(
        &self,
        events: Vec<RecordEvent>,
        opts: &WriteOptions,
        skip_audit: bool,
    ) {
        self.flush_permissions_if_grants_changed(&events);
        #[cfg(feature = "webhooks")]
        let events: Vec<RecordEvent> = events
            .into_iter()
            .map(|event| crate::modules::webhooks::redact_event(event, &self.registry))
            .collect();
        #[cfg(feature = "audit")]
        let audit = if skip_audit {
            None
        } else {
            self.audit.clone().map(|observer| {
                (
                    observer,
                    events.clone(),
                    crate::modules::audit::AuditContext::capture(opts),
                )
            })
        };
        #[cfg(not(feature = "audit"))]
        let _ = (opts, skip_audit);
        #[cfg(feature = "webhooks")]
        let webhook = self
            .webhook
            .clone()
            .map(|observer| (observer, events.clone(), opts.tenant_id.clone()));
        #[cfg(feature = "realtime")]
        let realtime = self
            .realtime
            .clone()
            .map(|observer| (observer, events.clone(), opts.tenant_id.clone()));
        self.emit_to_cache_and_sink(events).await;
        // The write is committed: whatever the audit trail does (a failing queue, a
        // panicking filter) can no longer change its outcome, so it runs detached and its
        // result is ignored.
        // It is spawned and not awaited: a slow or down queue never delays the response, and
        // a bulk write is one task for all its events.
        #[cfg(feature = "audit")]
        if let Some((observer, events, context)) = audit {
            // `observe` is called here, before the spawn, so the listener counts the batch as
            // pending (backpressure, `flush`) the moment the write returns.
            let work = observer.observe(events, context);
            crate::cache::spawn_detached(work).await;
        }
        // Same contract for the realtime broadcast.
        #[cfg(feature = "realtime")]
        if let Some((observer, events, tenant)) = realtime {
            crate::cache::spawn_detached(async move { observer.observe(events, tenant).await })
                .await;
        }
        // Same contract for webhooks: committed, detached, result ignored.
        #[cfg(feature = "webhooks")]
        if let Some((observer, events, tenant)) = webhook {
            crate::cache::spawn_detached(async move { observer.observe(events, tenant).await })
                .await;
        }
    }

    /// PHP `Role::saved` / `Role::deleted` (and the pivot models) call
    /// `forgetAllCachedPermissions`: after a committed write to a role, permission or
    /// assignment table the [`crate::auth::PermissionService`] cache is dropped, so the edit
    /// changes grants at once even for a store whose `version()` cannot see it.
    fn flush_permissions_if_grants_changed(&self, events: &[RecordEvent]) {
        let Some(permissions) = self.access.permission_service() else {
            return;
        };
        let touched = events.iter().any(|event| match event {
            RecordEvent::RecordCreated { table, .. }
            | RecordEvent::RecordUpdated { table, .. }
            | RecordEvent::RecordDeleted { table, .. }
            | RecordEvent::RecordRestored { table, .. }
            | RecordEvent::RecordForceDeleted { table, .. }
            | RecordEvent::RecordsUpserted { table, .. } => builtin::affects_grants(table),
        });
        if touched {
            permissions.flush();
        }
    }

    async fn emit_to_cache_and_sink(&self, events: Vec<RecordEvent>) {
        let listener = self.cache_listener.clone().filter(|_| {
            self.query_cache
                .as_ref()
                .is_some_and(QueryCacheService::is_enabled)
        });
        let Some(listener) = listener else {
            if let Some(ref sink) = self.event_sink {
                for ev in events {
                    sink(ev);
                }
            }
            return;
        };
        let sink = self.event_sink.clone();
        crate::cache::run_detached(async move {
            let for_cache = events.clone();
            crate::cache::run_detached(async move { listener.handle_all(&for_cache).await }).await;
            if let Some(sink) = sink {
                for ev in events {
                    sink(ev);
                }
            }
        })
        .await;
    }
}

/// Upsert conflict keys must be declared, visible columns of `schema`.
#[allow(clippy::result_large_err)]
fn validate_conflict_keys(
    schema: &TableSchema,
    conflict_keys: &[String],
) -> Result<(), SpApiError> {
    for key in conflict_keys {
        let usable = schema
            .columns
            .get(key)
            .is_some_and(|c| !c.hidden && !schema.hidden.contains(key));
        if !usable {
            return Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                format!(
                    "Invalid upsert conflict key [{key}] for table [{}].",
                    schema.name
                ),
            ));
        }
    }
    Ok(())
}

fn require_soft_deletes(schema: &TableSchema) -> Result<(), SpApiError> {
    if schema.soft_deletes {
        Ok(())
    } else {
        Err(SpApiError::new(
            422,
            HttpErrorCode::InvalidRequest,
            format!("Soft deletes are not enabled for table [{}].", schema.name),
        ))
    }
}

fn not_found_error(table: &str, id: &Value) -> SpApiError {
    SpApiError::new(
        404,
        HttpErrorCode::ResourceNotFound,
        format!("Record [{id}] not found in table [{table}]."),
    )
}

/// One `table.column=principal` key token per own-records restriction.
fn own_scope_tokens<'a>(scopes: impl Iterator<Item = &'a OwnRecordsScope>) -> Vec<String> {
    scopes
        .map(|scope| format!("{}.{}={}", scope.table, scope.column, scope.owner_id))
        .collect()
}
