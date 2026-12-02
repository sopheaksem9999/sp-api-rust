#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::time::Timestamp;
use serde_json::{Map, Value};
use tokio::sync::RwLock;

use crate::crud::nested::{NestedChildOp, NestedWriteAuthorizer, NestedWritePlan, WriteAuthorizer};
use crate::crud::validation::{
    DefaultValidator, RecordPayloadExtractor, RecordValidator, WriteAction, WriteOptions,
};
use crate::error::{HttpErrorCode, SpApiError};
use crate::schema::{IdType, RelationKind, TableRegistry, TableSchema};
use crate::triggers::{RecordEvent, RecordTrigger, TriggerRegistry};

/// Parsed optimistic concurrency expectation from `If-Match` or payload version fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectedVersion {
    /// Wildcard `*` matches any existing record version.
    Any,
    /// Exact version value that must match the stored record version.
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

/// Parses an `If-Match` header value (supporting optional `W/` weak prefix,
/// surrounding `"..."`, integer, string, or `"*"`).
///
/// Rejects empty, unterminated quotes, or malformed values with `412 Precondition Failed`.
#[allow(clippy::result_large_err)]
pub fn parse_if_match(header: &str) -> Result<Value, SpApiError> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(invalid_if_match());
    }

    if trimmed == "*" {
        return Ok(Value::String("*".to_owned()));
    }

    let token = trimmed.strip_prefix("W/").unwrap_or(trimmed).trim();
    if token.is_empty() {
        return Err(invalid_if_match());
    }

    if token.starts_with('"') {
        if token.len() < 2 || !token.ends_with('"') {
            return Err(invalid_if_match());
        }
        let inner = &token[1..token.len() - 1];
        if inner.is_empty() || inner.contains('"') {
            return Err(invalid_if_match());
        }
        return Ok(parse_version_scalar(inner));
    }

    if token.contains('"') || token.chars().any(char::is_whitespace) {
        return Err(invalid_if_match());
    }

    Ok(parse_version_scalar(token))
}

/// Verifies optimistic concurrency against `current_record` using `if_match` (when provided)
/// or `expected_version`.
///
/// Returns `412` on malformed `If-Match`, or `409` (`HttpErrorCode::VersionConflict` `10016`)
/// containing `current_record` on version mismatch.
#[allow(clippy::result_large_err)]
pub fn check_optimistic_concurrency(
    current_record: &Value,
    schema: &TableSchema,
    expected_version: Option<&Value>,
    if_match: Option<&str>,
) -> Result<(), SpApiError> {
    let expected = if let Some(raw_header) = if_match {
        ExpectedVersion::from_if_match(raw_header)?
    } else if let Some(ver) = expected_version {
        ExpectedVersion::Exact(ver.clone())
    } else {
        return Ok(());
    };

    let ExpectedVersion::Exact(expected_val) = expected else {
        return Ok(());
    };

    let version_col = schema.version_column.as_deref().unwrap_or("version");
    let Some(actual) = current_record.get(version_col) else {
        return Err(SpApiError::version_conflict(current_record.clone()));
    };

    if versions_match(actual, &expected_val) {
        Ok(())
    } else {
        Err(SpApiError::version_conflict(current_record.clone()))
    }
}

fn parse_version_scalar(raw: &str) -> Value {
    if let Ok(n) = raw.parse::<i64>() {
        Value::Number(n.into())
    } else {
        Value::String(raw.to_owned())
    }
}

fn versions_match(actual: &Value, expected: &Value) -> bool {
    if actual == expected {
        return true;
    }
    match (actual, expected) {
        (Value::Number(a), Value::String(b)) | (Value::String(b), Value::Number(a)) => {
            a.to_string() == *b
        }
        _ => false,
    }
}

fn invalid_if_match() -> SpApiError {
    SpApiError::new(
        412,
        HttpErrorCode::GeneralError,
        "Malformed If-Match header",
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

/// Transactional snapshot for [`InMemoryRecordStore`].
#[derive(Debug, Clone)]
pub struct InMemoryTx {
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

fn now_iso() -> String {
    Timestamp::now().to_string()
}

impl RecordStore for InMemoryRecordStore {
    type Tx = InMemoryTx;

    fn begin_tx(&self) -> StoreFuture<'_, Self::Tx> {
        Box::pin(async move {
            let guard = self.state.read().await;
            Ok(InMemoryTx {
                snapshot: guard.clone(),
            })
        })
    }

    fn commit(&self, tx: Self::Tx) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let mut guard = self.state.write().await;
            *guard = tx.snapshot;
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
                if schema.userstamps
                    && let Some(actor) = deleted_by
                {
                    row.insert("deleted_by".to_owned(), Value::String(actor.to_owned()));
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
    event_sink: Option<EventSink>,
}

impl<S: RecordStore> RecordService<S> {
    pub fn new(store: S, registry: TableRegistry) -> Self {
        Self {
            store,
            registry,
            validator: Arc::new(DefaultValidator),
            triggers: TriggerRegistry::default(),
            authorizer: None,
            event_sink: None,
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

    pub async fn show(
        &self,
        table: &str,
        id: &Value,
        opts: &WriteOptions,
        include_trashed: bool,
    ) -> Result<Value, SpApiError> {
        let schema = self.registry.get(table)?.clone();
        self.ensure_tenant_if_required(&schema, opts)?;
        let mut tx = self.store.begin_tx().await?;
        let found = self
            .store
            .find_by_id(
                &mut tx,
                &schema,
                id,
                opts.tenant_id.as_deref(),
                include_trashed,
            )
            .await;
        self.store.rollback(tx).await?;
        match found? {
            Some(record) => Ok(record),
            None => Err(not_found_error(&schema.name, id)),
        }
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
                self.emit_events(pending_events);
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

        let mut tx = self.store.begin_tx().await?;
        let res: Result<(Value, RecordEvent), SpApiError> = async {
            let current = self
                .store
                .find_by_id(&mut tx, &schema, id, opts.tenant_id.as_deref(), false)
                .await?
                .ok_or_else(|| not_found_error(&schema.name, id))?;

            check_optimistic_concurrency(&current, &schema, None, if_match)?;

            let force = !schema.soft_deletes;
            for trigger in self.triggers.for_table(&schema.name) {
                trigger.before_delete(&schema.name, id, force).await?;
            }

            let deleted = self
                .store
                .soft_delete(
                    &mut tx,
                    &schema,
                    id,
                    opts.actor_id.as_deref(),
                    opts.tenant_id.as_deref(),
                )
                .await?
                .ok_or_else(|| not_found_error(&schema.name, id))?;

            for trigger in self.triggers.for_table(&schema.name) {
                trigger.after_delete(&schema.name, &deleted, force).await?;
            }

            let pk = deleted
                .get(&schema.primary_key)
                .cloned()
                .unwrap_or_else(|| id.clone());
            let event = if force {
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
            };
            Ok((deleted, event))
        }
        .await;

        match res {
            Ok((record, event)) => {
                self.store.commit(tx).await?;
                self.emit_events(vec![event]);
                Ok(record)
            }
            Err(err) => {
                let _ = self.store.rollback(tx).await;
                Err(err)
            }
        }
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
                .find_by_id(&mut tx, &schema, id, opts.tenant_id.as_deref(), true)
                .await?
                .ok_or_else(|| not_found_error(&schema.name, id))?;
            let trashed = existing.get("deleted_at").is_some_and(|v| !v.is_null());
            if !trashed {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!("Record [{id}] in table [{}] is not deleted.", schema.name),
                ));
            }

            for trigger in self.triggers.for_table(&schema.name) {
                trigger.before_restore(&schema.name, id).await?;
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

            for trigger in self.triggers.for_table(&schema.name) {
                trigger.after_restore(&schema.name, &restored).await?;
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
                self.emit_events(vec![event]);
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
                .find_by_id(&mut tx, &schema, id, opts.tenant_id.as_deref(), true)
                .await?;
            if existing.is_none() {
                return Err(not_found_error(&schema.name, id));
            }

            for trigger in self.triggers.for_table(&schema.name) {
                trigger.before_delete(&schema.name, id, true).await?;
            }

            let deleted = self
                .store
                .force_delete(&mut tx, &schema, id, opts.tenant_id.as_deref())
                .await?
                .ok_or_else(|| not_found_error(&schema.name, id))?;

            for trigger in self.triggers.for_table(&schema.name) {
                trigger.after_delete(&schema.name, &deleted, true).await?;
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
                self.emit_events(vec![event]);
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
                let mut data =
                    RecordPayloadExtractor::extract(item, &schema, WriteAction::Upsert, opts)?;
                self.validator
                    .validate(&data, &schema, WriteAction::Upsert)?;

                let existing = self
                    .store
                    .find_by_keys(
                        &mut tx,
                        &schema,
                        &data,
                        conflict_keys,
                        opts.tenant_id.as_deref(),
                    )
                    .await?;

                let (record, created) = if let Some(existing_row) = existing {
                    let existing_id = existing_row
                        .get(&schema.primary_key)
                        .cloned()
                        .unwrap_or(Value::Null);
                    data.remove("created_by");
                    for trigger in self.triggers.for_table(&schema.name) {
                        trigger
                            .before_update(&schema.name, &existing_id, &mut data)
                            .await?;
                    }
                    let updated = self
                        .store
                        .update(
                            &mut tx,
                            &schema,
                            &existing_id,
                            data,
                            opts.tenant_id.as_deref(),
                        )
                        .await?
                        .ok_or_else(|| not_found_error(&schema.name, &existing_id))?;
                    for trigger in self.triggers.for_table(&schema.name) {
                        trigger.after_update(&schema.name, &updated).await?;
                    }
                    (updated, false)
                } else {
                    for trigger in self.triggers.for_table(&schema.name) {
                        trigger.before_create(&schema.name, &mut data).await?;
                    }
                    let inserted = self.store.insert(&mut tx, &schema, data).await?;
                    for trigger in self.triggers.for_table(&schema.name) {
                        trigger.after_create(&schema.name, &inserted).await?;
                    }
                    (inserted, true)
                };

                let pk = record
                    .get(&schema.primary_key)
                    .cloned()
                    .unwrap_or(Value::Null);
                if created {
                    created_count += 1;
                    events.push(RecordEvent::RecordCreated {
                        table: schema.name.clone(),
                        id: pk,
                        record: record.clone(),
                        tenant_id: opts.tenant_id.clone(),
                    });
                } else {
                    updated_count += 1;
                    events.push(RecordEvent::RecordUpdated {
                        table: schema.name.clone(),
                        id: pk,
                        record: record.clone(),
                        tenant_id: opts.tenant_id.clone(),
                    });
                }
                records.push(record);
            }
            Ok(())
        }
        .await;

        match res {
            Ok(()) => {
                self.store.commit(tx).await?;
                self.emit_events(events);
                Ok(UpsertResult {
                    records,
                    created_count,
                    updated_count,
                })
            }
            Err(err) => {
                let _ = self.store.rollback(tx).await;
                Err(err)
            }
        }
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
        NestedWriteAuthorizer::authorize(
            &schema,
            &payload,
            &self.registry,
            opts,
            self.authorizer.as_ref(),
        )?;

        let expected_version = RecordPayloadExtractor::extract_expected_version(&payload);
        let NestedWritePlan {
            parent_payload,
            children,
        } = NestedWritePlan::extract(payload, &schema)?;
        let mut data = RecordPayloadExtractor::extract(parent_payload, &schema, action, opts)?;
        self.validator.validate(&data, &schema, action)?;

        let mut tx = self.store.begin_tx().await?;
        let mut pending_events = Vec::new();
        let res: Result<Value, SpApiError> = async {
            let current = self
                .store
                .find_by_id(&mut tx, &schema, id, opts.tenant_id.as_deref(), false)
                .await?
                .ok_or_else(|| not_found_error(&schema.name, id))?;

            check_optimistic_concurrency(&current, &schema, expected_version.as_ref(), if_match)?;

            for trigger in self.triggers.for_table(&schema.name) {
                trigger.before_update(&schema.name, id, &mut data).await?;
            }

            let mut updated = self
                .store
                .update(&mut tx, &schema, id, data, opts.tenant_id.as_deref())
                .await?
                .ok_or_else(|| not_found_error(&schema.name, id))?;

            let updated_snapshot = updated.clone();
            self.apply_nested_children(
                &mut tx,
                &updated_snapshot,
                &children,
                opts,
                &mut pending_events,
                &mut updated,
            )
            .await?;

            for trigger in self.triggers.for_table(&schema.name) {
                trigger.after_update(&schema.name, &updated).await?;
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
            });

            Ok(updated)
        }
        .await;

        match res {
            Ok(record) => {
                self.store.commit(tx).await?;
                self.emit_events(pending_events);
                Ok(record)
            }
            Err(err) => {
                let _ = self.store.rollback(tx).await;
                Err(err)
            }
        }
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
            self.validator
                .validate(&data, schema, WriteAction::Create)?;

            for trigger in self.triggers.for_table(&schema.name) {
                trigger.before_create(&schema.name, &mut data).await?;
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
                trigger.after_create(&schema.name, &created).await?;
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
            let owner_val = parent.get(&child_op.relation.owner_key).cloned();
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
                if let Some(fk_val) = owner_val.clone() {
                    map.insert(child_op.relation.foreign_key.clone(), fk_val);
                }
                if child_op.relation.kind == RelationKind::MorphHasMany
                    && let Some((col, val)) = &child_op.relation.morph_type
                {
                    map.insert(col.clone(), Value::String(val.clone()));
                }
                let child_record = self
                    .create_in_tx(tx, &child_schema, item, opts, pending_events)
                    .await?;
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

    #[allow(clippy::result_large_err)]
    fn check_table_write_auth(
        &self,
        schema: &TableSchema,
        opts: &WriteOptions,
    ) -> Result<(), SpApiError> {
        let allowed = self
            .authorizer
            .as_ref()
            .is_none_or(|cb| cb(&schema.name, opts));
        if !schema.auth_write || !allowed {
            return Err(SpApiError::new(
                403,
                HttpErrorCode::PermissionDenied,
                format!("Unauthorized write to table [{}].", schema.name),
            ));
        }
        Ok(())
    }

    fn emit_events(&self, events: Vec<RecordEvent>) {
        if let Some(ref sink) = self.event_sink {
            for ev in events {
                sink(ev);
            }
        }
    }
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
