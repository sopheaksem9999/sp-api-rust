//! `bulk` module: `POST /{table}/bulk`, `.../bulk/create`, `.../bulk/update`,
//! `.../bulk/delete` and `.../bulk/upsert`.
//!
//! Every call runs all of its items in **one** transaction through
//! [`RecordService::batch`], so the per-item pipeline (tenant injection, payload
//! extraction, validation, optimistic concurrency, nested children, triggers) is the
//! one single writes use, any failing item rolls the whole batch back, and record
//! events are emitted only after the commit.
//!
//! Request and response shapes follow PHP `HasBulkOperations` /
//! `RecordService::bulkRecord` (and the `@sokpheak/sp-laravel-api/bulk` client):
//!
//! - bodies are a bare array, a single object, or a `{"data": [...]}` / `{"items": [...]}`
//!   envelope (`{"ids": [...]}` too for delete) when that key is the sole key and not a
//!   real column of the table;
//! - `create` / `update` / `delete` / `upsert` refuse more than `bulk_max` items with
//!   `422`; the legacy mixed `bulk` route answers `413`;
//! - `create` / `update` / mixed answer `data: [rows]` with `meta.affected`, `delete`
//!   answers `data: [{pk: id}]` for the rows actually deleted, `upsert` answers
//!   `data: {count}`.

#![allow(clippy::result_large_err, clippy::too_many_arguments)]

use std::collections::{BTreeMap, HashMap};

use laravel::axum::extract::rejection::QueryRejection;
use laravel::axum::extract::{Extension, Query};
use laravel::container::Inject;
use laravel::http::HeaderMap;
use laravel::routing::Params;
use serde_json::{Map, Value, json};

use crate::auth::Action;
use crate::config::SpRecordConfig;
use crate::crud::sanitize;
use crate::crud::service::{
    BatchOp, BatchOutcome, InMemoryRecordStore, RecordService, RecordStore,
};
use crate::crud::validation::WriteOptions;
use crate::envelope::{ApiResponse, MetaRegistry};
use crate::error::{HttpErrorCode, SpApiError};
use crate::http::handlers::records::{
    AuthenticatedPrincipal, JsonBody, actor_of, authorize, authorize_nested, guard_reserved,
    json_payload, principal_from_ext, request_id_from_ext, write_options_from_headers,
};
use crate::http::middleware::RequestId;
use crate::schema::TableSchema;

/// Envelope keys the create/update/upsert routes unwrap around their item list.
const BULK_ENVELOPE_KEYS: &[&str] = &["data", "items"];
/// Bulk delete additionally accepts `{"ids": [...]}`.
const BULK_DELETE_ENVELOPE_KEYS: &[&str] = &["ids", "data", "items"];

/// Rows written by a bulk call and the `meta.affected` count.
///
/// Records are returned as stored (unsanitized); HTTP handlers strip hidden columns.
#[derive(Debug, Clone, Default)]
pub struct BulkRows {
    pub records: Vec<Value>,
    pub affected: usize,
}

/// Bulk create/update/delete/upsert/mixed over a [`RecordService`], enforcing `bulk_max`.
pub struct BulkService<'a, S: RecordStore = InMemoryRecordStore> {
    records: &'a RecordService<S>,
    bulk_max: usize,
}

impl<'a, S: RecordStore> BulkService<'a, S> {
    pub fn new(records: &'a RecordService<S>, bulk_max: usize) -> Self {
        Self { records, bulk_max }
    }

    fn schema(&self, table: &str) -> Result<&TableSchema, SpApiError> {
        self.records.registry().get(table)
    }

    /// `POST /{table}/bulk/create`: every item is a new row without a primary key.
    pub async fn create(
        &self,
        table: &str,
        payload: Value,
        opts: &WriteOptions,
    ) -> Result<BulkRows, SpApiError> {
        let schema = self.schema(table)?;
        let pk = schema.primary_key.clone();
        let items = self.object_items(unwrap_envelope(payload, schema, BULK_ENVELOPE_KEYS))?;
        for (index, item) in items.iter().enumerate() {
            if item.get(&pk).is_some_and(|v| !v.is_null()) {
                return Err(item_error(
                    format!("items.{index}.{pk}"),
                    "Primary key should not be provided for create operation",
                ));
            }
        }

        let ops = items.into_iter().map(BatchOp::Create).collect();
        let outcomes = self.records.batch(table, ops, opts, |_, _| None).await?;
        Ok(rows(outcomes))
    }

    /// `POST /{table}/bulk/update`: every item carries the primary key plus at least one
    /// field; a missing record fails the whole batch (`422`, `items.{i}.{pk}`).
    pub async fn update(
        &self,
        table: &str,
        payload: Value,
        opts: &WriteOptions,
    ) -> Result<BulkRows, SpApiError> {
        let schema = self.schema(table)?;
        let pk = schema.primary_key.clone();
        let items = self.object_items(unwrap_envelope(payload, schema, BULK_ENVELOPE_KEYS))?;

        let mut errors = BTreeMap::new();
        for (index, item) in items.iter().enumerate() {
            if item.get(&pk).is_none_or(Value::is_null) {
                errors.insert(
                    format!("items.{index}.{pk}"),
                    vec![format!(
                        "Primary key ({pk}) is required for update operation"
                    )],
                );
            }
        }
        if !errors.is_empty() {
            return Err(SpApiError::validation("Validation failed", errors));
        }

        let mut ops = Vec::with_capacity(items.len());
        for (index, item) in items.into_iter().enumerate() {
            let Value::Object(mut fields) = item else {
                unreachable!("object_items only yields objects");
            };
            let id = fields.remove(&pk).unwrap_or(Value::Null);
            if fields.is_empty() {
                return Err(item_error(
                    format!("items.{index}"),
                    "At least one field besides the primary key must be provided for update",
                ));
            }
            ops.push(BatchOp::Patch {
                id,
                payload: Value::Object(fields),
            });
        }

        let outcomes = self
            .records
            .batch(table, ops, opts, |index, id| {
                Some(item_error(
                    format!("items.{index}.{pk}"),
                    format!(
                        "Record with {pk} '{}' not found or no changes detected",
                        display_id(id)
                    ),
                ))
            })
            .await?;
        Ok(rows(outcomes))
    }

    /// `POST /{table}/bulk/delete`: items are ids or rows carrying the primary key.
    /// Duplicate ids are deleted once and unknown ids are skipped; `records` holds
    /// `{pk: id}` for each row actually deleted.
    pub async fn delete(
        &self,
        table: &str,
        payload: Value,
        opts: &WriteOptions,
    ) -> Result<BulkRows, SpApiError> {
        let schema = self.schema(table)?;
        let pk = schema.primary_key.clone();
        let items = self.items(unwrap_envelope(payload, schema, BULK_DELETE_ENVELOPE_KEYS))?;

        let mut ids: Vec<Value> = Vec::with_capacity(items.len());
        for (index, item) in items.into_iter().enumerate() {
            let id = match item {
                Value::Object(mut row) => match row.remove(&pk).filter(|v| !v.is_null()) {
                    Some(id) => id,
                    None => return Err(pk_required(index, &pk, "delete")),
                },
                Value::Array(_) => return Err(pk_required(index, &pk, "delete")),
                scalar if php_empty(&scalar) => {
                    return Err(item_error(
                        format!("items.{index}"),
                        "ID value cannot be empty",
                    ));
                }
                scalar => scalar,
            };
            if !ids.iter().any(|seen| display_id(seen) == display_id(&id)) {
                ids.push(id);
            }
        }

        let ops = ids.into_iter().map(|id| BatchOp::Delete { id }).collect();
        let outcomes = self.records.batch(table, ops, opts, |_, _| None).await?;
        let records: Vec<Value> = outcomes
            .into_iter()
            .filter_map(|outcome| match outcome {
                BatchOutcome::Deleted(row) => {
                    let id = row.get(&pk).cloned().unwrap_or(Value::Null);
                    let mut out = Map::new();
                    out.insert(pk.clone(), id);
                    Some(Value::Object(out))
                }
                _ => None,
            })
            .collect();
        Ok(BulkRows {
            affected: records.len(),
            records,
        })
    }

    /// `POST /{table}/bulk/upsert?match_on=a,b`: every item must carry the `match_on`
    /// columns. Returns the number of rows written.
    pub async fn upsert(
        &self,
        table: &str,
        payload: Value,
        match_on: Option<&str>,
        opts: &WriteOptions,
    ) -> Result<usize, SpApiError> {
        let schema = self.schema(table)?;
        let keys: Vec<String> = match_on
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(str::to_owned)
            .collect();
        if keys.is_empty() {
            return Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                "match_on query parameter is required",
            ));
        }

        let items = normalize_items(unwrap_envelope(payload, schema, BULK_ENVELOPE_KEYS));
        // PHP `bulkUpsertRecord` returns `['count' => 0]` without a `data` key for an
        // empty list, and the controller's `$result['data']` then fails with a 500. Refuse
        // it the way the other bulk routes refuse an empty list instead.
        if items.is_empty() {
            return Err(item_error("items", "Payload must be an array"));
        }
        if items.len() > self.bulk_max {
            return Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                "Bulk limit exceeded",
            ));
        }
        for (index, item) in items.iter().enumerate() {
            if let Some(col) = keys
                .iter()
                .find(|col| item.as_object().is_none_or(|row| !row.contains_key(*col)))
            {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!("Item at index {index} missing required matching column: {col}"),
                ));
            }
        }

        let ops = items
            .into_iter()
            .map(|payload| BatchOp::Upsert {
                payload,
                conflict_keys: keys.clone(),
            })
            .collect();
        let outcomes = self.records.batch(table, ops, opts, |_, _| None).await?;
        Ok(outcomes.len())
    }

    /// `POST /{table}/bulk`: the legacy mixed dispatcher. Each item's `operation`
    /// (`create`/`update`/`delete`/`upsert`) wins; otherwise no primary key means create,
    /// primary key plus fields means update, primary key alone means delete. Missing
    /// update/delete targets are skipped. `records` holds created, then updated, then
    /// upserted rows; deletes are neither returned nor counted.
    pub async fn mixed(
        &self,
        table: &str,
        payload: Value,
        opts: &WriteOptions,
    ) -> Result<BulkRows, SpApiError> {
        let schema = self.schema(table)?;
        let pk = schema.primary_key.clone();
        let items = mixed_items(payload, schema);
        if items.is_empty() {
            return Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                "Data array required",
            ));
        }
        if items.len() > self.bulk_max {
            return Err(SpApiError::new(
                413,
                HttpErrorCode::GeneralError,
                format!("Batch too large, max {}", self.bulk_max),
            ));
        }

        let mut ops = Vec::with_capacity(items.len());
        for (index, item) in items.into_iter().enumerate() {
            let Value::Object(mut row) = item else {
                return Err(item_error(
                    format!("items.{index}"),
                    "Each item must be an object",
                ));
            };
            let operation = match row.remove("operation") {
                Some(Value::String(op)) if !op.is_empty() && op != "0" => op,
                Some(other) if !php_empty(&other) => {
                    return Err(unsupported_operation(index, &other.to_string()));
                }
                _ => infer_operation(&row, &pk).to_owned(),
            };
            let op = match operation.as_str() {
                "create" => BatchOp::Create(Value::Object(row)),
                "update" => match row.remove(&pk).filter(|v| !v.is_null()) {
                    Some(id) => BatchOp::Patch {
                        id,
                        payload: Value::Object(row),
                    },
                    None => return Err(pk_required(index, &pk, "update")),
                },
                "delete" => match row.remove(&pk).filter(|v| !v.is_null()) {
                    Some(id) => BatchOp::Delete { id },
                    None => return Err(pk_required(index, &pk, "delete")),
                },
                "upsert" => BatchOp::Upsert {
                    payload: Value::Object(row),
                    conflict_keys: Vec::new(),
                },
                other => return Err(unsupported_operation(index, other)),
            };
            ops.push(op);
        }

        let outcomes = self.records.batch(table, ops, opts, |_, _| None).await?;
        let (mut created, mut updated, mut upserted) = (Vec::new(), Vec::new(), Vec::new());
        for outcome in outcomes {
            match outcome {
                BatchOutcome::Created(row) => created.push(row),
                BatchOutcome::Updated(row) => updated.push(row),
                BatchOutcome::Upserted { record, .. } => upserted.push(record),
                BatchOutcome::Deleted(_) | BatchOutcome::Skipped => {}
            }
        }
        created.extend(updated);
        created.extend(upserted);
        Ok(BulkRows {
            affected: created.len(),
            records: created,
        })
    }

    /// Normalizes `payload` into a non-empty list of at most `bulk_max` items
    /// (PHP `items: required|array|min:1|max:{bulk_max}`).
    fn items(&self, payload: Value) -> Result<Vec<Value>, SpApiError> {
        let items = normalize_items(payload);
        if items.is_empty() {
            return Err(item_error("items", "Payload must be an array"));
        }
        if items.len() > self.bulk_max {
            return Err(item_error(
                "items",
                format!("Maximum {} items allowed", self.bulk_max),
            ));
        }
        Ok(items)
    }

    /// Like [`Self::items`], additionally requiring every item to be an object.
    fn object_items(&self, payload: Value) -> Result<Vec<Value>, SpApiError> {
        let items = self.items(payload)?;
        let errors: BTreeMap<String, Vec<String>> = items
            .iter()
            .enumerate()
            .filter(|(_, item)| !item.is_object())
            .map(|(index, _)| {
                (
                    format!("items.{index}"),
                    vec!["Each item must be an object".to_owned()],
                )
            })
            .collect();
        if errors.is_empty() {
            Ok(items)
        } else {
            Err(SpApiError::validation("Validation failed", errors))
        }
    }
}

/// Unwraps `{"<key>": [...]}` into the list when `key` is the payload's sole key, its
/// value is a list, and the table declares no column of that name (PHP
/// `unwrapBulkEnvelope`).
fn unwrap_envelope(payload: Value, schema: &TableSchema, keys: &[&str]) -> Value {
    let Value::Object(mut obj) = payload else {
        return payload;
    };
    if obj.len() == 1 {
        for key in keys {
            if !schema.columns.contains_key(*key) && obj.get(*key).is_some_and(Value::is_array) {
                return obj.remove(*key).unwrap_or_default();
            }
        }
    }
    Value::Object(obj)
}

/// A list stays a list; an empty object is no items; anything else is one item.
fn normalize_items(payload: Value) -> Vec<Value> {
    match payload {
        Value::Array(items) => items,
        Value::Object(obj) if obj.is_empty() => Vec::new(),
        other => vec![other],
    }
}

/// Item list of the mixed route (PHP `RecordService::bulkRecord`): `items`, then a
/// `data` list (unless `data` is a real column), then the body itself.
fn mixed_items(payload: Value, schema: &TableSchema) -> Vec<Value> {
    match payload {
        Value::Object(mut obj) => {
            if obj.get("items").is_some_and(Value::is_array) {
                return normalize_items(obj.remove("items").unwrap_or_default());
            }
            if !schema.columns.contains_key("data") && obj.get("data").is_some_and(Value::is_array)
            {
                return normalize_items(obj.remove("data").unwrap_or_default());
            }
            normalize_items(Value::Object(obj))
        }
        Value::Array(items) => items,
        _ => Vec::new(),
    }
}

/// PHP `determineOperation` without an explicit `operation`.
fn infer_operation(row: &Map<String, Value>, pk: &str) -> &'static str {
    let has_id = row.get(pk).is_some_and(|v| !php_empty(v));
    let has_other_fields = row.keys().any(|k| k != pk);
    match (has_id, has_other_fields) {
        (false, _) => "create",
        (true, true) => "update",
        (true, false) => "delete",
    }
}

/// PHP `empty()`: `null`, `false`, `0`, `""`, `"0"` and empty arrays.
fn php_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty() || s == "0",
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// Renders an id the way PHP's `sprintf('%s')` does (strings without quotes).
fn display_id(id: &Value) -> String {
    match id {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn item_error(key: impl Into<String>, message: impl Into<String>) -> SpApiError {
    let mut errors = BTreeMap::new();
    errors.insert(key.into(), vec![message.into()]);
    SpApiError::validation("Validation failed", errors)
}

fn pk_required(index: usize, pk: &str, action: &str) -> SpApiError {
    item_error(
        format!("items.{index}.{pk}"),
        format!("Primary key ({pk}) is required for {action} operation"),
    )
}

fn unsupported_operation(index: usize, operation: &str) -> SpApiError {
    item_error(
        format!("items.{index}.operation"),
        format!("Unsupported bulk operation [{operation}]; use create, update, delete or upsert"),
    )
}

fn rows(outcomes: Vec<BatchOutcome>) -> BulkRows {
    let records: Vec<Value> = outcomes
        .into_iter()
        .filter_map(|outcome| match outcome {
            BatchOutcome::Created(row) | BatchOutcome::Updated(row) => Some(row),
            BatchOutcome::Upserted { record, .. } => Some(record),
            BatchOutcome::Deleted(_) | BatchOutcome::Skipped => None,
        })
        .collect();
    BulkRows {
        affected: records.len(),
        records,
    }
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

/// Bulk operation selected by the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkAction {
    Mixed,
    Create,
    Update,
    Delete,
    Upsert,
}

/// The rows of a bulk body for nested-write authorization: a bare array, the array under a
/// `data` / `items` envelope key, or a single object.
fn bulk_rows(payload: &Value) -> &Value {
    if let Value::Object(obj) = payload {
        for key in BULK_ENVELOPE_KEYS {
            if let Some(rows) = obj.get(*key).filter(|v| v.is_array()) {
                return rows;
            }
        }
    }
    payload
}

/// Query string of a bulk request (only `match_on` is read, by `bulk/upsert`).
type BulkQuery = Result<Query<HashMap<String, String>>, QueryRejection>;

/// Handles every `POST /{table}/bulk[/{action}]` route.
///
/// Answers the package `404` envelope when `bulk_operations` is off, so a disabled
/// module reads the same as an unregistered route.
pub async fn handle(
    action: BulkAction,
    Params(table): Params<String>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    query: BulkQuery,
    body: JsonBody,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    if !config.bulk_operations {
        return Err(
            SpApiError::from_package_status(404, request_id.clone()).expect("404 is mapped")
        );
    }
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let principal = principal_from_ext(principal);
    let opts = write_options_from_headers(&headers, config, actor_of(principal.as_ref()));
    // PHP `HasBulkOperations`: the endpoint switches, then `authorizeAction` per action.
    let (enabled, actions): (bool, &[Action]) = match action {
        BulkAction::Mixed => (
            schema.can_create && schema.can_update && schema.can_delete,
            &[Action::Create, Action::Update, Action::Delete],
        ),
        BulkAction::Create => (schema.can_create, &[Action::Create]),
        BulkAction::Update => (schema.can_update, &[Action::Update]),
        BulkAction::Delete => (schema.can_delete, &[Action::Delete]),
        BulkAction::Upsert => (schema.can_upsert, &[Action::Create, Action::Update]),
    };
    authorize(
        &service,
        &schema,
        enabled,
        actions,
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;
    let payload = json_payload(body, &request_id)?;
    if action != BulkAction::Delete {
        authorize_nested(
            &service,
            &schema,
            bulk_rows(&payload),
            principal.as_ref(),
            &opts,
            &request_id,
        )
        .await?;
    }
    let bulk_max = usize::try_from(config.bulk_max).unwrap_or(usize::MAX);
    let bulk = BulkService::new(&service, bulk_max);

    let result = match action {
        BulkAction::Mixed => bulk.mixed(&table, payload, &opts).await,
        BulkAction::Create => bulk.create(&table, payload, &opts).await,
        BulkAction::Update => bulk.update(&table, payload, &opts).await,
        BulkAction::Delete => bulk.delete(&table, payload, &opts).await,
        BulkAction::Upsert => {
            let match_on = query
                .ok()
                .and_then(|Query(params)| params.get("match_on").cloned());
            let count = bulk
                .upsert(&table, payload, match_on.as_deref(), &opts)
                .await
                .map_err(|e| e.with_request_id(request_id.clone()))?;
            return Ok(
                ApiResponse::ok(json!({ "count": count }), request_id).with_meta_registry(&meta)
            );
        }
    }
    .map_err(|e| e.with_request_id(request_id.clone()))?;

    let records: Vec<Value> = if action == BulkAction::Delete {
        result.records
    } else {
        result
            .records
            .into_iter()
            .map(|r| sanitize::sanitize_record(r, &schema, service.registry()))
            .collect()
    };
    Ok(ApiResponse::ok(Value::Array(records), request_id)
        .with_meta("affected", result.affected)
        .with_meta_registry(&meta))
}
