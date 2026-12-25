use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::error::{HttpErrorCode, SpApiError};
use crate::schema::{ColumnType, TableSchema};

/// Write operation kind for payload extraction and validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAction {
    Create,
    Update,
    Patch,
    Upsert,
}

/// Server-controlled options applied during payload extraction and record access.
///
/// Fails closed: [`Default`] enforces every access check. HTTP handlers build theirs with
/// [`Self::for_http`]; trusted internal callers (seeders, jobs) opt out explicitly with
/// [`Self::trusted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteOptions {
    pub override_timestamps: bool,
    pub tenant_enabled: bool,
    pub tenant_id: Option<String>,
    /// The authenticated caller (the HTTP principal id), used for userstamps, the
    /// create-audit columns (`created_by`, `created_by_id`) and, with the flags below, for
    /// authorization (`None` = anonymous).
    pub actor_id: Option<String>,
    /// [`crate::crud::service::RecordService`] runs the [`crate::auth::AccessControl`]
    /// checks on what it actually writes and reads (nested children, included relations)
    /// for [`Self::actor_id`]. `false` is PHP `NestedWriteAuthorizer::trusted` (RPC
    /// handlers, seeders).
    pub enforce_access: bool,
    /// Applies the caller's own-records restriction (PHP `OwnRecordsScope`, a global scope
    /// on every query of the logged-in user) to reads and writes. Stays on for RPC handlers,
    /// which PHP scopes too; only [`Self::trusted`] turns it off.
    pub scope_own_records: bool,
}

impl Default for WriteOptions {
    /// Fail closed: every access check on, no tenant, no actor (anonymous).
    fn default() -> Self {
        Self {
            override_timestamps: false,
            tenant_enabled: false,
            tenant_id: None,
            actor_id: None,
            enforce_access: true,
            scope_own_records: true,
        }
    }
}

impl WriteOptions {
    /// The options of an HTTP call: every access check on, the header tenant (tenancy is
    /// on when configured or when a tenant header was sent) and the authenticated caller.
    pub fn for_http(
        tenant_enabled: bool,
        tenant_id: Option<String>,
        actor_id: Option<String>,
    ) -> Self {
        Self {
            tenant_enabled: tenant_enabled || tenant_id.is_some(),
            tenant_id,
            actor_id,
            ..Self::default()
        }
    }

    /// A trusted internal call (seeders, jobs): no access check, no own-records scope.
    /// Set the tenant and actor with struct update syntax when needed.
    pub fn trusted() -> Self {
        Self {
            enforce_access: false,
            scope_own_records: false,
            ..Self::default()
        }
    }
}

const TIMESTAMP_FIELDS: [&str; 3] = ["created_at", "updated_at", "deleted_at"];
const USERSTAMP_FIELDS: [&str; 3] = ["created_by", "updated_by", "deleted_by"];
const VERSION_CONTROL_FIELDS: [&str; 2] = ["expected_version", "_version"];

/// Extracts and normalizes writable column maps from incoming JSON payloads.
pub struct RecordPayloadExtractor;

impl RecordPayloadExtractor {
    /// Extracts writable columns from `payload`: refuses unknown keys (`422` / `10004`),
    /// keeps only declared, non-read-only columns, drops the primary key on Update/Patch,
    /// strips server-managed fields, and injects tenant/userstamp columns as configured.
    #[allow(clippy::result_large_err)]
    pub fn extract(
        payload: Value,
        schema: &TableSchema,
        action: WriteAction,
        opts: &WriteOptions,
    ) -> Result<Map<String, Value>, SpApiError> {
        let mut obj = match payload {
            Value::Object(map) => map,
            _ => {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    "Payload must be a JSON object",
                ));
            }
        };

        if opts.tenant_enabled && schema.tenant_column.is_some() && opts.tenant_id.is_none() {
            return Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidTenantId,
                "Tenant ID is required for tenant-scoped write",
            ));
        }

        // Like PHP `RelationshipResolverUtils::validatePayloadFields`: a key that is neither a
        // declared column nor a relation is refused. Server-managed and concurrency-control
        // keys are tolerated here and stripped below.
        if let Some(unknown) = obj.keys().find(|key| !is_known_key(key, schema)) {
            let mut columns: Vec<&str> = schema.columns.keys().map(String::as_str).collect();
            columns.sort_unstable();
            let relations: Vec<&str> = schema.relations.keys().map(String::as_str).collect();
            let list = |items: &[&str]| {
                if items.is_empty() {
                    "none".to_owned()
                } else {
                    items.join(", ")
                }
            };
            return Err(SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                format!(
                    "Unknown field '{unknown}' in payload for table '{}'. Valid columns: {}. Valid relationships: {}.",
                    schema.name,
                    list(&columns),
                    list(&relations),
                ),
            ));
        }

        obj.retain(|key, _| {
            // Only declared columns are written; relation keys go to the nested step
            // (`NestedWritePlan`) before extraction and are never column data.
            if key.as_str() == schema.primary_key {
                // Updates never move the primary key. Create keeps an explicit key (PHP
                // `buildCrudPayload` preserves it, e.g. client UUIDs); Upsert keeps it for
                // conflict matching / the insert branch.
                return matches!(action, WriteAction::Create | WriteAction::Upsert);
            }
            let Some(col) = schema.columns.get(key) else {
                return false;
            };
            if col.read_only {
                return false;
            }
            if VERSION_CONTROL_FIELDS.contains(&key.as_str()) {
                return false;
            }
            if !opts.override_timestamps && TIMESTAMP_FIELDS.contains(&key.as_str()) {
                return false;
            }
            if USERSTAMP_FIELDS.contains(&key.as_str())
                || schema.version_column.as_deref() == Some(key.as_str())
            {
                return false;
            }
            if opts.tenant_enabled
                && matches!(action, WriteAction::Update | WriteAction::Patch)
                && schema.tenant_column.as_deref() == Some(key.as_str())
            {
                return false;
            }
            true
        });

        if opts.tenant_enabled
            && matches!(action, WriteAction::Create | WriteAction::Upsert)
            && let (Some(tenant_col), Some(tenant_id)) = (&schema.tenant_column, &opts.tenant_id)
        {
            let value = typed_identifier(schema, tenant_col, tenant_id).ok_or_else(|| {
                SpApiError::new(
                    422,
                    HttpErrorCode::InvalidTenantId,
                    format!(
                        "Tenant ID `{tenant_id}` is not a valid value for column `{tenant_col}`"
                    ),
                )
            })?;
            obj.insert(tenant_col.clone(), value);
        }

        if schema.userstamps
            && let Some(actor_id) = &opts.actor_id
        {
            if matches!(action, WriteAction::Create | WriteAction::Upsert) {
                obj.insert(
                    "created_by".to_owned(),
                    typed_identifier(schema, "created_by", actor_id)
                        .unwrap_or_else(|| Value::String(actor_id.clone())),
                );
            }
            obj.insert(
                "updated_by".to_owned(),
                typed_identifier(schema, "updated_by", actor_id)
                    .unwrap_or_else(|| Value::String(actor_id.clone())),
            );
        }

        Ok(obj)
    }

    /// Reads an optimistic-concurrency control field (`expected_version` or `_version`)
    /// from a raw JSON payload without mutating it.
    pub fn extract_expected_version(payload: &Value) -> Option<Value> {
        let obj = payload.as_object()?;
        obj.get("expected_version")
            .or_else(|| obj.get("_version"))
            .filter(|v| !v.is_null())
            .cloned()
    }
}

/// Whether `key` may appear in a write payload for `schema` without being refused.
fn is_known_key(key: &str, schema: &TableSchema) -> bool {
    schema.columns.contains_key(key)
        || schema.relations.contains_key(key)
        || key == schema.primary_key
        || schema.tenant_column.as_deref() == Some(key)
        || schema.version_column.as_deref() == Some(key)
        || VERSION_CONTROL_FIELDS.contains(&key)
        || TIMESTAMP_FIELDS.contains(&key)
        || USERSTAMP_FIELDS.contains(&key)
}

/// Validates extracted record payloads against a [`TableSchema`].
pub trait RecordValidator: Send + Sync {
    #[allow(clippy::result_large_err)]
    fn validate(
        &self,
        data: &Map<String, Value>,
        schema: &TableSchema,
        action: WriteAction,
    ) -> Result<(), SpApiError>;
}

/// Default schema-driven validator checking required fields and column types.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultValidator;

impl RecordValidator for DefaultValidator {
    fn validate(
        &self,
        data: &Map<String, Value>,
        schema: &TableSchema,
        action: WriteAction,
    ) -> Result<(), SpApiError> {
        let mut errors: BTreeMap<String, Vec<String>> = BTreeMap::new();

        if matches!(action, WriteAction::Create | WriteAction::Upsert) {
            for col in schema.columns.values() {
                if is_required_on_create(col, schema) {
                    let missing_or_null = match data.get(&col.name) {
                        None | Some(Value::Null) => true,
                        Some(_) => false,
                    };
                    if missing_or_null {
                        errors
                            .entry(col.name.clone())
                            .or_default()
                            .push(format!("The {} field is required.", col.name));
                    }
                }
            }
        }

        for (key, value) in data {
            if value.is_null() {
                continue;
            }
            if let Some(col) = schema.columns.get(key)
                && !matches_column_type(value, col.col_type)
            {
                errors
                    .entry(key.clone())
                    .or_default()
                    .push(type_error_message(key, col.col_type));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(SpApiError::validation("Validation failed", errors))
        }
    }
}

fn is_required_on_create(col: &crate::schema::ColumnDef, schema: &TableSchema) -> bool {
    !col.nullable
        && !col.read_only
        && col.name != schema.primary_key
        && Some(&col.name) != schema.tenant_column.as_ref()
        && !TIMESTAMP_FIELDS.contains(&col.name.as_str())
        && !USERSTAMP_FIELDS.contains(&col.name.as_str())
        && schema.version_column.as_deref() != Some(col.name.as_str())
}

/// An identifier that arrives as text (the tenant header, the actor id) in the form its column
/// holds: a JSON number for an integer column, text otherwise. `None` for text that is not an
/// integer in an integer column. A column the schema does not declare keeps the text.
pub(crate) fn typed_identifier(schema: &TableSchema, column: &str, raw: &str) -> Option<Value> {
    match schema.columns.get(column).map(|c| c.col_type) {
        Some(ColumnType::Integer | ColumnType::BigInt) => {
            raw.trim().parse::<i64>().ok().map(Value::from)
        }
        _ => Some(Value::String(raw.to_owned())),
    }
}

/// PHP maps date/timestamp columns to Laravel's `date` rule, with its message.
fn type_error_message(key: &str, col_type: ColumnType) -> String {
    match col_type {
        ColumnType::Date | ColumnType::DateTime => format!("The {key} field must be a valid date."),
        other => format!("The {key} field must be a valid {other:?}."),
    }
}

fn matches_column_type(value: &Value, col_type: ColumnType) -> bool {
    match col_type {
        ColumnType::Integer | ColumnType::BigInt => value.is_i64() || value.is_u64(),
        ColumnType::Float | ColumnType::Decimal => value.is_number(),
        ColumnType::Boolean => value.is_boolean(),
        ColumnType::String | ColumnType::Text | ColumnType::Uuid => value.is_string(),
        // Laravel `date` parity, but stricter (SPAPI-67): only what `parse_instant` reads
        // (offset forms, no offset as UTC, a bare date), never `strtotime` words such as
        // `tomorrow`. The query engine compares these columns as instants, so stored text that
        // is not a date-time would break filters and cursor paging.
        ColumnType::Date | ColumnType::DateTime => value
            .as_str()
            .is_some_and(|s| crate::query::datetime::parse_instant(s).is_some()),
        ColumnType::Json => true,
    }
}
