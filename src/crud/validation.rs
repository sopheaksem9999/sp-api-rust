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

/// Server-controlled options applied during payload extraction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteOptions {
    pub override_timestamps: bool,
    pub tenant_enabled: bool,
    pub tenant_id: Option<String>,
    /// The authenticated caller (the HTTP principal id), used for userstamps and, with
    /// [`Self::enforce_access`], for authorization.
    pub actor_id: Option<String>,
    /// `true` for HTTP callers: [`crate::crud::service::RecordService`] runs the
    /// [`crate::auth::AccessControl`] checks on what it actually writes and reads (nested
    /// children, included relations) for [`Self::actor_id`] (`None` = anonymous).
    /// `false` (the default) is a trusted internal call (seeders, RPC handlers), like PHP
    /// `NestedWriteAuthorizer::trusted`.
    pub enforce_access: bool,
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
            obj.insert(tenant_col.clone(), Value::String(tenant_id.clone()));
        }

        if schema.userstamps
            && let Some(actor_id) = &opts.actor_id
        {
            if matches!(action, WriteAction::Create | WriteAction::Upsert) {
                obj.insert("created_by".to_owned(), Value::String(actor_id.clone()));
            }
            obj.insert("updated_by".to_owned(), Value::String(actor_id.clone()));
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
                errors.entry(key.clone()).or_default().push(format!(
                    "The {} field must be a valid {:?}.",
                    key, col.col_type
                ));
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

fn matches_column_type(value: &Value, col_type: ColumnType) -> bool {
    match col_type {
        ColumnType::Integer | ColumnType::BigInt => value.is_i64() || value.is_u64(),
        ColumnType::Float | ColumnType::Decimal => value.is_number(),
        ColumnType::Boolean => value.is_boolean(),
        ColumnType::String
        | ColumnType::Text
        | ColumnType::Date
        | ColumnType::DateTime
        | ColumnType::Uuid => value.is_string(),
        ColumnType::Json => true,
    }
}
