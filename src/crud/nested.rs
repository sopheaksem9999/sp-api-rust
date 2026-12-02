use std::sync::Arc;

use serde_json::{Map, Value};

use crate::crud::validation::WriteOptions;
use crate::error::{HttpErrorCode, SpApiError};
use crate::schema::{RelationDef, TableRegistry, TableSchema};

/// Callback invoked by [`NestedWriteAuthorizer`] to check whether the caller
/// is allowed to write to a given target table.
pub type WriteAuthorizer = Arc<dyn Fn(&str, &WriteOptions) -> bool + Send + Sync>;

/// Pre-flight authorizer for nested relation payloads.
///
/// Inspects nested relation keys against `schema.relations`, resolves each target
/// [`TableSchema`] from `registry`, and checks the caller's optional
/// [`WriteAuthorizer`] callback (the only source of `403`) before any DB write executes.
pub struct NestedWriteAuthorizer;

impl NestedWriteAuthorizer {
    #[allow(clippy::result_large_err)]
    pub fn authorize(
        schema: &TableSchema,
        payload: &Value,
        registry: &TableRegistry,
        opts: &WriteOptions,
        authorizer: Option<&WriteAuthorizer>,
    ) -> Result<(), SpApiError> {
        let Some(obj) = payload.as_object() else {
            return Ok(());
        };

        for (key, value) in obj {
            let Some(rel) = schema.relations.get(key) else {
                continue;
            };
            if value.is_null() {
                continue;
            }

            let target = registry.get(&rel.target_table)?;
            // `target.auth_write` means "writes require authentication" (401 / 10002 when
            // unauthenticated, enforced in SPAPI-31), not a deny switch: 403 comes only
            // from the WriteAuthorizer callback.
            let allowed_by_callback = authorizer.is_none_or(|cb| cb(&target.name, opts));
            if !allowed_by_callback {
                return Err(SpApiError::new(
                    403,
                    HttpErrorCode::PermissionDenied,
                    format!("Unauthorized nested write to table [{}].", target.name),
                ));
            }

            match value {
                Value::Array(items) => {
                    for item in items {
                        Self::authorize(target, item, registry, opts, authorizer)?;
                    }
                }
                Value::Object(_) => {
                    Self::authorize(target, value, registry, opts, authorizer)?;
                }
                _ => {}
            }
        }

        Ok(())
    }
}

/// A single nested child write operation extracted from a parent payload.
#[derive(Debug, Clone)]
pub struct NestedChildOp {
    pub relation: RelationDef,
    pub items: Vec<Value>,
}

/// Separates scalar parent payload fields from nested relation writes.
#[derive(Debug, Clone)]
pub struct NestedWritePlan {
    pub parent_payload: Value,
    pub children: Vec<NestedChildOp>,
}

impl NestedWritePlan {
    #[allow(clippy::result_large_err)]
    pub fn extract(payload: Value, schema: &TableSchema) -> Result<Self, SpApiError> {
        let obj = match payload {
            Value::Object(map) => map,
            other => {
                return Ok(Self {
                    parent_payload: other,
                    children: Vec::new(),
                });
            }
        };

        let mut parent_map = Map::with_capacity(obj.len());
        let mut children = Vec::new();

        for (key, value) in obj {
            if let Some(rel) = schema.relations.get(&key) {
                if value.is_null() {
                    continue;
                }
                let items = match value {
                    Value::Array(arr) => arr,
                    Value::Object(_) => vec![value],
                    _ => {
                        return Err(SpApiError::new(
                            422,
                            HttpErrorCode::InvalidRequest,
                            format!("Nested relation [{key}] must be an object or array."),
                        ));
                    }
                };
                children.push(NestedChildOp {
                    relation: rel.clone(),
                    items,
                });
            } else {
                parent_map.insert(key, value);
            }
        }

        Ok(Self {
            parent_payload: Value::Object(parent_map),
            children,
        })
    }
}
