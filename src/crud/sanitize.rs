//! Response sanitization for records leaving the API (success bodies and the
//! `409` `errors.current_record`).

use serde_json::{Map, Value};

use crate::schema::{TableRegistry, TableSchema};

/// Removes `deleted_at` and `schema`'s own hidden columns (`schema.hidden` plus
/// columns flagged `hidden`) from the top level of `record`. Nested values are
/// left untouched; use [`sanitize_record`] when the record carries relations.
pub fn sanitize_row(record: Value, schema: &TableSchema) -> Value {
    match record {
        Value::Object(map) => Value::Object(strip_own_columns(map, schema)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| sanitize_row(item, schema))
                .collect(),
        ),
        other => other,
    }
}

/// Sanitizes `record` with `schema`, then each nested relation value with the
/// relation's target table schema (resolved from `registry`), at every level.
pub fn sanitize_record(record: Value, schema: &TableSchema, registry: &TableRegistry) -> Value {
    match record {
        Value::Object(map) => {
            let mut out = strip_own_columns(map, schema);
            for (name, relation) in &schema.relations {
                let Ok(child_schema) = registry.get(&relation.target_table) else {
                    continue;
                };
                if let Some(child) = out.remove(name) {
                    out.insert(name.clone(), sanitize_record(child, child_schema, registry));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| sanitize_record(item, schema, registry))
                .collect(),
        ),
        other => other,
    }
}

fn is_hidden(schema: &TableSchema, key: &str) -> bool {
    key == "deleted_at"
        || schema.hidden.contains(key)
        || schema.columns.get(key).is_some_and(|col| col.hidden)
}

fn strip_own_columns(map: Map<String, Value>, schema: &TableSchema) -> Map<String, Value> {
    map.into_iter()
        .filter(|(key, _)| !is_hidden(schema, key))
        .collect()
}
