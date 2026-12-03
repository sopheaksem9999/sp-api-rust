//! Turns a catalog tool's raw JSON Schema into the strict schema an AI provider accepts
//! (PHP `SchemaConverter`).
//!
//! A free-form object (`payload`, `queryParams`: `{"type": "object"}` with
//! `additionalProperties: true`) cannot be expressed to providers: their strict mappers send
//! an object with no properties, which reads as "send an empty object". Such a parameter is
//! declared as a string holding a JSON object instead, and [`super::RecordTool`] decodes it.
//! A conversion that would lose a property or a required entry is an error naming the tool,
//! never a silently parameterless tool.
//!
//! The catalog schemas never name a column, so the output cannot carry a hidden one.

use serde_json::{Map, Value, json};

use super::record_tools::AiError;

const JSON_NOTE: &str = " Send it as a JSON-encoded object (text), not as a nested object.";

pub struct SchemaConverter;

impl SchemaConverter {
    /// The provider-ready object schema of `input_schema`.
    pub fn properties(tool_name: &str, input_schema: &Value) -> Result<Value, AiError> {
        let Value::Object(raw) = input_schema else {
            return Err(AiError::Schema(format!(
                "Tool '{tool_name}': its input schema must be an object."
            )));
        };
        if !is_object_type(raw) {
            return Err(AiError::Schema(format!(
                "Tool '{tool_name}': its input schema must be of type object."
            )));
        }
        let mut converted = raw.clone();
        let mut properties = Map::new();
        for (name, definition) in raw
            .get("properties")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
        {
            let definition = match definition {
                Value::Object(node) if is_open_object(&node) => {
                    let own = node
                        .get("description")
                        .and_then(Value::as_str)
                        .filter(|d| !d.trim().is_empty());
                    json!({
                        "type": "string",
                        "description": match own {
                            Some(text) => format!("{}{JSON_NOTE}", text.trim_end()),
                            None => default_description(&name),
                        },
                    })
                }
                other => other,
            };
            properties.insert(name, definition);
        }
        assert_no_open_objects(tool_name, &Value::Object(properties.clone()), "")?;
        converted.insert("properties".to_owned(), Value::Object(properties));
        converted.insert("additionalProperties".to_owned(), Value::Bool(false));
        // Lossless: every property and required entry of the raw schema survived.
        let kept = |key: &str| -> usize {
            converted
                .get(key)
                .map(|v| {
                    v.as_object()
                        .map_or_else(|| v.as_array().map_or(0, Vec::len), Map::len)
                })
                .unwrap_or(0)
        };
        let raw_count = |key: &str| -> usize {
            raw.get(key)
                .map(|v| {
                    v.as_object()
                        .map_or_else(|| v.as_array().map_or(0, Vec::len), Map::len)
                })
                .unwrap_or(0)
        };
        if kept("properties") != raw_count("properties")
            || kept("required") != raw_count("required")
        {
            return Err(AiError::Schema(format!(
                "Tool '{tool_name}': converting its input schema dropped properties."
            )));
        }
        Ok(Value::Object(converted))
    }

    /// The top-level parameters that travel as JSON text and must be decoded before the
    /// call.
    pub fn json_string_properties(input_schema: &Value) -> Vec<String> {
        input_schema
            .get("properties")
            .and_then(Value::as_object)
            .map(|props| {
                props
                    .iter()
                    .filter(|(_, def)| def.as_object().is_some_and(is_open_object))
                    .map(|(name, _)| name.clone())
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn default_description(name: &str) -> String {
    match name {
        "payload" => "The record's fields as a JSON-encoded object, for example {\"ref_number\": \"INV-1\"}. Call sp_api_get_endpoint for the writable fields and the nested-write shapes.".to_owned(),
        "queryParams" => "Optional query parameters as a JSON-encoded object, for example {\"limit\": 10, \"select\": \"id,title\"}.".to_owned(),
        _ => "A JSON-encoded object.".to_owned(),
    }
}

fn is_object_type(node: &Map<String, Value>) -> bool {
    match node.get("type") {
        Some(Value::String(t)) => t == "object",
        Some(Value::Array(types)) => types.iter().any(|t| t == "object"),
        _ => false,
    }
}

fn is_open_object(node: &Map<String, Value>) -> bool {
    is_object_type(node)
        && node
            .get("properties")
            .and_then(Value::as_object)
            .is_none_or(Map::is_empty)
}

/// Anything still open below the top level cannot be sent to a provider as a bare object.
fn assert_no_open_objects(tool: &str, node: &Value, path: &str) -> Result<(), AiError> {
    let Value::Object(map) = node else {
        return Ok(());
    };
    for (name, child) in map {
        let Some(child_map) = child.as_object() else {
            continue;
        };
        let child_path = if path.is_empty() {
            name.clone()
        } else {
            format!("{path}.{name}")
        };
        if !path.is_empty() && is_open_object(child_map) {
            return Err(AiError::Schema(format!(
                "Tool '{tool}': property '{child_path}' is a free-form object, which providers' strict schemas cannot express."
            )));
        }
        assert_no_open_objects(tool, child, &child_path)?;
    }
    Ok(())
}
