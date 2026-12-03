//! `OpenApiContributionService` / `OpenApiDocumentBuilder` (PHP): how a host adds components,
//! tags, paths and `x-` extensions to the generated document, with the same validation.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Map, Value};

use super::OpenApiError;

const HTTP_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

const COMPONENT_GROUPS: [&str; 9] = [
    "schemas",
    "responses",
    "parameters",
    "examples",
    "requestBodies",
    "headers",
    "securitySchemes",
    "links",
    "callbacks",
];

fn fail<T>(message: impl Into<String>) -> Result<T, OpenApiError> {
    Err(OpenApiError::Contribution(message.into()))
}

/// Static contributions (PHP `sp-laravel-api.openapi.contributions`).
#[derive(Debug, Clone, Default)]
pub struct OpenApiContributions {
    /// `group => name => definition`, e.g. `schemas => Money => {...}`.
    pub components: BTreeMap<String, BTreeMap<String, Value>>,
    pub tags: Vec<Value>,
    /// `path => path item`; a path the package already documents is a conflict.
    pub paths: BTreeMap<String, Value>,
    /// `x-name => value`; `x-sp-*` is reserved for the package.
    pub extensions: BTreeMap<String, Value>,
}

/// Code that adds to the document (PHP `OpenApiDocumentContributorInterface`).
pub trait OpenApiDocumentContributor: Send + Sync {
    fn contribute(&self, builder: &mut OpenApiDocumentBuilder) -> Result<(), OpenApiError>;
}

pub(super) type ContributorHandle = Arc<dyn OpenApiDocumentContributor>;

/// Validated, conflict-checked mutation of an OpenAPI document.
#[derive(Debug)]
pub struct OpenApiDocumentBuilder {
    document: Map<String, Value>,
    operation_ids: BTreeSet<String>,
}

impl OpenApiDocumentBuilder {
    pub fn new(document: Value) -> Self {
        let document = match document {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        let mut builder = Self {
            document,
            operation_ids: BTreeSet::new(),
        };
        builder.collect_operation_ids();
        builder
    }

    pub fn add_path(&mut self, path: &str, path_item: Value) -> Result<(), OpenApiError> {
        if !path.starts_with('/') {
            return fail(format!("paths.{path} must begin with '/'."));
        }
        if self
            .document
            .get("paths")
            .and_then(|p| p.get(path))
            .is_some()
        {
            return fail(format!("paths.{path} conflicts with an existing path."));
        }
        let ids = self.validate_path_item(path, &path_item)?;
        self.operation_ids.extend(ids);
        let paths = self
            .document
            .entry("paths")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(map) = paths.as_object_mut() {
            map.insert(path.to_owned(), path_item);
        }
        Ok(())
    }

    pub fn add_component(
        &mut self,
        group: &str,
        name: &str,
        definition: Value,
    ) -> Result<(), OpenApiError> {
        if !COMPONENT_GROUPS.contains(&group) {
            return fail(format!("components.{group} is not supported by OpenAPI."));
        }
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return fail(format!("components.{group}.{name} has an invalid name."));
        }
        let components = self
            .document
            .entry("components")
            .or_insert_with(|| Value::Object(Map::new()));
        let group_map = components
            .as_object_mut()
            .map(|c| c.entry(group).or_insert_with(|| Value::Object(Map::new())));
        let Some(Value::Object(group_map)) = group_map else {
            return fail(format!("components.{group} is not an object."));
        };
        if group_map.contains_key(name) {
            return fail(format!(
                "components.{group}.{name} conflicts with an existing component."
            ));
        }
        group_map.insert(name.to_owned(), definition);
        Ok(())
    }

    pub fn add_tag(&mut self, tag: Value) -> Result<(), OpenApiError> {
        let name = tag
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|n| !n.is_empty());
        let Some(name) = name else {
            return fail("tags entries require a non-empty name.");
        };
        let tags = self
            .document
            .entry("tags")
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(list) = tags.as_array_mut() else {
            return fail("tags is not an array.");
        };
        if list
            .iter()
            .any(|t| t.get("name").and_then(Value::as_str) == Some(name))
        {
            return fail(format!("tags.{name} conflicts with an existing tag."));
        }
        list.push(tag);
        Ok(())
    }

    pub fn add_extension(&mut self, name: &str, value: Value) -> Result<(), OpenApiError> {
        if !name.starts_with("x-") {
            return fail(format!("extensions.{name} must begin with 'x-'."));
        }
        if name.starts_with("x-sp-") {
            return fail(format!("extensions.{name} is reserved for the package."));
        }
        if self.document.contains_key(name) {
            return fail(format!(
                "extensions.{name} conflicts with an existing extension."
            ));
        }
        self.document.insert(name.to_owned(), value);
        Ok(())
    }

    pub fn document(&self) -> Value {
        Value::Object(self.document.clone())
    }

    pub(super) fn into_document(self) -> Value {
        Value::Object(self.document)
    }

    fn validate_path_item(&self, path: &str, item: &Value) -> Result<Vec<String>, OpenApiError> {
        let Some(item) = item.as_object() else {
            return fail(format!("paths.{path} must be a path item object."));
        };
        let path_params = parameters_by_name(item.get("parameters"), path)?;
        let mut new_ids = Vec::new();
        for (key, operation) in item {
            if !HTTP_METHODS.contains(&key.as_str()) {
                continue;
            }
            let Some(operation) = operation.as_object() else {
                return fail(format!("paths.{path}.{key} must be an operation object."));
            };
            if non_empty_str(operation.get("summary")).is_none() {
                return fail(format!("paths.{path}.{key}.summary must be non-empty."));
            }
            let Some(operation_id) = non_empty_str(operation.get("operationId")) else {
                return fail(format!("paths.{path}.{key}.operationId must be non-empty."));
            };
            if self.operation_ids.contains(operation_id)
                || new_ids.contains(&operation_id.to_owned())
            {
                return fail(format!(
                    "paths.{path}.{key}.operationId {operation_id} conflicts with an existing operation."
                ));
            }
            let responses_ok = operation
                .get("responses")
                .and_then(Value::as_object)
                .is_some_and(|r| !r.is_empty());
            if !responses_ok {
                return fail(format!(
                    "paths.{path}.{key}.responses must contain at least one response."
                ));
            }
            let mut parameters = path_params.clone();
            parameters.extend(parameters_by_name(operation.get("parameters"), path)?);
            for placeholder in path_placeholders(path) {
                if !parameters.contains(&placeholder) {
                    return fail(format!(
                        "paths.{path}.{key} requires path parameter {placeholder}."
                    ));
                }
            }
            new_ids.push(operation_id.to_owned());
        }
        Ok(new_ids)
    }

    fn collect_operation_ids(&mut self) {
        let Some(paths) = self.document.get("paths").and_then(Value::as_object) else {
            return;
        };
        for item in paths.values().filter_map(Value::as_object) {
            for (method, operation) in item {
                if !HTTP_METHODS.contains(&method.as_str()) {
                    continue;
                }
                if let Some(id) = non_empty_str(operation.get("operationId")) {
                    self.operation_ids.insert(id.to_owned());
                }
            }
        }
    }
}

fn non_empty_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parameters_by_name(
    parameters: Option<&Value>,
    path: &str,
) -> Result<BTreeSet<String>, OpenApiError> {
    let mut out = BTreeSet::new();
    let Some(parameters) = parameters else {
        return Ok(out);
    };
    let Some(list) = parameters.as_array() else {
        return fail(format!("paths.{path}.parameters must be an array."));
    };
    for parameter in list {
        // A `$ref` parameter is checked against the components afterwards.
        if let Some(reference) = parameter.get("$ref").and_then(Value::as_str) {
            out.insert(format!("$ref:{reference}"));
            continue;
        }
        if parameter.get("in").and_then(Value::as_str) != Some("path") {
            continue;
        }
        let name = non_empty_str(parameter.get("name"));
        let required = parameter.get("required").and_then(Value::as_bool) == Some(true);
        let Some(name) = name.filter(|_| required) else {
            return fail(format!(
                "paths.{path} path parameters require name and required=true."
            ));
        };
        out.insert(name.to_owned());
    }
    Ok(out)
}

/// `{name}` placeholders of a path template, once each.
pub(super) fn path_placeholders(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        let Some(len) = rest[start..].find('}') else {
            break;
        };
        let name = rest[start + 1..start + len].to_owned();
        if !out.contains(&name) {
            out.push(name);
        }
        rest = &rest[start + len + 1..];
    }
    out
}

/// Applies `contributions` and `contributors` to `document`, then checks every local
/// `#/components/...` reference (PHP `OpenApiContributionService::apply`).
pub(super) fn apply(
    document: Value,
    contributions: &OpenApiContributions,
    contributors: &[ContributorHandle],
) -> Result<Value, OpenApiError> {
    let mut builder = OpenApiDocumentBuilder::new(document);
    for (group, definitions) in &contributions.components {
        for (name, definition) in definitions {
            builder.add_component(group, name, definition.clone())?;
        }
    }
    for tag in &contributions.tags {
        builder.add_tag(tag.clone())?;
    }
    for (path, item) in &contributions.paths {
        builder.add_path(path, item.clone())?;
    }
    for (name, value) in &contributions.extensions {
        builder.add_extension(name, value.clone())?;
    }
    for contributor in contributors {
        contributor.contribute(&mut builder)?;
    }
    let document = builder.into_document();
    validate_local_refs(&document, &document, "document")?;
    Ok(document)
}

fn assert_component_exists(
    reference: &str,
    source: &str,
    root: &Value,
) -> Result<(), OpenApiError> {
    let Some(tail) = reference.strip_prefix("#/components/") else {
        return fail(format!("{source} must use a local #/components reference."));
    };
    let segments: Vec<&str> = tail.split('/').collect();
    if segments.len() != 2 {
        return fail(format!("{source} has an invalid component reference."));
    }
    if root
        .get("components")
        .and_then(|c| c.get(segments[0]))
        .and_then(|g| g.get(segments[1]))
        .is_none()
    {
        return fail(format!(
            "{source} references missing component {reference}."
        ));
    }
    Ok(())
}

pub(super) fn validate_local_refs(
    value: &Value,
    root: &Value,
    source: &str,
) -> Result<(), OpenApiError> {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                if key == "$ref"
                    && let Some(reference) = nested.as_str()
                {
                    // Only local component references: a file:// or http(s):// `$ref` would be
                    // resolved by downstream tooling (typegen, importers, Scalar).
                    assert_component_exists(reference, &format!("{source}.{key}"), root)?;
                }
                validate_local_refs(nested, root, &format!("{source}.{key}"))?;
            }
        }
        Value::Array(items) => {
            for (index, nested) in items.iter().enumerate() {
                validate_local_refs(nested, root, &format!("{source}.{index}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}
