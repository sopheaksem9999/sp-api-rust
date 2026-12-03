//! `exporters` module (SPAPI-35, feature `exporters`): diff-aware Bruno and Postman v2.1
//! collections generated from the live OpenAPI document.
//!
//! Port of sp-laravel-api `ApiClientExportService`, `BrunoEmitter`, `PostmanEmitter` and the
//! `export-bruno` / `export-postman` commands (`sp-api-rust:export-*` here). A run classifies
//! every request of the fresh document against the existing collection:
//!
//! - `added`: not in the collection yet; written.
//! - `regenerated`: in the collection and selected by `--regen=<tag,...>` / `all` / `--force`;
//!   overwritten.
//! - `skipped`: in the collection and not selected; **never touched**, so hand edits survive.
//!
//! Safety (see [`fs`]): every file is written inside the output directory, under a sanitised
//! name (a table or request name can never carry `..`, a separator or a drive), through a
//! temporary file and an atomic rename, and never through a symlink. Environment files and
//! collection variables hold placeholders only (`authToken` is a secret slot, never a value).
//! Output is deterministic: same document and same collection, same bytes.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

pub mod bruno;
pub mod commands;
pub mod postman;

pub use crate::modules::openapi::fs;

pub use bruno::BrunoEmitter;
pub use postman::PostmanEmitter;

/// One `{name, value, enabled}` query parameter of an exported request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportQueryParam {
    pub name: String,
    pub value: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRequest {
    pub name: String,
    pub method: String,
    /// `{{baseUrl}}{{apiPrefix}}/customers/{id}`.
    pub url_template: String,
    pub description: String,
    pub path_params: Vec<String>,
    pub query_params: Vec<ExportQueryParam>,
    pub headers: Vec<(String, String)>,
    pub body_json: Option<String>,
    pub requires_auth: bool,
    pub is_login_request: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFolder {
    pub name: String,
    pub requests: Vec<ExportRequest>,
}

/// The outcome of diffing a document against an existing collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportResult {
    pub app_name: String,
    pub base_url: String,
    pub api_prefix: String,
    pub folders: Vec<ExportFolder>,
    pub added: Vec<String>,
    pub regenerated: Vec<String>,
    pub skipped: Vec<String>,
    pub suggestions: Vec<String>,
    pub access_token_key: String,
    /// Lower-cased tags selected by `--regen`.
    pub regenerate_tags: BTreeSet<String>,
    pub regenerate_all: bool,
    /// Every request of the run in order, with how it was classified; the three name lists
    /// above are derived from it.
    pub plan: Vec<PlannedRequest>,
}

/// How a request was classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanStatus {
    Added,
    Regenerated,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRequest {
    pub folder: String,
    pub name: String,
    pub status: PlanStatus,
}

impl ExportResult {
    /// A request whose file was left alone at write time is "skipped", not "added".
    pub fn mark_skipped(&mut self, folder: &str, name: &str) {
        for entry in &mut self.plan {
            if entry.folder == folder && entry.name == name {
                entry.status = PlanStatus::Skipped;
            }
        }
        self.refresh_lists();
    }

    fn refresh_lists(&mut self) {
        let names = |status| {
            self.plan
                .iter()
                .filter(|e| e.status == status)
                .map(|e| e.name.clone())
                .collect::<Vec<_>>()
        };
        self.added = names(PlanStatus::Added);
        self.regenerated = names(PlanStatus::Regenerated);
        self.skipped = names(PlanStatus::Skipped);
    }

    pub fn is_empty(&self) -> bool {
        self.folders.is_empty()
    }

    pub fn total_request_count(&self) -> usize {
        self.folders.iter().map(|f| f.requests.len()).sum()
    }

    pub fn should_regenerate_tag(&self, tag: &str) -> bool {
        self.regenerate_all || self.regenerate_tags.contains(&tag.to_lowercase())
    }
}

/// A collection format: renders an [`ExportResult`] and reads an existing collection.
pub trait ApiClientEmitter {
    /// The existing collection as read from disk.
    type Existing;
    /// What the emitter wants written.
    type Output;

    /// Renders what to write. Without `force`, a request that is in the collection and not
    /// selected for regeneration is left out of the output (Bruno) or kept as it is (Postman).
    fn render(
        &self,
        result: &ExportResult,
        existing: Option<&Self::Existing>,
        force: bool,
    ) -> Self::Output;

    /// Names of the requests already in the collection.
    fn extract_request_names(&self, existing: Option<&Self::Existing>) -> Vec<String>;

    /// Whether the collection already holds request `name` of `folder`.
    fn is_existing(&self, existing: Option<&Self::Existing>, folder: &str, name: &str) -> bool;

    /// Lines the run summary must show (an incomplete read of the collection, content that
    /// could not be written). Default: none.
    fn warnings(&self, _result: &ExportResult, _existing: Option<&Self::Existing>) -> Vec<String> {
        Vec::new()
    }
}

/// Settings of the export (PHP reads `config('app.*')` and `record.api_docs.*`).
#[derive(Debug, Clone)]
pub struct ExportSettings {
    pub app_name: String,
    /// Fallback `baseUrl` when the document has no `servers`.
    pub base_url: String,
    /// `/api/v1`, or empty.
    pub api_prefix: String,
    /// Path of the login endpoint (a request to it stores the token), or empty.
    pub login_path: String,
    pub access_token_key: String,
}

impl ExportSettings {
    pub fn new(
        app_name: &str,
        base_url: &str,
        api_prefix: &str,
        login_api: &str,
        access_token_key: &str,
    ) -> Self {
        let trimmed = api_prefix.trim_matches('/');
        Self {
            app_name: app_name.to_owned(),
            base_url: base_url.to_owned(),
            api_prefix: if trimmed.is_empty() {
                String::new()
            } else {
                format!("/{trimmed}")
            },
            login_path: normalize_login_path(login_api),
            access_token_key: access_token_key.to_owned(),
        }
    }
}

/// `record.api_docs.login_api` (relative path or absolute URL) as a bare `/path`.
fn normalize_login_path(login_api: &str) -> String {
    let login_api = login_api.trim();
    let path = if login_api.starts_with("http://") || login_api.starts_with("https://") {
        url::Url::parse(login_api)
            .map(|u| u.path().to_owned())
            .unwrap_or_default()
    } else {
        login_api.to_owned()
    };
    if path.is_empty() {
        return String::new();
    }
    format!("/{}", path.trim_start_matches('/'))
        .trim_end_matches('/')
        .to_owned()
}

/// `baseUrl` of a collection: the document's server, without user info (a collection must
/// never carry credentials) or fragment.
fn clean_base_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_fragment(None);
            url.set_query(None);
            url.as_str().trim_end_matches('/').to_owned()
        }
        Err(_) => raw.trim().trim_end_matches('/').to_owned(),
    }
}

/// Builds [`ExportResult`]s (PHP `ApiClientExportService`).
#[derive(Debug, Clone)]
pub struct ApiClientExportService {
    settings: ExportSettings,
}

const REQUEST_METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

impl ApiClientExportService {
    pub fn new(settings: ExportSettings) -> Self {
        Self { settings }
    }

    /// Diffs `spec` against `existing`. `regen_keys`: `None` regenerates nothing that exists,
    /// `["all"]` everything, `["users", ...]` only those tables (`rpc` for every RPC folder).
    pub fn build<E: ApiClientEmitter>(
        &self,
        spec: &Value,
        existing: Option<&E::Existing>,
        regen_keys: Option<&[String]>,
        emitter: &E,
    ) -> ExportResult {
        let s = &self.settings;
        let base_url = clean_base_url(
            spec.pointer("/servers/0/url")
                .and_then(Value::as_str)
                .unwrap_or(&s.base_url),
        );
        let regen_all = regen_keys.is_some_and(|k| k.iter().any(|k| k == "all"));
        let regen_set: BTreeSet<String> = match regen_keys {
            Some(keys) if !regen_all => keys.iter().map(|k| k.to_lowercase()).collect(),
            _ => BTreeSet::new(),
        };

        let requests = self.parse_paths(spec);
        let mut folders: BTreeMap<String, Vec<ExportRequest>> = BTreeMap::new();
        let mut folder_order: Vec<String> = Vec::new();
        let mut plan = Vec::new();
        let mut regenerate_tags = BTreeSet::new();
        let mut generated_tables = BTreeSet::new();
        let mut all_tables = BTreeSet::new();
        let mut names_in_folder: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for mut parsed in requests {
            let tag = parsed.tag.clone();
            let is_rpc = tag.starts_with("RPC");
            // Two operations with one summary in one folder would share a file/name. Names
            // are compared the way the file system sees them: sanitised, lower-cased, and per
            // *sanitised* folder (tags `A/B` and `A_B` are one directory).
            let taken = names_in_folder
                .entry(fs::sanitize_file_name(&tag).to_lowercase())
                .or_default();
            let key = |name: &str| fs::sanitize_file_name(name).to_lowercase();
            if !taken.insert(key(&parsed.request.name)) {
                let mut n = 2;
                // Short enough that the file-name cap never cuts the suffix off.
                let base = fs::truncate_bytes(&parsed.request.name, fs::MAX_BASE_NAME_BYTES)
                    .trim_end()
                    .to_owned();
                while !taken.insert(key(&format!("{base} ({n})"))) {
                    n += 1;
                }
                parsed.request.name = format!("{base} ({n})");
            }
            let in_regen = regen_all
                || regen_set.contains(&tag.to_lowercase())
                || (is_rpc && regen_set.contains("rpc"));
            let exists = emitter.is_existing(existing, &tag, &parsed.request.name);
            if in_regen {
                regenerate_tags.insert(tag.to_lowercase());
            }
            let status = match (exists, in_regen) {
                (true, true) => PlanStatus::Regenerated,
                (true, false) => PlanStatus::Skipped,
                (false, _) => PlanStatus::Added,
            };
            plan.push(PlannedRequest {
                folder: tag.clone(),
                name: parsed.request.name.clone(),
                status,
            });
            if !folders.contains_key(&tag) {
                folder_order.push(tag.clone());
            }
            folders.entry(tag.clone()).or_default().push(parsed.request);
            if !is_rpc {
                generated_tables.insert(tag.clone());
                all_tables.insert(tag);
            }
        }

        let mut ordered: Vec<ExportFolder> = Vec::new();
        let mut rpc_folders: Vec<ExportFolder> = Vec::new();
        for name in folder_order {
            let requests = folders.remove(&name).unwrap_or_default();
            let folder = ExportFolder {
                name: name.clone(),
                requests,
            };
            if name.starts_with("RPC") {
                rpc_folders.push(folder);
            } else {
                ordered.push(folder);
            }
        }
        ordered.extend(rpc_folders);
        let suggestions = all_tables.difference(&generated_tables).cloned().collect();

        let mut result = ExportResult {
            app_name: s.app_name.clone(),
            base_url,
            api_prefix: s.api_prefix.clone(),
            folders: ordered,
            added: Vec::new(),
            regenerated: Vec::new(),
            skipped: Vec::new(),
            suggestions,
            access_token_key: s.access_token_key.clone(),
            regenerate_tags,
            regenerate_all: regen_all,
            plan,
        };
        result.refresh_lists();
        result
    }

    /// Flattens the document's operations into requests, ordered by the document's tags, then
    /// by path depth, path and method (deterministic, and list before detail).
    fn parse_paths(&self, spec: &Value) -> Vec<ParsedRequest> {
        let s = &self.settings;
        let tag_order: Vec<&str> = spec
            .get("tags")
            .and_then(Value::as_array)
            .map(|tags| {
                tags.iter()
                    .filter_map(|t| t.get("name").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();
        let mut out: Vec<(usize, usize, String, usize, ParsedRequest)> = Vec::new();
        let Some(paths) = spec.get("paths").and_then(Value::as_object) else {
            return Vec::new();
        };
        for (path, item) in paths {
            let stripped =
                if !s.api_prefix.is_empty() && path.starts_with(&format!("{}/", s.api_prefix)) {
                    &path[s.api_prefix.len()..]
                } else {
                    path.as_str()
                };
            let is_login = !s.login_path.is_empty() && path.trim_end_matches('/') == s.login_path;
            let Some(item) = item.as_object() else {
                continue;
            };
            let path_level = item.get("parameters");
            for (method, op) in item {
                let upper = method.to_ascii_uppercase();
                let Some(method_rank) = REQUEST_METHODS.iter().position(|m| *m == upper) else {
                    continue;
                };
                let Some(op) = op.as_object() else { continue };
                let tag = op
                    .get("tags")
                    .and_then(Value::as_array)
                    .and_then(|t| t.first())
                    .and_then(Value::as_str)
                    .unwrap_or("Default")
                    .to_owned();
                let name = op
                    .get("summary")
                    .or_else(|| op.get("operationId"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let name = one_line(name);
                let description = op
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let requires_auth = op
                    .get("security")
                    .is_none_or(|sec| sec.as_array().is_none_or(|a| !a.is_empty()));
                let mut query = Vec::new();
                let mut path_params = Vec::new();
                let both = path_level
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .chain(
                        op.get("parameters")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten(),
                    );
                for param in both {
                    let Some(param) = deref(spec, param) else {
                        continue;
                    };
                    let name = param.get("name").and_then(Value::as_str).unwrap_or("");
                    match param.get("in").and_then(Value::as_str) {
                        Some("query") if name != "select" => {
                            query.push(build_query_param(spec, param, name));
                        }
                        Some("path") if !path_params.iter().any(|p| p == name) => {
                            path_params.push(name.to_owned());
                        }
                        _ => {}
                    }
                }
                let request = ExportRequest {
                    name,
                    method: upper,
                    url_template: format!("{{{{baseUrl}}}}{{{{apiPrefix}}}}{stripped}"),
                    description,
                    path_params,
                    query_params: query,
                    headers: vec![("Accept".to_owned(), "application/json".to_owned())],
                    body_json: build_body_example(spec, op.get("requestBody")),
                    requires_auth,
                    is_login_request: is_login,
                };
                let tag_index = tag_order
                    .iter()
                    .position(|t| *t == tag)
                    .unwrap_or(usize::MAX);
                let depth = stripped.split('/').filter(|p| !p.is_empty()).count();
                out.push((
                    tag_index,
                    depth,
                    path.clone(),
                    method_rank,
                    ParsedRequest { tag, request },
                ));
            }
        }
        out.sort_by(|a, b| (a.0, a.1, &a.2, a.3).cmp(&(b.0, b.1, &b.2, b.3)));
        out.into_iter().map(|(_, _, _, _, r)| r).collect()
    }
}

struct ParsedRequest {
    tag: String,
    request: ExportRequest,
}

/// Collapses whitespace and control characters (a name is written on one line of a file).
pub(crate) fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Follows a local `$ref` (`#/components/...`); a non-local or dangling one is `None`.
fn deref<'a>(spec: &'a Value, value: &'a Value) -> Option<&'a Value> {
    let mut current = value;
    for _ in 0..8 {
        match current.get("$ref").and_then(Value::as_str) {
            None => return Some(current),
            Some(reference) => {
                let pointer = reference.strip_prefix('#')?;
                current = spec.pointer(pointer)?;
            }
        }
    }
    None
}

fn build_query_param(spec: &Value, param: &Value, name: &str) -> ExportQueryParam {
    let schema = param.get("schema").and_then(|s| deref(spec, s));
    let default = schema.and_then(|s| s.get("default"));
    let value = match default {
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    ExportQueryParam {
        name: name.to_owned(),
        value,
        enabled: default.is_some(),
    }
}

fn schema_type(schema: &Value) -> &str {
    match schema.get("type") {
        Some(Value::String(t)) => t,
        Some(Value::Array(types)) => types
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null")
            .unwrap_or("null"),
        _ => "string",
    }
}

fn build_body_example(spec: &Value, request_body: Option<&Value>) -> Option<String> {
    let body = deref(spec, request_body?)?;
    let schema = body.pointer("/content/application~1json/schema")?;
    let mut schema = deref(spec, schema)?;
    if let Some(first) = schema
        .get("oneOf")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        schema = deref(spec, first)?;
    }
    if let Some(example) = schema.get("example") {
        return serde_json::to_string(example).ok();
    }
    let properties = schema.get("properties")?.as_object()?;
    let mut out = Map::new();
    for (name, prop) in properties {
        let value = match schema_type(prop) {
            "string" => json!(""),
            "integer" | "number" => json!(0),
            "boolean" => json!(false),
            "array" => json!([]),
            "object" => json!({}),
            _ => Value::Null,
        };
        out.insert(name.clone(), value);
    }
    serde_json::to_string_pretty(&Value::Object(out)).ok()
}
