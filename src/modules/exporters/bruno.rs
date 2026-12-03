//! Bruno collection emitter (PHP `BrunoEmitter`): `bruno.json`, `collection.bru`,
//! `environments/Local.bru` and one `{Folder}/{Request}.bru` per request.

use std::collections::{BTreeMap, HashSet};

use serde_json::json;

use super::fs::sanitize_file_name;
use super::{ApiClientEmitter, ExportRequest, ExportResult, one_line};

#[derive(Debug, Clone, Copy, Default)]
pub struct BrunoEmitter;

/// An existing Bruno collection (`relative path -> content`) with the lookups a run needs
/// indexed once, so classifying N requests against M files is O(N + M), not O(N x M).
#[derive(Debug, Clone, Default)]
pub struct BrunoExisting {
    files: BTreeMap<String, String>,
    /// Lower-cased relative paths (macOS/Windows see letter-case twins as one file).
    paths: HashSet<String>,
    /// `(lower-cased directory, normalised meta.name)` of every file with a name.
    names: HashSet<(String, String)>,
    /// The loader stopped at its cap: the map is incomplete.
    truncated: bool,
}

impl BrunoExisting {
    pub fn new(files: BTreeMap<String, String>) -> Self {
        let paths = files.keys().map(|k| k.to_lowercase()).collect();
        let names = files
            .iter()
            .filter_map(|(path, content)| {
                let name = request_name_of(content)?;
                // Keyed by the top-level folder: a request moved into a sub-folder of its
                // table's folder is still the same request.
                let dir = path.split_once('/').map_or("", |(dir, _)| dir);
                Some((dir.to_lowercase(), name))
            })
            .collect();
        Self {
            files,
            paths,
            names,
            truncated: false,
        }
    }

    /// Marks the map as cut short by the loader's cap.
    #[must_use]
    pub fn with_truncated(mut self, truncated: bool) -> Self {
        self.truncated = truncated;
        self
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn files(&self) -> &BTreeMap<String, String> {
        &self.files
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    fn has_path(&self, path: &str) -> bool {
        self.paths.contains(&path.to_lowercase())
    }
}

impl From<BTreeMap<String, String>> for BrunoExisting {
    fn from(files: BTreeMap<String, String>) -> Self {
        Self::new(files)
    }
}

impl BrunoEmitter {
    /// Whether the write step may replace `relative`: only with `--force`, in a regenerated
    /// folder, or to top up an environment file that was actually *read* (a file beyond the
    /// loader's cap is not in the map, so it is create-only like everything else).
    pub fn may_replace(
        relative: &str,
        result: &ExportResult,
        existing: Option<&BrunoExisting>,
        force: bool,
    ) -> bool {
        if force {
            return true;
        }
        if relative == "environments/Local.bru" {
            return existing.is_some_and(|e| e.files.contains_key(relative));
        }
        result.folders.iter().any(|f| {
            result.should_regenerate_tag(&f.name)
                && f.requests
                    .iter()
                    .any(|r| Self::request_path(&f.name, &r.name) == relative)
        })
    }

    /// Relative path of a request file.
    pub fn request_path(folder: &str, request_name: &str) -> String {
        format!(
            "{}/{}.bru",
            sanitize_file_name(folder),
            sanitize_file_name(request_name)
        )
    }
}

impl ApiClientEmitter for BrunoEmitter {
    type Existing = BrunoExisting;
    type Output = BTreeMap<String, String>;

    fn render(
        &self,
        result: &ExportResult,
        existing: Option<&Self::Existing>,
        force: bool,
    ) -> Self::Output {
        let mut files = BTreeMap::new();
        let has = |path: &str| existing.is_some_and(|e| e.has_path(path));

        let bruno_json = serde_json::to_string_pretty(&json!({
            "version": "1",
            "name": format!("{} API", one_line(&result.app_name)),
            "type": "collection",
            "ignore": ["node_modules", ".git"],
        }))
        .unwrap_or_default();
        if force || !has("bruno.json") {
            files.insert("bruno.json".to_owned(), bruno_json);
        }
        if force || !has("collection.bru") {
            files.insert("collection.bru".to_owned(), render_collection(result));
        }
        let env_path = "environments/Local.bru";
        if force || !has(env_path) {
            files.insert(env_path.to_owned(), render_environment(result));
        } else if let Some(current) = existing.and_then(|e| e.files.get(env_path)) {
            let with_token = add_missing_auth_token_secret(current);
            if &with_token != current {
                files.insert(env_path.to_owned(), with_token);
            }
        }

        for folder in &result.folders {
            for (index, request) in folder.requests.iter().enumerate() {
                let path = Self::request_path(&folder.name, &request.name);
                if force
                    || result.should_regenerate_tag(&folder.name)
                    || !self.is_existing(existing, &folder.name, &request.name)
                {
                    files.insert(
                        path,
                        render_request(request, index + 1, &result.access_token_key),
                    );
                }
            }
        }
        files
    }

    fn warnings(&self, result: &ExportResult, existing: Option<&Self::Existing>) -> Vec<String> {
        let mut out = Vec::new();
        if existing.is_some_and(BrunoExisting::truncated) {
            out.push(format!(
                "The existing collection has more than {} files (or {} folders): only part of it was read. Files that were not read are never overwritten, but may be listed as added and then left alone.",
                super::fs::MAX_EXISTING_FILES,
                super::fs::MAX_EXISTING_DIRS
            ));
        }
        for folder in &result.folders {
            for request in &folder.requests {
                let mut dropped: Vec<&str> = request
                    .path_params
                    .iter()
                    .map(String::as_str)
                    .chain(request.query_params.iter().map(|p| p.name.as_str()))
                    .chain(request.headers.iter().map(|(n, _)| n.as_str()))
                    .filter(|n| !is_bru_key(n))
                    .collect();
                dropped.dedup();
                if !dropped.is_empty() {
                    out.push(format!(
                        "{}/{}: left out of the Bruno file (a name with ':' or a leading '~' cannot be written): {}",
                        folder.name,
                        request.name,
                        dropped.join(", ")
                    ));
                }
            }
        }
        out
    }

    fn extract_request_names(&self, existing: Option<&Self::Existing>) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for content in existing.into_iter().flat_map(|e| e.files.values()) {
            if let Some(name) = request_name_of(content)
                && !name.ends_with("API")
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
        names
    }

    fn is_existing(&self, existing: Option<&Self::Existing>, folder: &str, name: &str) -> bool {
        let Some(existing) = existing else {
            return false;
        };
        // A file at the request's path is "there" whatever it calls itself (case-insensitive:
        // macOS/Windows see one file), so a hand-renamed request is skipped, not overwritten.
        if existing.has_path(&Self::request_path(folder, name)) {
            return true;
        }
        // Or the request lives under another file name in the same folder. PHP looked at the
        // whole collection, which also hid a same-named request of another table (a request
        // that was never written); here the match is folder-scoped. Names are compared in the
        // form `render` writes them (`one_line`).
        existing
            .names
            .contains(&(sanitize_file_name(folder).to_lowercase(), one_line(name)))
    }
}

/// `name:` of the first `meta` block line (PHP: the first `name:` line).
fn request_name_of(content: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix("name:")?;
        let name = one_line(rest);
        (!name.is_empty()).then_some(name)
    })
}

fn render_collection(result: &ExportResult) -> String {
    format!("meta {{\n  name: {} API\n}}\n", one_line(&result.app_name))
}

/// Placeholders only: the server URL and prefix are public, `authToken` is a secret slot whose
/// value Bruno keeps outside the file.
fn render_environment(result: &ExportResult) -> String {
    format!(
        "vars {{\n  baseUrl: {}\n  apiPrefix: {}\n}}\n\nvars:secret [\n  authToken\n]\n",
        one_line(&result.base_url),
        one_line(&result.api_prefix)
    )
}

fn add_missing_auth_token_secret(environment: &str) -> String {
    // Edit on `\n` text and convert back, so a CRLF file stays CRLF (never mixed endings).
    let crlf = environment.contains("\r\n");
    let text = environment.replace("\r\n", "\n");
    if text.lines().any(|l| l.trim() == "authToken") {
        return environment.to_owned();
    }
    let edited = if let Some(start) = text.find("vars:secret")
        && let Some(open) = text[start..].find('[').map(|o| start + o)
        && let Some(close) = text[open..].find(']').map(|c| open + c)
    {
        let inner = text[open + 1..close].trim_end();
        let separator = if inner.trim().is_empty() { "" } else { "\n" };
        let inner = if inner.trim().is_empty() { "\n" } else { inner };
        format!(
            "{}[{inner}{separator}  authToken\n{}",
            &text[..open],
            &text[close..]
        )
        .replacen("[\n\n", "[\n", 1)
    } else {
        format!("{}\n\nvars:secret [\n  authToken\n]\n", text.trim_end())
    };
    if crlf {
        edited.replace('\n', "\r\n")
    } else {
        edited
    }
}

/// A name usable as the key of a `key: value` line: Bruno splits at the first `:` and reads a
/// leading `~` as "disabled", and there is no escape for either, so such a parameter or header
/// is left out of the `.bru` file (the Postman export keeps it).
fn is_bru_key(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty() && !name.contains(':') && !name.starts_with('~')
}

/// `{id}` -> `:id` (Bruno path params).
fn convert_url_params(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    let chars: Vec<char> = url.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        // `{{var}}` stays; `{name}` becomes `:name`.
        if chars[i] == '{' && chars.get(i + 1) == Some(&'{') {
            if let Some(end) = chars[i..].windows(2).position(|w| w == ['}', '}']) {
                out.extend(&chars[i..i + end + 2]);
                i += end + 2;
                continue;
            }
        } else if chars[i] == '{'
            && let Some(end) = chars[i + 1..].iter().position(|c| *c == '}')
        {
            let name: String = chars[i + 1..i + 1 + end].iter().collect();
            if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                out.push(':');
                out.push_str(&name);
                i += end + 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Indents a multi-line text by two spaces; a line that would close the block is kept inside
/// it by the indent (Bruno ends a block at a `}` in column 0).
fn indent(text: &str) -> String {
    text.trim()
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\n  ")
}

fn render_request(request: &ExportRequest, seq: usize, access_token_key: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "meta {{\n  name: {}\n  type: http\n  seq: {seq}\n}}\n\n",
        one_line(&request.name)
    ));
    let method = request.method.to_ascii_lowercase();
    let has_body =
        matches!(request.method.as_str(), "POST" | "PUT" | "PATCH") && request.body_json.is_some();
    out.push_str(&format!(
        "{method} {{\n  url: {}\n  body: {}\n  auth: none\n}}\n\n",
        one_line(&convert_url_params(&request.url_template)),
        if has_body { "json" } else { "none" }
    ));
    if request.path_params.iter().any(|p| is_bru_key(p)) {
        out.push_str("params:path {\n");
        for param in request.path_params.iter().filter(|p| is_bru_key(p)) {
            out.push_str(&format!("  {}: 1\n", one_line(param)));
        }
        out.push_str("}\n\n");
    }
    let mut query = request.query_params.clone();
    if request.method == "GET" {
        query.push(super::ExportQueryParam {
            name: "select".to_owned(),
            value: String::new(),
            enabled: false,
        });
    }
    query.retain(|p| is_bru_key(&p.name));
    if !query.is_empty() {
        out.push_str("params:query {\n");
        for param in &query {
            let prefix = if param.enabled { "" } else { "~" };
            out.push_str(&format!(
                "  {prefix}{}: {}\n",
                one_line(&param.name),
                one_line(&param.value)
            ));
        }
        out.push_str("}\n\n");
    }
    let mut headers = request.headers.clone();
    if request.requires_auth && !request.is_login_request {
        headers.push((
            "Authorization".to_owned(),
            "Bearer {{authToken}}".to_owned(),
        ));
    }
    headers.retain(|(name, _)| is_bru_key(name));
    if !headers.is_empty() {
        out.push_str("headers {\n");
        for (name, value) in &headers {
            out.push_str(&format!("  {}: {}\n", one_line(name), one_line(value)));
        }
        out.push_str("}\n\n");
    }
    if has_body && let Some(body) = &request.body_json {
        out.push_str(&format!("body:json {{\n  {}\n}}\n\n", indent(body)));
    }
    if request.is_login_request {
        out.push_str(&format!(
            "script:post-response {{\n  {}\n}}\n\n",
            indent(&login_token_capture_script(access_token_key))
        ));
    }
    if !request.description.is_empty() {
        out.push_str(&format!(
            "docs {{\n  {}\n}}\n\n",
            indent(&request.description)
        ));
    }
    // Lines of the template end with "\n\n"; PHP joins lines with "\n" and a trailing "".
    let trimmed = out.trim_end_matches('\n');
    format!("{trimmed}\n")
}

/// Finds the token under `key` anywhere in the response (mirrors the docs UI) and keeps it in
/// the `authToken` runtime variable.
fn login_token_capture_script(key: &str) -> String {
    let key = serde_json::to_string(key).unwrap_or_else(|_| "\"access_token\"".to_owned());
    format!(
        "const key = {key};\n\
const body = res.body;\n\
let token = null;\n\n\
if (body && typeof body === \"object\" && !Array.isArray(body) && typeof body[key] === \"string\" && body[key] !== \"\") {{\n\
  token = body[key];\n\
}} else {{\n\
  const stack = [body];\n\
  let guard = 0;\n\
  while (stack.length > 0 && guard < 200) {{\n\
    guard++;\n\
    const current = stack.shift();\n\
    if (!current || typeof current !== \"object\") {{\n\
      continue;\n\
    }}\n\
    if (!Array.isArray(current) && typeof current[key] === \"string\" && current[key] !== \"\") {{\n\
      token = current[key];\n\
      break;\n\
    }}\n\
    if (Array.isArray(current)) {{\n\
      current.forEach((item) => stack.push(item));\n\
    }} else {{\n\
      Object.keys(current).forEach((k) => stack.push(current[k]));\n\
    }}\n\
  }}\n\
}}\n\n\
if (token) {{\n\
  bru.setVar(\"authToken\", token);\n\
}}"
    )
}
