//! Postman v2.1 collection emitter (PHP `PostmanEmitter`): one `collection.json`.

use serde_json::{Map, Value, json};

use super::{ApiClientEmitter, ExportRequest, ExportResult};

const SCHEMA_URL: &str = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json";
const RELATIONSHIP_TIP: &str =
    "Tip: append ?select=*,customer:customers(id,name),items(*) to test relationship loading.";

#[derive(Debug, Clone, Copy, Default)]
pub struct PostmanEmitter;

impl ApiClientEmitter for PostmanEmitter {
    type Existing = Value;
    type Output = Value;

    fn render(
        &self,
        result: &ExportResult,
        existing: Option<&Self::Existing>,
        force: bool,
    ) -> Self::Output {
        // Placeholders only: `authToken` is empty, the collection never holds a credential.
        let generated = json!({
            "info": { "name": format!("{} API", super::one_line(&result.app_name)), "schema": SCHEMA_URL },
            "variable": [
                { "key": "baseUrl", "value": result.base_url },
                { "key": "apiPrefix", "value": result.api_prefix },
                { "key": "authToken", "value": "" },
            ],
            "item": result.folders.iter().map(|folder| json!({
                "name": folder.name,
                "item": folder.requests.iter().map(|r| render_item(r, &result.access_token_key)).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        });
        match existing {
            Some(existing) if existing.get("item").is_some_and(Value::is_array) => {
                merge_collection(existing, generated, result, force)
            }
            _ => generated,
        }
    }

    fn extract_request_names(&self, existing: Option<&Self::Existing>) -> Vec<String> {
        let mut names = Vec::new();
        for folder in items(existing) {
            for request in items(Some(folder)) {
                if let Some(name) = request.get("name").and_then(Value::as_str) {
                    names.push(name.to_owned());
                }
            }
        }
        names
    }

    fn is_existing(&self, existing: Option<&Self::Existing>, folder: &str, name: &str) -> bool {
        items(existing).any(|f| {
            f.get("name").and_then(Value::as_str) == Some(folder)
                && items(Some(f)).any(|r| r.get("name").and_then(Value::as_str) == Some(name))
        })
    }
}

fn items(value: Option<&Value>) -> impl Iterator<Item = &Value> {
    value
        .and_then(|v| v.get("item"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn render_item(request: &ExportRequest, access_token_key: &str) -> Value {
    let mut description = request.description.clone();
    if request.method == "GET" {
        description = format!("{description}\n\n{RELATIONSHIP_TIP}");
    }
    let mut headers: Vec<Value> = request
        .headers
        .iter()
        .map(|(k, v)| json!({ "key": k, "value": v }))
        .collect();
    if request.requires_auth && !request.is_login_request {
        headers.push(json!({ "key": "Authorization", "value": "Bearer {{authToken}}" }));
    }
    let mut item = json!({
        "name": request.name,
        "request": {
            "method": request.method,
            "header": headers,
            "url": build_url(request),
            "description": description,
            "auth": { "type": "noauth" },
        },
    });
    if request.is_login_request {
        item["event"] = json!([{
            "listen": "test",
            "script": { "type": "text/javascript", "exec": login_script_lines(access_token_key) },
        }]);
    }
    if matches!(request.method.as_str(), "POST" | "PUT" | "PATCH")
        && let Some(body) = &request.body_json
    {
        item["request"]["body"] = json!({
            "mode": "raw",
            "raw": body,
            "options": { "raw": { "language": "json" } },
        });
    }
    item
}

fn build_url(request: &ExportRequest) -> Value {
    let host = "{{baseUrl}}{{apiPrefix}}";
    let path_part = request.url_template.strip_prefix(host).unwrap_or("");
    let path: Vec<&str> = path_part.split('/').filter(|s| !s.is_empty()).collect();
    let query: Vec<Value> = request
        .query_params
        .iter()
        .map(|p| json!({ "key": p.name, "value": p.value, "disabled": !p.enabled }))
        .collect();
    json!({ "raw": request.url_template, "host": [host], "path": path, "query": query })
}

fn login_script_lines(key: &str) -> Vec<String> {
    let key = serde_json::to_string(key).unwrap_or_else(|_| "\"access_token\"".to_owned());
    let script = format!(
        "const key = {key};\n\
const body = pm.response.json();\n\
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
  pm.collectionVariables.set(\"authToken\", token);\n\
}}"
    );
    script.lines().map(str::to_owned).collect()
}

fn merge_collection(
    existing: &Value,
    generated: Value,
    result: &ExportResult,
    force: bool,
) -> Value {
    let mut merged: Map<String, Value> = if force {
        generated.as_object().cloned().unwrap_or_default()
    } else {
        existing.as_object().cloned().unwrap_or_default()
    };
    let existing_vars = existing
        .get("variable")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    merged.insert(
        "variable".to_owned(),
        Value::Array(merge_variables(
            existing_vars,
            generated
                .get("variable")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            force,
        )),
    );
    merged.insert(
        "item".to_owned(),
        Value::Array(merge_folders(
            existing
                .get("item")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            generated
                .get("item")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            result,
            force,
        )),
    );
    Value::Object(merged)
}

fn merge_variables(existing: Vec<Value>, generated: Vec<Value>, force: bool) -> Vec<Value> {
    let mut merged = existing;
    for variable in generated {
        let key = variable
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let position = merged
            .iter()
            .position(|v| v.get("key").and_then(Value::as_str) == Some(key.as_str()));
        match position {
            Some(index) => {
                // `--force` refreshes the generated variables, never a token the user (or the
                // login script) stored in `authToken`.
                if force && key != "authToken" {
                    merged[index] = variable;
                }
            }
            None => merged.push(variable),
        }
    }
    merged
}

fn merge_folders(
    existing: Vec<Value>,
    generated: Vec<Value>,
    result: &ExportResult,
    force: bool,
) -> Vec<Value> {
    let mut merged = existing;
    for generated_folder in generated {
        let folder_name = generated_folder
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let position = merged
            .iter()
            .position(|f| f.get("name").and_then(Value::as_str) == Some(folder_name.as_str()));
        let Some(position) = position else {
            merged.push(generated_folder);
            continue;
        };
        let mut folder = merged[position].clone();
        let mut current: Vec<Value> = folder
            .get("item")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for request in generated_folder
            .get("item")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            let name = request
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let at = current
                .iter()
                .position(|r| r.get("name").and_then(Value::as_str) == Some(name.as_str()));
            match at {
                None => current.push(request),
                Some(index) => {
                    if force || result.should_regenerate_tag(&folder_name) {
                        current[index] = request;
                    }
                }
            }
        }
        folder["item"] = Value::Array(current);
        merged[position] = folder;
    }
    merged
}
