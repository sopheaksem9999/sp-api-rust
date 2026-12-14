use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::tool::{ToolAction, ToolDefinition, ToolError, ToolResult};
use crate::config::SpMcpConfig;

pub(super) const NAME: &str = "sp_api_run_plan";
const SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug)]
pub struct ReadPlanSettings {
    pub enabled: bool,
    pub allowlist: Vec<String>,
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_steps: usize,
    pub max_calls: usize,
    pub max_rows: usize,
    pub max_duration_ms: u64,
    pub max_intermediate_bytes: usize,
    pub max_result_bytes: usize,
}

impl Default for ReadPlanSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            allowlist: vec![],
            max_bytes: 16384,
            max_depth: 24,
            max_steps: 8,
            max_calls: 8,
            max_rows: 100,
            max_duration_ms: 2000,
            max_intermediate_bytes: 131072,
            max_result_bytes: 32768,
        }
    }
}

impl ReadPlanSettings {
    pub(super) fn from_config(c: &SpMcpConfig) -> Self {
        Self {
            enabled: c.read_plan_enabled,
            allowlist: c
                .read_plan_allowlist
                .iter()
                .map(|name| name.trim().to_owned())
                .filter(|name| !name.is_empty())
                .collect(),
            max_bytes: c.read_plan_max_bytes as usize,
            max_depth: c.read_plan_max_depth as usize,
            max_steps: c.read_plan_max_steps as usize,
            max_calls: c.read_plan_max_calls as usize,
            max_rows: c.read_plan_max_rows as usize,
            max_duration_ms: c.read_plan_max_duration_ms,
            max_intermediate_bytes: c.read_plan_max_intermediate_bytes as usize,
            max_result_bytes: c.read_plan_max_result_bytes as usize,
        }
    }

    pub(super) fn usable(&self) -> bool {
        self.enabled
            && !self.allowlist.is_empty()
            && self.allowlist.iter().all(|n| tool_name(n))
            && (1024..=65536).contains(&self.max_bytes)
            && (8..=64).contains(&self.max_depth)
            && (1..=32).contains(&self.max_steps)
            && (1..=32).contains(&self.max_calls)
            && (1..=1000).contains(&self.max_rows)
            && (1..=10000).contains(&self.max_duration_ms)
            && (1024..=1048576).contains(&self.max_intermediate_bytes)
            && (1024..=262144).contains(&self.max_result_bytes)
    }

    pub(super) fn definition(&self, names: &[String]) -> ToolDefinition {
        ToolDefinition {
            name: NAME.into(),
            title: Some("Run a read plan".into()),
            description: "Run a bounded plan of generated record reads with the current caller."
                .into(),
            action: ToolAction::Schema,
            table: None,
            annotations: Map::from_iter([
                ("readOnlyHint".into(), json!(true)),
                ("openWorldHint".into(), json!(false)),
            ]),
            input_schema: json!({"type":"object","required":["version","steps","output"],"additionalProperties":false,
                "properties":{"version":{"type":"integer","const":1},"steps":{"type":"array","minItems":1,"maxItems":self.max_steps.min(self.max_calls),
                    "items":{"type":"object","required":["id","tool"],"properties":{"id":{"type":"string"},"tool":{"enum":names},
                    "arguments":{"type":"object"},"bindings":{"type":"array","description":"Bind a target to a path in an earlier step's data."}}}},
                    "output":{"type":"object","required":["step","op"],"properties":{"step":{"type":"string"},
                    "op":{"enum":["value","project","count","group_count"]},"path":{"type":"array"},"fields":{"type":"array"},"field":{"type":"string"}}}}}),
            output_schema: json!({"type":"object","required":["version","value","complete","incompleteSteps"],
                "properties":{"version":{"const":1},"value":{},"complete":{"type":"boolean"},"incompleteSteps":{"type":"array","items":{"type":"string"}}}}),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    version: u32,
    steps: Vec<Step>,
    output: Output,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    id: String,
    tool: String,
    #[serde(default)]
    arguments: Map<String, Value>,
    #[serde(default)]
    bindings: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    target: Vec<String>,
    step: String,
    path: Vec<Segment>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Segment {
    Key(String),
    Index(u64),
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Output {
    Value {
        step: String,
        #[serde(default)]
        path: Vec<Segment>,
    },
    Count {
        step: String,
    },
    Project {
        step: String,
        fields: Vec<String>,
    },
    GroupCount {
        step: String,
        field: String,
    },
}

impl Output {
    fn step(&self) -> &str {
        match self {
            Self::Value { step, .. }
            | Self::Count { step }
            | Self::Project { step, .. }
            | Self::GroupCount { step, .. } => step,
        }
    }

    fn select(self, data: &Value) -> Option<Value> {
        match self {
            Self::Value { path, .. } => lookup(data, &path).cloned(),
            Self::Count { .. } => Some(json!(data.as_array()?.len())),
            Self::Project { fields, .. } => data
                .as_array()?
                .iter()
                .map(|row| {
                    let row = row.as_object()?;
                    Some(Value::Object(
                        fields
                            .iter()
                            .filter_map(|k| Some((k.clone(), row.get(k)?.clone())))
                            .collect(),
                    ))
                })
                .collect::<Option<Vec<_>>>()
                .map(Value::Array),
            Self::GroupCount { field, .. } => {
                let mut groups = Vec::<(Option<&str>, usize)>::new();
                let mut index = HashMap::new();
                for row in data.as_array()? {
                    let key = match row.as_object()?.get(&field)? {
                        Value::Null => None,
                        Value::String(s) => Some(s.as_str()),
                        _ => return None,
                    };
                    let at = *index.entry(key).or_insert_with(|| {
                        let at = groups.len();
                        groups.push((key, 0));
                        at
                    });
                    groups[at].1 += 1;
                }
                Some(Value::Array(
                    groups
                        .into_iter()
                        .map(|(key, count)| json!({"key":key,"count":count}))
                        .collect(),
                ))
            }
        }
    }
}

fn ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn tool_name(name: &str) -> bool {
    name.split_once('_')
        .is_some_and(|(op, table)| matches!(op, "list" | "read") && ident(table))
}
fn lookup<'a>(mut value: &'a Value, path: &[Segment]) -> Option<&'a Value> {
    for segment in path {
        value = match segment {
            Segment::Key(k) => value.as_object()?.get(k)?,
            Segment::Index(n) => value.as_array()?.get(usize::try_from(*n).ok()?)?,
        };
    }
    Some(value)
}
fn valid_path(path: &[Segment]) -> bool {
    path.iter()
        .all(|s| !matches!(s,Segment::Index(n) if *n > SAFE_INTEGER))
}
fn size(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |v| v.len())
}
fn within_depth(value: &Value, remaining: usize) -> bool {
    if remaining == 0 {
        return false;
    }
    match value {
        Value::Object(o) => o.values().all(|v| within_depth(v, remaining - 1)),
        Value::Array(a) => a.iter().all(|v| within_depth(v, remaining - 1)),
        _ => true,
    }
}
fn query_key(key: &str, tenant: &str) -> bool {
    ident(key)
        && !key.eq_ignore_ascii_case(tenant)
        && !matches!(
            key.to_ascii_lowercase().as_str(),
            "tenantid"
                | "tenant_id"
                | "with"
                | "page"
                | "per_page"
                | "cursor"
                | "cursor_column"
                | "direction"
                | "aggregate"
                | "group_by"
                | "explain"
                | "total"
                | "add_total"
                | "skip_total"
                | "lazy"
        )
}
fn limit(value: &Value) -> Option<usize> {
    let n = value.as_u64().or_else(|| {
        value
            .as_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
    })?;
    (n > 0).then_some(usize::try_from(n).unwrap_or(usize::MAX))
}
fn valid_args(args: &Map<String, Value>, list: bool, tenant: &str, require_id: bool) -> bool {
    (!require_id || list || args.contains_key("id"))
        && args.iter().all(|(k, v)| match k.as_str() {
            "id" if !list => {
                v.as_str().is_some_and(|s| !s.is_empty())
                    || v.as_i64().is_some_and(|n| n.unsigned_abs() <= SAFE_INTEGER)
            }
            "queryParams" => v.as_object().is_some_and(|q| {
                q.iter().all(|(k, v)| {
                    query_key(k, tenant)
                        && match k.as_str() {
                            "limit" => list && limit(v).is_some(),
                            "select" => v.as_str().is_some_and(|s| {
                                s.split(',')
                                    .enumerate()
                                    .all(|(i, k)| ident(k.trim_start()) || (i == 0 && k == "*"))
                            }),
                            _ => {
                                v.is_string()
                                    || v.is_boolean()
                                    || v.as_f64().is_some_and(|n| {
                                        n.is_finite()
                                            && (n.fract() != 0.0 || n.abs() <= SAFE_INTEGER as f64)
                                    })
                            }
                        }
                })
            }),
            _ => false,
        })
}

fn invalid() -> ToolError {
    ToolError::invalid_params("Invalid read plan")
}

impl Plan {
    pub(super) fn parse(
        value: &Value,
        settings: &ReadPlanSettings,
        eligible: &[String],
        tenant: &str,
    ) -> Result<Self, ToolError> {
        if size(value) > settings.max_bytes || !within_depth(value, settings.max_depth) {
            return Err(invalid());
        }
        let plan: Self = serde_json::from_value(value.clone()).map_err(|_| invalid())?;
        if plan.version != 1
            || plan.steps.is_empty()
            || plan.steps.len() > settings.max_steps.min(settings.max_calls)
        {
            return Err(invalid());
        }
        let mut seen = HashSet::new();
        for step in &plan.steps {
            let list = step.tool.starts_with("list_");
            if step.id.len() > 32
                || !ident(&step.id)
                || step.id.starts_with('_')
                || seen.contains(step.id.as_str())
                || !eligible.contains(&step.tool)
                || !valid_args(&step.arguments, list, tenant, false)
            {
                return Err(invalid());
            }
            let mut targets: Vec<&[String]> = Vec::new();
            for b in &step.bindings {
                if !seen.contains(b.step.as_str()) || !valid_path(&b.path) {
                    return Err(invalid());
                }
                match b.target.as_slice() {
                    [key]
                        if (key == "id" && !list || key == "queryParams")
                            && !step.arguments.contains_key(key) => {}
                    [key, field]
                        if key == "queryParams"
                            && query_key(field, tenant)
                            && step.arguments.get(key).and_then(|q| q.get(field)).is_none() => {}
                    _ => return Err(invalid()),
                }
                if targets
                    .iter()
                    .any(|old| old.starts_with(&b.target) || b.target.starts_with(old))
                {
                    return Err(invalid());
                }
                targets.push(&b.target);
            }
            if !list && !step.arguments.contains_key("id") && !targets.iter().any(|t| *t == ["id"])
            {
                return Err(invalid());
            }
            seen.insert(step.id.as_str());
        }
        if !seen.contains(plan.output.step())
            || match &plan.output {
                Output::Value { path, .. } => !valid_path(path),
                Output::Project { fields, .. } => {
                    fields.is_empty() || fields.iter().collect::<HashSet<_>>().len() != fields.len()
                }
                _ => false,
            }
        {
            return Err(invalid());
        }
        Ok(plan)
    }

    pub(super) async fn run<F, Fut>(
        self,
        budget: &ReadPlanSettings,
        query_cap: usize,
        tenant: &str,
        timeout: Duration,
        mut read: F,
    ) -> ToolResult
    where
        F: FnMut(String, Value, usize) -> Fut,
        Fut: Future<Output = Result<ReadPage, &'static str>>,
    {
        let deadline = tokio::time::Instant::now()
            + timeout.min(Duration::from_millis(budget.max_duration_ms));
        let mut remaining = budget.max_rows;
        let mut bytes = 0usize;
        let mut results = HashMap::new();
        let mut incomplete = Vec::new();
        for (index, step) in self.steps.into_iter().enumerate() {
            let list = step.tool.starts_with("list_");
            let mut args = step.arguments;
            for binding in step.bindings {
                let Some(value) = results
                    .get(&binding.step)
                    .and_then(|v| lookup(v, &binding.path))
                    .cloned()
                else {
                    return failure("missing_reference", Some(&step.id));
                };
                match binding.target.as_slice() {
                    [key] => {
                        args.insert(key.clone(), value);
                    }
                    [key, field] => {
                        let query = args.entry(key.clone()).or_insert_with(|| json!({}));
                        if let Some(query) = query.as_object_mut() {
                            query.insert(field.clone(), value);
                        } else {
                            return failure("invalid_arguments", Some(&step.id));
                        }
                    }
                    _ => return failure("invalid_arguments", Some(&step.id)),
                }
            }
            if !valid_args(&args, list, tenant, true) {
                return failure("invalid_arguments", Some(&step.id));
            }
            if remaining == 0 || query_cap == 0 {
                return failure("budget_exceeded", Some(&step.id));
            }
            let mut cap = remaining.min(query_cap);
            if list {
                let query = args.entry("queryParams").or_insert_with(|| json!({}));
                let Some(q) = query.as_object_mut() else {
                    return failure("invalid_arguments", Some(&step.id));
                };
                if let Some(n) = q.get("limit").and_then(limit) {
                    cap = cap.min(n);
                }
                q.insert("limit".into(), json!(cap));
            }
            if tokio::time::Instant::now() >= deadline {
                return failure("deadline_exceeded", Some(&step.id));
            }
            let page = match tokio::time::timeout_at(
                deadline,
                read(step.tool, Value::Object(args), index),
            )
            .await
            {
                Ok(Ok(page)) => page,
                Ok(Err(code)) => return failure(code, Some(&step.id)),
                Err(_) => return failure("deadline_exceeded", Some(&step.id)),
            };
            if tokio::time::Instant::now() >= deadline {
                return failure("deadline_exceeded", Some(&step.id));
            }
            let rows = if list {
                page.data.as_array().map_or(cap + 1, Vec::len)
            } else {
                usize::from(!page.data.is_null())
            };
            bytes = bytes.saturating_add(size(&page.data));
            if rows > cap || bytes > budget.max_intermediate_bytes {
                return failure("budget_exceeded", Some(&step.id));
            }
            remaining -= rows;
            if !page.complete {
                incomplete.push(step.id.clone());
            }
            results.insert(step.id, page.data);
        }
        let data = results.remove(self.output.step()).unwrap_or(Value::Null);
        let Some(value) = self.output.select(&data) else {
            return failure("invalid_output", None);
        };
        let output = json!({"version":1,"value":value,"complete":incomplete.is_empty(),"incompleteSteps":incomplete});
        let result = ToolResult::ok(output.clone(), output);
        if size(&result.to_wire()) > budget.max_result_bytes {
            return failure("budget_exceeded", None);
        }
        if tokio::time::Instant::now() >= deadline {
            return failure("deadline_exceeded", None);
        }
        result
    }
}

pub(super) struct ReadPage {
    pub data: Value,
    pub complete: bool,
}

pub(super) fn failure(code: &'static str, step: Option<&str>) -> ToolResult {
    ToolResult::error(json!({"version":1,"error":{"code":code,"step":step}}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shared_wire_vectors() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/mcp-read-plan-v1-vectors.json"
        ))
        .unwrap();
        let eligible: Vec<String> = serde_json::from_value(fixture["allowlist"].clone()).unwrap();
        let settings = ReadPlanSettings::default();
        for vector in fixture["vectors"].as_array().unwrap() {
            let parsed = Plan::parse(&vector["plan"], &settings, &eligible, "tenant_id");
            if let Some(code) = vector["rpcError"].as_i64() {
                assert_eq!(
                    i64::from(parsed.err().unwrap().code),
                    code,
                    "{}",
                    vector["name"]
                );
                continue;
            }
            let mut calls = vector["calls"].as_array().unwrap().iter();
            let result = parsed
                .unwrap()
                .run(
                    &settings,
                    100,
                    "tenant_id",
                    Duration::from_secs(2),
                    |tool, mut args, index| {
                        let call = calls.next().expect("unexpected read");
                        assert_eq!(tool, call["tool"]);
                        if tool.starts_with("list_")
                            && call.pointer("/arguments/queryParams/limit").is_none()
                        {
                            let q = args["queryParams"].as_object_mut().unwrap();
                            assert_eq!(q.remove("limit"), Some(json!(100 - index)));
                            if q.is_empty() && call.pointer("/arguments/queryParams").is_none() {
                                args.as_object_mut().unwrap().remove("queryParams");
                            }
                        }
                        assert_eq!(args, call["arguments"]);
                        if call["failure"] == "deadline_exceeded" {
                            return std::future::ready(Err("deadline_exceeded"));
                        }
                        std::future::ready(Ok(ReadPage {
                            data: call["data"].clone(),
                            complete: call["complete"].as_bool().unwrap(),
                        }))
                    },
                )
                .await;
            assert!(calls.next().is_none(), "{}", vector["name"]);
            if let Some(error) = vector.get("error") {
                let text: Value = serde_json::from_str(result.message.as_deref().unwrap()).unwrap();
                assert_eq!(
                    text,
                    json!({"version":1,"error":error}),
                    "{}",
                    vector["name"]
                );
            } else {
                assert_eq!(
                    result.structured.as_ref(),
                    vector.get("result"),
                    "{}",
                    vector["name"]
                );
            }
        }
    }

    #[tokio::test]
    async fn deadline_cancels_the_read_and_stops_the_plan() {
        let settings = ReadPlanSettings {
            max_duration_ms: 2,
            ..Default::default()
        };
        let plan = Plan::parse(&json!({"version":1,"steps":[{"id":"first","tool":"list_orders"},{"id":"second","tool":"list_orders"}],
            "output":{"step":"second","op":"count"}}),&settings,&["list_orders".into()],"tenant_id").unwrap();
        let mut calls = 0;
        let result = plan
            .run(
                &settings,
                100,
                "tenant_id",
                Duration::from_secs(1),
                |_, _, _| {
                    calls += 1;
                    std::future::pending()
                },
            )
            .await;
        assert_eq!(calls, 1);
        let error: Value = serde_json::from_str(result.message.as_deref().unwrap()).unwrap();
        assert_eq!(
            error["error"],
            json!({"code":"deadline_exceeded","step":"first"})
        );
    }
}
