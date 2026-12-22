//! The JSON-RPC 2.0 MCP server core (PHP `McpServerService`), shared by the HTTP
//! endpoints and the stdio command. Hand-rolled over `serde_json`: no MCP SDK is needed
//! for the subset the PHP server speaks (`initialize`, `tools/*`, `resources/*`,
//! `prompts/*`), and no new dependency is pulled in.
//!
//! Robustness: the body and the batch are size capped, ids must be strings, numbers or
//! null, a malformed body is `-32700`, a malformed message `-32600`, nothing panics (a
//! panicking tool is `-32603`), a read tool is time boxed and a result is size bounded.
//! Errors never carry SQL, paths or stack text.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use futures_util::FutureExt;
use serde_json::{Value, json};

use crate::config::SpRecordConfig;
use crate::crud::service::{RecordService, RecordStore};

use super::catalog::ToolCatalog;
use super::executor::ToolExecutor;
use super::settings::{FailureThrottle, McpRateLimiter, McpSettings};
use super::tool::{McpCaller, ToolError, ToolResult};

/// Largest string id a message may carry.
const MAX_ID_LEN: usize = 256;
const MAX_METHOD_LEN: usize = 128;

/// What the application container holds for the MCP surface.
#[derive(Debug, Clone)]
pub struct McpRuntime {
    pub settings: McpSettings,
    pub record: SpRecordConfig,
    pub limiter: Arc<McpRateLimiter>,
    /// Failed schema-token attempts, across every source.
    pub schema_failures: Arc<FailureThrottle>,
    #[cfg(feature = "attachments")]
    pub attachments: Option<Arc<crate::modules::attachments::AttachmentRuntime>>,
}

impl McpRuntime {
    pub fn new(mut settings: McpSettings, record: SpRecordConfig) -> Self {
        settings.rpc_prefix = record.rpc_prefix.trim_matches('/').to_owned();
        Self {
            settings,
            record,
            limiter: Arc::new(McpRateLimiter::new()),
            schema_failures: Arc::new(FailureThrottle::default()),
            #[cfg(feature = "attachments")]
            attachments: None,
        }
    }

    #[cfg(feature = "attachments")]
    pub fn with_attachments(
        mut self,
        attachments: Arc<crate::modules::attachments::AttachmentRuntime>,
    ) -> Self {
        self.attachments = Some(attachments);
        self
    }
}

/// The transport-level answer to one request body.
#[derive(Debug, Clone, PartialEq)]
pub struct McpOutcome {
    /// The HTTP status a transport should use (stdio ignores it).
    pub status: u16,
    /// The JSON-RPC response (an object, or an array for a batch); `None` for
    /// notifications only.
    pub body: Option<Value>,
    pub retry_after: Option<u64>,
}

impl McpOutcome {
    fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            body: Some(body),
            retry_after: None,
        }
    }
}

pub struct McpServer<'a, S: RecordStore> {
    service: &'a RecordService<S>,
    runtime: &'a McpRuntime,
    schema_only: bool,
}

impl<'a, S: RecordStore> McpServer<'a, S> {
    pub fn new(service: &'a RecordService<S>, runtime: &'a McpRuntime, schema_only: bool) -> Self {
        Self {
            service,
            runtime,
            schema_only,
        }
    }

    /// Handles one request body: a JSON-RPC message or a batch of them.
    pub async fn handle_body(&self, body: &[u8], caller: &McpCaller) -> McpOutcome {
        let settings = &self.runtime.settings;
        // Defense in depth: the data server never answers anyone it cannot name, whatever
        // the transport did.
        if !self.schema_only && caller.principal.is_none() {
            return McpOutcome::json(401, error_response(&Value::Null, -32001, "Unauthenticated"));
        }
        if body.len() > settings.max_body_bytes {
            return McpOutcome::json(
                413,
                error_response(&Value::Null, -32600, "Request body too large"),
            );
        }
        let payload: Value = match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(_) => {
                return McpOutcome::json(400, error_response(&Value::Null, -32700, "Parse error"));
            }
        };
        let messages: Vec<Value> = match payload {
            Value::Array(items) => {
                if items.is_empty() {
                    return McpOutcome::json(
                        200,
                        error_response(&Value::Null, -32600, "Invalid Request"),
                    );
                }
                if items.len() > settings.max_batch {
                    return McpOutcome::json(
                        200,
                        error_response(
                            &Value::Null,
                            -32600,
                            &format!("Batch too large (at most {} messages)", settings.max_batch),
                        ),
                    );
                }
                let is_batch = true;
                return self.run_messages(items, is_batch, caller).await;
            }
            other => vec![other],
        };
        self.run_messages(messages, false, caller).await
    }

    async fn run_messages(
        &self,
        messages: Vec<Value>,
        batch: bool,
        caller: &McpCaller,
    ) -> McpOutcome {
        let settings = &self.runtime.settings;
        if let Some(key) = caller.rate_key() {
            let count = u32::try_from(messages.len()).unwrap_or(u32::MAX);
            if let Err(retry) =
                self.runtime
                    .limiter
                    .hit(&key, count, settings.rate_limit_per_minute)
            {
                return McpOutcome {
                    status: 429,
                    body: Some(error_response(
                        &Value::Null,
                        -32000,
                        "Rate limit exceeded. Try again later.",
                    )),
                    retry_after: Some(retry),
                };
            }
        }
        let mut responses = Vec::new();
        let started = std::time::Instant::now();
        for (n, message) in messages.into_iter().enumerate() {
            // The first message always runs; later ones are not started once the request
            // has used its time (a message already running is never cancelled).
            if n > 0 && started.elapsed() >= settings.request_deadline {
                if let Some(id) = message_id(&message) {
                    responses.push(error_response(
                        &id,
                        -32000,
                        "Request deadline exceeded. Send fewer messages per request.",
                    ));
                }
                continue;
            }
            if let Some(response) = self.handle_message(message, caller).await {
                responses.push(response);
            }
        }
        if responses.is_empty() {
            return McpOutcome {
                status: 202,
                body: None,
                retry_after: None,
            };
        }
        let body = if batch {
            Value::Array(responses)
        } else {
            responses.swap_remove(0)
        };
        McpOutcome::json(200, body)
    }

    /// One JSON-RPC message; `None` for a notification.
    pub async fn handle_message(&self, message: Value, caller: &McpCaller) -> Option<Value> {
        let Value::Object(map) = message else {
            return Some(error_response(&Value::Null, -32600, "Invalid Request"));
        };
        if map.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(error_response(&Value::Null, -32600, "Invalid Request"));
        }
        let id = match map.get("id") {
            None | Some(Value::Null) => None,
            Some(id @ Value::Number(_)) => Some(id.clone()),
            Some(id @ Value::String(s)) if s.len() <= MAX_ID_LEN => Some(id.clone()),
            Some(_) => return Some(error_response(&Value::Null, -32600, "Invalid Request")),
        };
        let reply_id = id.clone().unwrap_or(Value::Null);
        let method = match map.get("method") {
            Some(Value::String(m)) if !m.is_empty() && m.len() <= MAX_METHOD_LEN => m.as_str(),
            _ => return Some(error_response(&reply_id, -32600, "Invalid Request")),
        };
        let params = match map.get("params") {
            None | Some(Value::Null) => Value::Object(serde_json::Map::new()),
            Some(p @ Value::Object(_)) => p.clone(),
            Some(_) => {
                return id.map(|_| error_response(&reply_id, -32602, "Invalid params"));
            }
        };
        // A notification gets no answer, so a `tools/call` sent as one would run a tool
        // (a write, perhaps) nobody can see the result of. It is ignored.
        if id.is_none() && method == "tools/call" {
            return None;
        }
        // A panic anywhere in routing (catalog, schema tools, resources) is a contained
        // `-32603`, not a dropped connection.
        let result = match AssertUnwindSafe(self.route(method, &params, caller))
            .catch_unwind()
            .await
        {
            Ok(result) => result,
            Err(_panic) => Err(ToolError::new(-32603, "Internal error")),
        };
        let id = id?;
        Some(match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(error) => error_response(&id, error.code, &error.message),
        })
    }

    async fn route(
        &self,
        method: &str,
        params: &Value,
        caller: &McpCaller,
    ) -> Result<Value, ToolError> {
        match method {
            "initialize" => Ok(self.initialize(params)),
            "notifications/initialized" => Ok(Value::Null),
            "ping" => Ok(json!({})),
            "tools/list" => {
                let catalog = ToolCatalog::new(self.service.registry(), &self.runtime.settings);
                let tools: Vec<Value> = catalog
                    .tools(self.schema_only, caller.scopes.as_ref())
                    .iter()
                    .map(|t| t.to_wire())
                    .collect();
                Ok(json!({"tools": tools}))
            }
            "tools/call" => self.tools_call(params, caller).await,
            "resources/list" => {
                let catalog = ToolCatalog::new(self.service.registry(), &self.runtime.settings);
                Ok(json!({"resources": catalog.resources(true, caller.scopes.as_ref())}))
            }
            "resources/read" => {
                let uri = params
                    .get("uri")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(-32602, "Invalid params: uri is required"))?;
                self.executor().read_resource(uri, caller)
            }
            "prompts/list" => Ok(json!({"prompts": []})),
            "prompts/get" => {
                // Client input is never echoed back in an error.
                Err(ToolError::new(-32602, "Prompt not found"))
            }
            _ => Err(ToolError::new(-32601, "Method not found")),
        }
    }

    fn executor(&self) -> ToolExecutor<'a, S> {
        let exec = ToolExecutor::new(
            self.service,
            &self.runtime.settings,
            &self.runtime.record,
            self.schema_only,
        );
        #[cfg(feature = "attachments")]
        let exec = if let Some(att) = &self.runtime.attachments {
            exec.with_attachments(att)
        } else {
            exec
        };
        exec
    }

    fn initialize(&self, params: &Value) -> Value {
        json!({
            "protocolVersion": negotiate_protocol(params.get("protocolVersion")),
            "capabilities": {
                "resources": {"subscribe": false, "listChanged": false},
                "tools": {"listChanged": false},
            },
            "serverInfo": {"name": "sp-api-rust-mcp", "version": crate::CRATE_VERSION},
        })
    }

    async fn tools_call(&self, params: &Value, caller: &McpCaller) -> Result<Value, ToolError> {
        let name = match params.get("name") {
            Some(Value::String(n)) if !n.is_empty() && n.len() <= 128 => n.as_str(),
            _ => return Err(ToolError::new(-32602, "Invalid params: name is required")),
        };
        let args = match params.get("arguments") {
            None | Some(Value::Null) => Value::Null,
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => {
                return Err(ToolError::new(
                    -32602,
                    "Invalid params: arguments must be an object",
                ));
            }
        };
        let settings = &self.runtime.settings;
        if name == super::read_plan::NAME {
            return self
                .read_plan(&args, caller)
                .await
                .map(|result| result.to_wire());
        }
        let result = run_guarded(&self.executor(), name, &args, caller, settings).await?;
        let wire = result.to_wire();
        let size = serde_json::to_vec(&wire)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        if size > settings.max_result_bytes {
            return Ok(ToolResult::error(format!(
                "The result is too large (limit {} bytes). Narrow it with select, filters or a smaller limit.",
                settings.max_result_bytes
            ))
            .to_wire());
        }
        Ok(wire)
    }
    async fn read_plan(&self, args: &Value, caller: &McpCaller) -> Result<ToolResult, ToolError> {
        use super::read_plan::{Plan, ReadPage};
        let settings = &self.runtime.settings;
        if self.schema_only {
            return Err(ToolError::not_found());
        }
        if caller
            .scopes
            .as_ref()
            .is_some_and(|p| !p.allows_tool(super::read_plan::NAME))
        {
            return Err(ToolError::not_found());
        }
        let mut eligible = ToolCatalog::new(self.service.registry(), settings).plan_tools();
        if let Some(principal) = caller.scopes.as_ref() {
            eligible.retain(|name| principal.allows_tool(name));
        }
        if eligible.is_empty() {
            return Err(ToolError::not_found());
        }
        if caller
            .scopes
            .as_ref()
            .is_some_and(|p| !settings.can_read(p))
        {
            return Err(ToolError::forbidden());
        }

        // The whole plan runs in one tenant.
        let (args, caller) = super::tenant::scoped(args, caller)?;
        let (args, caller) = (args.as_ref(), caller.as_ref());

        let mut budget = settings.read_plan.clone();
        budget.max_result_bytes = budget.max_result_bytes.min(settings.max_result_bytes);
        let tenant = self.runtime.record.tenant_column.as_str();
        let plan = Plan::parse(args, &budget, &eligible, tenant)?;
        let executor = self.executor();
        let executor = &executor;
        let rate_key = caller.rate_key();
        let rate_key = rate_key.as_deref();
        let cap = settings.max_per_page.min(self.runtime.record.per_page_max) as usize;
        Ok(plan
            .run(
                &budget,
                cap,
                tenant,
                settings.tool_timeout,
                |name, args, index| async move {
                    if index > 0
                        && let Some(key) = rate_key
                        && self
                            .runtime
                            .limiter
                            .hit(key, 1, settings.rate_limit_per_minute)
                            .is_err()
                    {
                        return Err("rate_limited");
                    }
                    let mut response = AssertUnwindSafe(executor.plan_read(&name, &args, caller))
                        .catch_unwind()
                        .await
                        .map_err(|_| "read_failed")??;
                    let data = response.get_mut("data").ok_or("read_failed")?.take();
                    let complete = if name.starts_with("list_") {
                        let rows = data.as_array().ok_or("read_failed")?;
                        let limit = args
                            .pointer("/queryParams/limit")
                            .and_then(Value::as_u64)
                            .ok_or("read_failed")?;
                        (rows.len() as u64) < limit
                    } else {
                        true
                    };
                    Ok(ReadPage { data, complete })
                },
            )
            .await)
    }
}

/// Protocol versions this server speaks, newest last.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 4] =
    ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// MCP version negotiation: the client's version when supported, else the newest supported
/// one (the client then decides whether it can speak it).
pub fn negotiate_protocol(requested: Option<&Value>) -> &'static str {
    requested
        .and_then(Value::as_str)
        .and_then(|v| SUPPORTED_PROTOCOL_VERSIONS.iter().find(|s| **s == v))
        .copied()
        .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.len() - 1])
}

/// The id of a message that would be answered (a notification has none), for the
/// messages a deadline skipped.
fn message_id(message: &Value) -> Option<Value> {
    match message.get("id") {
        Some(id @ Value::Number(_)) => Some(id.clone()),
        Some(id @ Value::String(s)) if s.len() <= MAX_ID_LEN => Some(id.clone()),
        _ => None,
    }
}

pub(crate) fn error_response(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    })
}

/// Runs one tool call with the guards every transport needs: a panic is `-32603` (never a
/// crash), and a read or schema tool is time boxed. A write is not abandoned half way (a
/// cancelled commit would skip its audit trail and events).
pub(crate) async fn run_guarded<S: RecordStore>(
    executor: &ToolExecutor<'_, S>,
    name: &str,
    args: &Value,
    caller: &McpCaller,
    settings: &McpSettings,
) -> Result<ToolResult, ToolError> {
    let guarded = AssertUnwindSafe(executor.call(name, args, caller)).catch_unwind();
    let writes = ["create_", "update_", "delete_"]
        .iter()
        .any(|prefix| name.starts_with(prefix));
    let outcome = if writes {
        Ok(guarded.await)
    } else {
        tokio::time::timeout(settings.tool_timeout, guarded).await
    };
    match outcome {
        Ok(Ok(result)) => result,
        Ok(Err(_panic)) => Err(ToolError::new(-32603, "Internal error")),
        Err(_elapsed) => Ok(ToolResult::error(
            "The tool call timed out. Narrow the request and try again.",
        )),
    }
}
