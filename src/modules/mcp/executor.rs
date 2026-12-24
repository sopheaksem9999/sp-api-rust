//! Runs one MCP tool call, independent of any transport (PHP `ToolExecutor`): tool lookup,
//! exposure, scope, then the same authorization pipeline and the same [`RecordService`]
//! the REST handlers use. The HTTP endpoints, stdio and the in-process AI tools all call
//! it, so tenant isolation, permissions, own-records scoping, validation, optimistic
//! concurrency, triggers, audit, webhooks, realtime events and hidden-column stripping
//! cannot differ between them.
//!
//! Identity never comes from tool arguments. The caller ([`McpCaller`]) is built by the
//! transport; the arguments carry only `id`, `payload`, `queryParams` and an optional
//! `tenantId` that is an assertion which must match the caller's tenant. Writes always go
//! through [`WriteOptions::for_http`] (every access check on), never `trusted()`.

use serde_json::{Map, Value, json};

use crate::auth::{Action, Decision};
use crate::cache::CacheRequestContext;
use crate::config::SpRecordConfig;
use crate::crud::sanitize::sanitize_record;
use crate::crud::service::{ListOptions, RecordService, RecordStore};
use crate::crud::validation::WriteOptions;
use crate::error::SpApiError;
use crate::schema::{IdType, TableSchema};

use super::catalog::{SCHEMA_TOOLS, reserved_table_name, usable_table_name};
use super::schema_tools::SchemaTools;
use super::settings::McpSettings;
use super::tenant;
use super::tool::{McpCaller, ToolAction, ToolError, ToolResult, clip};

/// Largest `queryParams` (keys, value and total string length) a call may carry.
const MAX_QUERY_KEYS: usize = 100;
const MAX_QUERY_VALUE: usize = 4_096;
const MAX_QUERY_STRING: usize = 8_192;
const MAX_ERROR_MESSAGE: usize = 2_000;

/// Why a call stopped: a JSON-RPC error or an `isError` tool result.
enum Stop {
    Rpc(ToolError),
    Tool(String),
}

impl From<ToolError> for Stop {
    fn from(error: ToolError) -> Self {
        Self::Rpc(error)
    }
}

pub struct ToolExecutor<'a, S: RecordStore> {
    service: &'a RecordService<S>,
    settings: &'a McpSettings,
    record: &'a SpRecordConfig,
    schema_only: bool,
    honour_mcp: bool,
    /// An in-process caller's tables: the schema tools describe only these.
    only_tables: Option<Vec<String>>,
    #[cfg(feature = "attachments")]
    attachments: Option<&'a crate::modules::attachments::AttachmentRuntime>,
}

impl<'a, S: RecordStore> ToolExecutor<'a, S> {
    /// An MCP transport's executor: honours read-only mode, exposure and scopes.
    pub fn new(
        service: &'a RecordService<S>,
        settings: &'a McpSettings,
        record: &'a SpRecordConfig,
        schema_only: bool,
    ) -> Self {
        Self {
            service,
            settings,
            record,
            schema_only,
            honour_mcp: true,
            only_tables: None,
            #[cfg(feature = "attachments")]
            attachments: None,
        }
    }

    /// An in-process caller (the AI tools): the developer picks the actions in code, so
    /// read-only mode, `mcp` exposure and scopes do not apply. Every other gate does.
    pub fn in_process(
        service: &'a RecordService<S>,
        settings: &'a McpSettings,
        record: &'a SpRecordConfig,
    ) -> Self {
        Self {
            service,
            settings,
            record,
            schema_only: false,
            honour_mcp: false,
            only_tables: None,
            #[cfg(feature = "attachments")]
            attachments: None,
        }
    }

    #[cfg(feature = "attachments")]
    pub fn with_attachments(
        mut self,
        attachments: &'a crate::modules::attachments::AttachmentRuntime,
    ) -> Self {
        self.attachments = Some(attachments);
        self
    }

    /// Limits what the schema tools describe to these tables (an agent sees only the
    /// tables it was handed).
    pub fn restrict_tables(mut self, tables: Vec<String>) -> Self {
        self.only_tables = Some(tables);
        self
    }

    fn schema_tools<'b>(&'b self, only_tables: Option<&'b [String]>) -> SchemaTools<'b> {
        SchemaTools {
            registry: self.service.registry(),
            record: self.record,
            access: self.service.access(),
            mode: self.settings.mode,
            hide_from_agents: self.honour_mcp,
            rest_view: self.schema_only,
            read_only: self.settings.read_only,
            tables: only_tables,
            rpc_prefix: &self.settings.rpc_prefix,
        }
    }

    fn effective_only_tables(&self, caller: &McpCaller) -> Option<Vec<String>> {
        let caller_tables = if self.honour_mcp {
            caller.scopes.as_ref().and_then(|p| p.allowed_tables())
        } else {
            None
        };
        match (&self.only_tables, caller_tables) {
            (Some(base), Some(allowed)) => Some(
                base.iter()
                    .filter(|t| allowed.iter().any(|a| a == *t))
                    .cloned()
                    .collect(),
            ),
            (Some(base), None) => Some(base.clone()),
            (None, Some(allowed)) => Some(allowed),
            (None, None) => None,
        }
    }

    fn require_allowed_tool(&self, name: &str, caller: &McpCaller) -> Result<(), ToolError> {
        if self.honour_mcp && caller.scopes.as_ref().is_some_and(|p| !p.allows_tool(name)) {
            return Err(ToolError::not_found());
        }
        Ok(())
    }

    fn require_scope(&self, write: bool, caller: &McpCaller) -> Result<(), ToolError> {
        if !self.honour_mcp {
            return Ok(());
        }
        let Some(principal) = &caller.scopes else {
            return Ok(());
        };
        let allowed = if write {
            self.settings.can_write(principal)
        } else {
            self.settings.can_read(principal)
        };
        if allowed {
            Ok(())
        } else {
            Err(ToolError::forbidden())
        }
    }

    /// Runs one tool call.
    pub async fn call(
        &self,
        name: &str,
        args: &Value,
        caller: &McpCaller,
    ) -> Result<ToolResult, ToolError> {
        self.require_allowed_tool(name, caller)?;
        if name == tenant::LIST_NAME {
            return self.list_granted_tenants(caller);
        }
        if SCHEMA_TOOLS.contains(&name) {
            self.require_scope(false, caller)?;
            return Ok(self.call_schema_tool(name, args, caller));
        }
        if self.schema_only {
            return Err(ToolError::not_found());
        }
        if let Some(att_tool) = super::attachment_tools::AttachmentTool::from_name(name) {
            return self.call_attachment_tool(att_tool, args, caller).await;
        }
        match self.call_data_tool(name, args, caller, false).await {
            Ok(result) => Ok(result),
            Err(Stop::Rpc(error)) => Err(error),
            Err(Stop::Tool(message)) => Ok(ToolResult::error(clip(&message, MAX_ERROR_MESSAGE))),
        }
    }

    fn list_granted_tenants(&self, caller: &McpCaller) -> Result<ToolResult, ToolError> {
        let granted = caller.scopes.as_ref().and_then(|p| p.tenants.as_ref());
        let Some(granted) = granted.filter(|_| !self.schema_only) else {
            return Err(ToolError::not_found());
        };
        self.require_scope(false, caller)?;
        let structured = json!({"tenants": granted});
        Ok(ToolResult::ok(structured.clone(), structured))
    }

    pub(super) async fn plan_read(
        &self,
        name: &str,
        args: &Value,
        caller: &McpCaller,
    ) -> Result<Value, &'static str> {
        let result = self
            .call_data_tool(name, args, caller, true)
            .await
            .map_err(|_| "read_failed")?;
        result
            .structured
            .and_then(|mut value| value.get_mut("response").map(Value::take))
            .ok_or("read_failed")
    }

    async fn call_attachment_tool(
        &self,
        att_tool: super::attachment_tools::AttachmentTool,
        args: &Value,
        caller: &McpCaller,
    ) -> Result<ToolResult, ToolError> {
        self.require_allowed_tool(att_tool.name(), caller)?;
        if !self.settings.attachments.enabled {
            return Err(ToolError::not_found());
        }
        if self.honour_mcp && self.settings.read_only && att_tool.changes_data() {
            return Err(ToolError::not_found());
        }
        if self.honour_mcp
            && !super::attachment_tools::exposed(self.service.registry(), self.settings, att_tool)
        {
            return Err(ToolError::not_found());
        }
        let (args, caller) = tenant::scoped(args, caller)?;
        let (args, caller) = (args.as_ref(), caller.as_ref());
        if caller.principal.is_none() || (self.record.enable_tenant_id && caller.tenant.is_none()) {
            return Err(ToolError::unauthenticated());
        }
        self.require_scope(att_tool.changes_data(), caller)?;
        if self.honour_mcp {
            super::attachment_tools::require_attachment_scope(
                self.settings,
                att_tool.changes_data(),
                caller,
            )
            .map_err(|e| att_tool.scope_refusal(self.settings).unwrap_or(e))?;
        }
        #[cfg(feature = "attachments")]
        {
            let Some(rt) = self.attachments else {
                return Ok(ToolResult::error("Attachments module is not configured."));
            };
            super::attachment_tools::call_attachment_tool(
                self.service,
                rt,
                self.settings,
                self.record,
                caller,
                att_tool,
                args,
            )
            .await
        }
        #[cfg(not(feature = "attachments"))]
        {
            let _ = args;
            Ok(ToolResult::error("Attachments module is not enabled."))
        }
    }

    fn call_schema_tool(&self, name: &str, args: &Value, caller: &McpCaller) -> ToolResult {
        let args = if args.is_null() { &Value::Null } else { args };
        let effective_tables = self.effective_only_tables(caller);
        let tools = self.schema_tools(effective_tables.as_deref());
        let outcome = match name {
            "sp_api_list_endpoints" => tools
                .list_endpoints(args)
                .map(|r| (json!({"endpoints": r}), r)),
            "sp_api_get_endpoint" => tools.get_endpoint(args).map(|r| (r.clone(), r)),
            "sp_api_list_permissions" => {
                let r = tools.list_permissions();
                Ok((json!({"permissions": r}), r))
            }
            _ => {
                let r = tools.api_guidance();
                Ok((r.clone(), r))
            }
        };
        match outcome {
            Ok((structured, text)) => ToolResult::ok(structured, text),
            Err(message) => ToolResult::error(message),
        }
    }

    async fn call_data_tool(
        &self,
        name: &str,
        args: &Value,
        caller: &McpCaller,
        plan: bool,
    ) -> Result<ToolResult, Stop> {
        self.require_allowed_tool(name, caller)?;
        let (word, table) = name.split_once('_').ok_or_else(ToolError::not_found)?;
        let action = ToolAction::parse(word).ok_or_else(ToolError::not_found)?;
        if self.honour_mcp && self.settings.read_only && action.changes_data() {
            return Err(ToolError::not_found().into());
        }
        // A table named like a reserved route group is a 404 over REST: no tool either.
        if !usable_table_name(table) || reserved_table_name(table, &self.settings.rpc_prefix) {
            return Err(ToolError::not_found().into());
        }
        // An unknown table, one the registry flags off, and one agents may not see are one
        // answer: nothing tells them apart.
        let schema = self
            .service
            .registry()
            .get(table)
            .map_err(|_| ToolError::not_found())?
            .clone();
        let enabled = match action {
            ToolAction::List | ToolAction::Read => schema.can_read,
            ToolAction::Create => schema.can_create,
            ToolAction::Update => schema.can_update,
            ToolAction::Delete => schema.can_delete,
            ToolAction::Schema => false,
        };
        if !enabled {
            return Err(ToolError::not_found().into());
        }
        if self.honour_mcp && !self.settings.mode.allows(&schema, action.as_str()) {
            return Err(ToolError::not_found().into());
        }
        self.require_scope(action.changes_data(), caller)?;
        let (args, caller) = tenant::scoped(args, caller)?;
        let (args, caller) = (args.as_ref(), caller.as_ref());

        let rest_action = match action {
            ToolAction::List | ToolAction::Read | ToolAction::Schema => Action::Read,
            ToolAction::Create => Action::Create,
            ToolAction::Update => Action::Update,
            ToolAction::Delete => Action::Delete,
        };
        self.authorize(&schema, rest_action, caller).await?;

        let empty = Map::new();
        let args = parse_args(action, args, &empty)?;
        let tenant = self.resolve_tenant(&schema, &args, caller)?;
        let pairs = query_pairs(args.query_params)?;
        self.refuse_unscoped_includes(&schema, &pairs, &tenant)?;

        let opts = WriteOptions::for_http(
            self.record.enable_tenant_id,
            tenant,
            caller.principal.as_ref().map(|p| p.id.clone()),
        );
        let registry = self.service.registry();
        let envelope = match action {
            ToolAction::List => {
                let pairs = limit_to_per_page(pairs, self.settings.max_per_page);
                let params: Vec<(&str, &str)> = pairs
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let mut list_opts = ListOptions::from_config(self.record);
                list_opts.cursor.per_page_max = list_opts
                    .cursor
                    .per_page_max
                    .min(self.settings.max_per_page);
                list_opts.cursor.default_per_page = list_opts
                    .cursor
                    .default_per_page
                    .min(list_opts.cursor.per_page_max);
                let page = if plan {
                    self.service
                        .list_for_plan(table, &params, &opts, &list_opts)
                        .await
                } else {
                    self.service
                        .list_cached(
                            table,
                            &params,
                            &opts,
                            &list_opts,
                            &CacheRequestContext::new(),
                        )
                        .await
                }
                .map_err(map_error)?;
                let rows: Vec<Value> = page
                    .rows
                    .into_iter()
                    .map(|row| sanitize_record(row, &schema, registry))
                    .collect();
                let mut meta = match serde_json::to_value(&page.meta) {
                    Ok(Value::Object(map)) => map,
                    _ => Map::new(),
                };
                if let Some(total) = page.total {
                    meta.insert("total_count".to_owned(), json!(total));
                }
                envelope(Value::Array(rows), meta)
            }
            ToolAction::Read => {
                let id = parse_id(&schema, args.id)?;
                let params: Vec<(&str, &str)> = pairs
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let record = self
                    .service
                    .show_cached(table, &id, &params, &opts, &CacheRequestContext::new())
                    .await
                    .map_err(map_error)?;
                envelope(sanitize_record(record, &schema, registry), Map::new())
            }
            ToolAction::Create => {
                let payload = args.payload.cloned().unwrap_or(Value::Null);
                let created = self
                    .service
                    .create(table, payload, &opts)
                    .await
                    .map_err(map_error)?;
                envelope(sanitize_record(created, &schema, registry), Map::new())
            }
            ToolAction::Update => {
                let id = parse_id(&schema, args.id)?;
                let payload = args.payload.cloned().unwrap_or(Value::Null);
                let updated = self
                    .service
                    .update(table, &id, payload, &opts, None)
                    .await
                    .map_err(map_error)?;
                envelope(sanitize_record(updated, &schema, registry), Map::new())
            }
            ToolAction::Delete => {
                let id = parse_id(&schema, args.id)?;
                let deleted = self
                    .service
                    .delete(table, &id, &opts, None)
                    .await
                    .map_err(map_error)?;
                envelope(sanitize_record(deleted, &schema, registry), Map::new())
            }
            ToolAction::Schema => return Err(ToolError::not_found().into()),
        };
        let envelope = if action.changes_data() {
            self.bounded_write_envelope(&schema, envelope)
        } else {
            envelope
        };
        Ok(ToolResult::ok(json!({"response": envelope}), envelope))
    }

    /// A write that has been committed is always reported as a success. When its record
    /// would not fit in a result, the record is replaced by its key and flagged, so a
    /// model is never told to "narrow" a change that already happened (and then retries
    /// it).
    fn bounded_write_envelope(&self, schema: &TableSchema, envelope: Value) -> Value {
        let wire = ToolResult::ok(json!({"response": envelope.clone()}), envelope.clone());
        let size = serde_json::to_vec(&wire.to_wire())
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        if size <= self.settings.max_result_bytes {
            return envelope;
        }
        let id = envelope["data"]
            .get(schema.primary_key.as_str())
            .cloned()
            .unwrap_or(Value::Null);
        let mut data = Map::new();
        data.insert(schema.primary_key.clone(), id);
        // Rows written through a nested payload keep their ids (and nothing else).
        if let Some(record) = envelope["data"].as_object() {
            for (key, value) in record {
                if let Value::Array(children) = value {
                    let ids: Vec<Value> = children
                        .iter()
                        .filter_map(|child| child.get("id"))
                        .map(|id| json!({"id": id}))
                        .collect();
                    if !ids.is_empty() {
                        data.insert(key.clone(), Value::Array(ids));
                    }
                }
            }
        }
        let mut meta = Map::new();
        meta.insert("truncated".to_owned(), Value::Bool(true));
        meta.insert(
            "note".to_owned(),
            Value::String(
                "The change was applied. The record is too large to return here; read it with select to see fields."
                    .to_owned(),
            ),
        );
        envelope_with(Value::Object(data), meta)
    }

    /// The REST pipeline, mapped to the MCP error codes.
    async fn authorize(
        &self,
        schema: &TableSchema,
        action: Action,
        caller: &McpCaller,
    ) -> Result<(), ToolError> {
        let decision = self
            .service
            .access()
            .decide(
                schema,
                action,
                caller.principal.as_ref(),
                caller.tenant.as_deref(),
            )
            .await
            .map_err(|_| ToolError::new(-32603, "Internal error"))?;
        match decision {
            Decision::Allowed => Ok(()),
            Decision::Unauthenticated => Err(ToolError::unauthenticated()),
            _ => Err(ToolError::forbidden()),
        }
    }

    /// The tenant of the call: the caller's, never an argument's. A `tenantId` argument is
    /// only an assertion and must agree; a tenant-scoped table without a tenant is refused
    /// rather than widened to every tenant.
    fn resolve_tenant(
        &self,
        schema: &TableSchema,
        args: &Args<'_>,
        caller: &McpCaller,
    ) -> Result<Option<String>, ToolError> {
        let resolved = caller.tenant.as_deref().filter(|t| !t.trim().is_empty());
        if let Some(claimed) = args.tenant_id {
            let claimed = match claimed {
                Value::String(s) => s.trim().to_owned(),
                Value::Number(n) => n.to_string(),
                Value::Null => String::new(),
                _ => {
                    return Err(ToolError::new(
                        -32001,
                        "The tenantId argument must be a scalar value.",
                    ));
                }
            };
            if !claimed.is_empty() && resolved.map(str::trim) != Some(claimed.as_str()) {
                return Err(ToolError::new(
                    -32001,
                    "The tenantId argument does not match the authenticated tenant context.",
                ));
            }
        }
        match resolved {
            Some(tenant) => Ok(Some(tenant.to_owned())),
            None if self.record.enable_tenant_id && schema.tenant_column.is_some() => {
                Err(ToolError::new(
                    -32001,
                    format!(
                        "Tenant context is required for {} but none was resolved from the request.",
                        schema.name
                    ),
                ))
            }
            None => Ok(None),
        }
    }

    /// A table that is not tenant-scoped can still embed rows of one that is. With no
    /// tenant those rows would come back for every tenant, so asking for them is refused.
    fn refuse_unscoped_includes(
        &self,
        schema: &TableSchema,
        pairs: &[(String, String)],
        tenant: &Option<String>,
    ) -> Result<(), ToolError> {
        if !self.record.enable_tenant_id || tenant.is_some() {
            return Ok(());
        }
        let registry = self.service.registry();
        // Exact names: the tokens of the include-bearing parameters, and the relation part
        // of a `relation.column` filter key. A name that merely contains a relation's name
        // is not that relation.
        let mut wanted: Vec<&str> = Vec::new();
        for (key, value) in pairs {
            if matches!(key.as_str(), "select" | "with" | "include") {
                wanted.extend(
                    value
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                        .filter(|t| !t.is_empty()),
                );
            }
            if let Some((relation, _)) = key.split_once('.') {
                wanted.push(relation);
            }
        }
        let used: Vec<&str> = schema
            .relations
            .iter()
            .filter(|(name, rel)| {
                wanted.contains(&name.as_str())
                    && registry
                        .get(&rel.target_table)
                        .is_ok_and(|t| t.tenant_column.is_some())
            })
            .map(|(name, _)| name.as_str())
            .collect();
        if used.is_empty() {
            Ok(())
        } else {
            Err(ToolError::new(
                -32001,
                format!(
                    "Tenant context is required to include {}, but none was resolved from the request.",
                    used.join(", ")
                ),
            ))
        }
    }

    /// `resources/read` for `schema://{table}`.
    pub fn read_resource(&self, uri: &str, caller: &McpCaller) -> Result<Value, ToolError> {
        self.require_scope(false, caller)?;
        let Some(table) = uri.strip_prefix("schema://").filter(|_| uri.len() <= 160) else {
            return Err(ToolError::new(-32603, "Invalid resource URI"));
        };
        let not_found = || ToolError::new(-32603, "Resource not found");
        let schema = self
            .service
            .registry()
            .get(table)
            .map_err(|_| not_found())?;
        if !usable_table_name(table) || (self.honour_mcp && !self.settings.mode.visible(schema)) {
            return Err(not_found());
        }
        if self.honour_mcp
            && caller
                .scopes
                .as_ref()
                .and_then(|p| p.allowed_tables())
                .is_some_and(|tables| !tables.iter().any(|t| t == table))
        {
            return Err(not_found());
        }
        let data = json!({
            "table": schema.name,
            "primaryKey": schema.primary_key,
            "softDeletes": schema.soft_deletes,
            "hasTenantId": schema.tenant_column.is_some(),
            "isAuthRead": schema.auth_read,
            "isAuthWrite": schema.auth_write,
            "canRead": schema.can_read,
            "canCreate": schema.can_create,
            "canUpdate": schema.can_update,
            "canDelete": schema.can_delete,
            "canUpsert": schema.can_upsert,
        });
        Ok(json!({"contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": serde_json::to_string_pretty(&data).unwrap_or_default(),
        }]}))
    }
}

struct Args<'v> {
    id: Option<&'v Value>,
    payload: Option<&'v Value>,
    query_params: Option<&'v Value>,
    tenant_id: Option<&'v Value>,
}

/// Checks the argument shape: an object holding only the documented keys. Anything else
/// (`tenant_id`, `user_id`, `created_by`, ...) is refused by name, never silently ignored.
fn parse_args<'v>(
    action: ToolAction,
    args: &'v Value,
    empty: &'v Map<String, Value>,
) -> Result<Args<'v>, Stop> {
    let map = match args {
        Value::Null => empty,
        Value::Object(map) => map,
        _ => {
            return Err(
                ToolError::new(-32602, "Invalid params: arguments must be an object").into(),
            );
        }
    };
    if map
        .keys()
        .any(|k| !matches!(k.as_str(), "id" | "payload" | "queryParams" | "tenantId"))
    {
        // The offending names are client input and are not echoed back.
        return Err(Stop::Tool(
            "Unknown argument(s). Accepted: id, payload, queryParams, tenantId.".to_owned(),
        ));
    }
    let get = |key: &str| map.get(key).filter(|v| !v.is_null());
    let parsed = Args {
        id: get("id"),
        payload: get("payload"),
        query_params: get("queryParams"),
        tenant_id: get("tenantId"),
    };
    if matches!(action, ToolAction::Create | ToolAction::Update) {
        match parsed.payload {
            Some(Value::Object(_)) => {}
            _ => {
                return Err(Stop::Tool(
                    "payload is required and must be an object.".to_owned(),
                ));
            }
        }
    }
    Ok(parsed)
}

fn parse_id(schema: &TableSchema, id: Option<&Value>) -> Result<Value, Stop> {
    let bad = || Stop::Tool("id is required and must be a string or an integer.".to_owned());
    match id {
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => Ok(Value::Number(n.clone())),
        Some(Value::String(s)) if !s.trim().is_empty() && s.len() <= 128 => {
            let s = s.trim();
            if schema.id_type == IdType::Integer
                && let Ok(n) = s.parse::<i64>()
            {
                return Ok(Value::Number(n.into()));
            }
            Ok(Value::String(s.to_owned()))
        }
        _ => Err(bad()),
    }
}

/// `queryParams` as key/value pairs: an object of scalars or a query string. Null values
/// are dropped (as `http_build_query` does); arrays and objects are refused.
fn query_pairs(value: Option<&Value>) -> Result<Vec<(String, String)>, Stop> {
    let invalid = |msg: String| Stop::Tool(format!("Invalid queryParams: {msg}"));
    match value {
        None => Ok(Vec::new()),
        Some(Value::String(raw)) => {
            if raw.len() > MAX_QUERY_STRING {
                return Err(invalid("the query string is too long".to_owned()));
            }
            let pairs: Vec<(String, String)> =
                url::form_urlencoded::parse(raw.trim_start_matches('?').as_bytes())
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
            if pairs.len() > MAX_QUERY_KEYS {
                return Err(invalid("too many parameters".to_owned()));
            }
            Ok(pairs)
        }
        Some(Value::Object(map)) => {
            if map.len() > MAX_QUERY_KEYS {
                return Err(invalid("too many parameters".to_owned()));
            }
            let mut pairs = Vec::with_capacity(map.len());
            for (key, value) in map {
                if key.is_empty() || key.len() > 128 {
                    return Err(invalid("a parameter name is empty or too long".to_owned()));
                }
                let text = match value {
                    Value::Null => continue,
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => {
                        return Err(invalid(
                            "every value must be a string, number or boolean".to_owned(),
                        ));
                    }
                };
                if text.len() > MAX_QUERY_VALUE {
                    return Err(invalid("a value is too long".to_owned()));
                }
                pairs.push((key.clone(), text));
            }
            Ok(pairs)
        }
        Some(_) => Err(invalid("expected an object".to_owned())),
    }
}

/// PHP's `limit` is "the first N rows": it becomes the page size, capped.
fn limit_to_per_page(pairs: Vec<(String, String)>, max: u32) -> Vec<(String, String)> {
    let limit = pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "limit")
        .and_then(|(_, v)| v.trim().parse::<u32>().ok())
        .filter(|n| *n > 0);
    let has_limit = pairs.iter().any(|(k, _)| k == "limit");
    if !has_limit {
        return pairs;
    }
    let mut out: Vec<(String, String)> = pairs
        .into_iter()
        .filter(|(k, _)| k != "limit" && k != "per_page")
        .collect();
    if let Some(n) = limit {
        out.push(("per_page".to_owned(), n.min(max).to_string()));
    }
    out
}

fn envelope(data: Value, meta: Map<String, Value>) -> Value {
    envelope_with(data, meta)
}

fn envelope_with(data: Value, mut meta: Map<String, Value>) -> Value {
    meta.insert(
        "timestamp".to_owned(),
        Value::String(laravel::time::Timestamp::now().to_string()),
    );
    json!({
        "success": true,
        "error_code": 0,
        "message": "Success",
        "data": data,
        "meta": meta,
    })
}

/// A service error as the MCP answer: 401 / 403 are JSON-RPC errors (a refused nested
/// write included); a record refusal is an `isError` result; a server fault says nothing
/// about its cause (SQL, paths).
fn map_error(error: SpApiError) -> Stop {
    let status = error.status_code();
    match status {
        401 => return Stop::Rpc(ToolError::unauthenticated()),
        403 => return Stop::Rpc(ToolError::forbidden()),
        s if s >= 500 => {
            return Stop::Tool(
                "An error occurred. The details are in the application log.".to_owned(),
            );
        }
        _ => {}
    }
    let body = error.to_json_body("");
    let message = body["message"]
        .as_str()
        .unwrap_or("The request was refused.");
    let errors = body["errors"].as_object().cloned().unwrap_or_default();
    let text = match status {
        422 if !errors.is_empty() => format!(
            "Validation failed: {}",
            serde_json::to_string(&Value::Object(errors)).unwrap_or_default()
        ),
        409 => {
            let current = errors
                .get("current_record")
                .map(|r| format!(" Current record: {r}"))
                .unwrap_or_default();
            format!("{message} (HTTP 409){current}")
        }
        _ => format!("{message} (HTTP {status})"),
    };
    Stop::Tool(text)
}
