//! Which MCP tools exist, independent of any transport (PHP `ToolCatalog`). The HTTP,
//! stdio and in-process AI tool surfaces publish the same definitions.
//!
//! Descriptions and schemas carry only static text and table names chosen by the
//! developer: never stored data, so a record can never reach a model as an instruction.
//! Column names never appear here at all, so a hidden column cannot leak through a schema.

use serde_json::{Map, Value, json};

use crate::schema::{TableRegistry, TableSchema};

use super::settings::{ExposureMode, McpSettings};
use super::tenant;
use super::tool::{McpPrincipal, ToolAction, ToolDefinition};

/// Names of the four schema discovery tools.
pub const SCHEMA_TOOLS: [&str; 4] = [
    "sp_api_list_endpoints",
    "sp_api_get_endpoint",
    "sp_api_list_permissions",
    "sp_api_get_api_guidance",
];

/// A table name that can be part of a tool name (`^[A-Za-z0-9_-]{1,64}$` once prefixed
/// with the action, the rule of the providers the AI tools target).
pub fn usable_table_name(table: &str) -> bool {
    !table.is_empty()
        && table.len() <= 56
        && table
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Whether the REST layer reserves this table name for a route group (`docs`, `mcp`, the
/// RPC prefix): it answers 404 for such a table, so there is no tool for it either.
pub fn reserved_table_name(table: &str, rpc_prefix: &str) -> bool {
    crate::http::router::is_reserved(table, rpc_prefix)
}

/// The tool catalog over a registry.
#[derive(Debug, Clone, Copy)]
pub struct ToolCatalog<'a> {
    registry: &'a TableRegistry,
    settings: &'a McpSettings,
}

impl<'a> ToolCatalog<'a> {
    pub fn new(registry: &'a TableRegistry, settings: &'a McpSettings) -> Self {
        Self { registry, settings }
    }

    /// The tools of a transport, narrowed to what the principal's scopes allow. A
    /// courtesy only: the executor refuses the call itself.
    pub fn tools(
        &self,
        schema_only: bool,
        principal: Option<&McpPrincipal>,
    ) -> Vec<ToolDefinition> {
        let mut tools = self.schema();
        if !schema_only {
            tools.extend(self.data(Some(self.settings.read_only), true));
            let mut names = self.plan_tools();
            if let Some(p) = principal {
                names.retain(|name| p.allows_tool(name));
            }
            if !names.is_empty() {
                tools.push(self.settings.read_plan.definition(&names));
            }
            tools.extend(super::attachment_tools::catalog_tools(
                self.registry,
                self.settings,
            ));
            if principal.is_some_and(|p| p.tenants.is_some()) {
                tools.push(granted_tenants_tool());
            }
        }
        match principal {
            None => tools,
            Some(principal) => {
                let mut tools: Vec<ToolDefinition> = tools
                    .into_iter()
                    .filter(|tool| {
                        if !principal.allows_tool(&tool.name) {
                            return false;
                        }
                        let is_att = super::attachment_tools::AttachmentTool::from_name(&tool.name)
                            .is_some();
                        if tool.changes_data() {
                            self.settings.can_write(principal)
                                && (!is_att || self.settings.can_write_attachment(principal))
                        } else {
                            self.settings.can_read(principal)
                                && (!is_att || self.settings.can_read_attachment(principal))
                        }
                    })
                    .collect();
                if let Some(granted) = &principal.tenants {
                    for tool in &mut tools {
                        select_tenant_schema(tool, granted.len() > 1);
                    }
                }
                tools
            }
        }
    }

    pub(super) fn plan_tools(&self) -> Vec<String> {
        let settings = &self.settings.read_plan;
        if !self.settings.data_enabled || !settings.usable() {
            return Vec::new();
        }
        self.data(Some(true), true)
            .into_iter()
            .map(|tool| tool.name)
            .filter(|name| settings.allowlist.contains(name))
            .collect()
    }

    /// The four schema discovery tools: always available.
    pub fn schema(&self) -> Vec<ToolDefinition> {
        let no_args = json!({"type": "object", "additionalProperties": false});
        vec![
            define(
                "sp_api_list_endpoints",
                "List all API endpoints (tables). Returns endpoint name, HTTP method, URI, table, and supported actions. Supports substring search.",
                json!({
                    "type": "object",
                    "properties": {"search": {
                        "type": "string",
                        "maxLength": 200,
                        "description": "Filter endpoints by name, table, or URI (case-insensitive substring match)",
                    }},
                    "additionalProperties": false,
                }),
                json!({
                    "type": "object",
                    "properties": {"endpoints": {"type": "array", "items": {"type": "object"}}},
                    "required": ["endpoints"],
                    "additionalProperties": false,
                }),
                ToolAction::Schema,
                None,
            ),
            define(
                "sp_api_get_endpoint",
                "Get full schema for a single endpoint: fields, filters, sorts, includes, validation rules, and auth requirements. Check includes[].writable before writing related data: relationships marked writable:true can be nested in the SAME create/update payload instead of a separate request per child table.",
                json!({
                    "type": "object",
                    "properties": {
                        "endpoint": {"type": "string", "maxLength": 128, "description": "Endpoint name from sp_api_list_endpoints, e.g. 'invoices'"},
                        "actions": {
                            "type": "array",
                            "items": {"type": "string"},
                            "maxItems": 32,
                            "description": "Return only these actions (for example [\"list\", \"create\"]); omit to get every action. Fields, filters and includes are always returned.",
                        },
                    },
                    "required": ["endpoint"],
                    "additionalProperties": false,
                }),
                json!({"type": "object", "additionalProperties": true}),
                ToolAction::Schema,
                None,
            ),
            define(
                "sp_api_list_permissions",
                "List all available permissions grouped by resource.",
                no_args.clone(),
                json!({
                    "type": "object",
                    "properties": {"permissions": {"type": "array", "items": {"type": "object"}}},
                    "required": ["permissions"],
                    "additionalProperties": false,
                }),
                ToolAction::Schema,
                None,
            ),
            define(
                "sp_api_get_api_guidance",
                "Explain the Data MCP and Schema MCP roles, then guide an agent through discovering and safely calling a documented API endpoint.",
                no_args,
                json!({"type": "object", "additionalProperties": true}),
                ToolAction::Schema,
                None,
            ),
        ]
    }

    /// CRUD data-access tools, the write tools only when `read_only` is `Some(false)`.
    /// `read_only == None` follows the settings. `honour_exposure == false` is for
    /// in-process callers (the AI tools), whose developer picks the actions in code.
    pub fn data(&self, read_only: Option<bool>, honour_exposure: bool) -> Vec<ToolDefinition> {
        let read_only = read_only.unwrap_or(self.settings.read_only);
        let mode = self.settings.mode;
        let mut tools = Vec::new();
        for schema in self.registry.tables() {
            if !usable_table_name(&schema.name)
                || reserved_table_name(&schema.name, &self.settings.rpc_prefix)
            {
                continue;
            }
            let expose = |action: &str| !honour_exposure || mode.allows(schema, action);
            let table = schema.name.as_str();
            if schema.can_read && expose("list") {
                tools.push(list_tool(table));
            }
            if schema.can_read && expose("read") {
                tools.push(read_tool(table));
            }
            if read_only {
                continue;
            }
            if schema.can_create && expose("create") {
                tools.push(create_tool(schema));
            }
            if schema.can_update && expose("update") {
                tools.push(update_tool(schema));
            }
            if schema.can_delete && expose("delete") {
                tools.push(delete_tool(table));
            }
        }
        tools
    }

    /// `schema://{table}` resources for the tables agents may see.
    pub fn resources(&self, honour_exposure: bool, principal: Option<&McpPrincipal>) -> Vec<Value> {
        if principal.is_some_and(|p| !self.settings.can_read(p)) {
            return Vec::new();
        }
        let allowed_tables = principal.and_then(McpPrincipal::allowed_tables);
        self.registry
            .tables()
            .filter(|t| {
                usable_table_name(&t.name)
                    && !reserved_table_name(&t.name, &self.settings.rpc_prefix)
            })
            .filter(|t| !honour_exposure || self.settings.mode.visible(t))
            .filter(|t| {
                allowed_tables
                    .as_ref()
                    .is_none_or(|tables| tables.iter().any(|name| name == &t.name))
            })
            .map(|t| {
                json!({
                    "uri": format!("schema://{}", t.name),
                    "name": format!("{} Schema", t.name),
                    "description": format!("Schema and configuration for {}", t.name),
                    "mimeType": "application/json",
                })
            })
            .collect()
    }

    /// Whether `mode` shows `schema` (kept for callers that only have the catalog).
    pub fn visible(&self, schema: &TableSchema) -> bool {
        self.settings.mode.visible(schema)
    }

    pub fn mode(&self) -> ExposureMode {
        self.settings.mode
    }
}

fn define(
    name: &str,
    description: &str,
    input_schema: Value,
    output_schema: Value,
    action: ToolAction,
    table: Option<&str>,
) -> ToolDefinition {
    let mut annotations = Map::new();
    let (read_only, destructive, idempotent) = match action {
        ToolAction::Create => (false, false, false),
        ToolAction::Update | ToolAction::Delete => (false, true, true),
        _ => (true, false, false),
    };
    annotations.insert("readOnlyHint".to_owned(), json!(read_only));
    if !read_only {
        annotations.insert("destructiveHint".to_owned(), json!(destructive));
        annotations.insert("idempotentHint".to_owned(), json!(idempotent));
    }
    annotations.insert("openWorldHint".to_owned(), json!(false));
    let title = match action {
        ToolAction::Schema => match name {
            "sp_api_list_endpoints" => "List API endpoints".to_owned(),
            "sp_api_get_endpoint" => "Get API endpoint".to_owned(),
            "sp_api_list_permissions" => "List API permissions".to_owned(),
            tenant::LIST_NAME => "List granted tenants".to_owned(),
            _ => "Get API guidance".to_owned(),
        },
        other => format!(
            "{} {}",
            capitalize(other.as_str()),
            table.unwrap_or_default()
        ),
    };
    ToolDefinition {
        name: name.to_owned(),
        description: description.to_owned(),
        input_schema,
        output_schema,
        action,
        table: table.map(str::to_owned),
        title: Some(title),
        annotations,
    }
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().collect::<String>() + chars.as_str())
        .unwrap_or_default()
}

fn data_output() -> Value {
    json!({
        "type": "object",
        "properties": {"response": {"type": "object"}},
        "required": ["response"],
        "additionalProperties": false,
    })
}

/// The assertion every data tool accepts: it must equal the tenant the request resolved,
/// and can never choose one.
fn tenant_schema() -> Value {
    json!({
        "type": "string",
        "maxLength": 128,
        "description": "Optional assertion of the tenant you expect. It must match the tenant of the authenticated request; it can never select another tenant.",
    })
}

/// With a granted set, `tenantId` selects a tenant, on every tool that reads or writes
/// records (the attachment tools and the read plan gain the property).
fn select_tenant_schema(tool: &mut ToolDefinition, required: bool) {
    let reads_records = tool.table.is_some()
        || tool.name == super::read_plan::NAME
        || super::attachment_tools::AttachmentTool::from_name(&tool.name).is_some();
    if !reads_records {
        return;
    }
    let need = if required {
        "Required: several tenants are granted."
    } else {
        "Optional: one tenant is granted."
    };
    if let Some(Value::Object(properties)) = tool.input_schema.get_mut("properties") {
        properties.insert(
            "tenantId".to_owned(),
            json!({
                "type": "string",
                "maxLength": 128,
                "description": format!("The granted tenant this call runs in, by id, name or alias (see {}). {need}", tenant::LIST_NAME),
            }),
        );
    }
}

fn granted_tenants_tool() -> ToolDefinition {
    define(
        tenant::LIST_NAME,
        "List the tenants this access is granted. Pass one as tenantId to the other tools.",
        json!({"type": "object", "additionalProperties": false}),
        json!({
            "type": "object",
            "properties": {"tenants": {"type": "array", "items": {"type": "object"}}},
            "required": ["tenants"],
            "additionalProperties": false,
        }),
        ToolAction::Schema,
        None,
    )
}

fn id_schema() -> Value {
    json!({"type": ["string", "integer"], "maxLength": 128})
}

const QUERY_PARAMS_LIST: &str = "Filters are {column: 'operator.value'} pairs, e.g. {\"status\": \"eq.open\", \"total\": \"gte.100\"} (see filters[] on sp_api_get_endpoint for the operators each field supports). Supports 'limit' (the number of rows, recommended for AI queries), 'select', 'sortby', 'order'. To read many rows in order, page with 'cursor' (send '' for the first page, then the previous answer's meta.next_cursor) and 'per_page'. Do not nest a filter under a 'filter' key or use bracket syntax: pass the column name directly as the queryParams key. Values must be strings, numbers or booleans.";

fn list_tool(table: &str) -> ToolDefinition {
    define(
        &format!("list_{table}"),
        &format!("List records from {table}"),
        json!({
            "type": "object",
            "properties": {
                "queryParams": {
                    "type": "object",
                    "description": QUERY_PARAMS_LIST,
                    "additionalProperties": true,
                },
                "tenantId": tenant_schema(),
            },
            "additionalProperties": false,
        }),
        data_output(),
        ToolAction::List,
        Some(table),
    )
}

fn read_tool(table: &str) -> ToolDefinition {
    define(
        &format!("read_{table}"),
        &format!("Read a single record from {table}"),
        json!({
            "type": "object",
            "properties": {
                "id": id_schema(),
                "queryParams": {"type": "object", "description": "Query parameters (e.g., select)", "additionalProperties": true},
                "tenantId": tenant_schema(),
            },
            "required": ["id"],
            "additionalProperties": false,
        }),
        data_output(),
        ToolAction::Read,
        Some(table),
    )
}

const UPDATE_HINT: &str = " Only the keys sent in payload change; omitted fields keep their values (a partial update, though it is sent as PUT). There is no If-Match header over MCP: to detect a concurrent change on a table with a version column, send the version you read as expected_version in the payload (a stale one is a 409 conflict).";

const UNKNOWN_FIELD_HINT: &str = " Every payload key must be a real column or relationship alias from sp_api_get_endpoint (fields[]/includes[]): an invented or misspelled key is rejected with an error naming it, not silently dropped.";

fn relation_hint(schema: &TableSchema) -> &'static str {
    if schema.relations.is_empty() {
        ""
    } else {
        " This table has relationships: call sp_api_get_endpoint first and check includes[].writable: writable relations can be nested directly in payload to write parent and related rows in a single call, instead of one request per table."
    }
}

fn create_tool(schema: &TableSchema) -> ToolDefinition {
    let table = schema.name.as_str();
    define(
        &format!("create_{table}"),
        &format!(
            "Create a new record in {table}.{}{UNKNOWN_FIELD_HINT}",
            relation_hint(schema)
        ),
        json!({
            "type": "object",
            "properties": {
                "payload": {"type": "object", "additionalProperties": true},
                "queryParams": {"type": "object", "additionalProperties": true},
                "tenantId": tenant_schema(),
            },
            "required": ["payload"],
            "additionalProperties": false,
        }),
        data_output(),
        ToolAction::Create,
        Some(table),
    )
}

fn update_tool(schema: &TableSchema) -> ToolDefinition {
    let table = schema.name.as_str();
    define(
        &format!("update_{table}"),
        &format!(
            "Update an existing record in {table}.{UPDATE_HINT}{}{UNKNOWN_FIELD_HINT}",
            relation_hint(schema)
        ),
        json!({
            "type": "object",
            "properties": {
                "id": id_schema(),
                "payload": {"type": "object", "additionalProperties": true},
                "queryParams": {"type": "object", "additionalProperties": true},
                "tenantId": tenant_schema(),
            },
            "required": ["id", "payload"],
            "additionalProperties": false,
        }),
        data_output(),
        ToolAction::Update,
        Some(table),
    )
}

fn delete_tool(table: &str) -> ToolDefinition {
    define(
        &format!("delete_{table}"),
        &format!("Delete a record from {table}"),
        json!({
            "type": "object",
            "properties": {
                "id": id_schema(),
                "queryParams": {"type": "object", "additionalProperties": true},
                "tenantId": tenant_schema(),
            },
            "required": ["id"],
            "additionalProperties": false,
        }),
        data_output(),
        ToolAction::Delete,
        Some(table),
    )
}
