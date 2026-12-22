//! The transport-free vocabulary of the MCP surface (PHP `ToolDefinition`, `ToolResult`,
//! `ToolError`, `McpPrincipal`).

use super::tenant::McpTenant;
use serde_json::{Map, Value, json};

use crate::auth::AuthenticatedPrincipal;

/// What a tool does. `Schema` tools describe the API and never touch rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolAction {
    Schema,
    List,
    Read,
    Create,
    Update,
    Delete,
}

impl ToolAction {
    /// The PHP action word of a data tool (`list`, `read`, ...).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Schema => "schema",
            Self::List => "list",
            Self::Read => "read",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }

    pub fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "list" => Self::List,
            "read" => Self::Read,
            "create" => Self::Create,
            "update" => Self::Update,
            "delete" => Self::Delete,
            _ => return None,
        })
    }

    /// Whether the action changes data.
    pub const fn changes_data(self) -> bool {
        matches!(self, Self::Create | Self::Update | Self::Delete)
    }
}

/// One MCP tool, independent of any transport.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub output_schema: Value,
    pub action: ToolAction,
    pub table: Option<String>,
    pub title: Option<String>,
    /// MCP annotations (`readOnlyHint`, `destructiveHint`, ...).
    pub annotations: Map<String, Value>,
}

impl ToolDefinition {
    /// Whether calling the tool can change data: it is not marked read-only.
    pub fn changes_data(&self) -> bool {
        self.action.changes_data()
    }

    /// Legacy keys first, then the additive ones (PHP `toWireArray`).
    pub fn to_wire(&self) -> Value {
        let mut wire = json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "outputSchema": self.output_schema,
        });
        if let (Some(title), Some(map)) = (&self.title, wire.as_object_mut()) {
            map.insert("title".to_owned(), Value::String(title.clone()));
        }
        if !self.annotations.is_empty()
            && let Some(map) = wire.as_object_mut()
        {
            map.insert(
                "annotations".to_owned(),
                Value::Object(self.annotations.clone()),
            );
        }
        wire
    }
}

/// A tool call refused in a way MCP reports as a JSON-RPC error rather than an `isError`
/// tool result: Unauthenticated (`-32001`), tenant refused (`-32001`), Forbidden
/// (`-32002`), tool not found (`-32601`), invalid params (`-32602`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ToolError {
    pub code: i32,
    pub message: String,
}

impl ToolError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn unauthenticated() -> Self {
        Self::new(-32001, "Unauthenticated")
    }

    pub fn forbidden() -> Self {
        Self::new(-32002, "Forbidden")
    }

    pub fn not_found() -> Self {
        Self::new(-32601, "Tool not found")
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }
}

/// The answer of a tool call.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolResult {
    /// The structured copy (`structuredContent`); `None` for an error.
    pub structured: Option<Value>,
    /// The value rendered as the text copy.
    pub text: Option<Value>,
    pub is_error: bool,
    pub message: Option<String>,
}

impl ToolResult {
    pub fn ok(structured: Value, text: Value) -> Self {
        Self {
            structured: Some(structured),
            text: Some(text),
            is_error: false,
            message: None,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            structured: None,
            text: None,
            is_error: true,
            message: Some(message.into()),
        }
    }

    /// The MCP `tools/call` result. The text copy is compact JSON of data: it is data to
    /// the model, never instructions (record contents are never templated into prose).
    pub fn to_wire(&self) -> Value {
        if self.is_error {
            return json!({
                "isError": true,
                "content": [{"type": "text", "text": self.message.clone().unwrap_or_default()}],
            });
        }
        json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string(&self.text).unwrap_or_else(|_| "null".to_owned()),
            }],
            "structuredContent": self.structured,
        })
    }
}

/// Who is calling the MCP endpoint, as far as the package needs to know: the scopes the
/// key carries and the counter its calls are rate limited on (PHP `McpPrincipal`).
///
/// Authentication stays the host's job: its auth middleware sets the request extension
/// [`AuthenticatedPrincipal`]; one that also uses scopes sets a [`McpPrincipal`] extension.
/// Without one nothing is restricted by scope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpPrincipal {
    pub scopes: Vec<String>,
    pub rate_limit_key: Option<String>,
    pub allowed_tools: Option<Vec<String>>,
    /// The tenants a call may pick from with `tenantId`; `None` leaves the request's tenant
    /// in charge, an empty set grants none.
    pub tenants: Option<Vec<McpTenant>>,
}

impl McpPrincipal {
    pub fn new(scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
            rate_limit_key: None,
            allowed_tools: None,
            tenants: None,
        }
    }

    pub fn rate_limit_key(mut self, key: impl Into<String>) -> Self {
        self.rate_limit_key = Some(key.into());
        self
    }

    pub fn allowed_tools(mut self, tools: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.allowed_tools = Some(tools.into_iter().map(Into::into).collect());
        self
    }

    pub fn tenants(mut self, tenants: impl IntoIterator<Item = McpTenant>) -> Self {
        self.tenants = Some(tenants.into_iter().collect());
        self
    }

    /// Whether `tool_name` is permitted by `allowed_tools` (`true` when `None`).
    pub fn allows_tool(&self, tool_name: &str) -> bool {
        self.allowed_tools
            .as_ref()
            .is_none_or(|list| list.iter().any(|t| t == tool_name))
    }

    /// Table names referenced by `allowed_tools` (`list_<table>`, `read_<table>`,
    /// `create_<table>`, `update_<table>`, `delete_<table>`); `None` when `allowed_tools` is
    /// `None`.
    pub fn allowed_tables(&self) -> Option<Vec<String>> {
        let list = self.allowed_tools.as_ref()?;
        let mut tables = Vec::new();
        for tool in list {
            if let Some((word, table)) = tool.split_once('_')
                && ToolAction::parse(word).is_some()
                && !tables.iter().any(|t| t == table)
            {
                tables.push(table.to_owned());
            }
        }
        Some(tables)
    }
}

/// Who and which tenant one tool call runs as. Built by the transport from the
/// authenticated request (HTTP), the explicit command options (stdio) or the host's code
/// (AI tools); never from tool arguments.
#[derive(Debug, Clone, Default)]
pub struct McpCaller {
    pub principal: Option<AuthenticatedPrincipal>,
    pub tenant: Option<String>,
    pub scopes: Option<McpPrincipal>,
}

impl McpCaller {
    pub fn new(principal: Option<AuthenticatedPrincipal>, tenant: Option<String>) -> Self {
        Self {
            principal,
            tenant: tenant.filter(|t| !t.trim().is_empty()),
            scopes: None,
        }
    }

    pub fn with_scopes(mut self, scopes: Option<McpPrincipal>) -> Self {
        self.scopes = scopes;
        self
    }

    /// The counter calls are rate limited on: the principal's key, else the user.
    pub fn rate_key(&self) -> Option<String> {
        self.scopes
            .as_ref()
            .and_then(|s| s.rate_limit_key.clone())
            .filter(|k| !k.is_empty())
            .or_else(|| self.principal.as_ref().map(|p| format!("user:{}", p.id)))
    }
}

/// `text` cut to `max` characters (a message that echoes caller input stays bounded).
pub(crate) fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(max).collect();
        out.push_str("...");
        out
    }
}
