//! One agent tool over one catalog definition (PHP `RecordTool`).

use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::auth::AuthenticatedPrincipal;
use crate::crud::service::{RecordService, RecordStore};
use crate::modules::mcp::server::run_guarded;
use crate::modules::mcp::{McpCaller, McpRuntime, ToolAction, ToolDefinition, ToolExecutor};

use super::record_tools::AiError;
use super::schema_converter::SchemaConverter;

/// Whether a person approves a call before it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// A tool that changes data asks; a read never does.
    Default,
    /// Writes run without a person's decision.
    None,
    /// Writes wait for a person's decision, with this reason shown to them.
    Required(Option<String>),
}

pub(crate) struct Shared<S: RecordStore> {
    pub service: RecordService<S>,
    pub runtime: McpRuntime,
}

/// A tool for an agent loop. It holds no user object: the principal id and tenant it runs
/// as are plain values, so a queued agent can carry it.
pub struct RecordTool<S: RecordStore> {
    definition: ToolDefinition,
    shared: Arc<Shared<S>>,
    principal: Option<AuthenticatedPrincipal>,
    tenant: Option<String>,
    approval: Approval,
    /// For the schema tools: the only tables they describe.
    schema_tables: Option<Vec<String>>,
}

impl<S: RecordStore + 'static> RecordTool<S> {
    pub(crate) fn new(
        definition: ToolDefinition,
        shared: Arc<Shared<S>>,
        principal: Option<AuthenticatedPrincipal>,
        tenant: Option<String>,
        approval: Approval,
        schema_tables: Option<Vec<String>>,
    ) -> Self {
        Self {
            definition,
            shared,
            principal,
            tenant,
            approval,
            schema_tables,
        }
    }

    pub fn name(&self) -> &str {
        &self.definition.name
    }

    pub fn description(&self) -> &str {
        &self.definition.description
    }

    pub fn action(&self) -> ToolAction {
        self.definition.action
    }

    pub fn table(&self) -> Option<&str> {
        self.definition.table.as_deref()
    }

    /// The provider-ready input schema (see [`SchemaConverter`]).
    pub fn schema(&self) -> Result<Value, AiError> {
        SchemaConverter::properties(&self.definition.name, &self.definition.input_schema)
    }

    /// The reason to show an approver, or `None` when the call needs no approval.
    pub fn needs_approval(&self) -> Option<String> {
        if !self.definition.changes_data() {
            return None;
        }
        match &self.approval {
            Approval::None => None,
            Approval::Required(Some(reason)) => Some(reason.clone()),
            Approval::Default | Approval::Required(None) => Some(self.default_reason()),
        }
    }

    pub fn default_reason(&self) -> String {
        format!(
            "{} on {} changes data",
            self.definition.action.as_str(),
            self.definition.table.as_deref().unwrap_or("the API")
        )
    }

    /// What the model sees: compact JSON. A write that needs approval
    /// ([`needs_approval`](Self::needs_approval)) is **not run**: it answers that approval is
    /// required, and the host runs it with [`handle_approved`](Self::handle_approved) once
    /// a person has said yes (default deny; the PHP package leaves this to the agent
    /// framework's approval flow, which a Rust host does not have). A refusal (forbidden, unauthenticated, tenant
    /// refused), a failed record operation or an argument of the wrong shape is returned
    /// as `{"error": ...}` so the model can explain or fix it and the run continues.
    /// Nothing unexpected carries its message: a panic is a fixed sentence.
    pub async fn handle(&self, arguments: Value) -> String {
        if let Some(reason) = self.needs_approval() {
            return encode(&json!({"error": {
                "code": "approval_required",
                "message": format!(
                    "Approval required: {reason}. The change was not made; a person must approve it first."
                ),
            }}));
        }
        self.run(arguments).await
    }

    /// Runs the call after the host has obtained the approval
    /// [`needs_approval`](Self::needs_approval) asks for. Everything else (permissions,
    /// tenant, validation) still applies: approval widens nothing.
    pub async fn handle_approved(&self, arguments: Value) -> String {
        self.run(arguments).await
    }

    async fn run(&self, arguments: Value) -> String {
        let arguments = match self.arguments(arguments) {
            Ok(arguments) => arguments,
            Err(message) => return encode(&json!({"error": {"message": message}})),
        };
        let caller = McpCaller::new(self.principal.clone(), self.tenant.clone());
        let mut executor = ToolExecutor::in_process(
            &self.shared.service,
            &self.shared.runtime.settings,
            &self.shared.runtime.record,
        );
        if let Some(tables) = &self.schema_tables {
            executor = executor.restrict_tables(tables.clone());
        }
        let outcome = run_guarded(
            &executor,
            &self.definition.name,
            &arguments,
            &caller,
            &self.shared.runtime.settings,
        )
        .await;
        // The size is measured as the executor measures it (the wire result), so a read
        // and a write are judged by one rule.
        if let Ok(result) = &outcome
            && !result.is_error
        {
            let size = serde_json::to_vec(&result.to_wire())
                .map(|v| v.len())
                .unwrap_or(usize::MAX);
            if size > self.shared.runtime.settings.max_result_bytes {
                return encode(&json!({"error": {"message": format!(
                    "The result is too large (limit {} bytes). Narrow it with select, filters or a smaller limit.",
                    self.shared.runtime.settings.max_result_bytes
                )}}));
            }
        }
        let text = match outcome {
            Ok(result) if result.is_error => {
                json!({"error": {"message": result.message.unwrap_or_default()}})
            }
            Ok(result) => result.structured.unwrap_or(Value::Null),
            Err(error) => json!({"error": {"code": error.code, "message": error.message}}),
        };
        encode(&text)
    }

    /// Decodes the parameters that travel as JSON text and checks the id, so a wrong shape
    /// is a message to the model rather than a failure of the run.
    fn arguments(&self, arguments: Value) -> Result<Value, String> {
        let mut map = match arguments {
            Value::Object(map) => map,
            Value::Null => Map::new(),
            _ => return Err("The arguments must be an object.".to_owned()),
        };
        for name in SchemaConverter::json_string_properties(&self.definition.input_schema) {
            let Some(value) = map.remove(&name) else {
                continue;
            };
            let decoded = match value {
                Value::Null => continue,
                Value::String(text) if text.trim().is_empty() => continue,
                Value::String(text) => serde_json::from_str::<Value>(&text).unwrap_or(Value::Null),
                other => other,
            };
            match decoded {
                Value::Object(object) if object.is_empty() => {}
                Value::Object(object) => {
                    map.insert(name, Value::Object(object));
                }
                _ => {
                    return Err(format!(
                        "{name} must be a JSON-encoded object, for example {{\"limit\": 10}}."
                    ));
                }
            }
        }
        let wants_id = self
            .definition
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|p| p.contains_key("id"));
        if wants_id {
            let ok = match map.get("id") {
                Some(Value::Number(n)) => n.is_i64() || n.is_u64(),
                Some(Value::String(s)) => !s.trim().is_empty(),
                _ => false,
            };
            if !ok {
                return Err("id is required and must be a string or an integer.".to_owned());
            }
        }
        Ok(Value::Object(map))
    }
}

fn encode(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| {
        "{\"error\":{\"message\":\"The result could not be encoded.\"}}".to_owned()
    })
}
