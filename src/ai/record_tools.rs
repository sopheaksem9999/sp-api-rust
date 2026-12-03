//! The entry points and the immutable tool sets (PHP `RecordTools`, `RecordToolSet`).

use std::sync::Arc;

use crate::auth::AuthenticatedPrincipal;
use crate::crud::service::{RecordService, RecordStore};
use crate::modules::mcp::{McpRuntime, ToolAction, ToolCatalog, ToolDefinition, usable_table_name};

use super::record_tool::{Approval, RecordTool, Shared};

/// Why a tool set could not be built or narrowed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AiError {
    #[error("Name at least one table.")]
    NoTables,
    #[error("Unknown table '{table}'. Registered tables: {registered}.")]
    UnknownTable { table: String, registered: String },
    #[error("Unknown action '{0}'. Valid actions: list, read, create, update, delete.")]
    UnknownAction(String),
    #[error(
        "Action '{action}' is not available for table '{table}' in this set (its can_* flag or an earlier only()/except() excludes it)."
    )]
    ActionUnavailable { action: String, table: String },
    #[error(
        "Tool name '{0}' is not usable by AI providers: names must be 1-64 characters of letters, digits, '_' or '-'."
    )]
    BadName(String),
    #[error("{0}")]
    Schema(String),
}

const ACTIONS: [&str; 5] = ["list", "read", "create", "update", "delete"];

/// Entry points to the agent tool sets of one record service.
pub struct RecordTools<S: RecordStore> {
    shared: Arc<Shared<S>>,
}

impl<S: RecordStore + Clone + 'static> RecordTools<S> {
    pub fn new(service: &RecordService<S>, runtime: &McpRuntime) -> Self {
        Self {
            shared: Arc::new(Shared {
                service: service.clone(),
                runtime: runtime.clone(),
            }),
        }
    }

    /// list, read, create, update and delete tools for `tables`. An action a table does not
    /// allow (its `can_*` flags) is left out, and a table that sets `mcp(false)` gets no tool
    /// at all. A table's `mcp_actions` bounds its tools (as it bounds the AI schema tools); the
    /// `mcp` allowlist is the developer's call here.
    pub fn for_tables<T: AsRef<str>>(
        &self,
        tables: impl IntoIterator<Item = T>,
    ) -> Result<RecordToolSet<S>, AiError> {
        let tables = self.checked_tables(tables)?;
        let catalog = ToolCatalog::new(
            self.shared.service.registry(),
            &self.shared.runtime.settings,
        );
        let all = catalog.data(Some(false), false);
        let mut definitions = Vec::new();
        for table in &tables {
            // `mcp(false)` is a hard switch (secrets, grants, audit): never a data tool, even
            // for a table the developer names. The set simply has no tool for it.
            let hidden = self
                .shared
                .service
                .registry()
                .get(table)
                .is_ok_and(|schema| schema.mcp == Some(false));
            if hidden {
                continue;
            }
            let allowed_actions = self
                .shared
                .service
                .registry()
                .get(table)
                .ok()
                .and_then(|schema| schema.mcp_actions.clone());
            for definition in all.iter().filter(|d| {
                d.table.as_deref() == Some(table)
                    && allowed_actions
                        .as_ref()
                        .is_none_or(|a| a.iter().any(|x| x == d.action.as_str()))
            }) {
                assert_name(definition)?;
                definitions.push(definition.clone());
            }
        }
        Ok(RecordToolSet::of(self.shared.clone(), definitions, None))
    }

    /// The table names, checked: at least one, each registered and usable in a tool name.
    fn checked_tables<T: AsRef<str>>(
        &self,
        tables: impl IntoIterator<Item = T>,
    ) -> Result<Vec<String>, AiError> {
        let tables: Vec<String> = tables.into_iter().map(|t| t.as_ref().to_owned()).collect();
        if tables.is_empty() {
            return Err(AiError::NoTables);
        }
        let registry = self.shared.service.registry();
        let registered: Vec<&str> = registry.tables().map(|t| t.name.as_str()).collect();
        for table in &tables {
            if !registered.contains(&table.as_str()) {
                return Err(AiError::UnknownTable {
                    table: table.clone(),
                    registered: registered.join(", "),
                });
            }
            if !usable_table_name(table) {
                return Err(AiError::BadName(table.clone()));
            }
        }
        Ok(tables)
    }

    /// list and read tools only.
    pub fn read_only<T: AsRef<str>>(
        &self,
        tables: impl IntoIterator<Item = T>,
    ) -> Result<RecordToolSet<S>, AiError> {
        self.for_tables(tables)?.only(&["list", "read"])
    }

    /// The four schema discovery tools (`sp_api_*`): API metadata, never records. They
    /// describe only the `tables` the agent is handed (and never a table that sets
    /// `mcp(false)`), so schema discovery cannot reveal tables the agent has no tools for.
    pub fn schema<T: AsRef<str>>(
        &self,
        tables: impl IntoIterator<Item = T>,
    ) -> Result<RecordToolSet<S>, AiError> {
        let tables = self.checked_tables(tables)?;
        let catalog = ToolCatalog::new(
            self.shared.service.registry(),
            &self.shared.runtime.settings,
        );
        let definitions = catalog.schema();
        for definition in &definitions {
            assert_name(definition)?;
        }
        Ok(RecordToolSet::of(
            self.shared.clone(),
            definitions,
            Some(tables),
        ))
    }
}

fn assert_name(definition: &ToolDefinition) -> Result<(), AiError> {
    let name = &definition.name;
    let table_ok = definition.table.as_deref().is_none_or(usable_table_name);
    let ok = table_ok
        && !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err(AiError::BadName(name.clone()))
    }
}

/// An immutable set of record tools; every method returns a new set. The identity the
/// tools run as is set here, once, by the developer.
pub struct RecordToolSet<S: RecordStore> {
    shared: Arc<Shared<S>>,
    definitions: Vec<ToolDefinition>,
    approval: Approval,
    principal: Option<AuthenticatedPrincipal>,
    tenant: Option<String>,
    schema_tables: Option<Vec<String>>,
}

impl<S: RecordStore> Clone for RecordToolSet<S> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            definitions: self.definitions.clone(),
            approval: self.approval.clone(),
            principal: self.principal.clone(),
            tenant: self.tenant.clone(),
            schema_tables: self.schema_tables.clone(),
        }
    }
}

impl<S: RecordStore + 'static> RecordToolSet<S> {
    pub(crate) fn of(
        shared: Arc<Shared<S>>,
        definitions: Vec<ToolDefinition>,
        schema_tables: Option<Vec<String>>,
    ) -> Self {
        Self {
            shared,
            definitions,
            approval: Approval::Default,
            principal: None,
            tenant: None,
            schema_tables,
        }
    }

    /// Keeps only these actions. An action a table in the set does not allow is an error,
    /// not a silent omission.
    pub fn only(&self, actions: &[&str]) -> Result<Self, AiError> {
        assert_actions(actions)?;
        let kept: Vec<ToolDefinition> = self
            .definitions
            .iter()
            .filter(|d| actions.contains(&d.action.as_str()))
            .cloned()
            .collect();
        let mut tables: Vec<&str> = self
            .definitions
            .iter()
            .filter_map(|d| d.table.as_deref())
            .collect();
        tables.sort_unstable();
        tables.dedup();
        for table in tables {
            for action in actions {
                let present = kept
                    .iter()
                    .any(|d| d.table.as_deref() == Some(table) && d.action.as_str() == *action);
                if !present {
                    return Err(AiError::ActionUnavailable {
                        action: (*action).to_owned(),
                        table: table.to_owned(),
                    });
                }
            }
        }
        Ok(Self {
            definitions: kept,
            ..self.clone()
        })
    }

    pub fn except(&self, actions: &[&str]) -> Result<Self, AiError> {
        assert_actions(actions)?;
        Ok(Self {
            definitions: self
                .definitions
                .iter()
                .filter(|d| !actions.contains(&d.action.as_str()))
                .cloned()
                .collect(),
            ..self.clone()
        })
    }

    /// Writes run without a person's decision. Reads never needed one.
    pub fn without_approval(&self) -> Self {
        Self {
            approval: Approval::None,
            ..self.clone()
        }
    }

    /// Writes wait for a person's decision (the default), optionally with your own reason.
    pub fn require_approval(&self, reason: Option<&str>) -> Self {
        Self {
            approval: Approval::Required(reason.map(str::to_owned)),
            ..self.clone()
        }
    }

    /// Runs the tools as this user. Their permissions and own-records scope apply.
    pub fn acting_as(&self, principal: AuthenticatedPrincipal) -> Self {
        Self {
            principal: Some(principal),
            ..self.clone()
        }
    }

    /// Runs the tools in this tenant.
    pub fn for_tenant(&self, tenant: impl Into<String>) -> Self {
        Self {
            tenant: Some(tenant.into()).filter(|t| !t.trim().is_empty()),
            ..self.clone()
        }
    }

    pub fn names(&self) -> Vec<String> {
        self.definitions.iter().map(|d| d.name.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.definitions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.definitions.is_empty()
    }

    /// The tools, built with the identity and approval choice of this set.
    pub fn tools(&self) -> Vec<RecordTool<S>> {
        self.definitions
            .iter()
            .map(|definition| {
                RecordTool::new(
                    definition.clone(),
                    self.shared.clone(),
                    self.principal.clone(),
                    self.tenant.clone(),
                    self.approval.clone(),
                    self.schema_tables.clone(),
                )
            })
            .collect()
    }
}

fn assert_actions(actions: &[&str]) -> Result<(), AiError> {
    for action in actions {
        if !ACTIONS.contains(action) || ToolAction::parse(action).is_none() {
            return Err(AiError::UnknownAction((*action).to_owned()));
        }
    }
    Ok(())
}
