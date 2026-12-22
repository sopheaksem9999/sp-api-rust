//! The tenants one principal is granted, and the selection of one per call.
//!
//! Without a set a call's tenant is the request's, and `tenantId` only asserts it. With a set
//! the set is the boundary: `tenantId` picks one of its members and the request's tenant
//! header is not consulted.

use std::borrow::Cow;

use serde::Serialize;
use serde_json::Value;

use super::tool::{McpCaller, ToolError};

/// The read-only tool that returns the principal's granted tenants.
pub(super) const LIST_NAME: &str = "sp_api_list_granted_tenants";

/// One tenant a principal is granted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct McpTenant {
    /// The value records are scoped by.
    pub id: String,
    /// The display name.
    pub name: String,
    /// Other names a caller may select it by, such as a code or a slug.
    pub aliases: Vec<String>,
}

impl McpTenant {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            aliases: Vec::new(),
        }
    }

    pub fn alias(mut self, alias: impl Into<String>) -> Self {
        self.aliases.push(alias.into());
        self
    }

    fn named(&self, claimed: &str) -> bool {
        std::iter::once(&self.name)
            .chain(&self.aliases)
            .any(|name| name.to_lowercase() == claimed.to_lowercase())
    }

    fn label(&self) -> String {
        let mut label = format!("{} (id: {}", self.name, self.id);
        for alias in &self.aliases {
            label.push_str(", ");
            label.push_str(alias);
        }
        label.push(')');
        label
    }
}

/// The granted tenant `claimed` names: an exact id first, else a name or alias (any case)
/// that only one of them has.
fn select<'a>(granted: &'a [McpTenant], claimed: &str) -> Result<&'a McpTenant, ToolError> {
    let refuse = |reason: &str| {
        let choices: Vec<String> = granted.iter().map(McpTenant::label).collect();
        let message = if choices.is_empty() {
            "No tenant is granted to this caller.".to_owned()
        } else {
            format!(
                "{reason} Pass tenantId with one of: {}.",
                choices.join("; ")
            )
        };
        ToolError::new(-32001, message)
    };
    if claimed.is_empty() {
        return match granted {
            [only] => Ok(only),
            _ => Err(refuse("Several tenants are granted to this caller.")),
        };
    }
    if let Some(tenant) = granted.iter().find(|t| t.id == claimed) {
        return Ok(tenant);
    }
    let mut named = granted.iter().filter(|t| t.named(claimed));
    match (named.next(), named.next()) {
        (Some(tenant), None) => Ok(tenant),
        _ => Err(refuse(
            "The tenantId argument does not pick one granted tenant.",
        )),
    }
}

/// The arguments and caller a tool call runs with. With a granted set the caller is pinned to
/// the selected tenant (selecting again gives the same one) and `tenantId` is consumed.
pub(super) fn scoped<'a>(
    args: &'a Value,
    caller: &'a McpCaller,
) -> Result<(Cow<'a, Value>, Cow<'a, McpCaller>), ToolError> {
    let Some(granted) = caller.scopes.as_ref().and_then(|p| p.tenants.as_deref()) else {
        return Ok((Cow::Borrowed(args), Cow::Borrowed(caller)));
    };
    let claimed = match args.get("tenantId") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().to_owned(),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => {
            return Err(ToolError::new(
                -32001,
                "The tenantId argument must be a scalar value.",
            ));
        }
    };
    let selected = select(granted, &claimed)?.clone();
    let mut args = args.clone();
    if let Some(map) = args.as_object_mut() {
        map.remove("tenantId");
    }
    let mut caller = caller.clone();
    caller.tenant = Some(selected.id.clone());
    if let Some(principal) = caller.scopes.as_mut() {
        principal.tenants = Some(vec![selected]);
    }
    Ok((Cow::Owned(args), Cow::Owned(caller)))
}
