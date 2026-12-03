//! In-process agent tools (PHP `src/Ai`): the package's tables as tools an agent loop can
//! call directly, without an MCP transport.
//!
//! ```ignore
//! let tools = RecordTools::new(&service, &runtime)
//!     .read_only(["invoices", "customers"])?
//!     .acting_as(AuthenticatedPrincipal { id: "u-1".into() })
//!     .for_tenant("acme");
//! for tool in tools.tools() {
//!     // tool.name(), tool.description(), tool.schema()?, tool.needs_approval()
//!     let answer: String = tool.handle(arguments).await;
//!     // a write answers "approval required" until the host calls tool.handle_approved(..)
//! }
//! ```
//!
//! They run through the same [`ToolExecutor`](crate::modules::mcp::ToolExecutor) as the MCP
//! servers, so an agent gets exactly the tenant isolation, permissions, own-records scoping,
//! validation and hidden-column stripping an HTTP or MCP caller gets: there is no shortcut
//! into `RecordService`. A set with no [`acting_as`](RecordToolSet::acting_as) principal
//! runs anonymously and is refused by every table that needs authentication; there is no
//! ambient admin. The developer picks tables and actions in code, so read-only mode and the
//! `mcp` exposure switch (MCP transport settings) do not apply; everything else does.
//! A tool that changes data needs approval unless the set opts out, and that is enforced:
//! [`RecordTool::handle`] does not run such a write (it answers that approval is required);
//! the host runs it with [`RecordTool::handle_approved`] after a person said yes.

mod record_tool;
mod record_tools;
mod schema_converter;

pub use record_tool::{Approval, RecordTool};
pub use record_tools::{AiError, RecordToolSet, RecordTools};
pub use schema_converter::SchemaConverter;
