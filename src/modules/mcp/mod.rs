//! MCP servers (PHP `src/Mcp`): the Data MCP, the Schema MCP and their shared,
//! transport-free [`ToolCatalog`] / [`ToolExecutor`] core.
//!
//! Three transports, one core:
//!
//! - HTTP JSON-RPC 2.0 ([`http`]): `POST {api}/mcp/schema` (schema token), `POST {api}/mcp`
//!   and `POST {api}/mcp/message` (authenticated caller);
//! - stdio (`sp-api:mcp`, [`stdio`]): explicit `--principal` and `--tenant`;
//! - in-process agent tools (`crate::ai`, feature `ai`).
//!
//! Every data tool is a [`RecordService`](crate::crud::service::RecordService) call under
//! [`WriteOptions::for_http`](crate::crud::validation::WriteOptions::for_http): the permission
//! pipeline, own-records scope, tenant scope, validation, optimistic concurrency, triggers,
//! audit, webhooks, realtime events and hidden-column stripping are those of REST, because
//! they live in the service. MCP has no second implementation to fall behind them.
//!
//! Deliberate differences from PHP (see `docs/rust/api-rust/modules-and-cli.md`): table
//! exposure defaults to `allowlist`; the schema token has no `local` bypass; tools take only
//! `id`, `payload`, `queryParams` (unknown arguments are refused by name); a `tools/call`
//! notification is ignored; batches are size capped; RPC function tools, the app-registered
//! tool / resource / prompt extension points and the Laravel MCP driver are not ported.

#[cfg(feature = "attachments")]
mod attachment_manage;
pub mod attachment_tools;
pub mod catalog;
pub mod executor;
pub mod http;
mod read_plan;
pub mod schema_tools;
pub mod server;
pub mod settings;
pub mod stdio;
mod tenant;
pub mod tool;

pub use catalog::{SCHEMA_TOOLS, ToolCatalog, reserved_table_name, usable_table_name};
pub use executor::ToolExecutor;
pub use read_plan::ReadPlanSettings;
pub use server::{McpOutcome, McpRuntime, McpServer};
pub use settings::{
    AttachmentMcpSettings, ExposureMode, FailureThrottle, MIN_SCHEMA_TOKEN_DISTINCT,
    MIN_SCHEMA_TOKEN_LEN, McpRateLimiter, McpSettings,
};
pub use tenant::McpTenant;
pub use tool::{McpCaller, McpPrincipal, ToolAction, ToolDefinition, ToolError, ToolResult};
