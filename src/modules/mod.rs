//! Built-in API modules mounted next to the dynamic CRUD routes.

#[cfg(feature = "attachments")]
pub mod attachments;
#[cfg(feature = "audit")]
pub mod audit;
#[cfg(feature = "bulk")]
pub mod bulk;
#[cfg(feature = "exporters")]
pub mod exporters;
#[cfg(feature = "mcp")]
pub mod mcp;
#[cfg(feature = "openapi")]
pub mod openapi;
#[cfg(feature = "realtime")]
pub mod realtime;
pub mod rpc;
#[cfg(feature = "webhooks")]
pub mod webhooks;
