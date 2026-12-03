//! Built-in API modules mounted next to the dynamic CRUD routes.

#[cfg(feature = "attachments")]
pub mod attachments;
#[cfg(feature = "audit")]
pub mod audit;
#[cfg(feature = "bulk")]
pub mod bulk;
#[cfg(feature = "exporters")]
pub mod exporters;
#[cfg(feature = "openapi")]
pub mod openapi;
pub mod rpc;
#[cfg(feature = "webhooks")]
pub mod webhooks;
