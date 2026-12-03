//! Built-in API modules mounted next to the dynamic CRUD routes.

#[cfg(feature = "audit")]
pub mod audit;
#[cfg(feature = "bulk")]
pub mod bulk;
pub mod rpc;
#[cfg(feature = "webhooks")]
pub mod webhooks;
