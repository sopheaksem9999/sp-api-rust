// projects/sp-api-rust/src/lib.rs
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "ai")]
pub mod ai;
pub mod auth;
#[cfg(feature = "build-helpers")]
pub mod build_helpers;
pub mod cache;
pub mod config;
pub mod console;
pub mod crud;
pub mod envelope;
pub mod error;
pub mod helpers;
pub mod http;
pub mod modules;
pub mod provider;
pub mod query;
pub mod schema;
pub mod security;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod triggers;

pub use config::{
    SpApiDocsConfig, SpAttachmentsConfig, SpAuditConfig, SpCacheConfig, SpMcpConfig,
    SpPermissionsConfig, SpPgsqlConfig, SpRealtimeConfig, SpRecordConfig, SpWebhooksConfig,
};
pub use provider::{SpApiRegistry, SpApiRustServiceProvider};
