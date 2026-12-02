// projects/sp-api-rust/src/lib.rs
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod config;
pub mod error;
pub mod provider;

pub use config::{
    SpAttachmentsConfig, SpAuditConfig, SpMcpConfig, SpPermissionsConfig, SpRecordConfig,
    SpWebhooksConfig,
};
pub use provider::{SpApiRegistry, SpApiRustServiceProvider};
