// projects/sp-api-rust/src/config.rs
use std::collections::BTreeMap;

use laravel::config::Section;

use crate::cache::CacheAdmission;

#[derive(Debug, Clone, Section)]
pub struct SpRecordConfig {
    #[env("SP_API_PREFIX", default = "api/v1")]
    pub api_prefix: String,
    #[env("SP_RPC_PREFIX", default = "rpc")]
    pub rpc_prefix: String,
    #[env("SP_ENABLE_TENANT_ID", default = false)]
    pub enable_tenant_id: bool,
    #[env("SP_TENANT_COLUMN", default = "tenant_id")]
    pub tenant_column: String,
    #[env("SP_TENANT_HEADER", default = "X-Tenant-ID")]
    pub tenant_header: String,
    #[env("SP_ID_TYPE", default = "integer")]
    pub id_type: String,
    #[env("SP_DEFAULT_PER_PAGE", default = 25)]
    pub default_per_page: u32,
    #[env("SP_PER_PAGE_MAX", default = 10_000)]
    pub per_page_max: u32,
    #[env("SP_BULK_OPERATIONS", default = true)]
    pub bulk_operations: bool,
    #[env("SP_BULK_MAX", default = 1_000)]
    pub bulk_max: u32,
    #[env("SP_MAX_DEPTH", default = 10)]
    pub max_depth: u32,
    #[env("SP_PAGINATION_SKIP_TOTAL", default = false)]
    pub skip_total_default: bool,
    #[env("SP_BROADCAST_EVENTS", default = false)]
    pub broadcast_events: bool,
    #[env("SP_LARAVEL_API_DOCS_PRIVATE", default = false)]
    pub docs_private: bool,
}

/// PostgreSQL tenant context and row-level security (PHP `record.pgsql_tenant_context.mode`
/// and `record.tenant_column_type`).
#[derive(Debug, Clone, Section)]
pub struct SpPgsqlConfig {
    /// `transaction_local` (default, pool-safe) | `session` | `session_once` | `off`
    /// (unknown => `transaction_local`). PHP defaults to `session`; see
    /// [`crate::http::middleware::pg_tenant`] for why pooled connections need the local mode.
    #[env("SP_PGSQL_TENANT_CONTEXT_MODE", default = "transaction_local")]
    pub tenant_context_mode: String,
    /// Tenant column type the RLS policy casts to: `string` | `integer` | `bigint` | `uuid`.
    #[env("SP_TENANT_COLUMN_TYPE", default = "string")]
    pub tenant_column_type: String,
}

#[derive(Debug, Clone, Section)]
pub struct SpAttachmentsConfig {
    #[env("SP_ATTACHMENTS_MAX_UPLOAD_KB", default = 10_240)]
    pub max_upload_kb: u64,
    #[env("SP_ATTACHMENTS_DEFAULT_TEMP_VISIBILITY", default = "temp_private")]
    pub default_temp_visibility: String,
    #[env("SP_ATTACHMENTS_MAX_TEMP_TIMEOUT_MINUTES", default = 43_200)]
    pub max_temp_timeout_minutes: u64,
}

#[derive(Debug, Clone, Section)]
pub struct SpAuditConfig {
    #[env("SP_AUDIT_ENABLED", default = true)]
    pub enabled: bool,
    #[env("SP_AUDIT_TABLE", default = "sp_audit_logs")]
    pub table: String,
}

#[derive(Debug, Clone, Section)]
pub struct SpWebhooksConfig {
    #[env("SP_WEBHOOKS_ENABLED", default = true)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Section)]
pub struct SpPermissionsConfig {
    #[env("SP_PERMISSIONS_ENABLED", default = true)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Section)]
pub struct SpMcpConfig {
    #[env("SP_API_MCP_ENABLED", default = false)]
    pub schema_enabled: bool,
    #[env("SP_RECORD_MCP_ENABLED", default = false)]
    pub data_enabled: bool,
}

/// Query cache (PHP `config('record.cache')`). See [`crate::cache`].
///
/// Caching also needs each table to opt in with `TableSchema::disable_cache(false)`
/// (PHP `disableCache`, default `true`).
#[derive(Debug, Clone, Section)]
pub struct SpCacheConfig {
    /// Global switch (PHP `record.cache.enabled`, `SP_LARAVEL_API_CACHE_API`).
    #[env("SP_LARAVEL_API_CACHE_API", default = false)]
    pub enabled: bool,
    /// Base TTL in seconds of a cached read (PHP `record.cache.ttl`).
    #[env("SP_LARAVEL_API_CACHE_API_TTL", default = 3600)]
    pub ttl: u64,
    /// Key prefix (PHP `record.cache.prefix`).
    #[env("SP_LARAVEL_API_CACHE_PREFIX", default = "sp_laravel_api")]
    pub prefix: String,
    /// Named `laravel::cache` store; `None` uses the application's default store.
    #[env("SP_LARAVEL_API_CACHE_STORE")]
    pub store: Option<String>,
    /// `table => false` disables caching for that table (PHP `record.cache.per_table`).
    pub per_table: BTreeMap<String, bool>,
    /// `table => seconds` TTL override (PHP `record.cache.per_table_ttl`).
    pub per_table_ttl: BTreeMap<String, u64>,
    /// Admission rules (PHP `record.cache.admission`).
    pub admission: CacheAdmission,
}
