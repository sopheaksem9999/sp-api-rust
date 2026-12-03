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

/// `/api-docs` and the exporters (PHP `record.api_docs.*` plus `sp-laravel-api.openapi.*`).
/// See [`crate::modules::openapi`]. `is_private` is [`SpRecordConfig::docs_private`].
#[derive(Debug, Clone, Section)]
pub struct SpApiDocsConfig {
    /// PHP `api_docs.login_api`: where the docs login form signs in. A relative path is resolved
    /// against `APP_URL`; an absolute URL is an operator choice and its host is allowed.
    #[env("SP_LARAVEL_API_DOCS_LOGIN_API", default = "/v1/auth/login")]
    pub login_api: String,
    /// PHP `api_docs.access_token_key`: the token key in the login response payload.
    #[env("SP_LARAVEL_API_DOCS_ACCESS_TOKEN_KEY", default = "access_token")]
    pub access_token_key: String,
    /// PHP `api_docs.email`: when set, the only account the docs login accepts.
    #[env("SP_LARAVEL_API_DOCS_EMAIL")]
    pub email: Option<String>,
    /// Development only (like `webhooks.allow_private_ips`): lets the docs login reach
    /// loopback/private addresses, which is what `APP_URL=http://localhost` resolves to.
    #[env("SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS", default = false)]
    pub allow_private_ips: bool,
    /// Seconds the docs login waits for the login endpoint.
    #[env("SP_LARAVEL_API_DOCS_LOGIN_TIMEOUT", default = 10)]
    pub login_timeout_seconds: u64,
    /// Login attempts one client may make per minute (Rust-only; PHP relies on the host).
    #[env("SP_LARAVEL_API_DOCS_LOGIN_RATE_LIMIT", default = 10)]
    pub login_rate_limit_per_minute: u32,
    /// Overrides `servers[0].url` of the document (default `APP_URL`).
    #[env("SP_LARAVEL_API_DOCS_SERVER_URL")]
    pub server_url: Option<String>,
    /// PHP `sp-laravel-api.openapi.output`: default file of `sp-api-rust:export-openapi`.
    #[env("SP_LARAVEL_API_OPENAPI_OUTPUT", default = "openapi-schema.json")]
    pub export_output: String,
    /// The Scalar bundle the `/api-docs` page loads (pinned, with its SRI hash below).
    #[env(
        "SP_LARAVEL_API_DOCS_SCALAR_URL",
        default = "https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.86.1/dist/browser/standalone.js"
    )]
    pub scalar_url: String,
    /// `integrity` of [`Self::scalar_url`]; empty omits the attribute (only for a bundle you
    /// serve yourself).
    #[env(
        "SP_LARAVEL_API_DOCS_SCALAR_INTEGRITY",
        default = "sha384-v1p/+OBXCeOjkLrNN8uhg7ZOlv9i0cnHZzvLyo2n6tk/P+xsqdL3Lqj89PT3V1Ly"
    )]
    pub scalar_integrity: String,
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

/// Audit trail (PHP `config/sp-audit.php`). See [`crate::modules::audit`].
#[derive(Debug, Clone, Section)]
pub struct SpAuditConfig {
    /// PHP `audit.enabled` (`SP_LARAVEL_API_AUDIT_LOG_ENABLED`, PHP default `false`).
    #[env("SP_AUDIT_ENABLED", default = true)]
    pub enabled: bool,
    /// PHP `audit.audit_log_model`.
    #[env("SP_AUDIT_TABLE", default = "sp_audit_logs")]
    pub table: String,
    /// PHP `audit.queue_enabled`. `true` (the default here, PHP `false`) dispatches
    /// `AuditLogJob` to the queue; `false` writes the entry inline after the commit. Either
    /// way an audit failure never fails the write.
    #[env("SP_AUDIT_QUEUE_ENABLED", default = true)]
    pub queue_enabled: bool,
    /// PHP `audit.queue_connection`; `None` uses the default connection.
    #[env("SP_AUDIT_QUEUE_CONNECTION")]
    pub queue_connection: Option<String>,
    /// PHP `audit.queue_name`; `None` uses the job's default queue.
    #[env("SP_AUDIT_QUEUE_NAME")]
    pub queue_name: Option<String>,
    /// PHP `audit.store_diff_only`: only the changed attributes are kept in `old_data` /
    /// `new_data` of an `updated` entry (PHP default `false`).
    #[env("SP_AUDIT_DIFF_ONLY", default = true)]
    pub store_diff_only: bool,
    /// PHP `audit.excluded_events`: `created`, `updated`, `deleted`, `restored`.
    #[env("SP_AUDIT_EXCLUDED_EVENTS", separator = ",", default = Vec::<String>::new())]
    pub excluded_events: Vec<String>,
    /// PHP `audit.excluded_attributes`: never written to the trail, whatever the table.
    #[env(
        "SP_AUDIT_EXCLUDED_ATTRIBUTES",
        separator = ",",
        default = vec![
            "password".to_owned(),
            "remember_token".to_owned(),
            "email_verified_at".to_owned(),
            "created_at".to_owned(),
            "updated_at".to_owned(),
            "deleted_at".to_owned(),
        ]
    )]
    pub excluded_attributes: Vec<String>,
    /// PHP `audit.log_relationships`: keep nested relation data in the snapshots.
    #[env("SP_AUDIT_LOG_RELATIONSHIPS", default = false)]
    pub log_relationships: bool,
    /// PHP `audit.subject_fields`: the first present one names an entry's `subject`.
    #[env(
        "SP_AUDIT_SUBJECT_FIELDS",
        separator = ",",
        default = vec![
            "name".to_owned(),
            "title".to_owned(),
            "ref_number".to_owned(),
            "account_name".to_owned(),
            "entity".to_owned(),
        ]
    )]
    pub subject_fields: Vec<String>,
    /// PHP `audit.recap_max_fields`.
    #[env("SP_AUDIT_RECAP_MAX_FIELDS", default = 6)]
    pub recap_max_fields: u32,
    /// Most rows `stats` scans (the newest ones); beyond it the answer is flagged
    /// `"truncated": true`. Rust-only (PHP runs SQL aggregates).
    #[env("SP_AUDIT_STATS_MAX_ROWS", default = 10_000)]
    pub stats_max_rows: u32,
    /// PHP `audit.retention_days`; `0` keeps entries forever.
    #[env("SP_AUDIT_RETENTION_DAYS", default = 365)]
    pub retention_days: u32,
    /// PHP `audit.entity_labels` (`table => label`).
    pub entity_labels: BTreeMap<String, String>,
    /// PHP `audit.main_field_labels` (`column => label`).
    pub main_field_labels: BTreeMap<String, String>,
}

/// Outgoing webhooks (PHP `config/sp-webhooks.php`). See [`crate::modules::webhooks`].
#[derive(Debug, Clone, Section)]
pub struct SpWebhooksConfig {
    /// PHP `webhooks.enabled` (`SP_LARAVEL_API_WEBHOOKS_ENABLED`, default `false`). Off by
    /// default because enabling it makes the server call out to client-chosen URLs.
    #[env("SP_WEBHOOKS_ENABLED", default = false)]
    pub enabled: bool,
    /// PHP `webhooks.queue_name`; `None` uses the job's default queue.
    #[env("SP_WEBHOOKS_QUEUE")]
    pub queue_name: Option<String>,
    /// Queue connection for the delivery jobs; `None` uses the default connection.
    #[env("SP_WEBHOOKS_QUEUE_CONNECTION")]
    pub queue_connection: Option<String>,
    /// PHP `webhooks.max_payload_bytes`: a larger body is not sent (delivery `failed`, 413).
    /// `0` means no limit.
    #[env("SP_WEBHOOKS_MAX_PAYLOAD", default = 1_048_576)]
    pub max_payload_bytes: u64,
    /// PHP `webhooks.allow_private_ips` (development only): skips the SSRF range checks.
    #[env("SP_WEBHOOKS_ALLOW_PRIVATE_IPS", default = false)]
    pub allow_private_ips: bool,
    /// PHP `RecordConfigConstants::WEBHOOK_TIMEOUT`: seconds to wait for a receiver.
    #[env("SP_WEBHOOKS_TIMEOUT", default = 10)]
    pub timeout_seconds: u64,
    /// Longest receiver response body kept in `sp_webhook_deliveries.response_body`
    /// (Rust-only; PHP stores it whole).
    #[env("SP_WEBHOOKS_RESPONSE_BODY_MAX", default = 2_048)]
    pub response_body_max_bytes: u64,
    /// Most endpoints one event fans out to (Rust-only bound; the rest are counted as
    /// dropped). `0` means no limit.
    #[env("SP_WEBHOOKS_MAX_ENDPOINTS_PER_EVENT", default = 50)]
    pub max_endpoints_per_event: u64,
    /// Webhook fan-out batches processed at once per process (Rust-only bound).
    #[env("SP_WEBHOOKS_MAX_CONCURRENCY", default = 8)]
    pub max_concurrency: u64,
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
