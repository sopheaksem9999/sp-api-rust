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
    /// Rust-only runtime switch (PHP always mounts the docs routes): `false` leaves out
    /// `/{api}/docs/*` and `/api-docs*`. Default `true`, as PHP.
    #[env("SP_LARAVEL_API_DOCS_ENABLED", default = true)]
    pub docs_enabled: bool,
    /// Rust-only (SPAPI-109): the record store behind the routes. `memory` (default) is the
    /// in-memory store this crate ships (tests, demos); `postgres` reads and writes the host's
    /// PostgreSQL tables through its default `laravel::db` connection (needs the `postgres`
    /// feature, and fails at boot on any other connection driver).
    #[env("SP_API_RECORD_STORE", default = "memory")]
    pub store: String,
    /// Rust-only: with `store = postgres`, check at boot that every declared table, column and
    /// conflict key exists in the database (default `true`). Turn it off only for a run that
    /// creates the schema, such as `migrate` on an empty database.
    #[env("SP_API_RECORD_STORE_VALIDATE", default = true)]
    pub validate_store_schema: bool,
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
    /// Keeps `allow_private_ips` effective outside `local`/`testing` (otherwise it is ignored
    /// there). Leave it off unless the login endpoint really is private.
    #[env("SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS_IN_PRODUCTION", default = false)]
    pub allow_private_ips_in_production: bool,
    /// Seconds the docs login waits for the login endpoint.
    #[env("SP_LARAVEL_API_DOCS_LOGIN_TIMEOUT", default = 10)]
    pub login_timeout_seconds: u64,
    /// Login attempts one client may make per minute (Rust-only; PHP relies on the host).
    #[env("SP_LARAVEL_API_DOCS_LOGIN_RATE_LIMIT", default = 10)]
    pub login_rate_limit_per_minute: u32,
    /// Overrides `servers[0].url` of the document (default `APP_URL`).
    #[env("SP_LARAVEL_API_DOCS_SERVER_URL")]
    pub server_url: Option<String>,
    /// PHP `sp-laravel-api.openapi.output`: default file of `sp-api:export-openapi`.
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

/// Attachments (PHP `config/sp-attachments.php`). See [`crate::modules::attachments`].
#[derive(Debug, Clone, Section)]
pub struct SpAttachmentsConfig {
    /// PHP `attachments.enabled` (default `true`). With the `attachments` Cargo feature, the
    /// three built-in tables and the `sp_attachments` functions are registered when on.
    #[env("SP_ATTACHMENTS_ENABLED", default = true)]
    pub enabled: bool,
    /// PHP `attachments.max_upload_size` (kilobytes, default 10240). Enforced while the body
    /// streams in, and again at `complete-upload`.
    #[env("SP_ATTACHMENTS_MAX_UPLOAD_KB", default = 10_240)]
    pub max_upload_kb: u64,
    #[env("SP_ATTACHMENTS_DEFAULT_TEMP_VISIBILITY", default = "temp_private")]
    pub default_temp_visibility: String,
    #[env("SP_ATTACHMENTS_MAX_TEMP_TIMEOUT_MINUTES", default = 43_200)]
    pub max_temp_timeout_minutes: u64,
    /// PHP `attachments.temp_lifetime` (minutes, default 1440): the expiry of a temporary
    /// attachment without an explicit timeout.
    #[env("SP_ATTACHMENTS_TEMP_LIFETIME", default = 1_440)]
    pub temp_lifetime_minutes: u64,
    /// Disk of `public` / `temp_public` attachments (PHP `disk_public`).
    #[env("SP_ATTACHMENTS_DISK_PUBLIC", default = "public")]
    pub disk_public: String,
    /// Disk of `private` / `temp_private` attachments (PHP `disk_private`).
    #[env("SP_ATTACHMENTS_DISK_PRIVATE", default = "local")]
    pub disk_private: String,
    /// PHP `attachments.protect_temp_public_via_download`.
    #[env("SP_ATTACHMENTS_PROTECT_TEMP_PUBLIC", default = false)]
    pub protect_temp_public_via_download: bool,
    /// PHP `attachments.preview_url_enabled`.
    #[env("SP_ATTACHMENTS_PREVIEW_URL_ENABLED", default = false)]
    pub preview_url_enabled: bool,
    /// PHP `attachments.preview_url_ttl_seconds`.
    #[env("SP_ATTACHMENTS_PREVIEW_URL_TTL", default = 300)]
    pub preview_url_ttl_seconds: u64,
    /// PHP `attachments.read_resizing`.
    #[env("SP_ATTACHMENTS_READ_RESIZING", default = false)]
    pub read_resizing: bool,
    #[env("SP_ATTACHMENTS_READ_RESIZING_MIN", default = 32)]
    pub read_resizing_min: u32,
    #[env("SP_ATTACHMENTS_READ_RESIZING_MAX", default = 2_000)]
    pub read_resizing_max: u32,
    #[env(
        "SP_ATTACHMENTS_READ_RESIZING_FORMATS",
        separator = ",",
        default = vec!["webp".to_owned(), "jpg".to_owned(), "jpeg".to_owned(), "png".to_owned(), "gif".to_owned()]
    )]
    pub read_resizing_formats: Vec<String>,
    /// PHP `attachments.folder_delete_strategy`: `legacy` | `restrict`.
    #[env("SP_ATTACHMENTS_FOLDER_DELETE_STRATEGY", default = "legacy")]
    pub folder_delete_strategy: String,
    /// SPAPI-170: the host's `sp_attachments` and `sp_attachment_folders` tables have a
    /// `deleted_at` column (the host owns the migration and the trash, restore and purge
    /// routes). Trashed rows are then hidden from every active read, preview and download.
    /// Off (the default) keeps the tables hard-deleting, exactly as before.
    #[env("SP_ATTACHMENTS_SOFT_DELETES", default = false)]
    pub soft_deletes: bool,
    /// PHP `attachments.direct_upload.enabled`.
    #[env("SP_ATTACHMENTS_DIRECT_UPLOAD", default = false)]
    pub direct_upload_enabled: bool,
    /// PHP `direct_upload.presign_ttl_seconds`.
    #[env("SP_ATTACHMENTS_PRESIGN_TTL", default = 1_800)]
    pub presign_ttl_seconds: u64,
    /// PHP `direct_upload.min_multipart_size_bytes`: the `part_size` answered to clients.
    #[env("SP_ATTACHMENTS_MULTIPART_PART_SIZE", default = 104_857_600)]
    pub multipart_part_size: u64,
    /// Largest object a multipart upload may complete into, in megabytes (Rust-only bound;
    /// PHP has none).
    #[env("SP_ATTACHMENTS_MAX_MULTIPART_MB", default = 5_120)]
    pub max_multipart_mb: u64,
    /// Largest stored object `view` / `download` / `preview` serve (they buffer the whole
    /// file in memory), in megabytes; a larger object answers `413` (Rust-only bound).
    #[env("SP_ATTACHMENTS_MAX_SERVE_MB", default = 50)]
    pub max_serve_mb: u64,
    /// PHP `direct_upload.storage_prefix`.
    #[env("SP_ATTACHMENTS_STORAGE_PREFIX", default = "attachments")]
    pub storage_prefix: String,
    /// PHP `attachments.blocked_extensions`.
    #[env(
        "SP_ATTACHMENTS_BLOCKED_EXTENSIONS",
        separator = ",",
        default = vec![
            "php", "php2", "php3", "php4", "php5", "php6", "php7", "php8", "phps", "phtml", "phtm", "phar", "pht", "inc", "shtml", "shtm", "hta", "vbs", "ps1", "jar", "war", "sh", "bash", "exe", "bat", "cmd", "cgi", "pl", "py", "jsp", "asp", "aspx",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>()
    )]
    pub blocked_extensions: Vec<String>,
    /// PHP `attachments.allowed_extensions`; empty allows every non-blocked extension.
    #[env("SP_ATTACHMENTS_ALLOWED_EXTENSIONS", separator = ",", default = Vec::<String>::new())]
    pub allowed_extensions: Vec<String>,
    /// Largest image (width x height) the module will hand to a resizer. A header claiming
    /// more is refused before any decode (decompression-bomb guard; Rust-only).
    #[env("SP_ATTACHMENTS_MAX_IMAGE_PIXELS", default = 50_000_000)]
    pub max_image_pixels: u64,
    /// Largest animation (frames x width x height) the module will hand to a resizer, so a
    /// many-frame GIF / WebP cannot exhaust the host's decoder (Rust-only).
    #[env("SP_ATTACHMENTS_MAX_ANIMATION_PIXELS", default = 250_000_000)]
    pub max_animation_pixels: u64,
    /// Opt-in explicit capability gate on the upload / link functions: when on, creating
    /// functions (`upload`, `clone-temp`, the direct and multipart flows, linking) need
    /// `create:attachment` and unlinking needs `delete:attachment`, through the permission
    /// pipeline. Off (default) is PHP parity: authentication only (Rust-only).
    #[env("SP_ATTACHMENTS_REQUIRE_PERMISSION", default = false)]
    pub require_permission: bool,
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
    /// Largest serialized `old_data` / `new_data` kept per entry (Rust-only; PHP stores them
    /// whole). A larger snapshot has its big values shortened and, if still over the limit,
    /// is replaced by a `{"_truncated": true, "_original_bytes": n}` marker. `0` = no limit.
    #[env("SP_AUDIT_MAX_PAYLOAD_BYTES", default = 65_536)]
    pub max_payload_bytes: u64,
    /// Most audit batches queued or running in this process at once (Rust-only backpressure);
    /// a batch that finds no free slot within `enqueue_wait_ms` is dropped and counted
    /// (`AuditStats::dropped`). `0` = unlimited.
    #[env("SP_AUDIT_MAX_PENDING", default = 10_000)]
    pub max_pending: u32,
    /// How long a batch waits for a free slot before it is dropped and counted, in
    /// milliseconds (Rust-only). `0` drops at once.
    #[env("SP_AUDIT_ENQUEUE_WAIT_MS", default = 200)]
    pub enqueue_wait_ms: u64,
    /// Longest one audit entry may take when written inline (`SP_AUDIT_QUEUE_ENABLED=false`),
    /// in seconds (Rust-only). A hung store then frees its slot and counts a failure
    /// instead of leaking the task. `0` = no bound.
    #[env("SP_AUDIT_TASK_TIMEOUT", default = 30)]
    pub task_timeout_secs: u64,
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
    /// Fan-out batches in flight or waiting, all tenants together (tenants that already have
    /// batches waiting are admitted only up to 80% of it; the rest is reserved for tenants
    /// with nothing waiting). Rust-only bound.
    #[env("SP_WEBHOOKS_MAX_PENDING", default = 1_000)]
    pub max_pending_global: u64,
    /// Fan-out batches ONE tenant may have in flight or waiting; beyond it that tenant's
    /// batches are dropped and counted, so a flooding tenant cannot fill the shared backlog
    /// (Rust-only bound). `0` means no per-tenant limit.
    #[env("SP_WEBHOOKS_MAX_PENDING_PER_TENANT", default = 100)]
    pub max_pending_per_tenant: u64,
    /// Fan-out batches ONE tenant may process at once, out of `max_concurrency`: a slow
    /// queue of one tenant can hold at most this many permits (Rust-only bound).
    #[env("SP_WEBHOOKS_MAX_CONCURRENCY_PER_TENANT", default = 2)]
    pub max_concurrency_per_tenant: u64,
    /// Most endpoints one tenant may create (Rust-only; PHP has no cap). `0` means no limit.
    #[env("SP_WEBHOOKS_MAX_ENDPOINTS_PER_TENANT", default = 100)]
    pub max_endpoints_per_tenant: u64,
    /// Most subscriptions one tenant may create (Rust-only). `0` means no limit.
    #[env("SP_WEBHOOKS_MAX_SUBSCRIPTIONS_PER_TENANT", default = 1_000)]
    pub max_subscriptions_per_tenant: u64,
    /// Days a delivery row is kept by `sp-api:clean-webhook-deliveries` (Rust-only; PHP
    /// never prunes). `0` disables the command's default.
    #[env("SP_WEBHOOKS_RETENTION_DAYS", default = 30)]
    pub retention_days: u32,
    /// Comma separated destination ports a webhook URL may use. Empty (the default) allows
    /// every port, as PHP does; set `80,443` to restrict.
    #[env("SP_WEBHOOKS_ALLOWED_PORTS")]
    pub allowed_ports: Option<String>,
}

impl SpWebhooksConfig {
    /// This config with the PHP environment names applied as aliases: `SP_LARAVEL_API_WEBHOOKS_
    /// {ENABLED,QUEUE,MAX_PAYLOAD}` fill in for `SP_WEBHOOKS_{ENABLED,QUEUE,MAX_PAYLOAD}` when
    /// the Rust name is NOT set (the Rust name wins when both are).
    #[must_use]
    pub fn effective(self) -> Self {
        self.with_aliases(|name| std::env::var(name).ok())
    }

    /// [`Self::effective`] over an injectable environment lookup.
    #[must_use]
    pub fn with_aliases(mut self, lookup: impl Fn(&str) -> Option<String>) -> Self {
        // An empty variable is unset (as for the section's own `#[env]` reads).
        let set = |name: &str| lookup(name).filter(|v| !v.trim().is_empty());
        let pick = |rust: &str, php: &str| -> Option<String> {
            if set(rust).is_some() {
                return None;
            }
            set(php)
        };
        if let Some(v) = pick("SP_WEBHOOKS_ENABLED", "SP_LARAVEL_API_WEBHOOKS_ENABLED") {
            self.enabled = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        if let Some(v) = pick("SP_WEBHOOKS_QUEUE", "SP_LARAVEL_API_WEBHOOKS_QUEUE") {
            self.queue_name = Some(v);
        }
        if let Some(v) = pick(
            "SP_WEBHOOKS_MAX_PAYLOAD",
            "SP_LARAVEL_API_WEBHOOKS_MAX_PAYLOAD",
        ) && let Ok(n) = v.trim().parse::<u64>()
        {
            self.max_payload_bytes = n;
        }
        self
    }
}

#[derive(Debug, Clone, Section)]
pub struct SpPermissionsConfig {
    #[env("SP_PERMISSIONS_ENABLED", default = true)]
    pub enabled: bool,
}

/// MCP servers (PHP `config/sp-api-mcp.php` plus `record.mcp.*`). See [`crate::modules::mcp`].
///
/// The schema token is a bearer secret: generate it (for example 32 random bytes, hex
/// encoded). The endpoint refuses a token shorter than 16 bytes or with fewer than 8
/// distinct bytes, and throttles failed attempts, but a guessable token is still guessable.
///
/// Everything is off or read-only by default: both endpoints are disabled, writes are
/// removed from the tool list, and (Rust-only hardening, PHP defaults to `all`) only tables
/// that opt in with `TableSchema::mcp(true)` are visible to agents.
#[derive(Clone, Section)]
pub struct SpMcpConfig {
    /// PHP `sp-api-mcp.enabled`: serves `POST /{api}/mcp/schema`.
    #[env("SP_API_MCP_ENABLED", default = false)]
    pub schema_enabled: bool,
    /// PHP `record.mcp.enabled`: serves `POST /{api}/mcp` and `/mcp/message`.
    #[env("SP_RECORD_MCP_ENABLED", default = false)]
    pub data_enabled: bool,
    /// PHP `sp-api-mcp.token`: the bearer token of the schema endpoint. Unset, empty or
    /// shorter than 16 bytes the endpoint refuses every call (PHP lets `local` through).
    #[env("SP_API_MCP_TOKEN")]
    pub schema_token: Option<String>,
    /// PHP `record.mcp.read_only`: removes the create/update/delete tools.
    #[env("SP_MCP_READ_ONLY", default = true)]
    pub read_only: bool,
    /// PHP `record.mcp.mode`: `allowlist` (only tables with `mcp(true)`) or `all` (every
    /// table unless `mcp(false)`). PHP defaults to `all`; anything unknown is `allowlist`.
    #[env("SP_MCP_MODE", default = "allowlist")]
    pub mode: String,
    /// PHP `record.mcp.scopes.read`.
    #[env("SP_MCP_SCOPE_READ", default = "mcp:read")]
    pub scope_read: String,
    /// PHP `record.mcp.scopes.write`.
    #[env("SP_MCP_SCOPE_WRITE", default = "mcp:write")]
    pub scope_write: String,
    /// PHP `record.mcp.rate_limit.per_minute`: messages a minute per key; `0` is off.
    #[env("SP_MCP_RATE_LIMIT_PER_MINUTE", default = 0)]
    pub rate_limit_per_minute: u32,
    /// Largest request body (Rust-only bound).
    #[env("SP_MCP_MAX_BODY_BYTES", default = 1_048_576)]
    pub max_body_bytes: u64,
    /// Most messages in one JSON-RPC batch (Rust-only bound).
    #[env("SP_MCP_MAX_BATCH", default = 20)]
    pub max_batch: u32,
    /// Largest tool result (Rust-only bound); a bigger one is an error asking to narrow.
    #[env("SP_MCP_MAX_RESULT_BYTES", default = 1_048_576)]
    pub max_result_bytes: u64,
    /// Seconds one tool call may run (Rust-only bound).
    #[env("SP_MCP_TOOL_TIMEOUT", default = 30)]
    pub tool_timeout_seconds: u64,
    /// Most rows a `list_*` tool returns per page (Rust-only bound).
    #[env("SP_MCP_MAX_PER_PAGE", default = 100)]
    pub max_per_page: u32,
    /// Seconds a whole request (a batch) may run before it stops starting new messages
    /// (Rust-only bound).
    #[env("SP_MCP_REQUEST_DEADLINE", default = 60)]
    pub request_deadline_seconds: u64,
    /// Failed schema-token attempts a minute (all sources together; the endpoint has no
    /// principal to key on) before the endpoint answers 429 for the rest of the minute;
    /// `0` is off (Rust-only bound).
    #[env("SP_MCP_SCHEMA_FAILURE_LIMIT", default = 10)]
    pub schema_failure_limit: u32,
    /// Origins (`https://app.example.com`, comma separated) a browser may call the MCP
    /// endpoints from (DNS-rebinding guard; a request without an `Origin` header is not a
    /// browser and is not checked). Empty = same host as the request's `Host` header or a
    /// loopback origin; non-empty = exactly these origins and nothing else (Rust-only).
    #[env("SP_MCP_ALLOWED_ORIGINS", separator = ",", default = Vec::<String>::new())]
    pub allowed_origins: Vec<String>,
    #[env("SP_MCP_READ_PLAN_ENABLED", default = false)]
    pub read_plan_enabled: bool,
    #[env("SP_MCP_READ_PLAN_ALLOWLIST", separator = ",", default = Vec::<String>::new())]
    pub read_plan_allowlist: Vec<String>,
    #[env("SP_MCP_READ_PLAN_MAX_BYTES", default = 16384)]
    pub read_plan_max_bytes: u64,
    #[env("SP_MCP_READ_PLAN_MAX_DEPTH", default = 24)]
    pub read_plan_max_depth: u64,
    #[env("SP_MCP_READ_PLAN_MAX_STEPS", default = 8)]
    pub read_plan_max_steps: u64,
    #[env("SP_MCP_READ_PLAN_MAX_CALLS", default = 8)]
    pub read_plan_max_calls: u64,
    #[env("SP_MCP_READ_PLAN_MAX_ROWS", default = 100)]
    pub read_plan_max_rows: u64,
    #[env("SP_MCP_READ_PLAN_MAX_DURATION_MS", default = 2000)]
    pub read_plan_max_duration_ms: u64,
    #[env("SP_MCP_READ_PLAN_MAX_INTERMEDIATE_BYTES", default = 131072)]
    pub read_plan_max_intermediate_bytes: u64,
    #[env("SP_MCP_READ_PLAN_MAX_RESULT_BYTES", default = 32768)]
    pub read_plan_max_result_bytes: u64,
    /// PHP `record.mcp.attachments.enabled`: exposes the six MCP attachment tools.
    #[env("SP_MCP_ATTACHMENTS", default = false)]
    pub attachments_enabled: bool,
    /// PHP `record.mcp.attachments.max_inline_read_bytes`: max bytes read inline by `attachment_read`.
    #[env("SP_MCP_ATTACHMENTS_MAX_INLINE_READ_BYTES", default = 262_144)]
    pub attachments_max_inline_read_bytes: u64,
    /// PHP `record.mcp.attachments.max_inline_upload_bytes`: max decoded bytes accepted by `attachment_upload`.
    #[env("SP_MCP_ATTACHMENTS_MAX_INLINE_UPLOAD_BYTES", default = 1_048_576)]
    pub attachments_max_inline_upload_bytes: u64,
    /// PHP `record.mcp.attachments.scopes.read`.
    #[env("SP_MCP_ATTACHMENTS_READ_SCOPE", default = "attachment:read")]
    pub attachments_read_scope: String,
    /// PHP `record.mcp.attachments.scopes.write`.
    #[env("SP_MCP_ATTACHMENTS_WRITE_SCOPE", default = "attachment:write")]
    pub attachments_write_scope: String,
    /// RFC 9728 OAuth 2.1 Protected Resource identifier (e.g. `https://api.example.com/api/v1/mcp`).
    #[env("SP_MCP_OAUTH_RESOURCE")]
    pub oauth_resource: Option<String>,
    /// RFC 9728 authorization server issuer URLs (comma-separated).
    #[env("SP_MCP_OAUTH_AUTHORIZATION_SERVERS", separator = ",", default = Vec::<String>::new())]
    pub oauth_authorization_servers: Vec<String>,
    /// RFC 9728 scopes supported by this MCP resource server (comma-separated).
    #[env("SP_MCP_OAUTH_SCOPES_SUPPORTED", separator = ",", default = Vec::<String>::new())]
    pub oauth_scopes_supported: Vec<String>,
    /// Explicit RFC 9728 Protected Resource Metadata URL; defaults to
    /// `<origin>/.well-known/oauth-protected-resource<mcp_path>` when `oauth_resource` is set.
    #[env("SP_MCP_OAUTH_RESOURCE_METADATA_URL")]
    pub oauth_resource_metadata_url: Option<String>,
}

impl std::fmt::Debug for SpMcpConfig {
    /// Never prints the schema token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpMcpConfig")
            .field("schema_enabled", &self.schema_enabled)
            .field("data_enabled", &self.data_enabled)
            .field(
                "schema_token",
                &self.schema_token.as_ref().map(|_| "[redacted]"),
            )
            .field("read_only", &self.read_only)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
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

/// Where `RecordMutated` broadcasts are published (Reverb / Pusher HTTP API; PHP reads the
/// same `REVERB_*` variables through the host's `config/broadcasting.php`). With no app id, key
/// and secret no publisher is installed and the host supplies its own
/// [`crate::modules::realtime::Broadcaster`].
#[derive(Clone, Section)]
pub struct SpRealtimeConfig {
    /// PHP `record.broadcast_tables`: tables that broadcast (empty = all).
    #[env("SP_BROADCAST_TABLES", separator = ",", default = Vec::<String>::new())]
    pub tables: Vec<String>,
    #[env("REVERB_APP_ID")]
    pub app_id: Option<String>,
    #[env("REVERB_APP_KEY")]
    pub app_key: Option<String>,
    #[env("REVERB_APP_SECRET")]
    pub app_secret: Option<String>,
    #[env("REVERB_HOST", default = "127.0.0.1")]
    pub host: String,
    #[env("REVERB_PORT", default = 8080)]
    pub port: u16,
    /// `http` | `https`.
    #[env("REVERB_SCHEME", default = "http")]
    pub scheme: String,
    /// Seconds one publish may take before it counts as a failure.
    #[env("SP_BROADCAST_TIMEOUT", default = 5)]
    pub timeout_seconds: u64,
}

impl std::fmt::Debug for SpRealtimeConfig {
    /// Never prints the key or the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpRealtimeConfig")
            .field("app_id", &self.app_id.as_ref().map(|_| "[set]"))
            .field("app_key", &self.app_key.as_ref().map(|_| "[set]"))
            .field(
                "app_secret",
                &self.app_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("host", &self.host)
            .field("port", &self.port)
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}
