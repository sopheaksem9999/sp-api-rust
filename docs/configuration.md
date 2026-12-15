---
title: "Configuration"
description: "Every sp-api-rust environment key with its default, grouped by module, with Rust-only keys marked."
keywords:
  - environment variables
  - configuration
  - SP_API_PREFIX
  - SP_MCP_ALLOWED_ORIGINS
  - defaults
---

# Configuration

Configuration comes from environment variables. There is no published config file. Keys marked **Rust-only** have no PHP counterpart. Keys that mirror a PHP setting keep the PHP behaviour unless [Differences from PHP](/rust/differences-from-php) says otherwise. Boolean keys take `true` or `false`; list keys are comma separated.

Run `sp-api:validate` after changing configuration. It checks consistency and prints setting names, never values.

## Core

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_API_PREFIX` | `api/v1` | Route prefix for the API |
| `SP_RPC_PREFIX` | `rpc` | Prefix of RPC function routes |
| `SP_ENABLE_TENANT_ID` | `false` | Turn tenant scoping on |
| `SP_TENANT_COLUMN` | `tenant_id` | Tenant column name |
| `SP_TENANT_HEADER` | `X-Tenant-ID` | Tenant request header |
| `SP_ID_TYPE` | `integer` | Primary key type of the built-in tables: `integer` or `uuid` |
| `SP_DEFAULT_PER_PAGE` | `25` | Default page size |
| `SP_PER_PAGE_MAX` | `10000` | Largest accepted page size |
| `SP_BULK_OPERATIONS` | `true` | Serve the bulk routes |
| `SP_BULK_MAX` | `1000` | Most items in one bulk request |
| `SP_MAX_DEPTH` | `10` | Deepest include / relation nesting |
| `SP_PAGINATION_SKIP_TOTAL` | `false` | Skip the total count by default |
| `SP_BROADCAST_EVENTS` | `false` | Publish realtime events |

See [Record tenancy](/guide/record-tenancy) for how the tenant is resolved.

## PostgreSQL tenant context

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_PGSQL_TENANT_CONTEXT_MODE` | `transaction_local` | `transaction_local`, `session`, `session_once` or `off`. PHP defaults to `session`; the local mode is pool-safe |
| `SP_TENANT_COLUMN_TYPE` | `string` | Type the RLS policy casts to: `string`, `integer`, `bigint` or `uuid` |

## Docs UI and OpenAPI (feature `openapi`)

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_LARAVEL_API_DOCS_ENABLED` | `true` | **Rust-only.** `false` leaves out `/{api}/docs/*` and `/api-docs*` |
| `SP_LARAVEL_API_DOCS_PRIVATE` | `false` | Private docs: `/{api}/docs/*` answer `404`, the OpenAPI JSON needs an authenticated caller |
| `SP_LARAVEL_API_DOCS_LOGIN_API` | `/v1/auth/login` | Where the docs login form signs in |
| `SP_LARAVEL_API_DOCS_ACCESS_TOKEN_KEY` | `access_token` | Token key in the login response |
| `SP_LARAVEL_API_DOCS_EMAIL` | unset | When set, the only account the docs login accepts |
| `SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS` | `false` | Development only: lets the docs login reach loopback and private addresses. Ignored unless `APP_ENV` is `local` or `testing` |
| `SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS_IN_PRODUCTION` | `false` | **Rust-only.** Explicit opt-in that keeps the switch above effective elsewhere. An `http://` login URL sends credentials in clear text |
| `SP_LARAVEL_API_DOCS_LOGIN_TIMEOUT` | `10` | Docs login timeout in seconds |
| `SP_LARAVEL_API_DOCS_LOGIN_RATE_LIMIT` | `10` | **Rust-only.** Docs login attempts one client may make per minute (PHP leaves this to the host) |
| `SP_LARAVEL_API_DOCS_SERVER_URL` | unset | Server URL written into the OpenAPI spec |
| `SP_LARAVEL_API_OPENAPI_OUTPUT` | `openapi-schema.json` | File written by `sp-api:export-openapi` |
| `SP_LARAVEL_API_DOCS_SCALAR_URL` | Scalar bundle URL | Script URL of the Scalar UI |
| `SP_LARAVEL_API_DOCS_SCALAR_INTEGRITY` | pinned hash | Subresource integrity of that bundle; empty omits it (only for a bundle you serve yourself) |

## Permissions (feature `permissions`)

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_PERMISSIONS_ENABLED` | `true` | Enable the built-in roles and permissions tables |

## Audit (feature `audit`)

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_AUDIT_ENABLED` | `true` | Write the audit trail (PHP defaults to `false`) |
| `SP_AUDIT_TABLE` | `sp_audit_logs` | Audit table name |
| `SP_AUDIT_QUEUE_ENABLED` | `true` | Write through a queue; `false` writes inline (PHP defaults to `false`) |
| `SP_AUDIT_QUEUE_CONNECTION` | unset | Queue connection |
| `SP_AUDIT_QUEUE_NAME` | unset | Queue name |
| `SP_AUDIT_DIFF_ONLY` | `true` | Store only changed fields (PHP defaults to `false`) |
| `SP_AUDIT_EXCLUDED_EVENTS` | empty | Events never audited |
| `SP_AUDIT_EXCLUDED_ATTRIBUTES` | `password`, `remember_token`, `email_verified_at`, `created_at`, `updated_at`, `deleted_at` | Attributes never stored |
| `SP_AUDIT_LOG_RELATIONSHIPS` | `false` | Keep nested relation data in snapshots |
| `SP_AUDIT_SUBJECT_FIELDS` | `name`, `title`, `ref_number`, `account_name`, `entity` | First present field names an entry's subject |
| `SP_AUDIT_RECAP_MAX_FIELDS` | `6` | Fields named in a recap line |
| `SP_AUDIT_STATS_MAX_ROWS` | `10000` | **Rust-only.** Newest rows the `stats` function scans; a larger result is flagged `truncated` (PHP runs SQL aggregates) |
| `SP_AUDIT_RETENTION_DAYS` | `365` | Age used by `sp-api:clean-audit-logs`. `0` keeps entries forever (the command then needs `--days`, and `sp-api:validate` warns) |
| `SP_AUDIT_MAX_PAYLOAD_BYTES` | `65536` | **Rust-only.** Cap per stored snapshot; `0` stores whole snapshots like PHP |
| `SP_AUDIT_MAX_PENDING` | `10000` | **Rust-only.** Audit batches queued or running at once in this process; `0` is unlimited |
| `SP_AUDIT_ENQUEUE_WAIT_MS` | `200` | **Rust-only.** How long a batch waits for a slot before it is dropped and counted |
| `SP_AUDIT_TASK_TIMEOUT` | `30` | **Rust-only.** Seconds an inline write may take; `0` is none |

## Webhooks (feature `webhooks`)

`SP_LARAVEL_API_WEBHOOKS_ENABLED`, `SP_LARAVEL_API_WEBHOOKS_QUEUE` and `SP_LARAVEL_API_WEBHOOKS_MAX_PAYLOAD` (the PHP names) work as aliases of the first, second and fourth keys below. The `SP_WEBHOOKS_*` name wins when both are set.

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_WEBHOOKS_ENABLED` | `false` | Register the webhook tables and fire deliveries |
| `SP_WEBHOOKS_QUEUE` | unset | Queue name |
| `SP_WEBHOOKS_QUEUE_CONNECTION` | unset | Queue connection |
| `SP_WEBHOOKS_MAX_PAYLOAD` | `1048576` | Largest payload in bytes; a larger body is not sent. `0` is no limit |
| `SP_WEBHOOKS_ALLOW_PRIVATE_IPS` | `false` | Development only: skips the private-address (SSRF) checks |
| `SP_WEBHOOKS_TIMEOUT` | `10` | Seconds per delivery |
| `SP_WEBHOOKS_RESPONSE_BODY_MAX` | `2048` | **Rust-only.** Bytes of response body kept on a delivery row |
| `SP_WEBHOOKS_MAX_ENDPOINTS_PER_EVENT` | `50` | **Rust-only.** Endpoints notified per event; the rest are counted as dropped. `0` is no limit |
| `SP_WEBHOOKS_MAX_CONCURRENCY` | `8` | **Rust-only.** Fan-out batches processed at once per process |
| `SP_WEBHOOKS_MAX_PENDING` | `1000` | **Rust-only.** Fan-out batches in flight or waiting, all tenants together |
| `SP_WEBHOOKS_MAX_PENDING_PER_TENANT` | `100` | **Rust-only.** Batches one tenant may have in flight or waiting; beyond it they are dropped and counted. `0` is no limit |
| `SP_WEBHOOKS_MAX_CONCURRENCY_PER_TENANT` | `2` | **Rust-only.** Batches one tenant may process at once, out of `SP_WEBHOOKS_MAX_CONCURRENCY` |
| `SP_WEBHOOKS_MAX_ENDPOINTS_PER_TENANT` | `100` | **Rust-only.** Endpoints a tenant may create; `0` is unlimited |
| `SP_WEBHOOKS_MAX_SUBSCRIPTIONS_PER_TENANT` | `1000` | **Rust-only.** Subscriptions a tenant may create; `0` is unlimited |
| `SP_WEBHOOKS_RETENTION_DAYS` | `30` | **Rust-only.** Age used by `sp-api:clean-webhook-deliveries` |
| `SP_WEBHOOKS_ALLOWED_PORTS` | unset | **Rust-only.** Comma separated allow list of endpoint ports, for example `80,443`. Unset leaves ports unrestricted |

## Attachments (feature `attachments`)

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_ATTACHMENTS_ENABLED` | `true` | Register the attachment tables and functions |
| `SP_ATTACHMENTS_MAX_UPLOAD_KB` | `10240` | Largest upload in kilobytes |
| `SP_ATTACHMENTS_DEFAULT_TEMP_VISIBILITY` | `temp_private` | Visibility of a new temporary attachment |
| `SP_ATTACHMENTS_MAX_TEMP_TIMEOUT_MINUTES` | `43200` | Longest allowed `temp_timeout` |
| `SP_ATTACHMENTS_TEMP_LIFETIME` | `1440` | Minutes before a temporary attachment expires; `0` is never |
| `SP_ATTACHMENTS_DISK_PUBLIC` | `public` | Public disk name |
| `SP_ATTACHMENTS_DISK_PRIVATE` | `local` | Private disk name |
| `SP_ATTACHMENTS_PROTECT_TEMP_PUBLIC` | `false` | Protect public temporary files |
| `SP_ATTACHMENTS_PREVIEW_URL_ENABLED` | `false` | Signed preview links |
| `SP_ATTACHMENTS_PREVIEW_URL_TTL` | `300` | Preview link lifetime in seconds |
| `SP_ATTACHMENTS_READ_RESIZING` | `false` | Resize images on read |
| `SP_ATTACHMENTS_READ_RESIZING_MIN` / `_MAX` | `32` / `2000` | Size bounds, clamped to `1..=10000` |
| `SP_ATTACHMENTS_READ_RESIZING_FORMATS` | `webp,jpg,jpeg,png,gif` | Output formats |
| `SP_ATTACHMENTS_FOLDER_DELETE_STRATEGY` | `legacy` | `legacy` or `restrict` |
| `SP_ATTACHMENTS_SOFT_DELETES` | `false` | **Rust-only.** The host's `sp_attachments` and `sp_attachment_folders` tables have a `deleted_at` column; trashed rows are hidden from every read, preview and download. See [Attachments](/rust/modules#attachments) |
| `SP_ATTACHMENTS_DIRECT_UPLOAD` | `false` | Presigned direct upload |
| `SP_ATTACHMENTS_PRESIGN_TTL` | `1800` | Presigned URL lifetime in seconds |
| `SP_ATTACHMENTS_MULTIPART_PART_SIZE` | `104857600` | Multipart part size in bytes |
| `SP_ATTACHMENTS_MAX_MULTIPART_MB` | `5120` | Largest multipart upload in megabytes |
| `SP_ATTACHMENTS_MAX_SERVE_MB` | `50` | Largest response a view, download or range serves |
| `SP_ATTACHMENTS_STORAGE_PREFIX` | `attachments` | Storage key prefix |
| `SP_ATTACHMENTS_BLOCKED_EXTENSIONS` | executable and script extensions | Refused extensions |
| `SP_ATTACHMENTS_ALLOWED_EXTENSIONS` | empty | When set, only these extensions; empty allows every non-blocked one |
| `SP_ATTACHMENTS_MAX_IMAGE_PIXELS` | `50000000` | **Rust-only.** Largest image handed to a resizer |
| `SP_ATTACHMENTS_MAX_ANIMATION_PIXELS` | `250000000` | **Rust-only.** Frames x width x height limit for animations |
| `SP_ATTACHMENTS_REQUIRE_PERMISSION` | `false` | **Rust-only.** Require `create:attachment` and `delete:attachment` on top of authentication |

## Realtime (feature `realtime`)

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_BROADCAST_TABLES` | empty | Tables that broadcast; empty means all |
| `REVERB_APP_ID`, `REVERB_APP_KEY`, `REVERB_APP_SECRET` | unset | With all three set the built-in publisher is installed |
| `REVERB_HOST` | `127.0.0.1` | Publish host |
| `REVERB_PORT` | `8080` | Publish port |
| `REVERB_SCHEME` | `http` | `http` or `https` |
| `SP_BROADCAST_TIMEOUT` | `5` | Seconds one publish may take |

## Query cache

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_LARAVEL_API_CACHE_API` | `false` | Global cache switch. Each table must also opt in |
| `SP_LARAVEL_API_CACHE_API_TTL` | `3600` | Time to live in seconds |
| `SP_LARAVEL_API_CACHE_PREFIX` | `sp_laravel_api` | Key prefix |
| `SP_LARAVEL_API_CACHE_STORE` | unset | Cache store name |

## MCP and AI (features `mcp`, `ai`)

| Key | Default | Meaning |
| --- | --- | --- |
| `SP_API_MCP_ENABLED` | `false` | Serve the schema endpoint `POST /{api}/mcp/schema` |
| `SP_RECORD_MCP_ENABLED` | `false` | Serve the data endpoints |
| `SP_API_MCP_TOKEN` | unset | Bearer token of the schema endpoint. Unset, empty, under 16 bytes or with fewer than 8 distinct bytes, the endpoint refuses every call (PHP lets `local` through) |
| `SP_MCP_READ_ONLY` | `true` | Remove the create, update and delete tools |
| `SP_MCP_MODE` | `allowlist` | `allowlist` exposes only tables with `mcp(true)`; `all` exposes every table unless `mcp(false)`. PHP defaults to `all` |
| `SP_MCP_SCOPE_READ` / `SP_MCP_SCOPE_WRITE` | `mcp:read` / `mcp:write` | Required scopes |
| `SP_MCP_RATE_LIMIT_PER_MINUTE` | `0` | Messages per minute per key; `0` is off |
| `SP_MCP_MAX_BODY_BYTES` | `1048576` | **Rust-only.** Largest request body |
| `SP_MCP_MAX_BATCH` | `20` | **Rust-only.** Most messages in a JSON-RPC batch |
| `SP_MCP_MAX_RESULT_BYTES` | `1048576` | **Rust-only.** Largest tool result |
| `SP_MCP_TOOL_TIMEOUT` | `30` | **Rust-only.** Seconds one tool call may run |
| `SP_MCP_MAX_PER_PAGE` | `100` | **Rust-only.** Rows a `list_*` tool returns per page |
| `SP_MCP_REQUEST_DEADLINE` | `60` | **Rust-only.** Seconds a whole request may run |
| `SP_MCP_SCHEMA_FAILURE_LIMIT` | `10` | **Rust-only.** Failed token attempts per minute before `429`; `0` is off |
| `SP_MCP_ALLOWED_ORIGINS` | empty | **Rust-only.** Browser origins allowed to call the HTTP endpoints. See [Modules](/rust/modules#mcp-and-ai) |
| `SP_MCP_ATTACHMENTS` | `false` | Expose the six MCP attachment tools (`attachment_*`); requires `SP_ATTACHMENTS_ENABLED=true` |
| `SP_MCP_ATTACHMENTS_MAX_INLINE_READ_BYTES` | `262144` | Max bytes returned inline by `attachment_read` (1024..=`max_upload_kb * 1024`) |
| `SP_MCP_ATTACHMENTS_MAX_INLINE_UPLOAD_BYTES` | `1048576` | Max decoded bytes accepted by `attachment_upload` (1024..=`max_upload_kb * 1024`) |
| `SP_MCP_ATTACHMENTS_READ_SCOPE` / `SP_MCP_ATTACHMENTS_WRITE_SCOPE` | `attachment:read` / `attachment:write` | Required attachment-layer MCP scopes |

## Related Docs

- [Console commands](/rust/console-commands)
- [Modules](/rust/modules)
- [Differences from PHP](/rust/differences-from-php)
