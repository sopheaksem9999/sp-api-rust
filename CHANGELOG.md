# Changelog

## Unreleased

## 0.8.0

### Added

- `TableSchema::deleted_by_column(ColumnDef)`: a soft delete writes the acting user into that column in the same statement as `deleted_at`, and a restore clears it (SPAPI-184). It works without userstamps and covers MCP deletes, including `attachment_delete` and a folder `replace_old`.

### Changed

- **Source-breaking:** `TableSchema` has a new public field, `deleted_by_column`. Code that builds it with a struct literal must add it; `TableSchema::new` is unaffected.

## 0.7.0

### Added

- MCP attachment tools `attachment_folder_list`, `attachment_folder_create` (SPAPI-181), `attachment_move` and `attachment_delete` (SPAPI-182), and `replace_old` on `attachment_upload` for folder uploads (same folder and file name; linked files are kept). Same wire contract as `sp-laravel-api`. Delete is permanent unless `SP_ATTACHMENTS_SOFT_DELETES` is on, and needs `unlink` access from the attachment authorizer to every linked record.

### Changed

- **Source-breaking:** the public `AttachmentTool` enum has four new variants; an exhaustive `match` on it must handle them.

## 0.6.0

### Added

- MCP tenant selection for a principal granted several tenants (SPAPI-177). `McpPrincipal::tenants([McpTenant::new(id, name).alias(code)])` sets the granted set: `tenantId` on a record tool, attachment tool or read plan picks one by id, name or alias, a tenant outside the set is refused, and a call naming none while several are granted is refused with the choices. The request's tenant header is not consulted while a set is present; an empty set grants nothing. The read-only `sp_api_list_granted_tenants` tool returns the set (include it in `allowed_tools` if you use that list). Without a set nothing changes.

### Changed

- **Source-breaking:** `McpPrincipal` has a new public field, `tenants`. Code that builds it with a struct literal must add it; `McpPrincipal::new` is unaffected.

## 0.5.3

### Fixed

- MCP `401` `WWW-Authenticate` challenges no longer send `scope="mcp:read"` when `oauth_scopes_supported` is empty; `scope=` is omitted, matching the protected resource metadata (SPAPI-178). `McpSettings::oauth_default_scopes()` returns an empty string in that case. A configured list is sent as before.

## 0.5.2

### Fixed

- **Single-record `GET /{table}/{id}` (`show` / `show_cached` / MCP `read_*`) `?select=` & nested relation hydration** (SPAPI-176):
  - Added `RecordService::show_with_params` and updated `show_cached` to parse `?select=` / `?with=`, validate root columns and relation access, hydrate requested `belongs_to` / `has_many` relations (`items(*)`, `account(id,name)`, `owner(id,name)`), and project requested columns.
  - Updated `show_cached` cache keys to include `select`/`with` parameters and relation dependencies so different projections do not collide and child writes invalidate cached parent reads.

## 0.5.1

### Added

- **MCP OAuth 2.1 Resource Server** (SPAPI-173):
  - Opt-in `SpMcpConfig` / `McpSettings` OAuth fields (`oauth_resource`, `oauth_authorization_servers`, `oauth_scopes_supported`, `oauth_resource_metadata_url`).
  - RFC 9728 Protected Resource Metadata endpoints (`GET /.well-known/oauth-protected-resource` and `GET /.well-known/oauth-protected-resource/{*path}`) and RFC 9728 / RFC 6750 `WWW-Authenticate` challenges on `401` and `403`.
  - Per-caller `allowed_tools: Option<Vec<String>>` allowlist on `McpPrincipal` enforced across `tools/list`, `resources/list`, `tools/call`, `resources/read`, `sp_api_list_endpoints`, `sp_api_get_endpoint`, and `sp_api_run_plan`.
  - Streamable HTTP updates: `SUPPORTED_PROTOCOL_VERSIONS` expanded to `["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]`, `202 Accepted` for notification-only POSTs, and `GET {api}/mcp` returning `405 Method Not Allowed` with `Allow: POST`.

## 0.5.0

### Added

- **Trash (soft deletes) for attachments** (SPAPI-170). `SP_ATTACHMENTS_SOFT_DELETES=true` (or `attachment_tables_with(tenant, true)`) turns soft deletes on for `sp_attachments` and `sp_attachment_folders`, which then need a host-owned `deleted_at` column. Trashed rows are hidden from lists, folder reads, record-linked lists, `view`, `download` and `preview` (404). A trashed attachment keeps its stored file for restore; the temp-file cleanup and failed-upload rollbacks remove rows permanently. Off by default, so existing hosts are unchanged.

## 0.4.0

### Added

- **Read plans for Data MCP over HTTP and stdio** (SPAPI-167). Opt in to `sp_api_run_plan` with an explicit allowlist of generated record reads. Version 1 lets later steps use earlier results and return a value, projection, count, or grouped count. Each read uses the current caller and tenant, shares the principal rate limit, and is bounded by the configured row, time, and output limits. Counts from incomplete reads are marked incomplete.

### Fixed

- Keep attachment-only UUID parsing behind the `attachments` feature so MCP builds without attachments.

## 0.3.0

### Added

- **PHP command names as aliases** (SPAPI-156). `sp-laravel-api:{setup,validate,list-tables,generate-tables,export-openapi,export-bruno,export-postman,clean-audit-logs,clean-temp-attachments,enable-pgsql-rls,cache:status,mcp}` now reach the matching `sp-api:` command, and `sp-laravel-api:generate-all-configs` / `generate-record-tables-from-db` reach `sp-api:generate-tables`. Implemented with hidden clap aliases; `sp-api:` stays canonical.
- **Record discovery build helper** (SPAPI-155), feature `build-helpers`. `sp_api_rust::build_helpers::{discover_records, RecordDiscovery}` generate `$OUT_DIR/records.rs` (`declare_record_modules!`, `register_discovered_records`, `document_discovered_records`) from `src/record/{name}/{name}_table.rs`. Sorted output; errors for a folder without a table file or with an invalid name. Output is byte-identical to the CRM host's hand-written `build.rs` on its tree. Migration note in `docs/record-discovery.md`.
- **`sp-api:make-table {name} [--table --tenant --soft-deletes --force --dir]`** (aliases `sp-api:record`, `sp-api:make-record-table` and the `sp-laravel-api:` forms) writes `{dir}/{name}/{name}_table.rs`; it refuses to overwrite without `--force`.
- **`sp-api:generate-tables --dir DIR`** writes one folder per table in the same layout (skips existing files, `--force` overwrites). `--output` and stdout are unchanged.
- `sp-api:setup` prints the folder layout and the commands.

### Documentation

- `docs/differences-from-php.md` (SPAPI-158): `agent`, `boost` and `make-mcp-*` are PHP-only because Laravel for Rust has no Laravel Boost.
- `docs/getting-started.md` (SPAPI-157): states `laravel-rust` 0.3 (was 0.1), real repository URL, a compiled quick start (`tests/quick_start.rs`, with a drift test), the first-run flow and the many-tables folder pattern; every internal link is checked by a test.

### Fixed

- `sp-api:generate-tables` existed but was never registered with the console; the provider now registers it.
- `SP_MCP_ATTACHMENTS=true` exposes the dedicated attachment tools on the built-in schema while keeping generic attachment table access closed. The tools still enforce MCP scopes and file permissions (SPCRM-152).

## 0.2.3

### Tests

- **`SP_MCP_ATTACHMENTS` boot validation is now covered** (SPAPI-129). Unit tests for every `AttachmentMcpSettings::validate` branch (module off, inline read/upload caps outside `1024..=max_upload_kb*1024`, empty or whitespace scopes) and `tests/mcp_attachments_boot.rs`, which boots the provider with each bad setting and checks the error. No behaviour change: the check has run at boot since 0.2.2.

## 0.2.2

### Added

- **MCP attachment tools (`SP_MCP_ATTACHMENTS`)** (SPAPI-101). Added the six wire-compatible MCP attachment tools (`attachment_list`, `attachment_get`, `attachment_read`, `attachment_upload`, `attachment_create_upload_url`, `attachment_complete_upload`), backed by a shared context-free `attachments::core` module, boot-time settings validation, two-layer MCP/attachment scopes, and the shared 280-case `mcp-attachment-vectors.json` contract test suite. Documented in `docs/modules.md` and `docs/configuration.md`.
- **Public `RecordService::publish_event` API** (SPAPI-112). Application and RPC handlers writing outside CRUD routes can now call `publish_event`, `publish_event_without_audit`, or `publish_events` on `RecordService` (via `ctx.records()`) after commit to run permission cache flush, webhook redaction/dispatch, query-cache invalidation, realtime broadcast, and (unless skipped) audit logging. Documented in `docs/tables-and-schema.md`.
- **Host `RecordTrigger` registration on any table** (SPAPI-110). `SpApiRegistry::record_trigger(table, trigger)` registers per-table `RecordTrigger` hooks onto `RecordService` at boot (inside the write transaction, in registration order, rolling back on error). Added `TriggerContext` (`actor_id`, `tenant_id`, `current` row) and non-breaking `*_with_context` default methods on `RecordTrigger`. Documented in `docs/tables-and-schema.md`.
- **PostgreSQL record store** (SPAPI-109). `PgRecordStore` serves and changes the rows of an existing Laravel PostgreSQL schema: tenant isolation and RLS context, own-record checks under row locks, transactional writes, cursor lists, relation loading, upserts on declared unique keys, and constraint errors as 422. Select it with `SP_API_RECORD_STORE=postgres`; startup validates tables, columns and upsert-key indexes (`SP_API_RECORD_STORE_VALIDATE`). New: `TableSchema::conflict_key`, `ActiveRecordStore`, the `find_by_id_for_update` / `find_by_keys_for_update` store methods (default implementations).
- With the PostgreSQL store, enabling webhooks or attachments requires `acknowledge_in_memory_store()` (they are still in-memory).

### Changed

- Builds on `laravel-rust` 0.3.
- `RecordService<InMemoryRecordStore>` is now `RecordService<ActiveRecordStore>` in the crate's wiring.

### Fixed

- PostgreSQL SQL from the query compiler now casts text binds on `timestamptz`, `date`, `uuid`, `bigint` and `numeric` columns (filters, cursors, tenant predicates, relation loads). Two pinned Postgres strings changed.
- The tenant header and actor id are taken in the form of integer columns, so a create on a table with a `BigInt` tenant no longer fails with 422 (also on the in-memory store).
- **PostgreSQL `sp_audit_logs` persistence** (SPAPI-114). Generic CRUD audit entries now persist to PostgreSQL `sp_audit_logs` when `SP_API_RECORD_STORE=postgres` via `AuditLogService<ActiveRecordStore>` (including queued `AuditLogJob` and audit RPC endpoints). `audit` is no longer gated behind `acknowledge_in_memory_store()`, and `sp-api:clean-audit-logs` runs on PostgreSQL without it.

## 0.2.1

### Fixed

- **The `tenant_isolation` policy no longer breaks on a reused connection** (SPAPI-92). PostgreSQL reads `current_setting('app.tenant_id', true)` back as `''`, not NULL, once the setting has been set or reset on a connection: after the crate's `NULL` bind for a blank tenant, after a `transaction_local` value ended, after a session value was reset. The old policy then failed with `invalid input syntax` for `bigint` and `uuid` tenant columns, and matched no row for `text` columns. Confirmed on PostgreSQL 18.4 as a non-owner role. The policy built by `PgRlsInspector::enable_statements` now treats `''` like unset (`NULLIF(current_setting(..), '')`) and casts only a non-empty value. **Run `sp-api:enable-pgsql-rls` again** to replace an existing policy (it drops and recreates it). The tenant statements are unchanged. Same fix as `sopheak/sp-laravel-api` 1.2.4 (SPAPI-91).
- Documented in the SPAPI-70 rulings: the earlier ruling (bind `NULL`, an empty setting is a loud failure) assumed a reset gives NULL; it was never run on a live server.

### Tests

- `tests/rls_postgres_live.rs`: the policy and the tenant statements on one reused connection, as a non-owner role, for `bigint`, `uuid` and `text`, in the session and `transaction_local` modes. Ignored unless `SP_API_TEST_PG_URL` points at a throwaway database; run with `--features "permissions postgres" -- --ignored`.

## 0.2.0

Pre-1.0 minor release: it collects the breaking changes made since 0.1.0 while the crate has no consumers beyond the workspace. Upgrade notes first, then behavior changes.

### Breaking changes (upgrade notes)

- Console commands are now namespaced `sp-api:` instead of `sp-api-rust:` (for example `sp-api:export-openapi`, `sp-api:validate`, `sp-api:mcp`). The old names are not kept as aliases; update scripts, cron entries and MCP client configs that launch the stdio server. Log line prefixes (`sp-api-rust: ...`) are unchanged. PHP still uses `sp-laravel-api:*`.

- **`WriteOptions`**: new public fields `enforce_access` and `scope_own_records`, and `Default` is no longer "everything off". `WriteOptions::default()` now **fails closed** (every access check on, anonymous). Code that built options with `..Default::default()` now enforces access and own-records scoping; use `WriteOptions::for_http(tenant_enabled, tenant_id, actor_id)` for request-shaped options and `WriteOptions::trusted()` for seeders and jobs (both checks off). Add the two fields to any exhaustive struct literal.
- **`RecordStore::find_all_by_keys`**: new required trait method (the own-records upsert probe: every row matching the keys, any tenant, trashed rows optionally included). Custom `RecordStore` implementations must add it. The probe must follow the table's real unique indexes (see the SQL-store prerequisites in the API docs).
- **`PermissionStore::version`**: new required method, a change counter the `PermissionService` cache compares. A store that cannot track changes returns a constant and calls `PermissionService::flush()` on every change. Writes through the crate's own CRUD routes to `sp_roles`, `sp_permissions` and their pivots now flush the service automatically after commit.
- **`RecordEvent`** is `#[non_exhaustive]` (new variant `RecordsUpserted`, new fields `nested` on `RecordCreated` and `previous` on `RecordUpdated`). Add a wildcard arm to `match`es and `..` to struct patterns. `auth::Action` and `auth::Decision` are `#[non_exhaustive]` as well.
- **`ConsoleSettings`** gained fields (`audit_store_acknowledged`, and the `audit` / `realtime` sections behind their features). Take it from the container; do not build it with a struct literal.
- **`RecordTools::schema()`** now takes the tables the agent is handed: `schema(tables)` instead of `schema()`. Schema discovery describes only those tables and never one with `mcp(false)`.

- **Includes and relation filters need `read` on the target table, and refuse a target with `can_read = false` (`403`).** PHP never checks either; this is a deliberate deviation. Hosts that use `?select=*,child(*)` (or `?child.col=eq.x`) on a child table that is write-only (`can_read(false)`) now get `403`; give the table a readable endpoint or stop including it.
- **`SpApiRegistry::table_names()` / `table_registry()`** (read from the container) now include the built-in tables the enabled features add (`sp_roles`, `sp_permissions`, `sp_audit_logs`, attachment and webhook tables). A host that iterates `table_names()` to build its own list, export or agent surface must filter them out (they are `mcp(false)` where sensitive).
- **`PermissionService::flush()`** now also discards loads in flight (generation counter) and is documented as process-local.

- **Audit/cache follow-ups (SPAPI-73).** `AuditLogJob` gained `restored` and `truncated` (serde-defaulted: old queued jobs still load; add them to struct literals). `AuditSettings` / `SpAuditConfig` gained `max_payload_bytes` and `max_pending` (struct literals need them; use `..Default::default()`). `AuditQueue::time_boxed` is a provided method (existing queues keep the 5 s limit; `SyncAuditQueue` is no longer cancellable). `QueryCacheStore::add` now has a default implementation built on `get` + `put`, so external stores written before it existed keep compiling; override it with an atomic set-if-absent when the backend has one. New: `LogRecordAuditListener::{stats, flush}`, `QueryCacheService::{flush_all, single_flight}`, `audit_logs_table_with_user`.

- **Audit trail defaults that differ from PHP (SPAPI-73).** Stored `old_data`/`new_data` are capped at 64 KiB per entry by default (`SP_AUDIT_MAX_PAYLOAD_BYTES`, `0` = PHP behaviour): long values are shortened, and a snapshot that still does not fit becomes `{"_truncated": true, "_original_bytes": n}` with `metadata.payload_truncated = true`; field changes, recap and timelines are computed from the full snapshots. Backpressure never drops silently by default: up to `SP_AUDIT_MAX_PENDING` (10000, `0` = unlimited like a PHP queue) batches run at once, a batch waits `SP_AUDIT_ENQUEUE_WAIT_MS` (200) for a slot and only then is dropped and counted in `LogRecordAuditListener::stats().dropped`; poll it. An inline (`SP_AUDIT_QUEUE_ENABLED=false`) write is bounded by `SP_AUDIT_TASK_TIMEOUT` (30 s, `0` = none) so a hung store frees its slot. `AuditStats::truncated_payloads` and `AuditLogJob::truncated` were removed again before release.

- **Docs UI / exporters (SPAPI-75).**
  - `BrunoEmitter::Existing` is now `BrunoExisting` (`BrunoExisting::from(BTreeMap<String, String>)`; `load_existing_directory` still returns the map, `load_existing_directory_checked` also says whether a cap cut the walk). `Collection::write` takes the existing collection and returns the written paths. `ExportResult` gained `plan`; `ApiClientEmitter` gained a provided `warnings` method.
  - New config fields: `SpRecordConfig::docs_enabled` (`SP_LARAVEL_API_DOCS_ENABLED`, default `true`) and `SpApiDocsConfig::allow_private_ips_in_production` (`SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS_IN_PRODUCTION`, default `false`). Struct literals of either need the new field (use `..Default::default()`). `DocsSettings` gained `allow_private_ips_in_production` and `for_environment`.
  - Behavior: `allow_private_ips` is ignored unless `APP_ENV` is `local` or `testing` (or the new flag is set); the docs CSP is `img-src 'self' data:` (was `https:` too: a page that shows remote images through the spec needs a self-hosted bundle or a widened CSP); `llms.txt` escapes Markdown in free text (app name, server URL) and prints the tenant header as a code span; the docs login limiter evicts the least recently seen tenth of 10k tracked clients instead of refusing new ones (IPv6 per /64, no address shares an `unknown` bucket at 10x the limit); `--force` keeps a stored Postman `authToken`; names containing `:` or starting with `~` are left out of Bruno files (and listed in the summary); the folders `environments`, `node_modules`, `bruno.json`, `collection.bru` are written as `_name`; file names are cut at 120 UTF-8 bytes; a file left alone at write time is reported as skipped; the environment file is only topped up when it was read.

### Behavior changes

- **Query-engine follow-ups (SPAPI-72).**
  - Fixed: `search` / `s` through a `relation.column` now applies the caller's own-records scope of the target table, as relation filters do (`SearchSpec::compile_search_scoped`; `apply_request_filters_scoped` uses it). **Breaking for external callers of the free function `query::aggregates::compile_search`: it gained a trailing `own_records: Option<&OwnRecordsScopes>` parameter (pass `None` for the old behavior);** only the associated `SearchSpec::compile_search` keeps its signature. A relation searchable column with no table registry passed now fails closed (`422`) instead of skipping the hidden-column check.
  - Fixed: `date_*` filter values with junk after the date (`2026-12-03Tgarbage`) are `422`, not read as the date; a cursor token with a `null` value on a `NOT NULL` column, or a `null` key, is `422` `Invalid cursor token` instead of restarting the list silently.
  - Docs/tests: declare a cursor column `nullable(false)` to get the index-friendly order and keyset (tested on all dialects); the SQL store requirements (SQLite canonical `DateTime` text, Postgres typed binds) are in the API docs; `tests/sqlite_keyset_exec.rs` runs the compiled keyset SQL on in-memory SQLite.
- **Realtime / MCP follow-ups (SPAPI-77).**
  - New: `SpMcpConfig::allowed_origins` / `SP_MCP_ALLOWED_ORIGINS` and `McpSettings::{allowed_origins, origin_allowed}` (struct literals of `SpMcpConfig` need the field; use `..Default::default()` or take it from the container). A browser request (an `Origin` header) to the HTTP MCP endpoints from an origin that is not allowed is `403` / `-32000` before authentication. Default (list empty): same host as the `Host` header or a loopback origin; a non-empty list is exclusive. Requests without `Origin` are unaffected. The origin is compared with the scheme's default port dropped (`https://x.com:443` = `https://x.com`); the host falls back to the URI authority (HTTP/2). Deployments with a single-page app on another origin, or a proxy that rewrites `Host`, must list their origins: `sp-api:validate` warns when MCP is on over HTTP with an empty list (`ConsoleSettings` gained `mcp`). An origin that does not parse (`null`, a path, a non-http scheme) is refused.
  - New: `modules::mcp::stdio::valid_principal`, `modules::mcp::server::{negotiate_protocol, SUPPORTED_PROTOCOL_VERSIONS}`. `initialize` echoes the client's `protocolVersion` when supported, else the newest supported one (only `2024-11-05`, as PHP). Notifications keep PHP's `204` (the MCP spec says `202`).
  - Changed: a full rate-limiter map now evicts expired keys before refusing a new one, and a refusal waits only for the oldest window. `sp-api:mcp --principal` must be 1-128 printable characters without whitespace (stdio fails closed otherwise).
  - Changed: MCP error messages no longer echo client input (tool, endpoint, resource, prompt, action, argument and query-parameter names): `Tool not found: x` is now `Tool not found` (likewise `Prompt`, `Resource`, `Endpoint not found`, `Unknown action requested`); clients matching the old suffix must match the prefix. `ToolError::not_found` no longer takes the name.
  - Changed: `RecordTools::for_tables` yields no data tool for a table that sets `mcp(false)` and only the actions in a table's `mcp_actions`; the in-process AI schema tools describe no REST-only action (upsert, restore, force delete, bulk) and respect a table's `mcp_actions`. The token-guarded schema endpoint still describes the whole REST surface, as PHP.
  - Changed: the built-in `sp_audit_logs` table sets `disable_broadcast`, so purging or otherwise touching audit rows never publishes `sp_audit_logs.*` events. `sp-api:enable-pgsql-rls` applies every table in one transaction (all or none). `sp-api:validate` warns when realtime publishes over plain `http` to a non-loopback host.
  - `RecordEvent` was already `#[non_exhaustive]` (see the breaking changes above).

- **Attachments follow-ups (SPAPI-76).**
  - New, opt-in: `SP_ATTACHMENTS_REQUIRE_PERMISSION` (default `false` = PHP parity, authentication only). When on, `upload`, `clone-temp`, the direct and multipart functions and linking need `create:attachment`, unlinking needs `delete:attachment`, checked before the body is read.
  - New: `Range` requests (single range) on `view`, `download` and `preview` of untransformed files: `206` with `Content-Range`, `416` with `bytes */size`, `Accept-Ranges: bytes` on every `200`. A multi-range set or a malformed header is ignored (whole file). A range is answered with at most `SP_ATTACHMENTS_MAX_SERVE_MB`, so an object above the cap (a large multipart upload) can now be read in pieces; a whole-object request above the cap still answers `413`. `AttachmentStorage::get_range` is a new provided method (the default reads a prefix of at most 64 MiB; override it for a store that can seek). `LaravelDiskStorage` streams and discards, keeping memory at the range length.
  - Changed: `created_by` is omitted from attachment JSON returned by the `record/...` listing unless the caller is the uploader or holds `view:attachment`. The JS and Dart clients do not read it.
  - Changed: a CRUD `PATCH` of `sp_attachments.temp_timeout` beyond `SP_ATTACHMENTS_MAX_TEMP_TIMEOUT_MINUTES` from now is `422` (`AttachmentTrigger::with_runtime`; the provider wires it).
  - Changed: the migration `2026_12_02_000004` adds a unique `(attachment_id, record_type, record_id, collection_name)` index on `sp_attachment_links` and bounds those string columns (64/128/128/128) so the key fits MySQL; a database that already ran the migration needs the index added by hand.
  - Changed: `replace_old` restores removed links with their original ids and timestamps, and a restore that fails answers `500` ("N previous link(s) could not be restored") instead of being swallowed. The read-time resize response is named after the transform (`photo-100x80.jpg`); `SP_ATTACHMENTS_READ_RESIZING_MIN`/`_MAX` are clamped to `1..=10000` (min <= max). `SP_ATTACHMENTS_MAX_ANIMATION_PIXELS` (default 250 000 000, frames x width x height) refuses a many-frame GIF/WebP before the host resizer sees it (`422`).
  - Fix round: `LaravelDiskStorage` cannot seek (`laravel::storage` offers only `read_stream`), so `AttachmentStorage::supports_seek()` (new, default `false`) gates Range: a non-seekable store is only asked for ranges that end within `SP_ATTACHMENTS_MAX_SERVE_MB`, so a request never reads more than a whole-file serve of that size; deeper ranges and a suffix over the cap answer `413` (not `500`, not a wrong window). Large multipart objects are therefore range-readable only with a store that overrides `supports_seek` + `get_range` (a seek or ranged GET). The default `get_range` no longer fails above 64 MiB (`RANGE_FALLBACK_LIMIT` removed).
  - Fix round: with `SP_ATTACHMENTS_REQUIRE_PERMISSION=true`, `replace_old` (on `upload`, `clone-temp`, `complete-upload`, `complete-multipart-upload`) also needs `delete:attachment`.
  - Fix round: `collection_name`, `record_type`, `record_id` are validated at 128 characters (the link column width) and the link `attachment_id` at 64, `422` on upload, link, record path/query, complete-upload and multipart complete, instead of a database error or silent truncation. Generic CRUD cannot write the link or folder tables, so no CRUD path needs it.
  - Fix round: `PATCH temp_timeout` of `null`/empty is `422` when `SP_ATTACHMENTS_TEMP_LIFETIME=0` (the row would never expire), an unreadable date is `422`. Range: the unit is case-insensitive, numbers beyond u64 are `416`, a suffix longer than the file is the whole file. A failed `replace_old` restore reports "(HTTP <status>)" of the original failure; restored rows are re-created through the normal write path, so create events/audit/webhooks fire for them again (documented, not suppressed). Multipart: after the store closed the upload id a refusal or cancellation no longer hands the token back.
  - Changed: a cancelled completion (client timeout or disconnect) now hands its upload token back until the row is committed (multipart: until the store closed the upload id); the presigned original is deleted only after the row exists.

- `sp_roles` follows PHP `Role`: default `guard_name` `api`, slug `key` unique per tenant (empty slug stays empty, as PHP), system roles cannot be deleted (`403`, before any `If-Match` check). `is_system` stays client-settable (PHP `$fillable`).
- Mixed `/bulk` `upsert` items honour `can_upsert` (`404`).
- Documented, not changed: RLS has no `FORCE`, fails open without a tenant setting and errors on an empty-string setting for integer/uuid tenant columns; SQL-store prerequisites; PATCH may set `created_by_id` (PHP parity); the foreign-upsert `403` one-bit leak (PHP parity). See `docs/rust/api-rust/modules-and-cli.md`, "SPAPI-70 rulings".
