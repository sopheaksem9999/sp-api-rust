# Changelog

## 0.2.0

Pre-1.0 minor release: it collects the breaking changes made since 0.1.0 while the crate has no consumers beyond the workspace. Upgrade notes first, then behavior changes.

### Breaking changes (upgrade notes)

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

### Behavior changes

- `sp_roles` follows PHP `Role`: default `guard_name` `api`, slug `key` unique per tenant (empty slug stays empty, as PHP), system roles cannot be deleted (`403`, before any `If-Match` check). `is_system` stays client-settable (PHP `$fillable`).
- Mixed `/bulk` `upsert` items honour `can_upsert` (`404`).
- Documented, not changed: RLS has no `FORCE`, fails open without a tenant setting and errors on an empty-string setting for integer/uuid tenant columns; SQL-store prerequisites; PATCH may set `created_by_id` (PHP parity); the foreign-upsert `403` one-bit leak (PHP parity). See `docs/rust/api-rust/modules-and-cli.md`, "SPAPI-70 rulings".
