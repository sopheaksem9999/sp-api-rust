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

### Behavior changes

- `SpApiRegistry` read from the container lists the built-in tables the provider adds (`table_names()`, `table_registry()`).
- `sp_roles` follows PHP `Role`: default `guard_name` `api`, slug `key` unique per tenant, system roles cannot be deleted (`403`).
- Includes and relation filters need `read` on the target table and refuse a target with `can_read = false` (`403`); mixed `/bulk` `upsert` items honour `can_upsert` (`404`).
- Documented, not changed: RLS has no `FORCE`, fails open without a tenant setting and errors on an empty-string setting for integer/uuid tenant columns; SQL-store prerequisites; PATCH may set `created_by_id` (PHP parity); the foreign-upsert `403` one-bit leak (PHP parity). See `docs/rust/api-rust/modules-and-cli.md`, "SPAPI-70 rulings".
