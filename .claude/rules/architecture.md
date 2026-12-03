# Architecture

- **Envelope & errors:** every response is `{ success, error_code, data, meta }` plus `X-Request-ID`. Codes `10000`–`10016` (401=10002, 403=10008, 422=10004, 409=10016, 500=10010). Source: `envelope.rs`, `error.rs`.
- **RecordService<S: RecordStore>** (`crud/service.rs`) is the single write/read core. `InMemoryRecordStore` backs tests and the contract harness; SQL stores implement the same trait. Transactions hold the store write lock: never call `begin_tx` re-entrantly.
- **Write pipeline:** tenant injection -> payload extraction (userstamps, server-managed fields stripped) -> validation -> optimistic concurrency (`If-Match`, 409/10016 with `errors.current_record`) -> nested writes + authorizer -> commit -> triggers/events after commit.
- **Query engine** (`query/`): parser -> catalog (operators) -> compiler (SQL) and `memory_eval` (in-memory). The two evaluators must agree; change them together and test both. Cursor-only pagination with PHP-shaped `meta` and `X-Cursor`/`X-Total-Count`; default order desc.
- **Hidden columns** (`TableSchema::is_hidden_column`) must be rejected in filters, sort, cursor_column, aggregates, group_by and search.
- **Tenancy:** `X-Tenant-ID` scopes queries, includes, bulk, caches; RLS context on Postgres.
- **Authorization:** `auth_read`/`auth_write` mean "authentication required" (401/10002); 403/10008 comes from the permission pipeline / host `WriteAuthorizer`. Unauthenticated callers are rejected first.
- **Bulk/RPC** (`modules/`): mixed `/bulk` over `bulk_max` -> 413; typed bulk routes -> 422; RPC is auth-first.
- **Migrations:** laravel-rust `.rs` migrations in `database/migrations/` using `tx.schema()`, registered in `provider.rs` with `app.migrations().add(laravel::db::migrations!(..))`; `build.rs` watches the dir. Forward-only.
