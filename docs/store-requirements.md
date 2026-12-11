---
title: "Store Requirements"
description: "What exists today (in-memory store only) and what a SQL record store must guarantee: datetime text, tenant context, cursor columns, locking and caps."
keywords:
  - record store
  - sql store
  - in-memory store
  - datetime
  - row level security
  - cursor
  - transaction
---

# Store Requirements

## What exists today

Two record stores exist:

- **In-memory** (`SP_API_RECORD_STORE=memory`, the default): for tests and demos only.
- **PostgreSQL** (`SP_API_RECORD_STORE=postgres`, needs the `postgres` feature and a PostgreSQL default connection): `PgRecordStore` reads and writes the host's existing tables (for example a Laravel schema) through `laravel::db`. Every request runs in one transaction with the tenant context first; reads and writes carry the tenant in their own statement; updates, deletes, restores and upserts lock the row (or take an advisory lock on the upsert key) before the version and owner checks. Existing rows are never rewritten. Choosing `postgres` on another driver, or in a build without the feature, is a startup error.

At boot the store checks that every declared table and column exists and that every declared upsert key is backed by a unique index; all problems are reported together. Set `SP_API_RECORD_STORE_VALIDATE=false` only on a fresh database before the host's migrations have run. The package's own `sp_*` tables are validated too when their modules are enabled.

Known behaviours:

- Timestamps are returned in ISO form from `to_jsonb` (`2026-12-03T10:00:00.123456+00:00`), not PHP's `Y-m-d H:i:s`; `numeric` columns come back as text.
- Unique (`23505`) and foreign-key (`23503`) violations answer 422 / `10004` with a generic message.
- A null upsert key inserts a new row, like a unique index; an upsert whose key matches a trashed row updates that row in place.
- Do not mix tables with different tenant id types in one transaction.

### Attachments and webhooks stay in memory

With the PostgreSQL store active, audit logs persist to PostgreSQL `sp_audit_logs`, while webhook endpoints and deliveries and attachment records still use their in-memory stores. Enabling webhooks or attachments is a boot error naming the module unless the host calls `SpApiRegistry::acknowledge_in_memory_store()`; when acknowledged, boot prints a warning that lists them. Durable stores for them are follow-up work. The migrations create their SQL tables, but nothing reads them yet.

`sp-api:clean-audit-logs` runs against PostgreSQL when `SP_API_RECORD_STORE=postgres`; in memory mode (and for `sp-api:clean-webhook-deliveries` in all modes), retention commands refuse to run unless the host calls `SpApiRegistry::acknowledge_in_memory_store()`.

### Live tests

`tests/pg_store_live.rs` runs the store against a real PostgreSQL as a non-owner role with two tenants (ignored unless `SP_API_TEST_PG_URL` points at a throwaway database). It loads `tests/fixtures/laravel_snapshot.sql`, or the file named by `SP_API_TEST_PG_SNAPSHOT` (a sanitized Laravel dump):

```bash
SP_API_TEST_PG_URL=postgres://... cargo test --all-features --test pg_store_live -- --include-ignored
```

## If you write a SQL store

A `RecordStore` over a database must keep data in the form the query compiler binds. These requirements come from the crate's own rulings.

### Date and time

- **SQLite** compares `DateTime` as text. Write every `DateTime` column as UTC `YYYY-MM-DD HH:MM:SS`, with a fraction only when there is one: `.fff` for whole milliseconds, otherwise `.ffffff`. Normalize these before storing, or keep the column at second precision:
  - trailing zeros such as `.250000` and `.500000`
  - a second-precision value stored as `...:00.000`
  - RFC 3339 text such as `2026-12-03T10:00:00+00:00`, which sorts wrongly against the canonical form
- **MySQL and MariaDB**: keep the session time zone at UTC for `TIMESTAMP` columns.
- **PostgreSQL**: `DateTime` binds as canonical text with `Z`. Cast the placeholder (`$1::timestamptz`) or bind a typed timestamp, and set the session `TimeZone` to UTC for `date_*` filters.

### Cursor pagination

- Cursor columns should be `NOT NULL` and declared `nullable(false)` in the schema. A cursor token with a `null` value on a `NOT NULL` column is `422`.
- Run the keyset walk test against SQLite, PostgreSQL and MySQL in CI. The crate runs it on in-memory SQLite only.

### Tenant context and RLS

- Run the tenant context statement first, inside the request transaction, on the transaction's own connection. This includes read paths, because list and show also open a transaction. A bare connection applies it to its own one-statement transaction and fails open.
- Session modes also reset the setting before the connection returns to the pool.
- Bind `NULL` (as the crate does) or an empty string for a blank tenant: PostgreSQL stores the same empty string and the policy treats it as no tenant (`NULLIF(.., '')`). Any policy you write yourself must use the same `NULLIF` form; casting the raw setting raises a cast error on a reused connection.
- RLS is defence in depth behind the application tenant filter. It is enabled without `FORCE`, and a missing tenant setting sees every row.

### Writes and locking

- Updates, deletes, restores and force deletes by id must carry the tenant and the own-records owner in their own `WHERE`, and take the row lock (`SELECT .. FOR UPDATE`, or an `UPDATE .. WHERE` carrying the predicate). Relying on an earlier unlocked check allows a race when the owner changes in between.
- The own-records upsert probe (`RecordStore::find_all_by_keys`) must be one batched query per upsert batch. It follows the table's real unique indexes (conflict keys, then the primary key), has no tenant filter and includes trashed rows, so it sees exactly the rows `INSERT .. ON CONFLICT` would collide with.
- Per-tenant webhook caps must be serialized by the store (an advisory lock or a counter row); otherwise concurrent creates can overshoot.

### Permissions store

A `PermissionStore` over the built-in tables filters assignments by tenant and moves `version()` on every role, permission or pivot change. A store that cannot track changes returns a constant and calls `PermissionService::flush()` on every change.

## Related Docs

- [Modules](/rust/modules)
- [Console commands](/rust/console-commands)
- [Differences from PHP](/rust/differences-from-php)
