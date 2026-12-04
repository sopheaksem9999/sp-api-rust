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

Only the in-memory record store is implemented. A SQL store is not built, so the crate is not ready for production data. Audit rows, webhook endpoints and deliveries, and attachment records all live in that in-memory store. The migrations create the SQL tables, but nothing reads them yet.

Commands that delete rows (`sp-api:clean-audit-logs`, `sp-api:clean-webhook-deliveries`) refuse to run against the in-memory store unless the host calls `SpApiRegistry::acknowledge_in_memory_store()`.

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
