---
title: "Tables and Schema"
description: "Declare tables, columns, relations and per-table switches with the TableSchema builder, and the routes each table gets."
keywords:
  - TableSchema
  - ColumnDef
  - relations
  - soft deletes
  - routes
  - tenant column
---

# Tables and Schema

Every API table is a `TableSchema` registered in the provider. The crate owns routing, filtering and the envelope; you own the schema.

## Columns and options

```rust
use sp_api_rust::schema::{ColumnDef, ColumnType, TableSchema};

TableSchema::new("customers")
    .primary_key("id")
    .column(ColumnDef::new("name", ColumnType::String))
    .column(ColumnDef::new("total", ColumnType::Decimal).nullable(true))
    .searchable(["name"])
    .soft_deletes(true);
```

Further builder methods cover hidden columns, the tenant column, the version column used for optimistic concurrency, and own-records (`viewOwn`) scoping.

Per-table switches that other pages refer to:

| Switch | Effect |
| --- | --- |
| `mcp(true)` / `mcp(false)` | Opt a table in or out of the MCP and AI tools |
| `mcp_actions` | Narrow the actions MCP and AI agents are told about |
| `disable_audit_log(true)` | Leave the table out of the audit trail |
| `disable_broadcast` | Never publish realtime events for the table |
| `disable_cache(false)` | Opt in to the query cache (it is off by default) |
| `can_read`, `can_upsert` and similar | Turn a route family off for the table (`404` / `403`) |

## Relations

```rust
RelationDef::new("comments", RelationKind::HasMany, "comments", "customer_id", "id")
```

The arguments are the name, the kind, the target table, the foreign key and the owner key. Includes (`select=*,comments(*)`) and relation filters (`comments.body=eq.x`) need read access to the target table, and a target with `can_read = false` is refused with `403`.

## Routes per table

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/{table}` | List with filters, sorting, cursor pagination and includes |
| `GET` | `/{table}/{id}` | Retrieve one record |
| `POST` | `/{table}` | Create |
| `PUT` / `PATCH` | `/{table}/{id}` | Update; honours `If-Match` and answers `409` on a version mismatch |
| `DELETE` | `/{table}/{id}` | Delete, soft when enabled |
| `POST` | `/{table}/upsert` | Insert or update atomically |
| `POST` | `/{table}/bulk` | Mixed batch operations (feature `bulk`, limit `SP_BULK_MAX`) |

Soft-deleted tables also get restore and force-delete routes.

To record who deleted a row, declare the column with its database type: `.deleted_by_column(ColumnDef::new("deleted_by_id", ColumnType::Uuid))`. A soft delete writes the actor into it together with `deleted_at`, a restore clears it, and client payloads cannot set it. It does not need userstamps, and takes the place of `deleted_by` on a table that has them.

## Cursor columns

Cursor pagination is keyset based. Declare a cursor column `nullable(false)` to get the index-friendly order and keyset. A cursor token with a `null` value on a `NOT NULL` column is rejected with `422`.

## Record triggers

Register host lifecycle hooks on any table via `SpApiRegistry::record_trigger`:

```rust
reg.record_trigger("plans", PlanTrigger);
```

Triggers implement `sp_api_rust::triggers::RecordTrigger` and run inside the write transaction in registration order; returning an error (such as `SpApiError::validation(...)`) rolls the transaction back. Implement the `*_with_context` methods (e.g. `before_create_with_context`, `before_update_with_context`) to inspect `TriggerContext` (`actor_id`, `tenant_id`, and `current` row before update/delete/restore).

## Publishing events outside CRUD routes

When an RPC handler or application service writes directly via SQL, call `ctx.records().publish_event(...)` (or `publish_event_without_audit(...)` if the caller already wrote its own audit row) after the transaction commits to run permission cache flush, webhook redaction and dispatch, query-cache invalidation, and realtime broadcast:

```rust
ctx.records()
    .publish_event(
        "sprints",
        PublishAction::Updated,
        Some(before),
        Some(after),
        &ctx.write_options(),
    )
    .await?;
```

## Related Docs

- [Apply request filters](/guide/api-apply-request-filters)
- [Filter operators](/guide/api-filter-operators)
- [CRUD operations](/guide/api-crud-operations)
- [Record tenancy](/guide/record-tenancy)
