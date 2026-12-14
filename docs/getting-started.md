---
title: "Getting Started"
description: "Requirements, Cargo features, service provider registration and the first table for sp-api-rust."
keywords:
  - install
  - cargo features
  - service provider
  - table schema
  - setup
---

# Getting Started

## Requirements

- Rust 1.99 or newer (edition 2024)
- `laravel-rust` 0.1
- One database feature: `sqlite` (default), `postgres` or `mysql`

## Install

Add the crate and the Cargo features you need:

```toml
[dependencies]
sp-api-rust = { git = "<repository-url>", features = ["crud", "bulk", "openapi", "audit"] }
```

Default features are `sqlite`, `crud`, `bulk` and `openapi`. Everything else is opt-in:

| Cargo feature | Adds |
| --- | --- |
| `crud` | Config-driven CRUD routes, soft delete, upsert, nested writes |
| `bulk` | `/bulk` and typed bulk routes, global and table RPC functions |
| `openapi` | OpenAPI 3.1, `llms.txt`, Scalar docs UI |
| `exporters` | Bruno and Postman collection export (needs `openapi`) |
| `permissions` | Roles and permissions tables, hidden columns, own-records scoping |
| `audit` | `sp_audit_logs` and the retention command |
| `webhooks` | Signed outgoing webhooks |
| `attachments` | Uploads, folders, presigned and multipart upload |
| `realtime` | Reverb / Pusher broadcasts |
| `mcp`, `ai` | MCP server over HTTP and stdio, in-process AI record tools |
| `full` | Every feature and database driver |

`testing` is for the contract harness only. Never enable it in a production build.

## Register the provider

Define a table in code and register it with the service provider:

```rust
use sp_api_rust::SpApiRustServiceProvider;
use sp_api_rust::schema::{ColumnDef, ColumnType, TableSchema};

let provider = SpApiRustServiceProvider::new(|registry| {
    registry.register_table(
        TableSchema::new("customers")
            .primary_key("id")
            .column(ColumnDef::new("name", ColumnType::String))
            .column(ColumnDef::new("total", ColumnType::Decimal).nullable(true))
            .searchable(["name"])
            .soft_deletes(true),
    );
});
```

Register `provider` with your application the way you register any `laravel-rust` provider.

## Many tables: one folder each

Past a few tables, keep `src/record/{name}/{name}_table.rs` per table and let `build.rs` discover them with `sp_api_rust::build_helpers` (feature `build-helpers`):

```rust
// build.rs
fn main() -> Result<(), sp_api_rust::build_helpers::DiscoverError> {
    sp_api_rust::build_helpers::discover_records("src/record")
}
```

```bash
cargo run -- sp-api:make-table customers --tenant      # new table file
cargo run -- sp-api:generate-tables --dir src/record   # one file per existing database table
```

See [Record folders and build discovery](/rust/record-discovery) for the full setup.

## Set up and validate

```bash
cargo run -- sp-api:setup      # prints the environment keys and next steps
cargo run -- migrate
cargo run -- sp-api:validate   # checks configuration and tables
```

Replace `cargo run --` with however you invoke your application's console. `sp-api:setup` publishes nothing: configuration comes from the environment and migrations come from the provider.

## Make a first request

For a registered table the crate serves the same routes as the PHP package, under your API prefix (`SP_API_PREFIX`, default `api/v1`):

```bash
curl "https://api.example.com/api/v1/customers?order=desc&per_page=15" \
  -H "Authorization: Bearer <token>" \
  -H "X-Tenant-ID: tenant-123"
```

```json
{
  "success": true,
  "error_code": 0,
  "data": [{ "id": 101, "name": "Acme Corp" }],
  "meta": { "cursor": null, "next_cursor": null, "total": 1, "direction": "desc" }
}
```

Pagination is cursor only. Sending `page` is rejected with `422` and `error_code` `10004`.

## Related Docs

- [Tables and schema](/rust/tables-and-schema)
- [Configuration](/rust/configuration)
- [Error responses](/guide/api-errors-rate-security)
- [Pagination module](/guide/module-pagination)
