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
- `laravel-rust` 0.3 (pulled in by the crate)
- One database feature: `sqlite` (default), `postgres` or `mysql`

## Install

Add the crate and the Cargo features you need:

```toml
[dependencies]
sp-api-rust = { git = "https://github.com/sopheaksem9999/sp-api-rust", features = ["crud", "bulk", "openapi", "audit"] }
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

Define a table in code and register it with the service provider, then add the provider to your application. This is the whole of a minimal `main.rs`:

```rust
use laravel::prelude::*;
use sp_api_rust::SpApiRustServiceProvider;
use sp_api_rust::schema::{ColumnDef, ColumnType, TableSchema};

fn api_provider() -> SpApiRustServiceProvider {
    SpApiRustServiceProvider::new(|registry| {
        registry.register_table(
            TableSchema::new("customers")
                .primary_key("id")
                .column(ColumnDef::new("name", ColumnType::String))
                .column(ColumnDef::new("total", ColumnType::Decimal).nullable(true))
                .searchable(["name"])
                .soft_deletes(true),
        );
    })
}

fn configure() -> laravel::foundation::ApplicationBuilder {
    Application::configure().with_providers(|providers| {
        providers.add(api_provider());
    })
}

fn run() -> std::process::ExitCode {
    configure().run()
}
```

Call `run()` from `fn main() -> ExitCode`. The same code is compiled by `tests/quick_start.rs`, and a test fails if this page and that file drift apart. The `customers` table needs a matching database table (a migration of yours, or an existing schema).

## First run

1. Add the crate and the features you need (above), and write `main.rs` as shown.
2. Set `DATABASE_URL` (and `SP_API_PREFIX` if you want something other than `api/v1`). Run `cargo run -- sp-api:setup` to see every key the crate reads.
3. `cargo run -- migrate` creates the package tables (permissions, audit and so on, for the features you enabled). Your own tables come from your migrations.
4. `cargo run -- sp-api:list-tables` should show `customers`; `cargo run -- sp-api:validate` should report no errors.
5. `cargo run -- serve` and send the request in [Make a first request](#make-a-first-request).

Starting from an existing database instead? Run `cargo run -- sp-api:generate-tables --dir src/record` and review the generated files (see below).

## Many tables: one folder each

Past a few tables, `registry.register_table` calls in one closure stop scaling. Keep `src/record/{name}/{name}_table.rs` per table and let `build.rs` discover them with `sp_api_rust::build_helpers` (feature `build-helpers`):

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

`src/record.rs` then includes the generated `records.rs` and exposes `register_records(registry)`, which you call from the provider closure in place of the inline `register_table`:

```text
src/record/customers/customers_table.rs   pub fn register_customers(registry: &mut SpApiRegistry)
src/record/orders/orders_table.rs         pub fn register_orders(registry: &mut SpApiRegistry)
```

Add `sp-api-rust` with the `build-helpers` and a database feature as a `[build-dependencies]` entry. See [Record folders and build discovery](/rust/record-discovery) for the full setup.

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
