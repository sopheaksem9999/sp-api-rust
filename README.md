# sp-api-rust

Config-driven REST API crate for [Laravel Rust](https://laravel.com/rust/docs): declarative `TableSchema` CRUD endpoints, standardized response envelopes, multi-tenant isolation, PostgREST-style filtering, cursor keyset pagination, bulk/RPC operations, OpenAPI 3.1 + Scalar UI, permissions/RLS, audit logs, webhooks, attachments, realtime broadcasts, and MCP/AI tools.

It is the Rust counterpart of [`sopheak/sp-laravel-api`](https://packagist.org/packages/sopheak/sp-laravel-api) and speaks the same wire contract, so the existing JavaScript, Dart, and Flutter client SDKs work against both backends.

- **Crate:** [crates.io/crates/sp-api-rust](https://crates.io/crates/sp-api-rust)
- **API Docs:** [docs.rs/sp-api-rust](https://docs.rs/sp-api-rust)
- **Repository:** [github.com/sopheaksem9999/sp-api-rust](https://github.com/sopheaksem9999/sp-api-rust)
- **Documentation:** [sp-laravel-api-docs.vercel.app](https://sp-laravel-api-docs.vercel.app/)
- **PHP package (contract owner):** [packagist.org/packages/sopheak/sp-laravel-api](https://packagist.org/packages/sopheak/sp-laravel-api)
- **JavaScript / TypeScript SDK:** [`@sokpheak/sp-laravel-api`](https://www.npmjs.com/package/@sokpheak/sp-laravel-api)
- **Dart / Flutter SDK:** [`sp_laravel_api`](https://pub.dev/packages/sp_laravel_api)

---

## Requirements

- **Rust:** 1.99+ (edition 2024)
- **laravel-rust:** 0.3

## Installation

Add `sp-api-rust` to your `Cargo.toml`:

```toml
[dependencies]
sp-api-rust = "0.2"
```

Default features enable `sqlite`, `crud`, `bulk`, and `openapi`. To select PostgreSQL or MySQL/MariaDB and opt-in modules:

```toml
[dependencies]
sp-api-rust = { version = "0.2", default-features = false, features = ["postgres", "crud", "bulk", "openapi", "permissions", "audit"] }
```

### Cargo Features

| Feature | What it provides | Default |
|---|---|---|
| `crud` | `TableSchema` registry, `GET`/`POST`/`PUT`/`PATCH`/`DELETE`, soft delete/restore/force delete, atomic `upsert`, nested writes, optimistic concurrency (`If-Match`, `409`) | Yes |
| `bulk` | `/bulk` and typed bulk routes (`bulk_max`), global and table RPC functions | Yes |
| `openapi` | OpenAPI 3.1 spec, `llms.txt`, Scalar UI, and `sp-api:export-openapi` | Yes |
| `sqlite` | SQLite database support via `laravel-rust/database-sqlite` | Yes |
| `postgres` | PostgreSQL database support via `laravel-rust/database-postgres` (includes `PgRecordStore`) | No |
| `mysql` | MySQL/MariaDB database support via `laravel-rust/database-mysql` | No |
| `permissions` | Roles/permissions tables, hidden columns, own-records (`viewOwn`) scoping, Postgres RLS helper | No |
| `audit` | `sp_audit_logs` with old/new diffs, bounded queue, retention command | No |
| `webhooks` | HMAC-signed outgoing deliveries, SSRF guard, retries, per-tenant fairness | No |
| `attachments` | Direct (presigned) and multipart uploads, folders, byte-range requests, image resizing hook | No |
| `realtime` | Reverb/Pusher broadcasts of record events | No |
| `mcp` | MCP server over HTTP and stdio | No |
| `ai` | AI record/schema tools (enables `mcp`) | No |
| `exporters` | Bruno and Postman collection exporters (enables `openapi`) | No |
| `full` | Enables all database drivers and all production modules | No |

> `testing` enables the in-process contract harness (`sp_api_rust::testing`) and is intended for tests/examples only, not production builds.

---

## Quick Start

Define your tables and register `SpApiRustServiceProvider`:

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

Relations use `RelationDef::new(name, RelationKind::HasMany, target_table, foreign_key, owner_key)`; hidden columns, tenant column, version column, and own-records scoping are configured via builder methods on `TableSchema`.

Validate and run migrations in your application:

```bash
cargo run -- sp-api:setup      # prints environment keys and next steps
cargo run -- migrate
cargo run -- sp-api:validate   # validates configuration and registered tables
```

### Dynamic Endpoints

For each registered table, `sp-api-rust` mounts the standard REST routes under your configured API prefix:

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/{table}` | List with filtering, sorting, cursor pagination, aggregates, and `with=` includes |
| `GET` | `/{table}/{id}` | Retrieve one record |
| `POST` | `/{table}` | Create |
| `PUT` / `PATCH` | `/{table}/{id}` | Update (honours `If-Match`) |
| `DELETE` | `/{table}/{id}` | Delete (soft delete when enabled) |
| `POST` | `/{table}/upsert` | Atomically insert or update |
| `POST` | `/{table}/bulk` | Mixed batch operations |

### Querying & Response Envelope

```bash
curl "https://api.example.com/customers?status=eq.active&order=desc&per_page=15" \
  -H "Authorization: Bearer <token>" \
  -H "X-Tenant-ID: tenant-123"
```

```json
{
  "success": true,
  "error_code": 0,
  "data": [{ "id": 101, "name": "Acme Corp" }],
  "meta": {
    "cursor": null,
    "next_cursor": null,
    "total": 1,
    "direction": "desc"
  }
}
```

Pagination is cursor-only (passing `page` is rejected with `422` / error code `10004`).

---

## Console Commands (`sp-api:*`)

| Command | Description |
|---|---|
| `sp-api:setup` | Print environment keys and next steps |
| `sp-api:validate` | Validate configuration and registered tables |
| `sp-api:list-tables` | List registered tables |
| `sp-api:generate-tables` | Inspect database schema and generate `TableSchema` Rust source |
| `sp-api:cache:status` | Inspect query/schema cache status |
| `sp-api:enable-pgsql-rls` | Enable PostgreSQL row-level security policies |
| `sp-api:export-openapi` | Export the OpenAPI 3.1 specification |
| `sp-api:export-bruno` | Export a Bruno API client collection |
| `sp-api:export-postman` | Export a Postman API client collection |
| `sp-api:mcp` | Run the MCP server over stdio |
| `sp-api:clean-audit-logs` | Delete audit log rows past retention |
| `sp-api:clean-temp-attachments` | Delete expired temporary attachments |
| `sp-api:clean-webhook-deliveries` | Delete old webhook delivery rows |

---

## Docs UI Settings (`openapi` feature)

| Variable | Default | Meaning |
|---|---|---|
| `SP_LARAVEL_API_DOCS_ENABLED` | `true` | Set `false` to omit `/{api}/docs/*` and `/api-docs*` |
| `SP_LARAVEL_API_DOCS_PRIVATE` | `false` | Require authentication for `/api-docs/openapi.json` and return `404` for `/{api}/docs/*` |
| `SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS` | `false` | Dev/test only: allow docs login against loopback/private IPs (`APP_ENV=local\|testing`) |
| `SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS_IN_PRODUCTION` | `false` | Explicit opt-in to allow private-IP docs login outside local/testing |

Other modules (audit, attachments, webhooks, MCP, realtime, cache) are configured with `SP_*` environment variables mirroring `sopheak/sp-laravel-api`.

---

## Notes & Host Responsibilities

- **Record stores:** Includes `ActiveRecordStore` (in-memory) and `PgRecordStore` (PostgreSQL, behind the `postgres` feature).
- **Attachments:** Requires a host-provided storage/S3 driver and optional image resizer trait implementation.
- **MCP over HTTP:** Rejects cross-origin browser requests unless listed in `SP_MCP_ALLOWED_ORIGINS`.

---

## License

MIT
