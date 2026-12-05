# SP API for Laravel Rust

`sp-api-rust` is the native [`laravel-rust`](https://laravel.com/rust/docs) edition of [`sopheak/sp-laravel-api`](https://packagist.org/packages/sopheak/sp-laravel-api): a config-driven REST API crate that replaces repetitive handlers and hand-written query code with declarative table schemas, and returns the same standardized responses, tenant isolation and audit trail as the PHP package.

The crate owns API infrastructure, endpoint resolution, query filtering and audit logging. Your application defines the table schemas, business rules, custom functions and authorization policies.

It is wire-compatible with the existing JS, Dart and Flutter client SDKs: the same clients work against the PHP and the Rust backend. The PHP package and the JS client own the contract; where this crate differs, the difference is listed in the docs.

Links:
- **Documentation:** [sp-laravel-api-docs.vercel.app](https://sp-laravel-api-docs.vercel.app/) with the Rust section at [sp-laravel-api-docs.vercel.app/rust/](https://sp-laravel-api-docs.vercel.app/rust/)
- **PHP package (contract owner):** [packagist.org/packages/sopheak/sp-laravel-api](https://packagist.org/packages/sopheak/sp-laravel-api)
- **Dart / Flutter SDK:** [pub.dev/packages/sp_laravel_api](https://pub.dev/packages/sp_laravel_api)
- **JavaScript / TypeScript SDK:** [npmjs.com/package/@sokpheak/sp-laravel-api](https://www.npmjs.com/package/@sokpheak/sp-laravel-api)

> **Status:** pre-release (`0.2.1`), tracked in the CRM SPAPI space. Only the in-memory record store exists so far; a SQL store is not built yet, so the crate is not ready for production data. See [Known limits](#known-limits).

---

## Features

| Feature | What it provides | Cargo feature | Default |
|---|---|---|---|
| **Config-driven CRUD** | `TableSchema` registry; `GET`, `POST`, `PUT`/`PATCH`, `DELETE`, soft delete / restore / force delete, atomic `upsert`, nested writes, optimistic concurrency (`If-Match`, `409`) | `crud` | Yes |
| **Standardized envelope** | `{ success, error_code, data, meta }`, `X-Request-ID`, the PHP error-code taxonomy | core | Yes |
| **Multi-tenant isolation** | `X-Tenant-ID` scopes queries, includes, bulk operations and caches | core | Yes |
| **Query engine** | PostgREST-style filters, search, sorting, `select=`/`with=` includes, aggregates, cursor-only keyset pagination | core | Yes |
| **Bulk & RPC** | `/bulk` and typed bulk routes (`bulk_max`), global and table RPC functions | `bulk` | Yes |
| **OpenAPI & docs UI** | OpenAPI 3.1, `llms.txt`, Scalar UI | `openapi` | Yes |
| **Permissions & scoping** | roles/permissions tables, hidden columns, own-records (`viewOwn`) scoping, Postgres RLS helper | `permissions` | Opt-in |
| **Audit logging** | `sp_audit_logs` with old/new diffs, bounded queue, retention command | `audit` | Opt-in |
| **Outgoing webhooks** | HMAC-signed deliveries, SSRF guard, retries, per-tenant fairness | `webhooks` | Opt-in |
| **Attachments** | uploads, direct (presigned) and multipart, folders, range requests, image resizing hook | `attachments` | Opt-in |
| **Realtime** | Reverb/Pusher broadcasts of record events | `realtime` | Opt-in |
| **MCP & AI tools** | MCP server over HTTP and stdio, AI record tools | `mcp`, `ai` | Opt-in |
| **API client exporters** | Bruno and Postman collections | `exporters` | Opt-in |

Databases: SQLite, PostgreSQL and MySQL/MariaDB through `laravel-rust` (`sqlite`, `postgres`, `mysql` features). `testing` is for the contract harness only; never enable it in production builds.

---

## Quick Start

### Requirements
- **Rust:** 1.99+ (edition 2024)
- **laravel-rust:** 0.1

### Installation

Add the crate and the features you need:

```toml
[dependencies]
sp-api-rust = { git = "<repository-url>", features = ["crud", "bulk", "openapi", "audit"] }
```

Then register the service provider with your tables, and run the setup and validation commands:

```bash
cargo run -- sp-api:setup      # print the environment keys and next steps (publishes nothing)
cargo run -- migrate
cargo run -- sp-api:validate   # check the configuration
```

(Replace `cargo run --` with however you invoke your application's console.)

---

## Configuration Example

Define a table in code and register it with the provider:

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

Relations use `RelationDef::new(name, RelationKind::HasMany, target_table, foreign_key, owner_key)`; hidden columns, the tenant column, the version column and own-records scoping are further builder methods on `TableSchema`.

### Dynamic endpoints generated

For a registered table the crate serves the same routes as the PHP package (under your configured API prefix):

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/{table}` | List with filtering, sorting, cursor pagination and includes |
| `GET` | `/{table}/{id}` | Retrieve one record |
| `POST` | `/{table}` | Create |
| `PUT` / `PATCH` | `/{table}/{id}` | Update (honours `If-Match`) |
| `DELETE` | `/{table}/{id}` | Delete (soft delete when enabled) |
| `POST` | `/{table}/upsert` | Atomically insert or update |
| `POST` | `/{table}/bulk` | Mixed batch operations |

### Querying

```bash
curl "https://api.example.com/customers?status=eq.active&order=desc&per_page=15" \
  -H "Authorization: Bearer <token>" \
  -H "X-Tenant-ID: tenant-123"
```

### Standard response structure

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

Pagination is cursor-only (as in the PHP package's cursor mode); `page` is rejected with `422` / `10004`. Exact `meta` keys and headers (`X-Total-Count`, `X-Cursor`) are in `docs/rust/api-rust/wire-contract.md` of the workspace.

---

## Console commands

| Command | Description |
|---|---|
| `sp-api:setup` | Print the environment keys and next steps (publishes nothing) |
| `sp-api:validate` | Validate the configuration and tables |
| `sp-api:list-tables` | List registered tables |
| `sp-api:export-openapi` | Export the OpenAPI specification file |
| `sp-api:export-bruno` | Export a Bruno API client collection |
| `sp-api:export-postman` | Export a Postman API client collection |
| `sp-api:mcp` | Run the MCP server over stdio |
| `sp-api:enable-pgsql-rls` | Enable Postgres row level security policies |
| `sp-api:clean-audit-logs` | Delete audit rows past retention |
| `sp-api:clean-temp-attachments` | Delete expired temporary attachments |
| `sp-api:clean-webhook-deliveries` | Delete old webhook delivery rows (Rust-only) |

PHP also has `record`, `agent` and `boost` commands; these are not ported.

---

## Docs UI settings (feature `openapi`)

| Variable | Default | Meaning |
| --- | --- | --- |
| `SP_LARAVEL_API_DOCS_ENABLED` | `true` | `false` leaves out `/{api}/docs/*` and `/api-docs*` (Rust-only switch; PHP always mounts them). |
| `SP_LARAVEL_API_DOCS_PRIVATE` | `false` | Private docs: `/{api}/docs/*` answer 404, `/api-docs/openapi.json` needs an authenticated caller. |
| `SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS` | `false` | Development only: lets the docs login reach loopback/private addresses. Ignored unless `APP_ENV` is `local` or `testing`. |
| `SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS_IN_PRODUCTION` | `false` | Explicit opt-in that keeps the switch above effective elsewhere. An `http://` login URL sends credentials in clear text. |

Other settings (audit, attachments, webhooks, MCP, realtime, cache) use `SP_*` environment variables that mirror the PHP package's config keys.

---

## Known limits

- Only the in-memory record store exists. A SQL store must meet the requirements in the workspace docs ("SQL store requirements", canonical datetime text, tenant context first in the transaction).
- `clean-audit-logs` refuses to run against the in-memory store unless acknowledged.
- Attachments need a host-provided storage driver; the image resizer and S3 driver are host traits.
- MCP over HTTP rejects browser requests from other origins unless `SP_MCP_ALLOWED_ORIGINS` lists them.

See [`CHANGELOG.md`](CHANGELOG.md) for behaviour changes.

---

## Development

```bash
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
cargo run --example contract_server -- --port 18080   # harness for the client contract suites
```

Specification: `docs/rust/api-rust/` in the workspace root. Contributor rules: [`CLAUDE.md`](CLAUDE.md) and `.claude/rules/`.

---

## License

MIT.
