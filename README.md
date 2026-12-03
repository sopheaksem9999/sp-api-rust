# sp-api-rust

Native [`laravel-rust`](https://laravel.com/rust/docs) rewrite of `sopheak/sp-laravel-api`: config-driven CRUD API with the `{ success, error_code, data, meta }` envelope, PostgREST-style filters, cursor pagination, tenancy, bulk/RPC, permissions and more. Wire-compatible with the existing JS, Dart and Flutter clients.

**Status:** work in progress, tracked in the CRM SPAPI space. Done so far: crate foundation, envelope/errors, table registry, filter/query engine, select/search/aggregates, cursor pagination, CRUD writes with optimistic concurrency, bulk/RPC, list endpoint and the Phase 1 JS contract gate.

## Develop

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo run --example contract_server -- --port 18080   # harness for the client contract suites
```

## Features

`crud` `bulk` `permissions` `audit` `webhooks` `attachments` `realtime` `openapi` `mcp` `ai` `exporters` (`testing` is for the contract harness only).

### Docs UI settings (feature `openapi`)

| Variable | Default | Meaning |
| --- | --- | --- |
| `SP_LARAVEL_API_DOCS_ENABLED` | `true` | `false` leaves out `/{api}/docs/*` and `/api-docs*` (Rust-only switch; PHP always mounts them). |
| `SP_LARAVEL_API_DOCS_PRIVATE` | `false` | Private docs: `/{api}/docs/*` answer 404, `/api-docs/openapi.json` needs an authenticated caller. |
| `SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS` | `false` | Development only: lets the docs login reach loopback/private addresses. Ignored unless `APP_ENV` is `local` or `testing`. |
| `SP_LARAVEL_API_DOCS_ALLOW_PRIVATE_IPS_IN_PRODUCTION` | `false` | Explicit opt-in that keeps the switch above effective elsewhere. An `http://` login URL sends credentials in clear text. |

## Docs

Specification: `docs/rust/api-rust/` in the workspace root. Agent/contributor rules: [`CLAUDE.md`](CLAUDE.md) and `.claude/rules/`. The PHP package and the JS client define the contract.
