# Project context

`sp-api-rust` is a native `laravel-rust` library crate that rewrites the PHP package `sopheak/sp-laravel-api`: config-driven CRUD API, `{ success, error_code, data, meta }` envelope, tenancy, bulk/RPC, permissions, audit, webhooks, attachments, OpenAPI, MCP. Existing JS/Dart/Flutter clients must work unchanged.

- Stack: Rust edition 2024, `rust-version 1.99`, `laravel-rust 0.1` (opt-in features), DBs via `laravel::db` (Postgres, MySQL/MariaDB, SQLite).
- Contract owners: `../sp-laravel-api` (PHP) and `../sp-nodejs/sp-laravel-api-js`. They beat the Rust docs on any conflict.
- Spec: `../../docs/rust/api-rust/` (`wire-contract`, `schema-and-query-engine`, `modules-and-cli`, `services-and-helpers`, `stories`). Plans: `../../docs/superpowers/plans/2026-12-02-spapi-*.md`. CRM space: SPAPI.
- Feature flags (Cargo): `crud`, `bulk`, `permissions`, `audit`, `webhooks`, `attachments`, `realtime`, `openapi`, `mcp`, `ai`, `exporters`, plus `testing` (contract/test harness only, never production).
- Repo map: `src/{config,envelope,error,helpers,provider}.rs`, `schema/` (TableSchema, registry), `query/` (parser, catalog, compiler, select, aggregates, cursor, relations, memory_eval), `crud/` (service, validation, nested, sanitize), `http/` (router, handlers, middleware), `modules/` (bulk, rpc), `auth/`, `triggers/`, `testing.rs`, `examples/contract_server.rs`, `tests/`, `database/migrations/`.
- `.superpowers/` (SDD ledgers/briefs) and `.claude/` local files are git-ignored scratch.
