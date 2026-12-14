---
title: "Console Commands"
description: "The sp-api:* console commands of sp-api-rust: setup, validate, export, cleanup, RLS and the MCP stdio server."
keywords:
  - console commands
  - sp-api
  - validate
  - export openapi
  - clean audit logs
  - mcp stdio
---

# Console Commands

The provider registers these commands. The PHP package uses the prefix `sp-laravel-api:`; here the canonical prefix is `sp-api:`, and every command shared with PHP also answers to its `sp-laravel-api:<name>` name (hidden clap aliases), so scripts and runbooks written for PHP keep working. `sp-laravel-api:generate-all-configs` and `sp-laravel-api:generate-record-tables-from-db` are aliases of `sp-api:generate-tables`. Rust-only commands (`sp-api:clean-webhook-deliveries`) have no alias. The old `sp-api-rust:` prefix is not kept as an alias. Output names settings, tables and counts, never environment values, connection strings or tokens.

Examples use `cargo run --` as the console entry point; use whatever starts your application's console.

| Command | Feature | Description |
| --- | --- | --- |
| `sp-api:setup [--force]` | core | Prints the environment keys and next steps. Publishes nothing; `--force` is accepted and ignored |
| `sp-api:validate [--fix]` | core | Checks configuration and registered tables. Exit code `1` on errors; `--fix` is accepted and ignored |
| `sp-api:make-table {name} [--table T] [--tenant] [--soft-deletes] [--force] [--dir DIR]` | core | Creates `src/record/{name}/{name}_table.rs` with `register_{name}`. Aliases `sp-api:record`, `sp-api:make-record-table`. See [Record folders](/rust/record-discovery) |
| `sp-api:generate-tables [--connection C] [--table T] [--output FILE \| --dir DIR] [--force]` | core | Reads the database and prints `TableSchema` source; with `--dir` writes one folder per table (skips existing files unless `--force`) |
| `sp-api:list-tables` | core | Lists key, table, permission name, auth read/write, soft delete and tenant |
| `sp-api:export-openapi [--output FILE] [--format json\|yaml] [--pretty]` | `openapi` | Writes the OpenAPI specification file (default `SP_LARAVEL_API_OPENAPI_OUTPUT`) |
| `sp-api:export-bruno` | `exporters` | Exports a Bruno collection |
| `sp-api:export-postman` | `exporters` | Exports a Postman collection |
| `sp-api:clean-audit-logs` | `audit` | Deletes audit rows past retention |
| `sp-api:clean-temp-attachments [--minutes N]` | `attachments` | Deletes expired temporary attachments. Also runs on a five-minute schedule |
| `sp-api:clean-webhook-deliveries` | `webhooks` | Deletes old terminal delivery rows (Rust-only) |
| `sp-api:cache:status [table] [--tenant ID]` | core | Shows query cache namespace versions for the tenant you pass |
| `sp-api:enable-pgsql-rls` | core | Enables Postgres row level security policies (refuses other databases) |
| `sp-api:mcp` | `mcp` | Runs the MCP server over stdio |

## Validate

`sp-api:validate` checks pagination, bulk and tenant settings, that registered tables declare the columns they refer to, and that relation targets are registered. It also warns when:

- audit is on with `SP_AUDIT_RETENTION_DAYS=0`
- MCP is enabled over HTTP with an empty `SP_MCP_ALLOWED_ORIGINS`
- realtime publishes over plain `http` to a non-loopback host
- `SP_BROADCAST_EVENTS` is on but no transport is configured

It does not compare columns or indexes with a live database.

## Retention commands

```bash
cargo run -- sp-api:clean-audit-logs --dry-run
cargo run -- sp-api:clean-audit-logs --days 90 --batch-size 500
cargo run -- sp-api:clean-webhook-deliveries --dry-run
```

Both accept `--dry-run`, `--force`, `--days N` and `--batch-size N` (`1..=10000`, default `1000`). The command never prompts: pass `--dry-run` to preview or `--force` to delete, otherwise it exits with an error. `--days` overrides the retention setting; a zero or missing retention is an error. They cover all tenants and delete in bounded batches. The webhook command removes only terminal rows (`success`, `failed`, `dropped`), never pending ones.

`sp-api:clean-audit-logs` runs against PostgreSQL when `SP_API_RECORD_STORE=postgres`; against the in-memory store (and for `sp-api:clean-webhook-deliveries`), it refuses to run unless the host has acknowledged that with `SpApiRegistry::acknowledge_in_memory_store()`. See [Store requirements](/rust/store-requirements).

## PostgreSQL RLS

`sp-api:enable-pgsql-rls` accepts `--connection`, `--dry-run` and repeated `--table`. It refuses non-PostgreSQL connections, applies every table in one transaction (all or none) and is idempotent. It runs `ENABLE ROW LEVEL SECURITY` and never `FORCE ROW LEVEL SECURITY`; see [Modules](/rust/modules#permissions) for what that means. Run it again after upgrading from 0.2.0 to replace the older `tenant_isolation` policy, which fails on a reused connection (SPAPI-92).

## MCP over stdio

```bash
cargo run -- sp-api:mcp --principal user-42 --tenant tenant-123
cargo run -- sp-api:mcp --schema-only
```

The data server needs `--principal` (1 to 128 printable characters, no whitespace; anything else fails closed). `--tenant` sets the tenant and `--schema-only` serves only the schema tools. The matching `SP_API_MCP_ENABLED` or `SP_RECORD_MCP_ENABLED` flag must be on.

## Not ported

The PHP `agent`, `boost` and `make-mcp-*` commands (PHP-only: Laravel for Rust has no Laravel Boost; the framework ships `AGENTS.md`, `CLAUDE.md` and `.agents/skills/`), the other `make:*` generators and the column sync and migration helpers have no Rust counterpart. See [Differences from PHP](/rust/differences-from-php).

## Related Docs

- [Configuration](/rust/configuration)
- [Modules](/rust/modules)
