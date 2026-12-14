---
title: "Differences from PHP"
description: "Where sp-api-rust deliberately differs from sp-laravel-api: stricter defaults, Rust-only settings, behaviours ruled to match PHP, and what is not ported."
keywords:
  - php parity
  - differences
  - not ported
  - rulings
  - cursor pagination
  - mcp
---

# Differences from PHP

The PHP package and the JS client own the wire contract, and the Rust crate follows them. The differences below fall into four groups: the Rust surface, stricter defaults, behaviour kept the same as PHP on purpose, and features that are not ported.

## Rust surface

- Console commands use the prefix `sp-api:` instead of `sp-laravel-api:`. Every shared command also accepts the PHP `sp-laravel-api:<name>` form as an alias (`generate-all-configs` and `generate-record-tables-from-db` resolve to `sp-api:generate-tables`); `sp-api:` is the canonical name shown in listings.
- Settings are `SP_*` environment keys; a few PHP names stay as aliases (the `SP_LARAVEL_API_WEBHOOKS_*` keys). See [Configuration](/rust/configuration).
- `sp-api:make-table` (aliases `record`, `make-record-table`) scaffolds a table file in the folder layout instead of a PHP config array; see [Record folders](/rust/record-discovery).
- Tables are declared with the `TableSchema` builder, and modules are Cargo features.
- Pagination is cursor only. `page` is rejected with `422` and `error_code` `10004`.
- `sp-api:clean-webhook-deliveries`, `SP_LARAVEL_API_DOCS_ENABLED` and the per-tenant webhook caps have no PHP counterpart.
- Only the in-memory record store exists. See [Store requirements](/rust/store-requirements).

## Stricter than PHP

- **Includes and relation filters** need `read` on the target table and refuse a target with `can_read = false` (`403`). PHP checks neither. A host that includes a write-only child table must give it a readable endpoint or stop including it.
- **MCP exposure**: `SP_MCP_MODE` defaults to `allowlist` (PHP: `all`), writes are removed by default, the schema token must be at least 16 bytes with no `local` bypass, unknown tool arguments are refused, and error messages never echo client input.
- **MCP browser origins**: a disallowed `Origin` is `403` (`SP_MCP_ALLOWED_ORIGINS`).
- **Audit defaults**: audit, queueing and diff-only storage are on by default (PHP: off). Snapshots are capped at 64 KiB, and backpressure is bounded and counted rather than silent. Reading the audit trail through the API is filtered to entity types the caller may read.
- **Webhooks**: client-supplied ids on endpoints and subscriptions are refused (`422`); deleting an endpoint deletes its subscriptions; delivery rows are hidden from callers who cannot read the source table in full; endpoint URLs are checked again at send time with DNS pinned.
- **Docs UI**: the private-address switch for the docs login is ignored outside `local` and `testing` unless explicitly kept on.
- **Roles**: deleting a system role is `403` (PHP raises an unhandled error).

## Kept the same as PHP

These were ruled as PHP even where a stricter choice was possible:

- The token-guarded MCP schema endpoint describes the whole REST surface; `mcp_actions` narrows only what the data MCP and in-process agents are told.
- MCP protocol version `2024-11-05` only, and notifications answer `204` (the MCP specification says `202`).
- A caller can change `created_by_id` on update. It never reaches a row it does not own.
- An upsert whose keys match a row the caller does not own answers `403`, so a caller learns that the key exists.
- Realtime events reach every authorised subscriber of a tenant channel without per-user permission or own-records filtering.
- RLS is enabled without `FORCE`, and a missing tenant setting sees every row.
- Webhook ports are not restricted unless `SP_WEBHOOKS_ALLOWED_PORTS` is set. The signature has no prefix or timestamp, so existing verifiers keep working.
- `is_system` stays client-settable on roles.

## Not ported

- Commands: `agent`, `boost` and the `make-mcp-*` generators are PHP-only. They exist to wire Laravel Boost, and Laravel for Rust has no Laravel Boost; the framework ships its own `AGENTS.md`, `CLAUDE.md` and `.agents/skills/` for coding agents, so the Rust crate has nothing to install. The other `make:*` generators, and the column sync and legacy-migration helpers.
- MCP: tools for RPC functions, the `McpTool`, resource and prompt extension hooks, the Laravel MCP driver, and `run_record_hooks` (hooks cannot be bypassed in Rust).
- Audit: encryption, IP hashing, archive and anonymisation settings, finance-specific `recap_entities` detail recaps, per-item (`items.*`) changes, and automatic auth events. Record auth events yourself through the audit service.
- Webhooks: a restored event, and delivery-id or timestamp headers.
- RPC result caching and per-table cache entry caps.

## Where the crate is still incomplete

Persistence for audit, webhooks and attachments waits for a SQL store. Attachments need a host-provided storage driver and image resizer.

## Related Docs

- [Error responses](/guide/api-errors-rate-security)
- [Pagination module](/guide/module-pagination)
- [Modules](/rust/modules)
- [Store requirements](/rust/store-requirements)
