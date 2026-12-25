---
title: "Modules"
description: "Permissions, audit, webhooks, attachments, realtime, OpenAPI, exporters, MCP and AI tools in sp-api-rust, with the Cargo feature each needs."
keywords:
  - permissions
  - audit
  - webhooks
  - attachments
  - realtime
  - openapi
  - mcp
  - ai tools
---

# Modules

Each module is a Cargo feature plus environment keys (see [Configuration](/rust/configuration)). The behaviour follows the PHP module of the same name unless noted. Links lead to the PHP page that documents the shared behaviour.

::: warning In-memory store
Audit, webhooks and attachments keep their rows in the in-memory record store the provider wires up. The migrations create SQL tables that nothing reads yet. See [Store requirements](/rust/store-requirements).
:::

## Permissions

Feature `permissions`. Built-in `sp_roles` and `sp_permissions` tables, hidden columns and own-records (`viewOwn`) scoping. Shared behaviour: [Built-in roles and permissions](/guide/feature-permission).

- `sp_roles` follows the PHP role: `guard_name` defaults to `api`, the slug `key` is unique per tenant, and a system role cannot be deleted (`403`).
- Includes and relation filters need `read` on the target table, and a target with `can_read = false` is refused with `403`. PHP checks neither.
- A committed write to the roles, permissions or their pivot tables flushes the permission cache.
- PostgreSQL RLS is defence in depth, not the only tenant filter. The policy is enabled without `FORCE`, so the table owner bypasses it: connect as a non-owner role. A connection with no tenant setting sees every row.

## Audit

Feature `audit`. Built-in read-only `sp_audit_logs` table; every create, update, delete, restore, upsert and bulk item is recorded with old and new values, user, tenant, request id, address and user agent. Shared behaviour: [Audit module](/features/audit-logging).

- Writes go through a queue by default; a failing queue never fails the write.
- Stored snapshots are capped at 64 KiB by default (`SP_AUDIT_MAX_PAYLOAD_BYTES`).
- A table can opt out with `disable_audit_log(true)`.
- Functions on the table: `stats`, `field-timeline` and `field-stats`. They need the `manage-audit-logs` permission.
- A plain read of the audit table returns only entries of entity types the caller may read.

## Webhooks

Feature `webhooks`. Tables `sp_webhook_endpoints`, `sp_webhook_subscriptions` and `sp_webhook_deliveries`; off until `SP_WEBHOOKS_ENABLED=true`. Shared behaviour: [Webhooks](/guide/module-webhooks).

- Deliveries are signed: `X-Webhook-Signature` is a hex HMAC-SHA256 of the exact body, sent with `X-Webhook-Event`.
- Endpoint URLs pass an SSRF check at write time and again at send time, with DNS pinned and redirects off.
- Failed deliveries (any non-2xx answer or transport error) are tried three times in all: retries come after 60 s and 300 s, then they stop.
- Per-tenant limits keep one busy tenant from starving others. Endpoint and subscription creation have per-tenant caps.
- Delivery rows are visible only to callers who can read the source table in full.

## Attachments

Feature `attachments`. Uploads, temporary files, folders and links, direct (presigned) and multipart upload, read-time resizing and `Range` requests. Shared behaviour: [Attachments module](/features/attachments).

- Storage is a host-provided driver; the image resizer is a host trait.
- `view`, `download` and `preview` support single `Range` requests (`206`, `416`).
- **Trash (soft deletes).** Set `SP_ATTACHMENTS_SOFT_DELETES=true` when your `sp_attachments` and `sp_attachment_folders` tables have a nullable `deleted_at` column (`deleted_by_id` and `trash_batch_id` are the host's own). Trashed rows then disappear from lists, folder reads, record-linked lists (a link to a trashed attachment is hidden with it), `view`, `download` and `preview` (404), and a CRUD delete trashes the row instead of removing it. Trashing keeps the stored file so the row can be restored; a permanent delete (`force_delete`) removes it, and the temp-file cleanup and failed-upload rollbacks always remove permanently. The host owns the migration and the trash, restore and purge routes. Off (the default), nothing changes. `sp_attachment_links` has no trash column.
- **Who trashed a file.** The built-in tables record no deleter. If yours have a column for it, register the table yourself (a host table of the same name wins) and name the column with its database type:

  ```rust
  let [files, folders, _links] = attachment_tables_with(tenant_column, true);
  let by = || ColumnDef::new("deleted_by_id", ColumnType::Uuid);
  tables.register_table(files.deleted_by_column(by()));
  tables.register_table(folders.deleted_by_column(by()));
  ```
- With `SP_ATTACHMENTS_REQUIRE_PERMISSION=true`, upload and link functions need `create:attachment`, and unlinking needs `delete:attachment`.
- A store that cannot seek only serves ranges that end within `SP_ATTACHMENTS_MAX_SERVE_MB`.

## Realtime

Feature `realtime`. Record events are published to Reverb or Pusher when `SP_BROADCAST_EVENTS=true` and the `REVERB_*` keys are set; a host can supply its own `Broadcaster`.

- Every authorised subscriber of a tenant channel sees all broadcast tables of that tenant, as in PHP. Use `SP_BROADCAST_TABLES` or `disable_broadcast` to narrow it.
- Hidden columns are stripped; `deleted` and `restored` events carry no row.
- There is no `/broadcasting/auth` route; authorize channels in the host.
- Publish failures are counted and never fail the request.

## OpenAPI, docs UI and exporters

Features `openapi` and `exporters`. Live OpenAPI 3.1, `llms.txt` and a Scalar UI at `/api-docs`, plus Bruno and Postman collection export. Shared behaviour: [API client exporters](/guide/module-api-clients).

- `SP_LARAVEL_API_DOCS_ENABLED=false` removes the docs routes entirely.
- Private docs make `/{api}/docs/*` answer `404` and require authentication for the OpenAPI JSON.
- The docs login blocks private addresses unless `APP_ENV` is `local` or `testing`.

## MCP and AI

Features `mcp` and `ai`. Shared behaviour: [MCP support](/guide/module-mcp) and [AI SDK](/guide/module-ai-sdk).

Two endpoints, both off by default:

- Schema: `POST /{api}/mcp/schema`, guarded by `SP_API_MCP_TOKEN`, exposes four `sp_api_*` schema tools.
- Data: `POST /{api}/mcp` and `POST /{api}/mcp/message`, with user bearer authentication. `GET /{api}/mcp/sse` answers `405` (the legacy SSE transport is not served, as in PHP). It exposes the schema tools plus `list_`, `read_`, `create_`, `update_` and `delete_` tools per table.

Exposure defaults are stricter than PHP: `SP_MCP_MODE=allowlist` shows only tables with `mcp(true)`, `SP_MCP_READ_ONLY=true` removes write tools, and the schema token must be at least 16 bytes.

### MCP read plans

`sp_api_run_plan` runs dependent generated reads under the same caller and tenant over Data MCP HTTP and stdio. Enable it with `SP_MCP_READ_PLAN_ENABLED=true` and set `SP_MCP_READ_PLAN_ALLOWLIST` to a comma-separated list such as `list_orders,read_orders`. The feature is off by default. Only eligible generated reads enter the allowlist. Schema MCP never registers the tool.

The optional limits use these environment variables:

| Setting | Default |
| --- | ---: |
| `SP_MCP_READ_PLAN_MAX_BYTES` | 16384 |
| `SP_MCP_READ_PLAN_MAX_DEPTH` | 24 |
| `SP_MCP_READ_PLAN_MAX_STEPS` | 8 |
| `SP_MCP_READ_PLAN_MAX_CALLS` | 8 |
| `SP_MCP_READ_PLAN_MAX_ROWS` | 100 |
| `SP_MCP_READ_PLAN_MAX_DURATION_MS` | 2000 |
| `SP_MCP_READ_PLAN_MAX_INTERMEDIATE_BYTES` | 131072 |
| `SP_MCP_READ_PLAN_MAX_RESULT_BYTES` | 32768 |

Out-of-range limits disable the plan tool. Each attempted inner read consumes a principal rate-limit charge. A request or batch message that was already charged uses that charge for its first read.

```json
{
  "version": 1,
  "steps": [
    {
      "id": "latest",
      "tool": "list_orders",
      "arguments": {"queryParams": {"limit": 1, "select": "id"}}
    },
    {
      "id": "order",
      "tool": "read_orders",
      "bindings": [{"target": ["id"], "step": "latest", "path": [0, "id"]}]
    }
  ],
  "output": {"step": "order", "op": "value", "path": ["status"]}
}
```

The result appears as structured content and compact JSON text. A list that reaches the row limit can be incomplete, so this example can return `{"version":1,"value":"open","complete":false,"incompleteSteps":["latest"]}`. Use a direct tool for relationship includes or pagination. A plan only accepts flat read arguments and can return a value, project fields, count rows, or count groups from its selected step.

The plan deadline drops a pending read future. If a database driver cannot interrupt the statement, set a database statement timeout for a hard bound on its execution.

### MCP attachment tools

Set `SP_MCP_ATTACHMENTS=true` (requires the `attachments` module to be enabled) to register ten attachment tools (`attachment_list`, `attachment_get`, `attachment_read`, `attachment_upload`, `attachment_create_upload_url`, `attachment_complete_upload`, `attachment_folder_list`, `attachment_folder_create`, `attachment_move`, `attachment_delete`), governed by attachment-specific exposure, `SP_MCP_READ_ONLY`, two-layer scopes (`mcp:read|mcp:write` plus `attachment:read|attachment:write`), and `view:attachment` / `create:attachment` / `update:attachment` / `delete:attachment` permissions.

Folders, move and delete:

- `attachment_folder_list` takes `name` (exact), `parent_id`, `limit` (1-100, default 25) and `cursor`; `attachment_folder_create` takes `name` and `parent_id`. Both return folders as `{id, name, parent_id, visibility, created_at}`.
- `attachment_move` takes `id` and `folder_id`; `folder_id` is required and `null` means the root.
- `attachment_delete` takes `id` and returns `{id, deleted}`. With `SP_ATTACHMENTS_SOFT_DELETES=true` the file is trashed and keeps its bytes and links; **without it the delete is permanent** and the links go too. A file linked to records needs `unlink` access to each one from the record authorizer (`attachment_authorizer`); one refusal keeps the file.
- Move and delete also need `view:attachment`, and another user's file is not found under own-records scoping.
- `attachment_upload` with `replace_old` and `folder_id` (no record) deletes the other files of that folder with the same file name, except linked ones. It needs `delete:attachment`. A copy that cannot be removed is left in place. The folder must exist. Only files already there when the upload starts are deleted, so parallel uploads of one name can leave two copies.

The built-in `sp_attachments` schema enables the dedicated tools while keeping generic MCP table access disabled. A host schema can set `.mcp_attachment_tools(false)` to disable these tools or use `.mcp_actions(...)` to narrow their available actions. Host schemas without an attachment-specific setting use the existing table exposure rules.

Known limits:
- Signed preview links returned by `attachment_read` for oversized files stay valid until their TTL expires and can be replayed within that window.
- Completion-token single-use tracking is per process (multi-instance deployments rely on shared state or unique `(disk, path)` constraints).
- Whole-object preview downloads are buffered in memory up to `max_serve_mb`; inline range reads in `attachment_read` read only the requested slice.

### Allowed origins

Browser requests to the HTTP endpoints carry an `Origin` header. A request from an origin that is not allowed gets `403` (JSON-RPC `-32000`) before authentication. Requests without `Origin` are not checked.

- `SP_MCP_ALLOWED_ORIGINS` empty: same host as the `Host` header, or a loopback origin.
- `SP_MCP_ALLOWED_ORIGINS` set, for example `https://app.example.com,https://admin.example.com`: exactly these origins and nothing else.

Set it when a single-page app on another origin calls MCP, or when a proxy rewrites `Host`. `sp-api:validate` warns when MCP is on over HTTP with an empty list.

### AI record tools

`RecordTools` wraps the same catalog for in-process agents. Writes that need approval answer `approval_required` until the host calls `handle_approved`. `RecordTools::schema(tables)` describes only the tables you hand it and never a table with `mcp(false)`.

## Related Docs

- [Configuration](/rust/configuration)
- [Console commands](/rust/console-commands)
- [Differences from PHP](/rust/differences-from-php)
