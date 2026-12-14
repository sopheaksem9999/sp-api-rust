---
title: "SP API for Rust"
description: "Overview of sp-api-rust, the native laravel-rust edition of sp-laravel-api: same envelope, filters, tenancy and client SDKs, with a Rust-first setup."
keywords:
  - sp-api-rust
  - laravel-rust
  - rust api
  - dynamic crud
  - wire compatible
---

# SP API for Rust

`sp-api-rust` is the native [`laravel-rust`](https://laravel.com/rust/docs) edition of `sopheak/sp-laravel-api`. You declare table schemas in Rust and the crate serves the same config-driven REST API as the PHP package: the response envelope, PostgREST-style filters, cursor pagination, tenant isolation, audit, webhooks, attachments, realtime, OpenAPI and MCP.

The same JavaScript, Dart and Flutter clients work against the PHP and the Rust backend. The PHP package and the JS client own the contract. Where the Rust crate differs, the difference is listed in [Differences from PHP](/rust/differences-from-php).

::: warning Pre-release
The crate is at `0.2.1`. Only the in-memory record store exists, so it is not ready for production data. See [Store requirements](/rust/store-requirements).
:::

## PHP and Rust at a glance

| Topic | PHP (`sp-laravel-api`) | Rust (`sp-api-rust`) |
| --- | --- | --- |
| Tables | Config arrays, attributes or a `record` command | `TableSchema` builder registered in the service provider |
| Envelope | `{ success, error_code, data, meta }` | Same |
| Filters and includes | PostgREST-style operators | Same |
| Pagination | Offset and cursor | Cursor only (`page` is `422`) |
| Tenancy | `X-Tenant-ID` | Same |
| Console prefix | `sp-laravel-api:` | `sp-api:` |
| Environment keys | `SP_LARAVEL_API_*` | Mostly `SP_*` (some PHP names kept as aliases) |
| Feature switches | Config flags | Cargo features plus environment flags |
| Record store | Eloquent / database | In-memory store only today |

## The shared contract

These pages are not repeated here. They describe both backends:

- Request filters and operators: [Apply request filters](/guide/api-apply-request-filters), [Filter operators](/guide/api-filter-operators)
- Pagination and cursors: [Pagination module](/guide/module-pagination)
- Errors and the error-code taxonomy: [Error responses](/guide/api-errors-rate-security)
- Tenancy and the `X-Tenant-ID` header: [Record tenancy](/guide/record-tenancy)
- CRUD, bulk and nested writes: [CRUD operations](/guide/api-crud-operations)
- Client SDKs for JavaScript, Dart and Flutter: [Client SDKs](/sp-laravel-api-front)

## Where to go next

1. [Getting started](/rust/getting-started): requirements, install and the first table.
2. [Tables and schema](/rust/tables-and-schema): columns, relations and per-table switches.
3. [Configuration](/rust/configuration): every environment key.
4. [Record folders and build discovery](/rust/record-discovery): one folder per table.
5. [Console commands](/rust/console-commands): the `sp-api:*` commands.
6. [Modules](/rust/modules): permissions, audit, webhooks, attachments, realtime, OpenAPI and MCP.
7. [Store requirements](/rust/store-requirements) and [Differences from PHP](/rust/differences-from-php).

## Related Docs

- [PHP package architecture](/getting-started/architecture)
- [Differences from PHP](/rust/differences-from-php)
