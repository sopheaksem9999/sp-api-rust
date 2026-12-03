---
title: "Ship database tables as laravel-rust Rust migrations, never raw SQL files"
author: Sem
date: 2026-12-03
branch: spapi-31-permissions-rls
id: l-c0ac53e7
scope: repo
status: active
src: agent
touches:
  - build.rs
  - src/provider.rs
  - src/crud/service.rs
  - src/modules/bulk.rs
  - src/modules/rpc.rs
---

## Decided
The crate's tables are created with laravel-rust's own migration system (schema builder), not hand-written .sql files. Check the laravel-rust docs for a framework facility before hand-rolling one; plan stubs can name the wrong mechanism.
Follow PHP: holding the viewOwn permission for a table restricts the caller to rows they own; only a super admin is exempt. The plan's "bypass permission" does not exist in PHP, so it was not built. Access checks (nested writes, includes, own-records) run inside the record service when the HTTP layer opts in, so every row the service actually writes is checked, not a copy the handler parsed.

## Tried and ruled out
A raw .sql migration file taken straight from the plan stub's file list. The user pointed out laravel-rust has its own migrations, and the SQL file was replaced.
Checking nested writes in the bulk handler: it unwrapped the payload differently from the service, so a relation named like an envelope key skipped the check.

## Watch out
Migrations are forward-only (no down), tracked by filename, and the directory must be watched by build.rs or new files are not picked up.

In the code: database/migrations/*.rs using tx.schema().create(..); registered in src/provider.rs with app.migrations().add(laravel::db::migrations!("database/migrations")); build.rs emits cargo::rerun-if-changed=database/migrations. Docs: https://laravel.com/rust/docs/migrations
Any path that loads a row before authorizing (record RPC preload, upsert conflict lookup across tenants, soft-deleted rows) can leak or overwrite another user's row. Check ownership on every match, not the first. Hand-built HTTP routes must set the opt-in access flag. Tenant context for Postgres RLS must be transaction-local on pooled connections.

In the code: src/auth/, src/crud/service.rs (enforce_access), src/modules/bulk.rs, src/modules/rpc.rs; PHP reference sp-laravel-api src/Utilities/OwnRecordsScope.php.
