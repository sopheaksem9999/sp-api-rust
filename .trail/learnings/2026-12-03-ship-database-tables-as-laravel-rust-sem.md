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
---

## Decided
The crate's tables are created with laravel-rust's own migration system (schema builder), not hand-written .sql files. Check the laravel-rust docs for a framework facility before hand-rolling one; plan stubs can name the wrong mechanism.

## Tried and ruled out
A raw .sql migration file taken straight from the plan stub's file list. The user pointed out laravel-rust has its own migrations, and the SQL file was replaced.

## Watch out
Migrations are forward-only (no down), tracked by filename, and the directory must be watched by build.rs or new files are not picked up.

In the code: database/migrations/*.rs using tx.schema().create(..); registered in src/provider.rs with app.migrations().add(laravel::db::migrations!("database/migrations")); build.rs emits cargo::rerun-if-changed=database/migrations. Docs: https://laravel.com/rust/docs/migrations
