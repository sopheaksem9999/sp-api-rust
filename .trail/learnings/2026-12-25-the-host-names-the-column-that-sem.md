---
title: "The host names the column that records who trashed a row, with its database type"
author: Sem
date: 2026-12-25
branch: spapi-184-deleter-column
id: l-b916f5ee
scope: repo
status: active
src: agent
touches:
  - CHANGELOG.md
  - docs/modules.md
  - docs/tables-and-schema.md
  - src/crud/pg_store.rs
  - src/crud/service.rs
  - src/crud/validation.rs
  - src/schema/mod.rs
  - tests/crud_writes.rs
  - tests/mcp_attachment_vectors.rs
  - tests/pg_store_live.rs
---

## Decided
A table option takes a full column definition for the deleter, independent of userstamps, and it is written in the same statement as the trash timestamp (SPAPI-184). The host overrides the built-in attachment tables to set it.
## Tried and ruled out
- A name-only environment setting: the column type decides how Postgres binds the actor id, so a name is not enough.
- Writing from an after-delete trigger on the host's own connection: the trashed row is not visible until commit.
## Watch out
The live Postgres store tests are ignored by default, and at this date all fail while loading their SQL fixture ("cannot insert multiple commands into a prepared statement"), so a normal test run says nothing about the SQL store.
In the code: `TableSchema::deleted_by_column` in src/schema/mod.rs; `run()` in tests/pg_store_live/mod.rs.
