---
title: Attachment-specific exposure preserves the raw table restriction
author: Sem
date: 2026-12-13
branch: fix/mcp-attachment-tool-exposure
id: l-ed8a7771
scope: repo
status: active
touches:
  - CHANGELOG.md
  - docs/modules.md
  - src/modules/attachments/mod.rs
  - src/modules/mcp/attachment_tools.rs
  - src/modules/mcp/executor.rs
  - src/schema/mod.rs
  - tests/mcp_attachment_vectors.rs
---

## Decided
Use the attachment-specific setting in `src/modules/mcp/attachment_tools.rs` because upload and download tools enforce the file permission checks independently of generic CRUD.
## Tried and ruled out
Enabling generic exposure on `src/modules/attachments/mod.rs` would also expose the raw attachment table.
## Watch out
SPAPI-129 tests provider boot configuration. It does not change whether the catalog uses the table flag.
