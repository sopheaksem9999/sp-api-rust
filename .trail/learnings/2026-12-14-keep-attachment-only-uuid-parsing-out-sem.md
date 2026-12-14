---
title: Keep attachment-only UUID parsing out of MCP-only builds
author: Sem
date: 2026-12-14
branch: spapi-167-mcp-read-plan
id: l-bea61584
scope: repo
status: active
src: agent
touches:
  - src/modules/mcp/attachment_tools.rs
---

## Decided
Gate parse_uuid_arg on attachments because its callers are attachment operations and the optional uuid dependency belongs to that feature.

## Tried and ruled out
An MCP-only test build of the baseline failed in attachment_tools.rs with an unresolved uuid crate. Adding uuid to the MCP feature would compile code that MCP-only deployments never use.

## Watch out
Verify `cargo test --features mcp --test mcp` without enabling attachments as part of the MCP feature matrix.
