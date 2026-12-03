# Claude Code Instructions — sp-api-rust

Entrypoint. Project context lives in `.claude/rules/`; read what your task needs:

- `.claude/rules/project-context.md` — what this crate is, contract owners, repo map, spec location
- `.claude/rules/architecture.md` — layers, write pipeline, query engine, store/transaction rules
- `.claude/rules/commands.md` — build / test / clippy / contract-gate commands
- `.claude/rules/coding-standards.md` — conventions, testing, git and security rules

## Working Rules
- **PHP wins.** `../sp-laravel-api` (and the JS client `../sp-nodejs/sp-laravel-api-js`) are the contract. If the Rust spec in `../../docs/rust/api-rust/` disagrees, follow PHP/JS and fix the doc.
- Any change to an envelope field, `error_code`, status, header, pagination `meta` or payload shape is a contract change: update `../../docs/rust/api-rust/wire-contract.md` and keep the JS contract gate green.
- Use laravel-rust facilities (schema-builder `.rs` migrations, provider `register`, `#[policy]`, etc.) before hand-rolling. No raw `.sql` migrations. Docs: https://laravel.com/rust/docs
- Small diffs, follow existing patterns, TDD (failing test first). Run the commands in `commands.md` before committing.
- Never `git pull` here (rewrote history once); merge locally, never push without being asked.
- Never read, print or commit `.env*`, tokens or keys.
- Track work in the CRM SPAPI space per `../../.agents/rules/task-tracking.md`; plans live in `../../docs/superpowers/plans/`.
