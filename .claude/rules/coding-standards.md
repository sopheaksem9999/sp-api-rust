# Coding standards

- Rust 2024, `rustfmt` defaults, clippy clean with `-D warnings`. Prefer typed errors (`thiserror`) mapped to envelope codes; no `unwrap`/`expect` on request paths.
- TDD: write the failing test first. Integration tests in `tests/`, gated by feature where the module is optional. Assert on envelope shape and `error_code`, not just status.
- Behavior parity beats elegance: check the PHP implementation and JS client before choosing semantics (e.g. `like` wraps `%v%`, `cursor=0` is first page). Record deliberate deviations in `../../docs/rust/api-rust/` and as `Ruling:` lines in the SDD ledger.
- Security: never leak hidden/forbidden columns in errors (409 bodies, 422 messages); never trust client-supplied identity headers; harness-only code stays behind the `testing` feature.
- The crate is public-facing: no internal client or brand names in code, tests or docs.
- Git: branch per plan (`spapi-NN-...`), commit messages end with the co-author trailer; merge a finished ticket into `develop` and push `develop` when the next ticket starts; never `git pull`.
- Release: before merging to `main`, bump `version` in `Cargo.toml` and move the `CHANGELOG.md` `Unreleased` entries under that version, in a `chore(release): X.Y.Z` commit. A push to `main` then tags, releases and publishes to crates.io, so merge to `main` only when asked. A push to `develop` whose last commit touches `Cargo.toml` also publishes a beta.
- Update the matching spec doc in `../../docs/rust/api-rust/` and the CRM task when behavior or scope changes.
