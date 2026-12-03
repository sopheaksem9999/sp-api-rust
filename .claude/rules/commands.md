# Commands (run in `projects/sp-api-rust`)

```bash
cargo test                                   # default features
cargo test --all-features                    # full surface (if it builds)
cargo test --test permissions_and_rls        # one integration test file
cargo clippy --all-targets -- -D warnings    # must be clean
cargo fmt --check
```

Contract gate (Phase 1): start the harness, then run the JS core suite against it.
```bash
cargo run --example contract_server -- --port 18080
# in ../sp-nodejs/sp-laravel-api-js:
SP_CONTRACT_URL=http://127.0.0.1:18080 SP_CONTRACT_TOKEN=any pnpm vitest run test/core/core.contract.test.ts   # expect 6/6
```
Features needed by tests are declared via `[[test]] required-features` / `[[example]] required-features` in `Cargo.toml`.
