---
title: "Record folders and build discovery"
description: "One folder per table, discovered by build.rs: the sp_api_rust::build_helpers module, sp-api:make-table and sp-api:generate-tables --dir."
keywords:
  - build.rs
  - record discovery
  - make-table
  - generate-tables
  - build-helpers
---

# Record folders and build discovery

For more than a handful of tables, keep one folder per table and let `build.rs` find them. Adding a table is then one new folder, with no central list to edit.

```text
src/record.rs
src/record/
  customers/
    customers_table.rs      required: pub fn register_customers(registry: &mut SpApiRegistry)
    customers_functions.rs  optional: RPC functions, triggers
    customers_docs.rs       optional: function documentation
  orders/
    orders_table.rs
```

Rules the helper enforces:

- A module file is any `{name}_*.rs` in the folder `{name}`. Other files are ignored.
- `{name}_table.rs` is required. A folder without it is a build error, unless you name it with `allow_without_table` (a folder that only holds helper modules and registers nothing).
- A folder with its own `mod.rs` is yours and is skipped.
- Folder names are lowercase snake case and valid Rust module names (`order_items`, not `order-items` or `type`).
- Output is sorted by folder name, so it is deterministic and Cargo does not rebuild for an unchanged tree.

## Set it up

`Cargo.toml`:

```toml
[build-dependencies]
sp-api-rust = { version = "0.2", default-features = false, features = ["build-helpers", "sqlite"] }
```

`build.rs`:

```rust
fn main() -> Result<(), sp_api_rust::build_helpers::DiscoverError> {
    sp_api_rust::build_helpers::discover_records("src/record")
}
```

`src/record.rs`:

```rust
use sp_api_rust::SpApiRegistry;

include!(concat!(env!("OUT_DIR"), "/records.rs"));
declare_record_modules!();

pub fn register_records(registry: &mut SpApiRegistry) {
    register_discovered_records(registry);
    // Last: it documents the functions registered above.
    document_discovered_records(registry);
}
```

Then register `register_records` from your provider: `SpApiRustServiceProvider::new(record::register_records)`.

The generated `$OUT_DIR/records.rs` defines the `declare_record_modules!` macro (one `pub mod {name}` per folder, with `pub use {name}_table::*`), `register_discovered_records` and `document_discovered_records`. Expanding the macro in `record.rs` keeps module paths relative to your source tree.

The helper is built from the same crate as the runtime, so a build script that depends on it compiles `laravel-rust` once more for the host. Any one database feature satisfies `laravel-rust`; `sqlite` is the lightest. If that matters, keep a hand-written `build.rs` for now.

### Options

Use the builder when the defaults are not enough:

```rust
use sp_api_rust::build_helpers::RecordDiscovery;

fn main() -> Result<(), sp_api_rust::build_helpers::DiscoverError> {
    println!("cargo::rerun-if-changed=database/migrations");
    RecordDiscovery::new("src/record")
        .docs_with("support::function_docs::apply") // your function: (registry, Some(name), docs)
        .skip_docs_for("auth")                       // documented by hand
        .allow_without_table("smtp_settings")        // helper modules only
        .run()
}
```

`docs_with` makes `document_discovered_records` call `path(registry, Some("{name}"), {name}::{name}_docs::docs())` for every folder that has a `{name}_docs.rs`. Without it the function is empty.

## Create a table

```bash
cargo run -- sp-api:make-table customers --tenant --soft-deletes
```

| Option | Effect |
| --- | --- |
| `{name}` | Record name: folder, module and `register_{name}`. Lowercase snake case |
| `--table T` | Database table name (default: the name) |
| `--tenant` | Scope to the tenant column (`SP_TENANT_COLUMN`) |
| `--soft-deletes` | Add `deleted_at` and enable soft deletes |
| `--force` | Overwrite an existing file; without it the command refuses |
| `--dir DIR` | Root folder (default `src/record`) |

Aliases: `sp-api:record`, `sp-api:make-record-table` and the three `sp-laravel-api:` forms of the same names.

## Generate tables from a database

```bash
cargo run -- sp-api:generate-tables --dir src/record
```

Writes one `{name}/{name}_table.rs` per database table in the layout above. Existing files are skipped, so your edits survive a second run; `--force` overwrites them. A table whose name is not a valid folder name is reported and skipped. Without `--dir` the command still prints one source file or writes `--output`. `--dir` and `--output` cannot be combined.

Review the output: tighten `filterable`, `sortable`, `auth_*` and permissions before you expose a table.

## Migrating a hand-written build.rs

A build script that already generates `records.rs` in this shape (the host application this helper was extracted from) can switch to the crate in three steps. The helper produces byte-identical output for that tree.

1. Add the build dependency (same `git`/`rev` or version as the runtime dependency), with `default-features = false, features = ["build-helpers", "sqlite"]`.
2. Replace the discovery code in `build.rs`, keeping any extra `rerun-if-changed` lines:

   ```rust
   use sp_api_rust::build_helpers::{DiscoverError, RecordDiscovery};

   fn main() -> Result<(), DiscoverError> {
       println!("cargo::rerun-if-changed=database/migrations");
       println!("cargo::rerun-if-changed=database/schema");
       RecordDiscovery::new("src/record")
           .docs_with("support::function_docs::apply")
           .skip_docs_for("auth")
           .allow_without_table("workspace_smtp_settings")
           .run()
   }
   ```

3. Leave `src/record.rs` unchanged. `run()` emits `rerun-if-changed` for `src/record` itself.

Behaviour that changed: a folder that has neither `mod.rs` nor `{name}_table.rs` now fails the build with the folder name (previously it was declared silently), and invalid folder names fail instead of producing broken modules.

## Related Docs

- [Getting started](/rust/getting-started)
- [Tables and schema](/rust/tables-and-schema)
- [Console commands](/rust/console-commands)
