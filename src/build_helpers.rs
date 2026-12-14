//! Record discovery for `build.rs` (feature `build-helpers`).
//!
//! A host keeps one folder per table, `src/record/{name}/{name}_table.rs`, with a
//! `register_{name}(registry)` function. Use this module from `build.rs` so adding a
//! table needs no edit to a central list:
//!
//! ```toml
//! [build-dependencies]
//! sp-api-rust = { version = "0.2", default-features = false, features = ["build-helpers", "sqlite"] }
//! ```
//!
//! ```no_run
//! // build.rs
//! fn main() -> Result<(), sp_api_rust::build_helpers::DiscoverError> {
//!     sp_api_rust::build_helpers::discover_records("src/record")
//! }
//! ```
//!
//! ```ignore
//! // src/record.rs
//! use sp_api_rust::SpApiRegistry;
//!
//! include!(concat!(env!("OUT_DIR"), "/records.rs"));
//! declare_record_modules!();
//!
//! pub fn register_records(registry: &mut SpApiRegistry) {
//!     register_discovered_records(registry);
//!     document_discovered_records(registry);
//! }
//! ```
//!
//! The generated `$OUT_DIR/records.rs` defines the `declare_record_modules!` macro (a
//! `pub mod {name}` per folder, each module file `{name}_*.rs` with an explicit `#[path]`,
//! and `pub use {name}_table::*`), `register_discovered_records` and
//! `document_discovered_records`. Output is sorted, so it is deterministic.
//!
//! Rules: a folder with a `mod.rs` is yours and is skipped; every other folder must have
//! `{name}_table.rs` (or be named in [`RecordDiscovery::allow_without_table`]); folder names
//! must be valid lowercase module names. Files that do not start with `{name}_` are ignored.

use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::console::record_layout::validate_record_name;

/// Why discovery failed. Printed by `main` returning it, so the message names the folder.
#[derive(Debug, thiserror::Error)]
pub enum DiscoverError {
    #[error("record discovery: {0}")]
    Io(#[from] io::Error),
    #[error("record discovery: {0}")]
    InvalidName(String),
    #[error(
        "record discovery: folder `{folder}` has no `{name}_table.rs` (add it, add a `mod.rs` to manage the folder yourself, or call `allow_without_table(\"{name}\")`)"
    )]
    MissingTable { folder: String, name: String },
    #[error("record discovery: the build script is missing the `{0}` environment variable")]
    MissingEnv(&'static str),
}

/// Discovery settings. [`discover_records`] uses the defaults.
#[derive(Debug, Clone)]
pub struct RecordDiscovery {
    root: PathBuf,
    docs_apply: Option<String>,
    skip_docs: BTreeSet<String>,
    without_table: BTreeSet<String>,
}

impl RecordDiscovery {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            docs_apply: None,
            skip_docs: BTreeSet::new(),
            without_table: BTreeSet::new(),
        }
    }

    /// Generate `document_discovered_records` calls to `path(registry, Some("{name}"),
    /// {name}::{name}_docs::docs())` for every table folder that has a `{name}_docs.rs`.
    /// `path` is the host function, e.g. `"support::function_docs::apply"`.
    pub fn docs_with(mut self, path: impl Into<String>) -> Self {
        self.docs_apply = Some(path.into());
        self
    }

    /// Do not document this folder (the host applies its docs itself).
    pub fn skip_docs_for(mut self, name: impl Into<String>) -> Self {
        self.skip_docs.insert(name.into());
        self
    }

    /// Accept this folder without a `{name}_table.rs` (it only declares helper modules and
    /// registers nothing).
    pub fn allow_without_table(mut self, name: impl Into<String>) -> Self {
        self.without_table.insert(name.into());
        self
    }

    /// The generated source for the tree under the root.
    pub fn render(&self) -> Result<String, DiscoverError> {
        let mut source = String::from("macro_rules! declare_record_modules {\n    () => {\n");
        let mut registrations = String::new();
        let mut documentation = String::new();

        for folder in sorted_paths(&self.root)?
            .into_iter()
            .filter(|path| path.is_dir())
        {
            if folder.join("mod.rs").is_file() {
                continue;
            }
            let name = folder
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| {
                    DiscoverError::InvalidName(format!(
                        "folder {} is not valid UTF-8",
                        folder.display()
                    ))
                })?
                .to_owned();
            validate_record_name(&name).map_err(DiscoverError::InvalidName)?;
            let has_table = folder.join(format!("{name}_table.rs")).is_file();
            if !has_table && !self.without_table.contains(&name) {
                return Err(DiscoverError::MissingTable {
                    folder: folder.display().to_string(),
                    name,
                });
            }

            let prefix = format!("{name}_");
            let mut modules = String::new();
            for file in sorted_paths(&folder)? {
                if file.extension().and_then(|ext| ext.to_str()) == Some("rs") && file.is_file() {
                    let Some(module) = file.file_stem().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if module.starts_with(&prefix) {
                        let _ = writeln!(
                            modules,
                            "    #[path = {:?}]\n    pub mod {module};",
                            format!("{module}.rs")
                        );
                    }
                }
            }
            if modules.is_empty() {
                continue;
            }

            let _ = writeln!(source, "pub mod {name} {{\n{modules}");
            if has_table {
                let _ = writeln!(source, "    pub use {name}_table::*;");
                let _ = writeln!(registrations, "    {name}::register_{name}(registry);");
                if let Some(apply) = &self.docs_apply
                    && !self.skip_docs.contains(&name)
                    && folder.join(format!("{name}_docs.rs")).is_file()
                {
                    let _ = writeln!(
                        documentation,
                        "    {apply}(registry, Some({name:?}), {name}::{name}_docs::docs());"
                    );
                }
            }
            let _ = writeln!(source, "}}");
        }
        source.push_str("    };\n}\n");
        for (function, body) in [
            ("register_discovered_records", &registrations),
            ("document_discovered_records", &documentation),
        ] {
            if body.is_empty() {
                let _ = writeln!(
                    source,
                    "#[allow(unused_variables)]\nfn {function}(registry: &mut SpApiRegistry) {{}}"
                );
            } else {
                let _ = writeln!(
                    source,
                    "fn {function}(registry: &mut SpApiRegistry) {{\n{body}}}"
                );
            }
        }
        Ok(source)
    }

    /// Renders and writes `output`, leaving the file untouched when the content is the same
    /// (so Cargo does not rebuild for nothing).
    pub fn write(&self, output: &Path) -> Result<(), DiscoverError> {
        let source = self.render()?;
        if fs::read_to_string(output).ok().as_deref() != Some(source.as_str()) {
            fs::write(output, source)?;
        }
        Ok(())
    }

    /// For `build.rs`: tells Cargo to watch the root and writes `$OUT_DIR/records.rs`. The
    /// root is relative to `CARGO_MANIFEST_DIR`.
    pub fn run(&self) -> Result<(), DiscoverError> {
        let manifest = env::var_os("CARGO_MANIFEST_DIR")
            .map(PathBuf::from)
            .ok_or(DiscoverError::MissingEnv("CARGO_MANIFEST_DIR"))?;
        let out = env::var_os("OUT_DIR")
            .map(PathBuf::from)
            .ok_or(DiscoverError::MissingEnv("OUT_DIR"))?;
        println!("cargo::rerun-if-changed={}", self.root.display());
        let mut resolved = self.clone();
        resolved.root = manifest.join(&self.root);
        resolved.write(&out.join("records.rs"))
    }
}

/// `build.rs` one-liner with the defaults: discover `root` and write `$OUT_DIR/records.rs`.
pub fn discover_records(root: impl Into<PathBuf>) -> Result<(), DiscoverError> {
    RecordDiscovery::new(root).run()
}

fn sorted_paths(directory: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(root: &Path, rel: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        // Created out of order on purpose: output must still be sorted.
        touch(r, "orders/orders_table.rs");
        touch(r, "orders/orders_docs.rs");
        touch(r, "orders/orders_functions.rs");
        touch(r, "orders/notes.rs");
        touch(r, "accounts/accounts_table.rs");
        touch(r, "auth/auth_table.rs");
        touch(r, "auth/auth_docs.rs");
        touch(r, "support/mod.rs");
        touch(r, "support/helpers.rs");
        touch(r, "loose.rs");
        dir
    }

    #[test]
    fn generates_modules_registration_and_docs_sorted() {
        let dir = fixture();
        let source = RecordDiscovery::new(dir.path())
            .docs_with("support::function_docs::apply")
            .skip_docs_for("auth")
            .render()
            .unwrap();

        let accounts = source.find("pub mod accounts").unwrap();
        let auth = source.find("pub mod auth").unwrap();
        let orders = source.find("pub mod orders").unwrap();
        assert!(accounts < auth && auth < orders);
        assert!(
            !source.contains("pub mod support"),
            "mod.rs folders are the host's"
        );
        assert!(source.contains("macro_rules! declare_record_modules"));
        assert!(
            source.contains("#[path = \"orders_functions.rs\"]\n    pub mod orders_functions;")
        );
        assert!(
            !source.contains("notes"),
            "files without the {{name}}_ prefix are ignored"
        );
        assert!(source.contains("    pub use orders_table::*;"));
        assert!(source.contains("    orders::register_orders(registry);"));
        assert!(source.contains(
            "    support::function_docs::apply(registry, Some(\"orders\"), orders::orders_docs::docs());"
        ));
        assert!(!source.contains("auth::auth_docs"), "skipped for docs");
        assert!(source.contains("auth::register_auth(registry);"));
        assert!(source.contains("fn register_discovered_records(registry: &mut SpApiRegistry) {"));
        assert!(source.contains("fn document_discovered_records(registry: &mut SpApiRegistry) {"));
    }

    #[test]
    fn without_a_docs_hook_the_document_function_is_empty_and_warning_free() {
        let dir = fixture();
        let source = RecordDiscovery::new(dir.path()).render().unwrap();
        assert!(!source.contains("orders_docs::docs"));
        assert!(source.contains(
            "#[allow(unused_variables)]\nfn document_discovered_records(registry: &mut SpApiRegistry) {}"
        ));
    }

    #[test]
    fn output_is_deterministic_and_valid_rust() {
        let dir = fixture();
        let discovery = RecordDiscovery::new(dir.path()).docs_with("support::apply");
        let a = discovery.render().unwrap();
        assert_eq!(a, discovery.render().unwrap());
        syn::parse_file(&a).unwrap_or_else(|e| panic!("{e}\n{a}"));
    }

    #[test]
    fn write_leaves_unchanged_output_alone() {
        let dir = fixture();
        let out = dir.path().join("records.out");
        let discovery = RecordDiscovery::new(dir.path().join("."));
        discovery.write(&out).unwrap();
        let first = fs::metadata(&out).unwrap().modified().unwrap();
        discovery.write(&out).unwrap();
        assert_eq!(fs::metadata(&out).unwrap().modified().unwrap(), first);
    }

    #[test]
    fn a_folder_without_a_table_file_is_an_error_unless_allowed() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), "smtp/smtp_sender.rs");
        let err = RecordDiscovery::new(dir.path()).render().unwrap_err();
        assert!(matches!(err, DiscoverError::MissingTable { ref name, .. } if name == "smtp"));
        assert!(err.to_string().contains("smtp_table.rs"));

        let source = RecordDiscovery::new(dir.path())
            .allow_without_table("smtp")
            .render()
            .unwrap();
        assert!(source.contains("pub mod smtp_sender;"));
        assert!(!source.contains("register_smtp"));
    }

    #[test]
    fn an_invalid_folder_name_is_an_error() {
        for bad in ["Order-Items", "9lives", "type"] {
            let dir = tempfile::tempdir().unwrap();
            touch(dir.path(), &format!("{bad}/{bad}_table.rs"));
            let err = RecordDiscovery::new(dir.path()).render().unwrap_err();
            assert!(matches!(err, DiscoverError::InvalidName(_)), "{bad}: {err}");
        }
    }

    #[test]
    fn a_missing_root_is_an_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = RecordDiscovery::new(dir.path().join("nope"))
            .render()
            .unwrap_err();
        assert!(matches!(err, DiscoverError::Io(_)));
    }

    #[test]
    fn folders_written_by_make_table_are_discovered() {
        use crate::console::record_layout::{Scaffold, make_table};
        let dir = tempfile::tempdir().unwrap();
        make_table(dir.path(), "invoices", &Scaffold::default(), false).unwrap();
        let source = RecordDiscovery::new(dir.path()).render().unwrap();
        assert!(source.contains("invoices::register_invoices(registry);"));
    }
}
