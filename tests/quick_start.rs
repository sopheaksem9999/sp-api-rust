//! The quick start of `docs/getting-started.md`, compiled and booted. A second test checks
//! the doc still shows this code, so the page cannot drift from what compiles.

use laravel::prelude::*;
use laravel::testing::prelude::*;

// --- begin quick start ---
use sp_api_rust::SpApiRustServiceProvider;
use sp_api_rust::schema::{ColumnDef, ColumnType, TableSchema};

fn api_provider() -> SpApiRustServiceProvider {
    SpApiRustServiceProvider::new(|registry| {
        registry.register_table(
            TableSchema::new("customers")
                .primary_key("id")
                .column(ColumnDef::new("name", ColumnType::String))
                .column(ColumnDef::new("total", ColumnType::Decimal).nullable(true))
                .searchable(["name"])
                .soft_deletes(true),
        );
    })
}

fn configure() -> laravel::foundation::ApplicationBuilder {
    Application::configure().with_providers(|providers| {
        providers.add(api_provider());
    })
}

fn run() -> std::process::ExitCode {
    configure().run()
}
// --- end quick start ---

fn test_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DATABASE_URL", "sqlite::memory:")])
        .with_providers(|providers| {
            providers.add(api_provider());
        })
        .refresh_database()
        .create()
}

#[laravel::test(app = test_app)]
async fn the_quick_start_registers_the_table(app: Application) {
    let _ = run; // compiled, not run: it serves forever
    app.command("sp-api:list-tables")
        .await
        .assert_successful()
        .assert_output_contains("customers");
}

#[test]
fn the_doc_shows_the_code_that_compiles() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/getting-started.md"
    ))
    .unwrap();
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/quick_start.rs"))
        .unwrap();
    let code = src
        .split("// --- begin quick start ---\n")
        .nth(1)
        .and_then(|rest| rest.split("// --- end quick start ---").next())
        .unwrap();
    for line in code.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            doc.contains(line),
            "getting-started.md lacks the line: {line}"
        );
    }
}

#[test]
fn rust_doc_links_point_at_existing_pages() {
    let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs");
    for entry in std::fs::read_dir(&docs).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for part in text.split("](/rust/").skip(1) {
            let target: String = part
                .chars()
                .take_while(|c| !matches!(c, ')' | '#'))
                .collect();
            let page = docs.join(format!("{target}.md"));
            assert!(
                page.exists(),
                "{}: dead link /rust/{target}",
                path.display()
            );
        }
    }
}
