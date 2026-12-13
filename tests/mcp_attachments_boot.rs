// projects/sp-api-rust/tests/mcp_attachments_boot.rs
//! SPAPI-129: `SP_MCP_ATTACHMENTS*` settings are checked when the provider boots.
#![cfg(all(feature = "mcp", feature = "attachments"))]

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use sp_api_rust::SpApiRustServiceProvider;

fn configure<const N: usize>(envs: [(&'static str, &'static str); N]) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(envs)
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
}

async fn boot_error<const N: usize>(envs: [(&'static str, &'static str); N]) -> String {
    configure(envs)
        .create()
        .boot()
        .await
        .expect_err("boot should fail")
        .to_string()
}

#[laravel::test]
async fn mcp_attachments_with_defaults_boots() {
    configure([("SP_MCP_ATTACHMENTS", "true")])
        .create()
        .boot()
        .await
        .expect("boot should succeed");
}

#[laravel::test]
async fn mcp_attachments_off_ignores_bad_settings() {
    configure([
        ("SP_MCP_ATTACHMENTS", "false"),
        ("SP_ATTACHMENTS_ENABLED", "false"),
        ("SP_MCP_ATTACHMENTS_MAX_INLINE_READ_BYTES", "1"),
    ])
    .create()
    .boot()
    .await
    .expect("boot should succeed");
}

#[laravel::test]
async fn mcp_attachments_without_the_module_fails_boot() {
    let err = boot_error([
        ("SP_MCP_ATTACHMENTS", "true"),
        ("SP_ATTACHMENTS_ENABLED", "false"),
    ])
    .await;
    assert!(
        err.contains("SP_MCP_ATTACHMENTS is true, but the attachments module is disabled."),
        "{err}"
    );
}

#[laravel::test]
async fn inline_read_cap_below_1024_fails_boot() {
    let err = boot_error([
        ("SP_MCP_ATTACHMENTS", "true"),
        ("SP_MCP_ATTACHMENTS_MAX_INLINE_READ_BYTES", "1023"),
    ])
    .await;
    assert!(
        err.contains("SP_MCP_ATTACHMENTS_MAX_INLINE_READ_BYTES"),
        "{err}"
    );
}

#[laravel::test]
async fn inline_upload_cap_above_the_module_max_fails_boot() {
    // SP_ATTACHMENTS_MAX_UPLOAD_KB is not set, so the module max is the 10240 KB default.
    let err = boot_error([
        ("SP_MCP_ATTACHMENTS", "true"),
        ("SP_MCP_ATTACHMENTS_MAX_INLINE_UPLOAD_BYTES", "10485761"),
    ])
    .await;
    assert!(
        err.contains("SP_MCP_ATTACHMENTS_MAX_INLINE_UPLOAD_BYTES"),
        "{err}"
    );
}

#[laravel::test]
async fn empty_scope_fails_boot() {
    let err = boot_error([
        ("SP_MCP_ATTACHMENTS", "true"),
        ("SP_MCP_ATTACHMENTS_WRITE_SCOPE", " "),
    ])
    .await;
    assert!(err.contains("must not be empty"), "{err}");
}
