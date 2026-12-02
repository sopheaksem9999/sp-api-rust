// projects/sp-api-rust/tests/provider.rs
use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
}

fn create() -> Application {
    configure().create()
}

#[laravel::test(app = create)]
async fn default_record_config_is_loaded(app: Application) {
    let cfg = app.config().section::<SpRecordConfig>();

    assert_eq!(cfg.api_prefix, "api/v1");
    assert_eq!(cfg.rpc_prefix, "rpc");
    assert_eq!(cfg.tenant_header, "X-Tenant-ID");
    assert_eq!(cfg.default_per_page, 25);
    assert_eq!(cfg.per_page_max, 10_000);
    assert_eq!(cfg.bulk_max, 1_000);
    assert!(!cfg.enable_tenant_id);
}

#[laravel::test]
async fn env_and_host_config_override_defaults() {
    let app = configure()
        .with_envs([("SP_API_PREFIX", "api/v2"), ("SP_ENABLE_TENANT_ID", "true")])
        .with_config(|config, _| {
            config.section_mut::<SpRecordConfig>().default_per_page = 50;
        })
        .create();

    let cfg = app.config().section::<SpRecordConfig>();
    assert_eq!(cfg.api_prefix, "api/v2");
    assert!(cfg.enable_tenant_id);
    assert_eq!(cfg.default_per_page, 50);
}

#[laravel::test]
async fn invalid_per_page_fails_at_boot() {
    let err = configure()
        .with_config(|config, _| {
            config.section_mut::<SpRecordConfig>().default_per_page = 0;
        })
        .create()
        .boot()
        .await
        .expect_err("boot should fail")
        .to_string();

    assert!(err.contains("SpApiRustServiceProvider"));
}
