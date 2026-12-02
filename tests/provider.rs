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
