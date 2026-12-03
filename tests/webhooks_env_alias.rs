//! SPAPI-74: the PHP environment names reach the provider (own test binary: it sets a
//! process environment variable).

use laravel::testing::prelude::*;
use sp_api_rust::SpApiRustServiceProvider;
use sp_api_rust::schema::TableRegistry;

#[laravel::test]
async fn php_webhook_env_alias_enables_the_module_through_the_provider() {
    // SAFETY: this binary has a single test, so no other thread reads the environment.
    unsafe {
        std::env::set_var("SP_LARAVEL_API_WEBHOOKS_ENABLED", "true");
        std::env::remove_var("SP_WEBHOOKS_ENABLED");
    }
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|_| {}));
        })
        .create();
    let registry = app.resolve::<TableRegistry>().await;
    assert!(
        registry.get("sp_webhook_endpoints").is_ok(),
        "SP_LARAVEL_API_WEBHOOKS_ENABLED must enable webhooks"
    );
}
