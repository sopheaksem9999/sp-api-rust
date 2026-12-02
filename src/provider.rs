// projects/sp-api-rust/src/provider.rs
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::SpRecordConfig;

#[derive(Default, Clone)]
pub struct SpApiRegistry {
    tables: Vec<String>,
}

impl SpApiRegistry {
    pub fn register_name(&mut self, table: impl Into<String>) -> &mut Self {
        self.tables.push(table.into());
        self
    }

    pub fn table_names(&self) -> &[String] {
        &self.tables
    }
}

#[derive(Default)]
pub struct SpApiRustServiceProvider {
    registry: SpApiRegistry,
}

impl SpApiRustServiceProvider {
    pub fn new(configure: impl FnOnce(&mut SpApiRegistry)) -> Self {
        let mut registry = SpApiRegistry::default();
        configure(&mut registry);
        Self { registry }
    }
}

impl ServiceProvider for SpApiRustServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.registry.clone());
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let cfg = app.config().section::<SpRecordConfig>();
        if cfg.default_per_page == 0 || cfg.default_per_page > cfg.per_page_max {
            return Err(laravel::abort_with(
                500,
                "SpApiRustServiceProvider: default_per_page must be between 1 and per_page_max.",
            ));
        }
        Ok(())
    }
}
