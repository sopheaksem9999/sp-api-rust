// projects/sp-api-rust/src/provider.rs
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::auth::AccessControl;
use crate::cache::{LaravelCacheStore, QueryCacheService};
use crate::config::{SpCacheConfig, SpRecordConfig};
use crate::crud::service::{InMemoryRecordStore, RecordService};
use crate::envelope::MetaRegistry;
use crate::modules::rpc::{RpcFunction, RpcRegistry};
use crate::schema::{SpModelSchema, TableRegistry, TableSchema};

#[derive(Debug, Default, Clone)]
pub struct SpApiRegistry {
    tables: Vec<String>,
    table_registry: TableRegistry,
    rpc: RpcRegistry,
    access: AccessControl,
}

impl SpApiRegistry {
    pub fn register_name(&mut self, table: impl Into<String>) -> &mut Self {
        self.tables.push(table.into());
        self
    }

    pub fn table_names(&self) -> &[String] {
        &self.tables
    }

    pub fn register_table(&mut self, schema: TableSchema) -> &mut Self {
        if !self.tables.iter().any(|name| name == &schema.name) {
            self.tables.push(schema.name.clone());
        }
        self.table_registry.register_table(schema);
        self
    }

    pub fn register_model<M: SpModelSchema>(
        &mut self,
        configure: impl FnOnce(TableSchema) -> TableSchema,
    ) -> &mut Self {
        let schema = configure(M::base_schema());
        self.register_table(schema)
    }

    pub fn table_registry(&self) -> &TableRegistry {
        &self.table_registry
    }

    /// Registers a global function at `/{api}/{rpc_prefix}/{name}` (PHP `#[RecordGlobalFunction]`).
    /// `name` may hold `{param}` placeholders, e.g. `reports/{year}`.
    pub fn register_global_fn(
        &mut self,
        name: impl Into<String>,
        function: RpcFunction,
    ) -> &mut Self {
        self.rpc.register_global(name, function);
        self
    }

    /// Registers a table function at `/{api}/{table}/{rpc_prefix}/{name}` and
    /// `/{api}/{table}/{id}/{rpc_prefix}/{name}` (PHP `#[RecordFunction]`).
    pub fn register_table_fn(
        &mut self,
        table: impl Into<String>,
        name: impl Into<String>,
        function: RpcFunction,
    ) -> &mut Self {
        self.rpc.register_table(table, name, function);
        self
    }

    pub fn rpc_registry(&self) -> &RpcRegistry {
        &self.rpc
    }

    /// Sets the authorization pipeline (permission service, custom authorizer, policies,
    /// super admin) the CRUD, bulk and RPC routes run. Default: authentication only for
    /// tables without `pms_name`, forbidden for tables with one.
    pub fn access_control(&mut self, access: AccessControl) -> &mut Self {
        self.access = access;
        self
    }

    pub fn access(&self) -> &AccessControl {
        &self.access
    }
}

/// With the `permissions` feature and `SpPermissionsConfig::enabled`, the built-in
/// `sp_permissions` / `sp_roles` tables join the registry (PHP merges
/// `config('sp-permissions.tables')` into `record.tables`). A host table of the same name wins.
#[cfg(feature = "permissions")]
fn with_builtin_tables(mut tables: TableRegistry, config: &Config) -> TableRegistry {
    use crate::auth::builtin;
    use crate::config::SpPermissionsConfig;
    use crate::schema::IdType;

    if !config.section::<SpPermissionsConfig>().enabled {
        return tables;
    }
    let record = config.section::<SpRecordConfig>();
    let id_type = if record.id_type.eq_ignore_ascii_case("uuid") {
        IdType::Uuid
    } else {
        IdType::Integer
    };
    let tenant = record
        .enable_tenant_id
        .then_some(record.tenant_column.as_str());
    for table in builtin::permission_tables(id_type, tenant) {
        if tables.get(&table.name).is_err() {
            tables.register_table(table);
        }
    }
    tables
}

#[derive(Default)]
pub struct SpApiRustServiceProvider {
    registry: SpApiRegistry,
    meta_registry: MetaRegistry,
}

impl SpApiRustServiceProvider {
    pub fn new(configure: impl FnOnce(&mut SpApiRegistry)) -> Self {
        let mut registry = SpApiRegistry::default();
        configure(&mut registry);
        Self {
            registry,
            meta_registry: MetaRegistry::default(),
        }
    }

    pub fn meta_registry(&mut self) -> &mut MetaRegistry {
        &mut self.meta_registry
    }

    pub fn with_meta_registry(mut self, configure: impl FnOnce(&mut MetaRegistry)) -> Self {
        configure(&mut self.meta_registry);
        self
    }
}

impl ServiceProvider for SpApiRustServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        // The package's migrations (`database/migrations`), run by `migrate` with the host's.
        app.migrations()
            .add(laravel::db::migrations!("database/migrations"));
        let tables = self.registry.table_registry().clone();
        #[cfg(feature = "permissions")]
        let tables = with_builtin_tables(tables, app.config());
        app.instance(self.registry.clone());
        app.instance(tables.clone());
        app.instance(self.meta_registry.clone());
        app.instance(self.registry.rpc_registry().clone());
        // Query cache over the application's `laravel::cache` store (PHP binds
        // `QueryCacheService` and listens with `InvalidateRecordCacheListener`): the record
        // service reads through it and runs the listener after every committed write.
        let cache_config = app.config().section::<SpCacheConfig>().clone();
        let store = LaravelCacheStore::new(cache_config.store.clone());
        let query_cache = QueryCacheService::new(cache_config, store);
        app.instance(query_cache.clone());
        app.instance(
            RecordService::new(InMemoryRecordStore::new(), tables)
                .with_access_control(self.registry.access().clone())
                .with_query_cache(query_cache),
        );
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
