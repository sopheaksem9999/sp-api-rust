// projects/sp-api-rust/src/provider.rs
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::auth::AccessControl;
use crate::cache::{LaravelCacheStore, QueryCacheService};
use crate::config::{SpCacheConfig, SpRecordConfig};
use crate::crud::active::ActiveRecordStore;
use crate::crud::service::{InMemoryRecordStore, RecordService};
use crate::envelope::MetaRegistry;
use crate::modules::rpc::{RpcFunction, RpcRegistry};
use crate::schema::{SpModelSchema, TableRegistry, TableSchema};

#[derive(Default, Clone)]
struct RecordTriggerList(Vec<(String, std::sync::Arc<dyn crate::triggers::RecordTrigger>)>);

impl std::fmt::Debug for RecordTriggerList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordTriggerList")
            .field("count", &self.0.len())
            .finish()
    }
}

#[derive(Debug, Default, Clone)]
pub struct SpApiRegistry {
    tables: Vec<String>,
    table_registry: TableRegistry,
    rpc: RpcRegistry,
    access: AccessControl,
    record_triggers: RecordTriggerList,
    #[cfg(feature = "attachments")]
    attachment_hooks: crate::modules::attachments::AttachmentHooks,
    #[cfg(feature = "audit")]
    audit_queue: Option<AuditQueueHandle>,
    #[cfg(feature = "audit")]
    audit_filter: Option<AuditFilterHandle>,
    #[cfg(feature = "webhooks")]
    webhook_queue: Option<WebhookQueueHandle>,
    #[cfg(feature = "webhooks")]
    webhook_sender: Option<WebhookSenderHandle>,
    #[cfg(feature = "webhooks")]
    webhook_resolver: Option<WebhookResolverHandle>,
    #[cfg(feature = "realtime")]
    broadcaster: Option<BroadcasterHandle>,
    in_memory_store_acknowledged: bool,
    #[cfg(feature = "openapi")]
    openapi_contributions: crate::modules::openapi::OpenApiContributions,
    #[cfg(feature = "openapi")]
    openapi_contributors: Vec<OpenApiContributorHandle>,
    #[cfg(feature = "openapi")]
    docs_login_sender: Option<DocsLoginSenderHandle>,
    #[cfg(feature = "openapi")]
    docs_login_resolver: Option<DocsLoginResolverHandle>,
}

#[cfg(feature = "openapi")]
#[derive(Clone)]
struct OpenApiContributorHandle(
    std::sync::Arc<dyn crate::modules::openapi::OpenApiDocumentContributor>,
);
#[cfg(feature = "openapi")]
#[derive(Clone)]
struct DocsLoginSenderHandle(std::sync::Arc<dyn crate::modules::openapi::docs_ui::DocsLoginSender>);
#[cfg(feature = "openapi")]
#[derive(Clone)]
struct DocsLoginResolverHandle(std::sync::Arc<dyn crate::security::HostResolver>);

#[cfg(feature = "openapi")]
macro_rules! debug_openapi_handle {
    ($($ty:ident),*) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(stringify!($ty))
            }
        }
    )*};
}
#[cfg(feature = "openapi")]
debug_openapi_handle!(
    OpenApiContributorHandle,
    DocsLoginSenderHandle,
    DocsLoginResolverHandle
);

#[cfg(feature = "realtime")]
#[derive(Clone)]
struct BroadcasterHandle(std::sync::Arc<dyn crate::modules::realtime::Broadcaster>);

#[cfg(feature = "realtime")]
impl std::fmt::Debug for BroadcasterHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Broadcaster")
    }
}

#[cfg(feature = "webhooks")]
#[derive(Clone)]
struct WebhookQueueHandle(std::sync::Arc<dyn crate::modules::webhooks::WebhookQueue>);
#[cfg(feature = "webhooks")]
#[derive(Clone)]
struct WebhookSenderHandle(std::sync::Arc<dyn crate::modules::webhooks::WebhookSender>);
#[cfg(feature = "webhooks")]
#[derive(Clone)]
struct WebhookResolverHandle(std::sync::Arc<dyn crate::security::HostResolver>);

#[cfg(feature = "webhooks")]
macro_rules! debug_handle {
    ($($ty:ident),*) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(stringify!($ty))
            }
        }
    )*};
}
#[cfg(feature = "webhooks")]
debug_handle!(
    WebhookQueueHandle,
    WebhookSenderHandle,
    WebhookResolverHandle
);

#[cfg(feature = "audit")]
#[derive(Clone)]
struct AuditFilterHandle(std::sync::Arc<dyn crate::modules::audit::AuditLogFilter>);

#[cfg(feature = "audit")]
impl std::fmt::Debug for AuditFilterHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditLogFilter")
    }
}

/// Shared handle to the host's audit queue (so the registry stays `Debug` + `Clone`).
#[cfg(feature = "audit")]
#[derive(Clone)]
struct AuditQueueHandle(std::sync::Arc<dyn crate::modules::audit::AuditQueue>);

#[cfg(feature = "audit")]
impl std::fmt::Debug for AuditQueueHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditQueue")
    }
}

impl SpApiRegistry {
    /// Where attachment bytes go instead of the application's `laravel::storage` disks
    /// (tests, hosts with their own store).
    #[cfg(feature = "attachments")]
    pub fn attachment_storage(
        &mut self,
        storage: impl crate::modules::attachments::AttachmentStorage + 'static,
    ) -> &mut Self {
        self.attachment_hooks.storage = Some(std::sync::Arc::new(storage));
        self
    }

    /// The S3 (or compatible) driver for direct and multipart uploads. Without one these
    /// endpoints answer `422` "not supported for this disk".
    #[cfg(feature = "attachments")]
    pub fn attachment_direct_driver(
        &mut self,
        driver: impl crate::modules::attachments::DirectUploadDriver + 'static,
    ) -> &mut Self {
        self.attachment_hooks.direct = Some(std::sync::Arc::new(driver));
        self
    }

    /// The image codec used for upload and read-time resizing. Without one a request that
    /// needs a resize answers `501`.
    #[cfg(feature = "attachments")]
    pub fn attachment_resizer(
        &mut self,
        resizer: impl crate::modules::attachments::ImageResizer + 'static,
    ) -> &mut Self {
        self.attachment_hooks.resizer = Some(std::sync::Arc::new(resizer));
        self
    }

    /// Registers a [`RecordTrigger`](crate::triggers::RecordTrigger) on `table` (runs inside
    /// the write transaction in registration order; an error rolls the write back).
    pub fn record_trigger(
        &mut self,
        table: impl Into<String>,
        trigger: impl crate::triggers::RecordTrigger + 'static,
    ) -> &mut Self {
        self.record_triggers
            .0
            .push((table.into(), std::sync::Arc::new(trigger)));
        self
    }

    /// Registers an extra [`RecordTrigger`](crate::triggers::RecordTrigger) on one of the
    /// attachment tables (after the module's own); for hosts that add their own rules, and
    /// for fault injection in tests.
    #[cfg(feature = "attachments")]
    pub fn attachment_trigger(
        &mut self,
        table: impl Into<String>,
        trigger: impl crate::triggers::RecordTrigger + 'static,
    ) -> &mut Self {
        self.attachment_hooks
            .triggers
            .push((table.into(), std::sync::Arc::new(trigger)));
        self
    }

    /// Host policy for attaching to, reading and unlinking record attachments (PHP
    /// `attachments.access.record_authorizer`); it can only refuse.
    #[cfg(feature = "attachments")]
    pub fn attachment_authorizer(
        &mut self,
        authorizer: impl crate::modules::attachments::AttachmentAuthorizer + 'static,
    ) -> &mut Self {
        self.attachment_hooks.authorizer = Some(std::sync::Arc::new(authorizer));
        self
    }

    /// A named image size (PHP `attachments.image_sizes`).
    #[cfg(feature = "attachments")]
    pub fn attachment_image_size(
        &mut self,
        name: impl Into<String>,
        size: crate::modules::attachments::ImageSize,
    ) -> &mut Self {
        self.attachment_hooks.image_sizes.insert(name.into(), size);
        self
    }

    /// The HMAC key of upload tokens and preview signatures, instead of `APP_KEY`.
    #[cfg(feature = "attachments")]
    pub fn attachment_signing_key(&mut self, key: impl Into<Vec<u8>>) -> &mut Self {
        self.attachment_hooks.signing_key = Some(key.into());
        self
    }

    /// Replaces the module's clock (unix seconds). Tests only.
    #[cfg(feature = "attachments")]
    pub fn attachment_clock(
        &mut self,
        clock: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> &mut Self {
        self.attachment_hooks.clock = Some(std::sync::Arc::new(clock));
        self
    }

    /// Where audit jobs go instead of the application's `laravel::queue` (tests, hosts
    /// with their own queue).
    #[cfg(feature = "audit")]
    pub fn audit_queue(
        &mut self,
        queue: impl crate::modules::audit::AuditQueue + 'static,
    ) -> &mut Self {
        self.audit_queue = Some(AuditQueueHandle(std::sync::Arc::new(queue)));
        self
    }

    /// Admission policy for audit entries (PHP `audit.filter`).
    #[cfg(feature = "audit")]
    pub fn audit_filter(
        &mut self,
        filter: impl crate::modules::audit::AuditLogFilter + 'static,
    ) -> &mut Self {
        self.audit_filter = Some(AuditFilterHandle(std::sync::Arc::new(filter)));
        self
    }

    /// Where webhook jobs go instead of the application's `laravel::queue` (tests, hosts with
    /// their own queue).
    #[cfg(feature = "webhooks")]
    pub fn webhook_queue(
        &mut self,
        queue: impl crate::modules::webhooks::WebhookQueue + 'static,
    ) -> &mut Self {
        self.webhook_queue = Some(WebhookQueueHandle(std::sync::Arc::new(queue)));
        self
    }

    /// The HTTP sender webhook jobs use instead of the real one (tests).
    #[cfg(feature = "webhooks")]
    pub fn webhook_sender(
        &mut self,
        sender: impl crate::modules::webhooks::WebhookSender + 'static,
    ) -> &mut Self {
        self.webhook_sender = Some(WebhookSenderHandle(std::sync::Arc::new(sender)));
        self
    }

    /// The DNS resolver the SSRF guard uses instead of the system one (tests).
    #[cfg(feature = "webhooks")]
    pub fn webhook_resolver(
        &mut self,
        resolver: impl crate::security::HostResolver + 'static,
    ) -> &mut Self {
        self.webhook_resolver = Some(WebhookResolverHandle(std::sync::Arc::new(resolver)));
        self
    }

    /// Declares that the in-memory record store this crate ships is what the application really
    /// uses (tests, demos). Maintenance commands that mutate stored rows, such as
    /// `sp-api:clean-audit-logs`, refuse to run without it: against a store that is not
    /// the application's database they would report success and prune nothing.
    pub fn acknowledge_in_memory_store(&mut self) -> &mut Self {
        self.in_memory_store_acknowledged = true;
        self
    }

    /// The realtime transport `RecordMutated` is published through instead of the built-in
    /// Reverb / Pusher HTTP publisher (tests, hosts with their own client).
    #[cfg(feature = "realtime")]
    pub fn broadcaster(
        &mut self,
        broadcaster: impl crate::modules::realtime::Broadcaster + 'static,
    ) -> &mut Self {
        self.broadcaster = Some(BroadcasterHandle(std::sync::Arc::new(broadcaster)));
        self
    }

    /// Static additions to the OpenAPI document (PHP `sp-laravel-api.openapi.contributions`).
    #[cfg(feature = "openapi")]
    pub fn openapi_contributions(
        &mut self,
        contributions: crate::modules::openapi::OpenApiContributions,
    ) -> &mut Self {
        self.openapi_contributions = contributions;
        self
    }

    /// Code that adds to the OpenAPI document (PHP `OpenApiDocumentContributorInterface`).
    #[cfg(feature = "openapi")]
    pub fn openapi_contributor(
        &mut self,
        contributor: impl crate::modules::openapi::OpenApiDocumentContributor + 'static,
    ) -> &mut Self {
        self.openapi_contributors
            .push(OpenApiContributorHandle(std::sync::Arc::new(contributor)));
        self
    }

    /// What the `/api-docs/auth/login` helper calls the login endpoint with instead of the
    /// real HTTP client (tests).
    #[cfg(feature = "openapi")]
    pub fn docs_login_sender(
        &mut self,
        sender: impl crate::modules::openapi::docs_ui::DocsLoginSender + 'static,
    ) -> &mut Self {
        self.docs_login_sender = Some(DocsLoginSenderHandle(std::sync::Arc::new(sender)));
        self
    }

    /// The DNS resolver the `/api-docs/auth/login` SSRF guard uses instead of the system one
    /// (tests).
    #[cfg(feature = "openapi")]
    pub fn docs_login_resolver(
        &mut self,
        resolver: impl crate::security::HostResolver + 'static,
    ) -> &mut Self {
        self.docs_login_resolver = Some(DocsLoginResolverHandle(std::sync::Arc::new(resolver)));
        self
    }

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

/// With the `audit` feature and `SpAuditConfig::enabled`, the built-in `sp_audit_logs` table
/// joins the registry (PHP merges `config('audit.tables')`). A host table of the same name wins.
#[cfg(feature = "audit")]
fn with_audit_table(mut tables: TableRegistry, config: &Config) -> TableRegistry {
    use crate::config::SpAuditConfig;
    use crate::schema::IdType;

    let audit = config.section::<SpAuditConfig>();
    if !audit.enabled || tables.get(&audit.table).is_ok() {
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
    let mut table = crate::modules::audit::audit_logs_table(id_type, tenant);
    table.name.clone_from(&audit.table);
    tables.register_table(table);
    tables
}

/// With the `attachments` feature and `SpAttachmentsConfig::enabled`, the built-in
/// `sp_attachments`, `sp_attachment_folders` and `sp_attachment_links` tables join the
/// registry (PHP merges `config('attachments.tables')`). A host table of the same name wins.
#[cfg(feature = "attachments")]
fn with_attachment_tables(mut tables: TableRegistry, config: &Config) -> TableRegistry {
    if !config
        .section::<crate::config::SpAttachmentsConfig>()
        .enabled
    {
        return tables;
    }
    let soft_deletes = config
        .section::<crate::config::SpAttachmentsConfig>()
        .soft_deletes;
    let record = config.section::<SpRecordConfig>();
    let tenant = record
        .enable_tenant_id
        .then_some(record.tenant_column.as_str());
    for table in crate::modules::attachments::attachment_tables_with(tenant, soft_deletes) {
        if tables.get(&table.name).is_err() {
            tables.register_table(table);
        }
    }
    tables
}

/// With the `webhooks` feature and `SpWebhooksConfig::enabled`, the built-in `sp_webhook_*`
/// tables join the registry (PHP merges `config('webhooks.tables')`). A host table of the
/// same name wins.
#[cfg(feature = "webhooks")]
fn with_webhook_tables(mut tables: TableRegistry, config: &Config) -> TableRegistry {
    if !config
        .section::<crate::config::SpWebhooksConfig>()
        .clone()
        .effective()
        .enabled
    {
        return tables;
    }
    let record = config.section::<SpRecordConfig>();
    let tenant = record
        .enable_tenant_id
        .then_some(record.tenant_column.as_str());
    for table in crate::modules::webhooks::webhook_tables(tenant) {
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
        laravel::db::migrations!(fn migrations = "database/migrations");
        app.migrations().add(migrations());
        let tables = self.registry.table_registry().clone();
        #[cfg(feature = "permissions")]
        let tables = with_builtin_tables(tables, app.config());
        #[cfg(feature = "audit")]
        let tables = with_audit_table(tables, app.config());
        #[cfg(feature = "webhooks")]
        let tables = with_webhook_tables(tables, app.config());
        #[cfg(feature = "attachments")]
        let tables = with_attachment_tables(tables, app.config());
        // The registry the host reads back lists every served table, the built-in ones
        // (`sp_roles`, `sp_audit_logs`, ...) included, like the `TableRegistry` below.
        let mut registry = self.registry.clone();
        for table in tables.tables() {
            if !registry.tables.iter().any(|name| name == &table.name) {
                registry.tables.push(table.name.clone());
            }
        }
        registry.table_registry = tables.clone();
        app.instance(registry);
        app.instance(tables.clone());
        app.instance(self.meta_registry.clone());
        #[allow(unused_mut)]
        let mut rpc = self.registry.rpc_registry().clone();
        // The in-memory store: the record store itself in `memory` mode, and what webhooks
        // keeps using in `postgres` mode (gated then, see `boot`). Audit uses `active_store`.
        let record_store = InMemoryRecordStore::new();
        let active_store =
            match RecordStoreKind::parse(&app.config().section::<SpRecordConfig>().store) {
                #[cfg(feature = "postgres")]
                Some(RecordStoreKind::Postgres) => ActiveRecordStore::Postgres(
                    crate::crud::pg_store::PgRecordStore::on_default_connection(),
                ),
                // Unknown, or postgres without the feature: `boot` refuses to start.
                _ => ActiveRecordStore::Memory(record_store.clone()),
            };
        // Query cache over the application's `laravel::cache` store (PHP binds
        // `QueryCacheService` and listens with `InvalidateRecordCacheListener`): the record
        // service reads through it and runs the listener after every committed write.
        let cache_config = app.config().section::<SpCacheConfig>().clone();
        let store = LaravelCacheStore::new(cache_config.store.clone());
        let query_cache = QueryCacheService::new(cache_config, store);
        app.instance(query_cache.clone());
        #[allow(unused_mut)]
        let mut records = RecordService::new(active_store.clone(), tables.clone())
            .with_access_control(self.registry.access().clone())
            .with_query_cache(query_cache);
        for (table, trigger) in &self.registry.record_triggers.0 {
            records.register_trigger(table.clone(), trigger.clone());
        }
        #[cfg(feature = "audit")]
        {
            use crate::modules::audit::{
                AuditLogService, AuditSettings, LaravelAuditQueue, LogRecordAuditListener,
                SyncAuditQueue,
            };
            let audit = app
                .config()
                .section::<crate::config::SpAuditConfig>()
                .clone();
            if audit.enabled {
                let settings = AuditSettings::from_config(&audit);
                let service =
                    AuditLogService::new(active_store.clone(), tables.clone(), settings.clone());
                let queue: std::sync::Arc<dyn crate::modules::audit::AuditQueue> =
                    match &self.registry.audit_queue {
                        Some(handle) => handle.0.clone(),
                        None if settings.queue_enabled => std::sync::Arc::new(LaravelAuditQueue {
                            connection: audit.queue_connection.clone(),
                            queue: audit.queue_name.clone(),
                        }),
                        None => std::sync::Arc::new(SyncAuditQueue::new(service.clone())),
                    };
                let mut listener = LogRecordAuditListener::new(tables.clone(), settings, queue);
                if let Some(filter) = &self.registry.audit_filter {
                    listener = listener.with_filter(filter.0.clone());
                }
                if rpc.find_table(&audit.table, "stats").is_none() {
                    crate::modules::audit::register_rpc(&mut rpc, &service);
                }
                app.instance(service);
                records = records.with_audit_observer(std::sync::Arc::new(listener));
            }
        }
        #[cfg(feature = "webhooks")]
        {
            use crate::modules::webhooks::{
                LaravelWebhookQueue, ReqwestWebhookSender, WebhookDeliveryService, WebhookSettings,
                WebhookTrigger, WebhookWriteGuard,
            };
            let config = app
                .config()
                .section::<crate::config::SpWebhooksConfig>()
                .clone()
                .effective();
            if config.enabled {
                let settings = WebhookSettings::from_config(&config);
                let mut validator = crate::modules::webhooks::validator_for(&settings);
                if let Some(resolver) = &self.registry.webhook_resolver {
                    validator = validator.with_resolver(resolver.0.clone());
                }
                let queue: std::sync::Arc<dyn crate::modules::webhooks::WebhookQueue> =
                    match &self.registry.webhook_queue {
                        Some(handle) => handle.0.clone(),
                        None => std::sync::Arc::new(LaravelWebhookQueue {
                            connection: settings.queue_connection.clone(),
                            queue: settings.queue_name.clone(),
                        }),
                    };
                let sender: std::sync::Arc<dyn crate::modules::webhooks::WebhookSender> =
                    match &self.registry.webhook_sender {
                        Some(handle) => handle.0.clone(),
                        None => std::sync::Arc::new(ReqwestWebhookSender),
                    };
                let trigger = WebhookTrigger::new(
                    record_store.clone(),
                    tables.clone(),
                    settings.clone(),
                    queue,
                );
                let guard = WebhookWriteGuard::new(validator.clone()).with_settings(&settings);
                app.instance(WebhookDeliveryService::new(
                    record_store.clone(),
                    tables.clone(),
                    settings,
                    validator.clone(),
                    sender,
                ));
                records = records
                    .with_webhook_observer(std::sync::Arc::new(trigger))
                    .with_webhook_guard(std::sync::Arc::new(guard));
            }
        }
        #[cfg(feature = "realtime")]
        {
            use crate::modules::realtime::{
                Broadcaster, PusherBroadcaster, RealtimeSettings, RecordMutatedBroadcaster,
            };
            let record = app.config().section::<SpRecordConfig>().clone();
            let realtime = app
                .config()
                .section::<crate::config::SpRealtimeConfig>()
                .clone();
            if record.broadcast_events {
                let transport: Option<std::sync::Arc<dyn Broadcaster>> =
                    match &self.registry.broadcaster {
                        Some(handle) => Some(handle.0.clone()),
                        None => PusherBroadcaster::from_config(&realtime)
                            .map(|p| std::sync::Arc::new(p) as std::sync::Arc<dyn Broadcaster>),
                    };
                // Without a transport there is nothing to publish to: the toggle stays inert.
                if let Some(transport) = transport {
                    let observer = RecordMutatedBroadcaster::new(
                        tables.clone(),
                        RealtimeSettings::from_config(&record, &realtime).with_excluded_attributes(
                            app.config()
                                .section::<crate::config::SpAuditConfig>()
                                .excluded_attributes
                                .clone(),
                        ),
                        transport,
                    );
                    app.instance(observer.clone());
                    records = records.with_realtime_observer(std::sync::Arc::new(observer));
                }
            }
        }
        #[cfg(feature = "attachments")]
        let mut att_runtime_arc: Option<
            std::sync::Arc<crate::modules::attachments::AttachmentRuntime>,
        > = None;
        #[cfg(feature = "attachments")]
        {
            use crate::modules::attachments::{
                AttachmentRuntime, AttachmentSettings, AttachmentTrigger, LaravelDiskStorage,
                clean_temp_attachments, register_rpc,
            };
            use laravel::time::ToSpan as _;
            let config = app
                .config()
                .section::<crate::config::SpAttachmentsConfig>()
                .clone();
            if config.enabled {
                let hooks = self.registry.attachment_hooks.clone();
                let record = app.config().section::<SpRecordConfig>().clone();
                let mut settings = AttachmentSettings::from_config(
                    &config,
                    &record,
                    &app.config().app.url,
                    app.config().app.key.as_deref(),
                );
                settings.image_sizes = hooks.image_sizes.clone();
                // The same 16-byte floor as `APP_KEY`: a shorter key is ignored and the signed
                // flows then answer 500.
                if let Some(key) = hooks.signing_key.as_ref().filter(|k| k.len() >= 16) {
                    settings.signing_key.clone_from(key);
                } else if hooks.signing_key.is_some() {
                    settings.signing_key.clear();
                }
                let storage: std::sync::Arc<dyn crate::modules::attachments::AttachmentStorage> =
                    hooks
                        .storage
                        .clone()
                        .unwrap_or_else(|| std::sync::Arc::new(LaravelDiskStorage));
                let mut runtime = AttachmentRuntime::new(settings, storage.clone());
                runtime.direct = hooks.direct.clone();
                runtime.resizer = hooks.resizer.clone();
                runtime.authorizer = hooks.authorizer.clone();
                if let Some(clock) = hooks.clock.clone() {
                    runtime = runtime.with_clock(clock);
                }
                let arc_rt = std::sync::Arc::new(runtime.clone());
                register_rpc(&mut rpc, &arc_rt);
                att_runtime_arc = Some(arc_rt);
                records.register_trigger(
                    crate::modules::attachments::SP_ATTACHMENTS,
                    std::sync::Arc::new(
                        AttachmentTrigger::new(storage).with_runtime(runtime.clone()),
                    ),
                );
                for (table, trigger) in &hooks.triggers {
                    records.register_trigger(table.clone(), trigger.clone());
                }
                app.instance(runtime);
                app.commands()
                    .add::<crate::modules::attachments::cleanup::CleanTempAttachments>();
                // Expired temporary attachments are swept every five minutes.
                app.ticks()
                    .every(
                        5.minutes(),
                        |runtime: laravel::container::Inject<AttachmentRuntime>,
                         records: laravel::container::Inject<
                            RecordService<ActiveRecordStore>,
                        >| async move {
                            let _ = clean_temp_attachments(&runtime, &records, false, None).await;
                        },
                    )
                    .name("sp-api-rust.clean-temp-attachments");
            }
        }
        #[cfg(feature = "openapi")]
        {
            use crate::modules::openapi::docs_ui::{DocsService, DocsSettings};
            use crate::modules::openapi::{OpenApiService, OpenApiSettings};
            let record = app.config().section::<SpRecordConfig>().clone();
            let docs = app
                .config()
                .section::<crate::config::SpApiDocsConfig>()
                .clone();
            let app_name = app.config().app.name.clone();
            let app_url = app.config().app.url.clone();
            let mut openapi = OpenApiService::new(
                tables.clone(),
                rpc.clone(),
                self.registry.access().clone(),
                OpenApiSettings::from_config(&record, &docs, &app_name, &app_url),
            )
            .with_contributions(self.registry.openapi_contributions.clone());
            for contributor in &self.registry.openapi_contributors {
                openapi = openapi.with_contributor(contributor.0.clone());
            }
            app.instance(openapi);
            let development = matches!(
                app.config().app.env,
                laravel::config::app::Environment::Local
                    | laravel::config::app::Environment::Testing
            );
            let mut docs_service = DocsService::new(
                DocsSettings::from_configs(&record, &docs, &app_name, &app_url)
                    .for_environment(development),
            );
            if let Some(sender) = &self.registry.docs_login_sender {
                docs_service = docs_service.with_sender(sender.0.clone());
            }
            if let Some(resolver) = &self.registry.docs_login_resolver {
                docs_service = docs_service.with_resolver(resolver.0.clone());
            }
            app.instance(docs_service);
            app.commands()
                .add::<crate::modules::openapi::commands::ExportOpenApi>();
            #[cfg(feature = "exporters")]
            app.commands()
                .add::<crate::modules::exporters::commands::ExportBruno>()
                .add::<crate::modules::exporters::commands::ExportPostman>();
        }
        #[cfg(feature = "mcp")]
        {
            use crate::modules::mcp::{McpRuntime, McpSettings};
            let mcp_settings =
                McpSettings::from_config(app.config().section::<crate::config::SpMcpConfig>());
            let runtime = McpRuntime::new(
                mcp_settings,
                app.config().section::<SpRecordConfig>().clone(),
            );
            #[cfg(feature = "attachments")]
            let runtime = if let Some(att_rt) = att_runtime_arc {
                runtime.with_attachments(att_rt)
            } else {
                runtime
            };
            app.instance(runtime);
            app.commands().add::<crate::modules::mcp::stdio::McpServe>();
        }
        app.instance(crate::console::ConsoleSettings {
            audit_store_acknowledged: self.registry.in_memory_store_acknowledged,
            record: app.config().section::<SpRecordConfig>().clone(),
            pgsql: app
                .config()
                .section::<crate::config::SpPgsqlConfig>()
                .clone(),
            #[cfg(feature = "audit")]
            audit: app
                .config()
                .section::<crate::config::SpAuditConfig>()
                .clone(),
            #[cfg(feature = "realtime")]
            realtime: app
                .config()
                .section::<crate::config::SpRealtimeConfig>()
                .clone(),
            #[cfg(feature = "mcp")]
            mcp: app.config().section::<crate::config::SpMcpConfig>().clone(),
            #[cfg(feature = "webhooks")]
            webhooks: app
                .config()
                .section::<crate::config::SpWebhooksConfig>()
                .clone()
                .effective(),
        });
        app.commands()
            .add::<crate::console::Setup>()
            .add::<crate::console::Validate>()
            .add::<crate::console::ListTables>()
            .add::<crate::console::CacheStatus>()
            .add::<crate::console::EnablePgsqlRls>()
            .add::<crate::console::GenerateTables>()
            .add::<crate::console::MakeTable>();
        #[cfg(feature = "audit")]
        if app
            .config()
            .section::<crate::config::SpAuditConfig>()
            .enabled
        {
            app.commands().add::<crate::console::CleanAuditLogs>();
        }
        #[cfg(feature = "webhooks")]
        if app
            .config()
            .section::<crate::config::SpWebhooksConfig>()
            .clone()
            .effective()
            .enabled
        {
            app.commands()
                .add::<crate::console::CleanWebhookDeliveries>();
        }
        app.instance(rpc);
        app.instance(records);
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        #[cfg(feature = "mcp")]
        {
            let mcp_settings = crate::modules::mcp::McpSettings::from_config(
                app.config().section::<crate::config::SpMcpConfig>(),
            );
            #[cfg(feature = "attachments")]
            let (att_enabled, att_max_upload) = {
                let att_cfg = app.config().section::<crate::config::SpAttachmentsConfig>();
                (att_cfg.enabled, att_cfg.max_upload_kb.saturating_mul(1024))
            };
            #[cfg(not(feature = "attachments"))]
            let (att_enabled, att_max_upload) = (false, 0u64);
            if let Err(err) = mcp_settings
                .attachments
                .validate(att_max_upload, att_enabled)
            {
                return Err(laravel::abort_with(500, err));
            }
        }
        let cfg = app.config().section::<SpRecordConfig>();
        if cfg.default_per_page == 0 || cfg.default_per_page > cfg.per_page_max {
            return Err(laravel::abort_with(
                500,
                "SpApiRustServiceProvider: default_per_page must be between 1 and per_page_max.",
            ));
        }
        match RecordStoreKind::parse(&cfg.store) {
            None => {
                return Err(laravel::abort_with(
                    500,
                    format!(
                        "SpApiRustServiceProvider: SP_API_RECORD_STORE `{}` is not a record store; use `memory` or `postgres`.",
                        cfg.store
                    ),
                ));
            }
            Some(RecordStoreKind::Memory) => {}
            Some(RecordStoreKind::Postgres) => {
                self.boot_postgres_store(app).await?;
                let gated = gated_modules(app.config(), self.registry.in_memory_store_acknowledged);
                if !gated.listed.is_empty() {
                    if !gated.acknowledged {
                        return Err(laravel::abort_with(500, gated.error()));
                    }
                    eprintln!("{}", gated.warning());
                }
            }
        }
        Ok(())
    }
}

/// Which record store `SP_API_RECORD_STORE` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordStoreKind {
    Memory,
    Postgres,
}

impl RecordStoreKind {
    /// `None` for a name that is not a store.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "memory" => Some(Self::Memory),
            "postgres" | "pgsql" | "postgresql" => Some(Self::Postgres),
            _ => None,
        }
    }
}

impl SpApiRustServiceProvider {
    /// With `SP_API_RECORD_STORE=postgres`: the default connection must be PostgreSQL (a
    /// startup error naming both otherwise), and the declared tables, columns and conflict keys
    /// must exist in it.
    #[cfg(feature = "postgres")]
    async fn boot_postgres_store(&self, app: &Container) -> laravel::Result<()> {
        let manager = app.resolve::<laravel::db::DatabaseManager>().await?;
        let name = manager.default_connection_name();
        let connection = manager.default_connection()?;
        if connection.driver() != laravel::db::Driver::Postgres {
            return Err(laravel::abort_with(
                500,
                format!(
                    "SpApiRustServiceProvider: SP_API_RECORD_STORE=postgres, but the default database connection `{name}` uses {}. Select the PostgreSQL connection or set SP_API_RECORD_STORE=memory.",
                    connection.driver()
                ),
            ));
        }
        if !app
            .config()
            .section::<SpRecordConfig>()
            .validate_store_schema
        {
            return Ok(());
        }
        let records = app.resolve::<RecordService<ActiveRecordStore>>().await?;
        if let Some(store) = records.store().postgres() {
            crate::crud::pg_validate::validate_pg_schema(store, records.registry())
                .await
                .map_err(|e| laravel::abort_with(500, format!("SpApiRustServiceProvider: {e}")))?;
        }
        Ok(())
    }

    #[cfg(not(feature = "postgres"))]
    async fn boot_postgres_store(&self, _app: &Container) -> laravel::Result<()> {
        Err(laravel::abort_with(
            500,
            "SpApiRustServiceProvider: SP_API_RECORD_STORE=postgres, but this build has no `postgres` feature.",
        ))
    }
}

/// The modules that keep an in-memory (or not yet PostgreSQL-verified) store while the
/// PostgreSQL record store is active (SPAPI-109 gating).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedModules {
    /// `(module, why)` of every enabled gated module.
    pub listed: Vec<(&'static str, &'static str)>,
    pub acknowledged: bool,
}

impl GatedModules {
    fn names(&self) -> String {
        self.listed
            .iter()
            .map(|(name, why)| format!("{name} ({why})"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The startup error when the host has not acknowledged.
    pub fn error(&self) -> String {
        format!(
            "SpApiRustServiceProvider: SP_API_RECORD_STORE=postgres, but these enabled modules do not use it: {}. Disable them, or declare that you accept it with SpApiRegistry::acknowledge_in_memory_store().",
            self.names()
        )
    }

    /// The startup warning when the host has acknowledged.
    pub fn warning(&self) -> String {
        format!(
            "warning: sp-api-rust runs on the PostgreSQL record store, but these modules do not persist there (acknowledged with acknowledge_in_memory_store): {}.",
            self.names()
        )
    }
}

/// The enabled modules the PostgreSQL record store does not back: webhooks keep an
/// in-memory store, and attachments are not verified against it.
pub fn gated_modules(config: &Config, acknowledged: bool) -> GatedModules {
    #[allow(unused_mut)]
    let mut listed: Vec<(&'static str, &'static str)> = Vec::new();
    #[cfg(feature = "webhooks")]
    if config
        .section::<crate::config::SpWebhooksConfig>()
        .clone()
        .effective()
        .enabled
    {
        listed.push(("webhooks", "endpoints and deliveries are kept in memory"));
    }
    #[cfg(feature = "attachments")]
    if config
        .section::<crate::config::SpAttachmentsConfig>()
        .enabled
    {
        listed.push((
            "attachments",
            "not verified against the PostgreSQL store, its tables are served without the in-memory guarantees",
        ));
    }
    let _ = config;
    GatedModules {
        listed,
        acknowledged,
    }
}
