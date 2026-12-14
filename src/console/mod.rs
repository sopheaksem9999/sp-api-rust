//! `sp-api:*` console commands (PHP `src/Console/*Command.php`).
//!
//! Each command is a thin wrapper over a pure function here, so the behavior is tested
//! without a console. Output names settings (keys, tables, counts); it never prints an
//! environment value, connection string, key or token.
//!
//! Every command shared with PHP also answers to its `sp-laravel-api:<name>` name (hidden clap
//! aliases; `generate-tables` also answers to `generate-all-configs` and
//! `generate-record-tables-from-db`).
//!
//! Registered by the provider: `setup`, `validate`, `list-tables`, `cache:status`,
//! `enable-pgsql-rls`, (with the `audit` feature) `clean-audit-logs` and (with `webhooks`)
//! `clean-webhook-deliveries`. The
//! `clean-temp-attachments` and `export-*` commands live next to their modules.
//!
//! `generate-tables` reads the database and prints `TableSchema` source (PHP `generate-all-configs`).
//!
//! Not ported (a Rust crate has nothing to generate or migrate): `make:*` code generators,
//! `sync-record-columns`, `migrate-from-legacy`,
//! and the host-specific `agent` / `boost` installers. `mcp` (stdio server) lives in `modules::mcp::stdio`; `agent` / `boost` are not ported.

#![allow(clippy::result_large_err)]

pub mod generate_tables;
pub mod record_layout;

use laravel::console::{Console, clap};
use laravel::container::Inject;

use crate::auth::rls::PgRlsInspector;
use crate::cache::QueryCacheService;
use crate::config::{SpPgsqlConfig, SpRecordConfig};
use crate::modules::rpc::RpcRegistry;
use crate::schema::TableRegistry;
use crate::schema::schema_type::schema_problems;

/// The configuration the commands read, captured when the provider registers.
#[derive(Debug, Clone)]
pub struct ConsoleSettings {
    /// The host declared the in-memory record store the real one
    /// ([`crate::SpApiRegistry::acknowledge_in_memory_store`]).
    pub audit_store_acknowledged: bool,
    pub record: SpRecordConfig,
    pub pgsql: SpPgsqlConfig,
    #[cfg(feature = "audit")]
    pub audit: crate::config::SpAuditConfig,
    #[cfg(feature = "realtime")]
    pub realtime: crate::config::SpRealtimeConfig,
    #[cfg(feature = "webhooks")]
    pub webhooks: crate::config::SpWebhooksConfig,
    #[cfg(feature = "mcp")]
    pub mcp: crate::config::SpMcpConfig,
}

// ---------------------------------------------------------------------------
// list-tables
// ---------------------------------------------------------------------------

/// One row per registered table: `Key, Table, PMS Name, Auth R/W, Soft Del, Tenant` (PHP
/// `ListTablesCommand`, minus the file / attribute source, which a Rust registry does not
/// have).
pub fn list_table_rows(registry: &TableRegistry) -> Vec<[String; 6]> {
    let mut tables: Vec<_> = registry.tables().collect();
    tables.sort_by(|a, b| a.name.cmp(&b.name));
    tables
        .into_iter()
        .map(|t| {
            let yn = |b: bool| if b { "Y" } else { "N" };
            [
                t.name.clone(),
                t.name.clone(),
                if t.pms_name.is_empty() {
                    "-".to_owned()
                } else {
                    t.pms_name.join(",")
                },
                format!("{}/{}", yn(t.auth_read), yn(t.auth_write)),
                if t.soft_deletes { "yes" } else { "no" }.to_owned(),
                if t.tenant_column.is_some() {
                    "yes"
                } else {
                    "no"
                }
                .to_owned(),
            ]
        })
        .collect()
}

/// List all tables registered in the schema registry.
#[derive(clap::Parser)]
#[command(name = "sp-api:list-tables", aliases = ["sp-laravel-api:list-tables"])]
pub(crate) struct ListTables {}

#[laravel::console::command]
impl ListTables {
    async fn handle(
        self,
        console: &mut Console,
        registry: Inject<TableRegistry>,
    ) -> laravel::Result<u8> {
        let rows = list_table_rows(&registry);
        if rows.is_empty() {
            console.warn("No tables found.");
            return Ok(0);
        }
        console.table(
            ["Key", "Table", "PMS Name", "Auth R/W", "Soft Del", "Tenant"],
            rows.iter().cloned(),
        );
        console.new_line();
        console.line(format!("Total: {} table(s)", rows.len()));
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// setup
// ---------------------------------------------------------------------------

/// Environment variable names the package reads (names only, never values).
pub const ENV_KEYS: &[&str] = &[
    "SP_API_PREFIX",
    "SP_ENABLE_TENANT_ID",
    "SP_TENANT_COLUMN",
    "SP_BROADCAST_EVENTS",
    "SP_BROADCAST_TABLES",
    "SP_AUDIT_ENABLED",
    "SP_AUDIT_RETENTION_DAYS",
    "SP_LARAVEL_API_CACHE_API",
    "SP_PGSQL_TENANT_CONTEXT_MODE",
    "REVERB_APP_ID",
    "REVERB_APP_KEY",
    "REVERB_APP_SECRET",
    "REVERB_HOST",
];

/// What `setup` tells the operator: there is nothing to publish (PHP copies config files and
/// creates directories; here the provider registers config sections and migrations itself).
pub fn setup_lines() -> Vec<String> {
    let mut lines = vec![
        "sp-api-rust needs no publish step.".to_owned(),
        "  - Configuration sections are discovered from the environment.".to_owned(),
        "  - The package migrations are registered by the service provider: run `migrate`."
            .to_owned(),
        "  - Register your tables in `SpApiRustServiceProvider::new(|registry| ...)`.".to_owned(),
        "Environment variables the package reads:".to_owned(),
    ];
    lines.extend(ENV_KEYS.iter().map(|k| format!("  {k}")));
    lines.push("Run `sp-api:validate` to check the configuration.".to_owned());
    lines.extend(layout_lines());
    lines
}

/// The folder convention and the commands that work with it (printed by `setup`).
pub fn layout_lines() -> Vec<String> {
    [
        "One folder per table (discovered by build.rs, see `sp_api_rust::build_helpers`):",
        "  src/record/{name}/{name}_table.rs   fn register_{name}(registry: &mut SpApiRegistry)",
        "  src/record/{name}/{name}_functions.rs, {name}_docs.rs   optional extras",
        "  build.rs: sp_api_rust::build_helpers::discover_records(\"src/record\")?;",
        "Commands:",
        "  sp-api:make-table {name} [--table T --tenant --soft-deletes --force --dir src/record]",
        "  sp-api:generate-tables --dir src/record   one folder per existing database table",
        "  sp-api:list-tables, sp-api:validate",
    ]
    .iter()
    .map(|l| (*l).to_owned())
    .collect()
}

/// Explain what setup does (and does not) do.
#[derive(clap::Parser)]
#[command(name = "sp-api:setup", aliases = ["sp-laravel-api:setup"])]
pub(crate) struct Setup {
    /// Accepted for PHP parity; there is nothing to overwrite.
    #[arg(long)]
    force: bool,
}

#[laravel::console::command]
impl Setup {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let _ = self.force;
        for line in setup_lines() {
            console.line(line);
        }
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// validate
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub message: String,
}

fn push(out: &mut Vec<Finding>, level: Level, message: impl Into<String>) {
    out.push(Finding {
        level,
        message: message.into(),
    });
}

/// `http` scheme to a host that is not loopback (`localhost`, `127.0.0.0/8`, `::1`).
#[cfg(feature = "realtime")]
fn is_plain_remote_http(scheme: &str, host: &str) -> bool {
    if !scheme.trim().eq_ignore_ascii_case("http") {
        return false;
    }
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    !host
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Lints the query / payload / response schemas of every registered function (PHP
/// `schemaProblems`, reported as warnings). A schema built with `SchemaType` is already checked.
pub fn validate_function_schemas(rpc: &RpcRegistry) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut checked = 0;
    for (table, name, function) in rpc.functions() {
        let scope = table.map_or_else(|| name.to_owned(), |t| format!("{t}/{name}"));
        for (kind, schema) in [
            ("querySchema", function.query_schema_value()),
            ("payloadSchema", function.payload_schema_value()),
            ("responseSchema", function.response_schema_value()),
        ] {
            let Some(schema) = schema else { continue };
            checked += 1;
            for problem in schema_problems(&format!("{scope}.{kind}"), schema) {
                push(&mut out, Level::Warning, problem);
            }
        }
    }
    if checked > 0 && out.is_empty() {
        push(&mut out, Level::Ok, "Function schemas are well formed.");
    }
    out
}

/// Checks the configuration and the registered tables. Findings name settings and tables,
/// never their values (except plain numbers and the tenant column name).
pub fn validate(registry: &TableRegistry, settings: &ConsoleSettings) -> Vec<Finding> {
    let mut out = Vec::new();
    let record = &settings.record;
    if record.default_per_page == 0 || record.default_per_page > record.per_page_max {
        push(
            &mut out,
            Level::Error,
            "default_per_page must be between 1 and per_page_max.",
        );
    } else {
        push(&mut out, Level::Ok, "Pagination limits are consistent.");
    }
    if record.bulk_operations && record.bulk_max == 0 {
        push(
            &mut out,
            Level::Error,
            "bulk_max must be greater than 0 when bulk operations are on.",
        );
    }
    if !matches!(record.id_type.as_str(), "integer" | "uuid") {
        push(
            &mut out,
            Level::Warning,
            "id_type is neither `integer` nor `uuid`.",
        );
    }
    if record.api_prefix.trim().is_empty() {
        push(
            &mut out,
            Level::Warning,
            "api_prefix is empty: routes are mounted at the root.",
        );
    }
    if record.enable_tenant_id && record.tenant_column.trim().is_empty() {
        push(
            &mut out,
            Level::Error,
            "Tenancy is on but tenant_column is empty.",
        );
    }
    if !matches!(
        settings.pgsql.tenant_context_mode.as_str(),
        "transaction_local" | "session" | "session_once" | "off"
    ) {
        push(
            &mut out,
            Level::Warning,
            "pgsql tenant_context_mode is not recognised: `transaction_local` is used.",
        );
    }
    if !matches!(
        settings.pgsql.tenant_column_type.as_str(),
        "string" | "integer" | "bigint" | "uuid"
    ) {
        push(
            &mut out,
            Level::Warning,
            "tenant_column_type is not recognised: the RLS policy casts to `text`.",
        );
    }

    let tables: Vec<_> = registry.tables().collect();
    if tables.is_empty() {
        push(&mut out, Level::Warning, "No tables are registered.");
    }
    for t in &tables {
        if record.enable_tenant_id && t.tenant_column.is_none() {
            push(
                &mut out,
                Level::Warning,
                format!(
                    "Table `{}` has no tenant column: its rows are shared by every tenant.",
                    t.name
                ),
            );
        }
        if let Some(tc) = &t.tenant_column
            && !t.columns.is_empty()
            && !t.columns.contains_key(tc)
        {
            push(
                &mut out,
                Level::Error,
                format!(
                    "Table `{}` names tenant column `{tc}` but does not declare it.",
                    t.name
                ),
            );
        }
        for name in &t.hidden {
            if !t.columns.contains_key(name) && !t.columns.is_empty() {
                push(
                    &mut out,
                    Level::Warning,
                    format!("Table `{}` hides undeclared column `{name}`.", t.name),
                );
            }
        }
        for rel in t.relations.values() {
            if registry.get(&rel.target_table).is_err() {
                push(
                    &mut out,
                    Level::Error,
                    format!(
                        "Table `{}` relation `{}` targets unregistered table `{}`.",
                        t.name, rel.name, rel.target_table
                    ),
                );
            }
        }
        for (what, set) in [
            ("searchable", &t.searchable),
            ("filterable", &t.filterable),
            ("sortable", &t.sortable),
        ] {
            for col in set {
                if !t.columns.is_empty() && !t.columns.contains_key(col) {
                    push(
                        &mut out,
                        Level::Warning,
                        format!("Table `{}` lists undeclared {what} column `{col}`.", t.name),
                    );
                }
            }
        }
    }
    #[cfg(feature = "realtime")]
    if record.broadcast_events {
        for name in &settings.realtime.tables {
            if registry.get(name).is_err() {
                push(
                    &mut out,
                    Level::Warning,
                    format!("broadcast_tables lists unregistered table `{name}`."),
                );
            }
        }
        let configured = [
            &settings.realtime.app_id,
            &settings.realtime.app_key,
            &settings.realtime.app_secret,
        ]
        .iter()
        .all(|v| v.as_deref().is_some_and(|v| !v.trim().is_empty()));
        if is_plain_remote_http(&settings.realtime.scheme, &settings.realtime.host) {
            push(
                &mut out,
                Level::Warning,
                "Realtime publishes over plain http to a non-loopback host: the signed events and their payloads cross the network unencrypted. Use REVERB_SCHEME=https.",
            );
        }
        if configured {
            push(
                &mut out,
                Level::Ok,
                "Realtime: the Reverb publisher credentials are set.",
            );
        } else {
            push(
                &mut out,
                Level::Warning,
                "Realtime is on but REVERB_APP_ID / REVERB_APP_KEY / REVERB_APP_SECRET are not all set: only a host-registered broadcaster publishes.",
            );
        }
    }
    #[cfg(feature = "mcp")]
    if (settings.mcp.data_enabled || settings.mcp.schema_enabled)
        && settings
            .mcp
            .allowed_origins
            .iter()
            .all(|o| o.trim().is_empty())
    {
        push(
            &mut out,
            Level::Warning,
            "MCP is enabled over HTTP and SP_MCP_ALLOWED_ORIGINS is empty: browser requests are accepted only from the request's own host or a loopback origin. A single-page app on another origin, or a proxy that rewrites Host, needs its origin listed.",
        );
    }
    #[cfg(feature = "audit")]
    if settings.audit.enabled && settings.audit.retention_days == 0 {
        push(
            &mut out,
            Level::Warning,
            "Audit retention is 0: entries are kept forever.",
        );
    }
    if !out.iter().any(|f| f.level != Level::Ok) {
        push(&mut out, Level::Ok, "No problems found.");
    }
    out
}

/// Validate the package configuration and the registered tables.
#[derive(clap::Parser)]
#[command(name = "sp-api:validate", aliases = ["sp-laravel-api:validate"])]
pub(crate) struct Validate {
    /// Accepted for PHP parity; nothing is changed (there is nothing to publish).
    #[arg(long)]
    fix: bool,
}

#[laravel::console::command]
impl Validate {
    async fn handle(
        self,
        console: &mut Console,
        registry: Inject<TableRegistry>,
        settings: Inject<ConsoleSettings>,
        rpc: Inject<RpcRegistry>,
    ) -> laravel::Result<u8> {
        let _ = self.fix;
        console.info("Validating the sp-api-rust setup...");
        let mut findings = validate(&registry, &settings);
        findings.extend(validate_function_schemas(&rpc));
        let mut errors = 0;
        for f in &findings {
            match f.level {
                Level::Ok => console.line(format!("[ok] {}", f.message)),
                Level::Warning => console.warn(&f.message),
                Level::Error => {
                    errors += 1;
                    console.error(&f.message);
                }
            }
        }
        Ok(u8::from(errors > 0))
    }
}

// ---------------------------------------------------------------------------
// cache:status
// ---------------------------------------------------------------------------

/// A tenant id accepted on the command line: printable, short, no whitespace.
fn is_cli_tenant(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.chars().all(|c| c.is_ascii_graphic())
}

/// Show current cache namespace versions for one table or all tables.
#[derive(clap::Parser)]
#[command(name = "sp-api:cache:status", aliases = ["sp-laravel-api:cache:status"])]
pub(crate) struct CacheStatus {
    /// Table to inspect (default: all registered tables).
    table: Option<String>,
    /// Also show this tenant's namespace.
    #[arg(long)]
    tenant: Option<String>,
}

#[laravel::console::command]
impl CacheStatus {
    async fn handle(
        self,
        console: &mut Console,
        cache: Inject<QueryCacheService>,
        registry: Inject<TableRegistry>,
    ) -> laravel::Result<u8> {
        if !cache.is_enabled() {
            console.warn("Records API cache is disabled (SP_LARAVEL_API_CACHE_API = false). Nothing to inspect.");
            return Ok(0);
        }
        if let Some(tenant) = &self.tenant
            && !is_cli_tenant(tenant)
        {
            console.error("Invalid --tenant value.");
            return Ok(1);
        }
        let mut names: Vec<String> = match &self.table {
            Some(table) => {
                if registry.get(table).is_err() {
                    console.error(format!("Unknown table `{table}`."));
                    return Ok(1);
                }
                vec![table.clone()]
            }
            None => registry.tables().map(|t| t.name.clone()).collect(),
        };
        names.sort();
        if names.is_empty() {
            console.info("No tables registered.");
            return Ok(0);
        }
        let prefix = cache.config().prefix.clone();
        let show = |v: Option<i64>| v.map_or("unavailable".to_owned(), |v| format!("v{v}"));
        for name in names {
            console.info(format!("Table: {name}"));
            let global = cache.inspect_namespace_version(&name, None).await;
            console.line(format!(
                "  Global namespace: {prefix}:ns:table:{name} = {}",
                show(global)
            ));
            if let Some(tenant) = &self.tenant {
                let v = cache.inspect_namespace_version(&name, Some(tenant)).await;
                console.line(format!(
                    "  Tenant namespace: {prefix}:ns:table:{name}:tenant:{tenant} = {}",
                    show(v)
                ));
            }
            console.new_line();
        }
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// enable-pgsql-rls
// ---------------------------------------------------------------------------

/// One table's statements, or why it is skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RlsPlan {
    pub statements: Vec<(String, Vec<String>)>,
    /// Requested tables that do not exist or are not tenant tables.
    pub unknown: Vec<String>,
}

/// The RLS statements for the registered tenant tables (all, or `only`). Every identifier is
/// validated by [`PgRlsInspector::enable_statements`]; one bad name refuses the whole plan.
/// Idempotent by construction: the policy is dropped and re-created.
pub fn rls_plan(
    registry: &TableRegistry,
    tenant_column_type: &str,
    only: &[String],
) -> Result<RlsPlan, crate::error::SpApiError> {
    let cast = PgRlsInspector::cast_type(tenant_column_type);
    let unknown: Vec<String> = only
        .iter()
        .filter(|name| {
            !registry
                .tables()
                .any(|t| &t.name == *name && t.tenant_column.is_some())
        })
        .cloned()
        .collect();
    let resolved = PgRlsInspector::resolve(registry.tables(), only, |_, _| true);
    let mut statements = Vec::new();
    for table in &resolved.tables {
        let Some(schema) = registry.tables().find(|t| &t.name == table) else {
            continue;
        };
        let column = schema.tenant_column.clone().unwrap_or_default();
        statements.push((
            table.clone(),
            PgRlsInspector::enable_statements(table, &column, cast)?,
        ));
    }
    Ok(RlsPlan {
        statements,
        unknown,
    })
}

/// The RLS commands only make sense on PostgreSQL (PHP: `This command only supports PostgreSQL.`).
pub fn refuse_unless_postgres(driver: laravel::db::Driver) -> Result<(), &'static str> {
    if driver == laravel::db::Driver::Postgres {
        Ok(())
    } else {
        Err("This command only supports PostgreSQL.")
    }
}

/// Enable PostgreSQL Row-Level Security on tenant-scoped tables.
#[derive(clap::Parser)]
#[command(name = "sp-api:enable-pgsql-rls", aliases = ["sp-laravel-api:enable-pgsql-rls"])]
pub(crate) struct EnablePgsqlRls {
    /// Connection name (default: the application's default connection).
    #[arg(long)]
    connection: Option<String>,
    /// Print the SQL instead of executing it.
    #[arg(long)]
    dry_run: bool,
    /// Limit to these tables (repeatable).
    #[arg(long = "table")]
    tables: Vec<String>,
}

#[laravel::console::command]
impl EnablePgsqlRls {
    async fn handle(
        self,
        console: &mut Console,
        registry: Inject<TableRegistry>,
        settings: Inject<ConsoleSettings>,
    ) -> laravel::Result<u8> {
        // Resolve the connection first: a non-Postgres database is refused before anything else.
        let connection = match &self.connection {
            Some(name) => laravel::db::connection(name),
            None => laravel::db::default_connection(),
        };
        let connection = match connection {
            Ok(c) => c,
            Err(_) => {
                console.error("The database connection could not be resolved.");
                return Ok(1);
            }
        };
        if let Err(message) = refuse_unless_postgres(connection.driver()) {
            console.error(message);
            return Ok(1);
        }
        let plan = match rls_plan(&registry, &settings.pgsql.tenant_column_type, &self.tables) {
            Ok(plan) => plan,
            Err(error) => {
                console.error(format!("Refused: {error}"));
                return Ok(1);
            }
        };
        for name in &plan.unknown {
            console.warn(format!(
                "Skipping `{name}`: not a registered tenant-scoped table."
            ));
        }
        if plan.statements.is_empty() {
            console.warn("No tenant-scoped tables found matching the criteria.");
            return Ok(0);
        }
        console.line(format!(
            "Found {} table(s) with a tenant column.",
            plan.statements.len()
        ));
        if self.dry_run {
            for (_, statements) in &plan.statements {
                for sql in statements {
                    console.line(sql);
                }
            }
        } else {
            // PostgreSQL DDL is transactional: all tables or none, never a half-protected
            // schema (PHP runs the statements one by one).
            let statements: Vec<&String> = plan
                .statements
                .iter()
                .flat_map(|(_, statements)| statements)
                .collect();
            let applied = connection
                .transaction(async |tx| {
                    for sql in &statements {
                        tx.query(laravel::db::AssertSqlSafe((*sql).clone()))
                            .statement()
                            .await?;
                    }
                    Ok(())
                })
                .await;
            if applied.is_err() {
                console.error("Failed to apply RLS: nothing was changed (rolled back).");
                return Ok(1);
            }
            for (table, _) in &plan.statements {
                console.info(format!("Applied RLS on `{table}`."));
            }
        }
        if self.dry_run {
            console.info("Dry-run complete. No changes were made.");
        } else {
            console.info("RLS enabled successfully on all tenant-scoped tables.");
        }
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// clean-audit-logs
// ---------------------------------------------------------------------------

#[cfg(feature = "audit")]
pub use audit_cleanup::{CleanAuditReport, clean_audit_logs};

#[cfg(feature = "audit")]
mod audit_cleanup {
    use laravel::console::{Console, clap};
    use laravel::container::Inject;
    use serde_json::Value;

    use super::ConsoleSettings;
    use crate::crud::active::ActiveRecordStore;
    use crate::crud::service::{ListOptions, RecordService};
    use crate::crud::validation::WriteOptions;
    use crate::error::SpApiError;
    use crate::query::datetime::format_instant;

    /// Most batches one run processes (a bound, not a limit anyone should reach).
    const MAX_BATCHES: usize = 100_000;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct CleanAuditReport {
        /// Entries older than the cutoff (dry run: counted, not removed).
        pub found: usize,
        pub deleted: usize,
        pub failed: usize,
    }

    /// Removes audit entries created before `now - days` in every tenant, `batch_size` at a
    /// time (PHP `CleanAuditLogsCommand`). A row is deleted under its own tenant. Entries
    /// that fail to delete are counted and left for the next run.
    pub async fn clean_audit_logs(
        records: &RecordService<ActiveRecordStore>,
        table: &str,
        days: u32,
        batch_size: u32,
        dry_run: bool,
        now: laravel::time::Timestamp,
        tenant_column: Option<&str>,
    ) -> Result<CleanAuditReport, SpApiError> {
        let seconds = i64::from(days).saturating_mul(86_400);
        let cutoff = laravel::time::Timestamp::from_second(now.as_second().saturating_sub(seconds))
            .unwrap_or(now);
        let filter = format!("lt.{}", format_instant(cutoff));
        let per_page = batch_size.to_string();
        // No tenant on purpose: the sweep covers all tenants.
        let global = WriteOptions::trusted();
        let mut report = CleanAuditReport::default();
        let mut cursor = String::new();
        for _ in 0..MAX_BATCHES {
            let mut params = vec![
                ("created_at", filter.as_str()),
                ("per_page", per_page.as_str()),
                ("skip_total", "true"),
            ];
            // A dry run walks the pages; a real run always re-reads the first page, since the
            // previous one is gone.
            if dry_run && !cursor.is_empty() {
                params.push(("cursor", cursor.as_str()));
            }
            let page = records
                .list(table, &params, &global, &ListOptions::default())
                .await?;
            if page.rows.is_empty() {
                break;
            }
            report.found += if dry_run { page.rows.len() } else { 0 };
            if dry_run {
                if page.x_cursor.is_empty() {
                    break;
                }
                cursor = page.x_cursor.clone();
                continue;
            }
            let mut batch_deleted = 0;
            for row in &page.rows {
                let Some(id) = row.get("id") else { continue };
                let scoped = match tenant_column.and_then(|c| row.get(c).and_then(Value::as_str)) {
                    Some(tenant) => WriteOptions {
                        tenant_enabled: true,
                        tenant_id: Some(tenant.to_owned()),
                        ..WriteOptions::trusted()
                    },
                    None => WriteOptions::trusted(),
                };
                report.found += 1;
                match records.delete(table, id, &scoped, None).await {
                    Ok(_) => {
                        report.deleted += 1;
                        batch_deleted += 1;
                    }
                    Err(_) => report.failed += 1,
                }
            }
            // Nothing removed: stop instead of reading the same failing page forever.
            if batch_deleted == 0 {
                break;
            }
        }
        Ok(report)
    }

    /// Clean audit logs older than the retention period.
    #[derive(clap::Parser)]
    #[command(name = "sp-api:clean-audit-logs", aliases = ["sp-laravel-api:clean-audit-logs"])]
    pub(crate) struct CleanAuditLogs {
        /// Show what would be deleted without deleting.
        #[arg(long)]
        dry_run: bool,
        /// Delete without a dry run (required: this command never prompts).
        #[arg(long)]
        force: bool,
        /// Override the configured retention (days).
        #[arg(long)]
        days: Option<u32>,
        /// Entries deleted per batch.
        #[arg(long, default_value_t = 1000)]
        batch_size: u32,
    }

    #[laravel::console::command]
    impl CleanAuditLogs {
        async fn handle(
            self,
            console: &mut Console,
            settings: Inject<ConsoleSettings>,
            records: Inject<RecordService<ActiveRecordStore>>,
        ) -> laravel::Result<u8> {
            // The record store this crate wires is in memory: against any other database the
            // command would report "nothing to delete" and prune nothing. Refuse, never lie.
            let table_known = records.registry().get(&settings.audit.table).is_ok();
            if !table_known || (records.store().is_memory() && !settings.audit_store_acknowledged) {
                console.error(
                    "Refusing to run: the audit table is not backed by the record store this command operates on (the shipped store is in memory). Prune the audit table in your database, or declare the in-memory store with SpApiRegistry::acknowledge_in_memory_store().",
                );
                return Ok(1);
            }
            let days = self.days.unwrap_or(settings.audit.retention_days);
            if self.days.is_none() && settings.audit.retention_days == 0 {
                console.error(
                    "No retention period configured. Set SP_AUDIT_RETENTION_DAYS or use --days.",
                );
                return Ok(1);
            }
            if days == 0 {
                console.error("Retention days must be greater than 0.");
                return Ok(1);
            }
            if self.batch_size == 0 || self.batch_size > 10_000 {
                console.error("Batch size must be between 1 and 10000.");
                return Ok(1);
            }
            if !self.dry_run && !self.force {
                console.error("Pass --dry-run to preview or --force to delete.");
                return Ok(1);
            }
            let now = laravel::time::Timestamp::now();
            console.info("Audit Log Cleanup");
            console.line(format!("Retention period: {days} days"));
            console.line(format!("Batch size: {}", self.batch_size));
            if self.dry_run {
                console.warn("DRY RUN MODE - No data will be deleted");
            }
            let tenant = records
                .registry()
                .get(&settings.audit.table)
                .ok()
                .and_then(|t| t.tenant_column.clone());
            match clean_audit_logs(
                &records,
                &settings.audit.table,
                days,
                self.batch_size,
                self.dry_run,
                now,
                tenant.as_deref(),
            )
            .await
            {
                Ok(report) if report.found == 0 => {
                    console.info(format!("No audit logs found older than {days} days."));
                    Ok(0)
                }
                Ok(report) if self.dry_run => {
                    console.info(format!(
                        "DRY RUN: Would delete {} audit log records.",
                        report.found
                    ));
                    Ok(0)
                }
                Ok(report) => {
                    console.info(format!(
                        "Successfully deleted {} audit log records.",
                        report.deleted
                    ));
                    if report.failed > 0 {
                        console.warn(format!("{} record(s) could not be deleted.", report.failed));
                    }
                    Ok(0)
                }
                Err(_) => {
                    console.error("The cleanup failed.");
                    Ok(1)
                }
            }
        }
    }
}

#[cfg(feature = "audit")]
pub(crate) use audit_cleanup::CleanAuditLogs;

// ---------------------------------------------------------------------------
// clean-webhook-deliveries
// ---------------------------------------------------------------------------

#[cfg(feature = "webhooks")]
pub use webhook_cleanup::CleanWebhookDeliveries;

#[cfg(feature = "webhooks")]
mod webhook_cleanup {
    use laravel::console::{Console, clap};
    use laravel::container::Inject;

    use super::ConsoleSettings;
    use crate::crud::active::ActiveRecordStore;
    use crate::crud::service::RecordService;
    use crate::modules::webhooks::{SP_WEBHOOK_DELIVERIES, purge_deliveries};

    /// Clean `sp_webhook_deliveries` rows older than the retention period.
    #[derive(clap::Parser)]
    #[command(name = "sp-api:clean-webhook-deliveries")]
    pub struct CleanWebhookDeliveries {
        /// Show what would be deleted without deleting.
        #[arg(long)]
        dry_run: bool,
        /// Delete without a dry run (required: this command never prompts).
        #[arg(long)]
        force: bool,
        /// Override the configured retention (days).
        #[arg(long)]
        days: Option<u32>,
        /// Rows deleted per batch.
        #[arg(long, default_value_t = 1000)]
        batch_size: u32,
    }

    #[laravel::console::command]
    impl CleanWebhookDeliveries {
        async fn handle(
            self,
            console: &mut Console,
            settings: Inject<ConsoleSettings>,
            records: Inject<RecordService<ActiveRecordStore>>,
        ) -> laravel::Result<u8> {
            // The record store this crate wires is in memory: against any other database the
            // command would report "nothing to delete" and prune nothing. Refuse, never lie.
            let table_known = records.registry().get(SP_WEBHOOK_DELIVERIES).is_ok();
            if !settings.audit_store_acknowledged || !table_known {
                console.error(
                    "Refusing to run: the webhook delivery table is not backed by the record store this command operates on (the shipped store is in memory). Prune the table in your database, or declare the in-memory store with SpApiRegistry::acknowledge_in_memory_store().",
                );
                return Ok(1);
            }
            let days = self.days.unwrap_or(settings.webhooks.retention_days);
            if days == 0 {
                console.error(
                    "No retention period configured. Set SP_WEBHOOKS_RETENTION_DAYS or use --days (greater than 0).",
                );
                return Ok(1);
            }
            if self.batch_size == 0 || self.batch_size > 10_000 {
                console.error("Batch size must be between 1 and 10000.");
                return Ok(1);
            }
            if !self.dry_run && !self.force {
                console.error("Pass --dry-run to preview or --force to delete.");
                return Ok(1);
            }
            let now = laravel::time::Timestamp::now();
            console.info("Webhook Delivery Cleanup");
            console.line(format!("Retention period: {days} days"));
            if self.dry_run {
                console.warn("DRY RUN MODE - No data will be deleted");
            }
            match purge_deliveries(&records, days, self.batch_size, self.dry_run, now).await {
                Ok(report) if report.found == 0 => {
                    console.info(format!(
                        "No webhook deliveries found older than {days} days."
                    ));
                    Ok(0)
                }
                Ok(report) if self.dry_run => {
                    console.info(format!(
                        "DRY RUN: Would delete {} webhook deliveries.",
                        report.found
                    ));
                    Ok(0)
                }
                Ok(report) => {
                    console.info(format!(
                        "Successfully deleted {} webhook deliveries.",
                        report.deleted
                    ));
                    if report.failed > 0 {
                        console.warn(format!("{} row(s) could not be deleted.", report.failed));
                    }
                    Ok(0)
                }
                Err(_) => {
                    console.error("The cleanup failed.");
                    Ok(1)
                }
            }
        }
    }
}

#[cfg(test)]
mod setup_layout_tests {
    #[test]
    fn setup_prints_the_layout_and_commands() {
        let text = super::setup_lines().join("\n");
        for needle in [
            "src/record/{name}/{name}_table.rs",
            "discover_records",
            "sp-api:make-table",
            "sp-api:generate-tables --dir",
        ] {
            assert!(text.contains(needle), "setup output lacks {needle}");
        }
    }
}

#[cfg(test)]
mod function_schema_tests {
    use super::*;
    use crate::modules::rpc::RpcFunction;
    use serde_json::{Value, json};

    fn function() -> RpcFunction {
        RpcFunction::new(|_| async { Ok(Value::Null) })
    }

    #[test]
    fn malformed_function_schemas_are_warnings_and_good_ones_are_ok() {
        let mut rpc = RpcRegistry::default();
        rpc.register_global(
            "good",
            function().payload_schema(
                json!({ "properties": { "a": { "type": "string" } }, "required": ["a"] }),
            ),
        );
        let findings = validate_function_schemas(&rpc);
        assert!(matches!(
            findings[..],
            [Finding {
                level: Level::Ok,
                ..
            }]
        ));

        rpc.register_table(
            "products",
            "stats",
            function().query_schema(
                json!({ "properties": { "a": { "type": "strng" } }, "required": ["z"] }),
            ),
        );
        let findings = validate_function_schemas(&rpc);
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings.iter().all(|f| matches!(f.level, Level::Warning)));
        assert!(
            findings[0]
                .message
                .starts_with("products/stats.querySchema")
        );
    }
}

// ---------------------------------------------------------------------------
// make-table
// ---------------------------------------------------------------------------

/// Create `src/record/{name}/{name}_table.rs` with a `register_{name}` function.
#[derive(clap::Parser)]
#[command(
    name = "sp-api:make-table",
    aliases = [
        "sp-api:record",
        "sp-api:make-record-table",
        "sp-laravel-api:make-table",
        "sp-laravel-api:record",
        "sp-laravel-api:make-record-table",
    ]
)]
pub(crate) struct MakeTable {
    /// Record name: lowercase snake case, also the folder and module name.
    name: String,
    /// Database table name (default: the record name).
    #[arg(long)]
    table: Option<String>,
    /// Scope the table to a tenant (uses `SP_TENANT_COLUMN`).
    #[arg(long)]
    tenant: bool,
    /// Add a `deleted_at` column and enable soft deletes.
    #[arg(long)]
    soft_deletes: bool,
    /// Overwrite the file when it already exists.
    #[arg(long)]
    force: bool,
    /// Root folder of the records.
    #[arg(long, default_value = record_layout::DEFAULT_RECORD_DIR)]
    dir: String,
}

#[laravel::console::command]
impl MakeTable {
    async fn handle(
        self,
        console: &mut Console,
        settings: Inject<ConsoleSettings>,
    ) -> laravel::Result<u8> {
        let options = record_layout::Scaffold {
            table: self.table.clone(),
            tenant_column: self.tenant.then(|| settings.record.tenant_column.clone()),
            soft_deletes: self.soft_deletes,
        };
        match record_layout::make_table(
            std::path::Path::new(&self.dir),
            &self.name,
            &options,
            self.force,
        ) {
            Ok((path, _)) => {
                console.info(format!("Created {}.", path.display()));
                console.line(format!(
                    "The build.rs record discovery picks up `{0}` and calls `register_{0}`; add the columns, then run `sp-api:validate`.",
                    self.name
                ));
                Ok(0)
            }
            Err(message) => {
                console.error(message);
                Ok(1)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// generate-tables
// ---------------------------------------------------------------------------

/// Generate `TableSchema` source from the database (PHP `generate-all-configs`).
#[derive(clap::Parser)]
#[command(name = "sp-api:generate-tables", aliases = ["sp-laravel-api:generate-tables", "sp-laravel-api:generate-all-configs", "sp-laravel-api:generate-record-tables-from-db"])]
pub(crate) struct GenerateTables {
    /// Connection name (default: the application's default connection).
    #[arg(long)]
    connection: Option<String>,
    /// Limit to these tables (repeatable).
    #[arg(long = "table")]
    tables: Vec<String>,
    /// Write the source to this file instead of printing it.
    #[arg(long, conflicts_with = "dir")]
    output: Option<String>,
    /// Write one `{name}/{name}_table.rs` per table under this folder (e.g. `src/record`).
    #[arg(long)]
    dir: Option<String>,
    /// Overwrite `--output`, or existing table files under `--dir`.
    #[arg(long)]
    force: bool,
}

#[laravel::console::command]
impl GenerateTables {
    async fn handle(
        self,
        console: &mut Console,
        registry: Inject<TableRegistry>,
        settings: Inject<ConsoleSettings>,
    ) -> laravel::Result<u8> {
        let connection = match &self.connection {
            Some(name) => laravel::db::connection(name),
            None => laravel::db::default_connection(),
        };
        let Ok(connection) = connection else {
            console.error("The database connection could not be resolved.");
            return Ok(1);
        };
        if let Some(path) = &self.output
            && !self.force
            && std::path::Path::new(path).exists()
        {
            console.error(format!(
                "{path} already exists; pass --force to overwrite it."
            ));
            return Ok(1);
        }
        let Ok(tables) = generate_tables::introspect(&connection).await else {
            console.error("The database schema could not be read.");
            return Ok(1);
        };
        let registered = registry.tables().map(|t| t.name.clone()).collect();
        let tenant = settings.record.tenant_column.clone();
        let plan = generate_tables::plan(&tables, &registered, &self.tables, &tenant);
        for (table, reason) in &plan.skipped {
            console.warn(format!("Skipping `{table}`: {reason}."));
        }
        if plan.schemas.is_empty() {
            console.warn("No new tables to generate.");
            return Ok(0);
        }
        if let Some(dir) = &self.dir {
            let mut failed = false;
            for entry in
                record_layout::write_layout(std::path::Path::new(dir), &plan.schemas, self.force)
            {
                match entry.outcome {
                    Ok(written) => console.line(format!(
                        "{}: {} ({})",
                        entry.name,
                        written,
                        entry.path.display()
                    )),
                    Err(reason) => {
                        failed = true;
                        console.error(format!("{}: {reason}", entry.name));
                    }
                }
            }
            return Ok(u8::from(failed));
        }
        let source = generate_tables::render(&plan.schemas, &tenant);
        match &self.output {
            Some(path) => {
                if std::fs::write(path, source).is_err() {
                    console.error(format!("Could not write {path}."));
                    return Ok(1);
                }
                console.info(format!("Wrote {} table(s) to {path}.", plan.schemas.len()));
            }
            None => console.line(source),
        }
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// PHP `sp-laravel-api:` aliases
// ---------------------------------------------------------------------------

#[cfg(test)]
mod php_alias_tests {
    use laravel::console::clap::{self, CommandFactory};

    /// Every shared command: the Rust name, then the PHP names that must reach it.
    fn expected() -> Vec<(clap::Command, Vec<&'static str>)> {
        let mut v = vec![
            (super::Setup::command(), vec!["sp-laravel-api:setup"]),
            (
                super::ListTables::command(),
                vec!["sp-laravel-api:list-tables"],
            ),
            (
                super::CacheStatus::command(),
                vec!["sp-laravel-api:cache:status"],
            ),
            (
                super::EnablePgsqlRls::command(),
                vec!["sp-laravel-api:enable-pgsql-rls"],
            ),
            (
                super::GenerateTables::command(),
                vec![
                    "sp-laravel-api:generate-tables",
                    "sp-laravel-api:generate-all-configs",
                    "sp-laravel-api:generate-record-tables-from-db",
                ],
            ),
            (super::Validate::command(), vec!["sp-laravel-api:validate"]),
        ];
        #[cfg(feature = "audit")]
        v.push((
            super::CleanAuditLogs::command(),
            vec!["sp-laravel-api:clean-audit-logs"],
        ));
        #[cfg(feature = "openapi")]
        v.push((
            crate::modules::openapi::commands::ExportOpenApi::command(),
            vec!["sp-laravel-api:export-openapi"],
        ));
        #[cfg(feature = "exporters")]
        {
            v.push((
                crate::modules::exporters::commands::ExportBruno::command(),
                vec!["sp-laravel-api:export-bruno"],
            ));
            v.push((
                crate::modules::exporters::commands::ExportPostman::command(),
                vec!["sp-laravel-api:export-postman"],
            ));
        }
        #[cfg(feature = "attachments")]
        v.push((
            crate::modules::attachments::cleanup::CleanTempAttachments::command(),
            vec!["sp-laravel-api:clean-temp-attachments"],
        ));
        #[cfg(feature = "mcp")]
        v.push((
            crate::modules::mcp::stdio::McpServe::command(),
            vec!["sp-laravel-api:mcp"],
        ));
        v
    }

    #[test]
    fn every_shared_command_answers_to_its_php_name() {
        for (command, php_names) in expected() {
            let aliases: Vec<&str> = command.get_all_aliases().collect();
            for php in php_names {
                assert!(
                    aliases.contains(&php),
                    "{} lacks alias {php}",
                    command.get_name()
                );
            }
        }
    }

    #[test]
    fn a_php_name_parses_on_a_console_with_the_rust_name() {
        let mut root = clap::Command::new("app").subcommand_required(true);
        for (command, _) in expected() {
            root = root.subcommand(command);
        }
        for name in [
            "sp-laravel-api:list-tables",
            "sp-laravel-api:generate-all-configs",
        ] {
            let m = root.clone().try_get_matches_from(["app", name]).unwrap();
            let (sub, _) = m.subcommand().unwrap();
            assert!(sub.starts_with("sp-api:"), "{name} resolved to {sub}");
        }
        // Both names are one command, not two: a duplicate would fail the host's boot.
        assert!(
            root.clone()
                .try_get_matches_from(["app", "sp-api:setup"])
                .is_ok()
        );
        root.debug_assert();
    }
}
