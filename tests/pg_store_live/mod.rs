//! Harness for the live PostgreSQL record store tests (SPAPI-109).
//!
//! `fresh_database()` creates a throwaway schema in the database named by `SP_API_TEST_PG_URL`
//! (the URL is never printed), loads the Laravel snapshot into it as the connecting user, creates
//! the non-owner role `sp_store_test_role` (it owns nothing, so row-level security applies to it),
//! grants it the tables and enables RLS with the crate's own `PgRlsInspector::enable_statements`.
//! The store under test connects as that role with a pool of four connections: a transaction
//! holds one for its whole life, so a test with two open transactions needs more than one. A
//! sequential test still reuses a pooled connection between requests, the case the tenant
//! statements must survive.
//!
//! Setting `SP_API_TEST_PG_SNAPSHOT` to the path of a sanitized `pg_dump --schema-only`-style SQL
//! file loads that file instead of `tests/fixtures/laravel_snapshot.sql`. The tests assert the
//! fixture's rows and table names, so a custom snapshot must define the same tables and rows.
//!
//! The schema is dropped when the `LiveDb` is dropped; a test that panics still cleans up.

#![allow(dead_code)]

use std::sync::atomic::{AtomicU32, Ordering};

use laravel::config::database::{ConnectionConfig, Database as DatabaseConfig};
use laravel::db::{AssertSqlSafe, Connection, DatabaseManager};
use sp_api_rust::auth::rls::PgRlsInspector;
use sp_api_rust::crud::pg_store::PgRecordStore;
use sp_api_rust::schema::{ColumnDef, ColumnType, IdType, RelationDef, RelationKind};
use sp_api_rust::schema::{TableRegistry, TableSchema};

pub const ROLE: &str = "sp_store_test_role";
pub const UUID_A: &str = "11111111-1111-4111-8111-111111111111";
pub const UUID_B: &str = "22222222-2222-4222-8222-222222222222";
/// The session zone of the role's connection: not UTC, so a store that forgets to pin UTC shows.
pub const SESSION_ZONE: &str = "Asia/Phnom_Penh";

const FIXTURE: &str = include_str!("../fixtures/laravel_snapshot.sql");
/// `(table, tenant column cast)` of every tenant table of the fixture.
const TENANT_TABLES: [(&str, &str); 3] = [
    ("store_orders", "bigint"),
    ("store_order_lines", "bigint"),
    ("store_docs", "uuid"),
];

static NEXT: AtomicU32 = AtomicU32::new(0);

pub fn url() -> String {
    std::env::var("SP_API_TEST_PG_URL").expect("SP_API_TEST_PG_URL is not set")
}

pub struct LiveDb {
    pub schema: String,
    /// The role's connection (one pooled physical connection).
    pub connection: Connection,
    // Keeps the manager (and its pools) alive for the connection's life.
    _manager: DatabaseManager,
}

pub struct RawConn {
    pub conn: Connection,
    _manager: DatabaseManager,
}

async fn admin() -> RawConn {
    let manager = DatabaseManager::new(&DatabaseConfig::default(), env!("CARGO_MANIFEST_DIR"));
    let mut cfg = ConnectionConfig::new(url());
    cfg.max_connections = 1;
    let conn = manager
        .connect(cfg)
        .expect("could not connect to SP_API_TEST_PG_URL");
    RawConn {
        conn,
        _manager: manager,
    }
}

async fn run(conn: &mut RawConn, sql: &str) {
    conn.conn
        .query(AssertSqlSafe(sql.to_owned()))
        .statement()
        .await
        .unwrap_or_else(|e| panic!("`{}` failed: {e}", sql.lines().next().unwrap_or(sql)));
}

/// Creates the role once (tolerating a concurrent creation by a parallel test).
async fn ensure_role(conn: &mut RawConn) {
    run(
        conn,
        &format!(
            "DO $$ BEGIN CREATE ROLE {ROLE} NOLOGIN; \
             EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$"
        ),
    )
    .await;
}

pub async fn fresh_database() -> LiveDb {
    let schema = format!(
        "sp_store_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    );
    let mut conn = admin().await;
    ensure_role(&mut conn).await;
    run(
        &mut conn,
        &format!("DROP SCHEMA IF EXISTS {schema} CASCADE"),
    )
    .await;
    run(&mut conn, &format!("CREATE SCHEMA {schema}")).await;
    run(&mut conn, &format!("SET search_path TO {schema}")).await;
    let snapshot = match std::env::var("SP_API_TEST_PG_SNAPSHOT") {
        Ok(path) => std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("could not read SP_API_TEST_PG_SNAPSHOT ({path}): {e}")),
        Err(_) => FIXTURE.to_owned(),
    };
    run(&mut conn, &snapshot).await;
    run(
        &mut conn,
        &format!("GRANT USAGE ON SCHEMA {schema} TO {ROLE}"),
    )
    .await;
    run(
        &mut conn,
        &format!(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {schema} TO {ROLE}; \
             GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA {schema} TO {ROLE}"
        ),
    )
    .await;
    for (table, cast) in TENANT_TABLES {
        for sql in PgRlsInspector::enable_statements(table, "tenant_id", cast).unwrap() {
            run(&mut conn, &sql).await;
        }
    }
    drop(conn);

    let (connection, manager) = role_connection(&schema);
    LiveDb {
        schema,
        connection,
        _manager: manager,
    }
}

/// A new pool of four connections as the non-owner role on `schema`, with its own manager.
fn role_connection(schema: &str) -> (Connection, DatabaseManager) {
    let manager = DatabaseManager::new(&DatabaseConfig::default(), env!("CARGO_MANIFEST_DIR"));
    let mut config = ConnectionConfig::new(url())
        .initialize(AssertSqlSafe(format!("SET search_path TO {schema}")))
        .initialize(AssertSqlSafe(format!("SET TimeZone TO '{SESSION_ZONE}'")))
        .initialize(AssertSqlSafe(format!("SET ROLE {ROLE}")));
    config.max_connections = 4;
    let connection = manager.connect(config).expect("connect");
    (connection, manager)
}

impl LiveDb {
    /// A store on a brand-new pool (the process-restart case): the caller drops its old store
    /// first. The returned manager keeps the new pool alive.
    pub fn reconnect(&self) -> (PgRecordStore, DatabaseManager) {
        let (connection, manager) = role_connection(&self.schema);
        (PgRecordStore::new(connection), manager)
    }

    /// A store on the role's connection (statement log on, for the one-query assertions).
    pub fn store(&self) -> PgRecordStore {
        PgRecordStore::new(self.connection.clone()).with_statement_log()
    }

    /// A raw connection as the non-owner role, outside the store (own physical connection).
    pub async fn role_conn(&self) -> RawConn {
        let mut conn = admin().await;
        run(&mut conn, &format!("SET search_path TO {}", self.schema)).await;
        run(&mut conn, &format!("SET ROLE {ROLE}")).await;
        conn
    }

    /// A raw connection as the connecting (owner) user: bypasses row-level security.
    pub async fn owner_conn(&self) -> RawConn {
        let mut conn = admin().await;
        run(&mut conn, &format!("SET search_path TO {}", self.schema)).await;
        conn
    }

    pub fn registry(&self) -> TableRegistry {
        let mut registry = TableRegistry::default();
        registry
            .register_table(orders())
            .register_table(order_lines())
            .register_table(docs());
        registry
    }
}

impl Drop for LiveDb {
    fn drop(&mut self) {
        let schema = self.schema.clone();
        // A one-off runtime on its own thread: `Drop` cannot await, and the test runtime may be
        // shutting down.
        let _ = std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                let conn = admin().await;
                let _ = conn
                    .conn
                    .query(AssertSqlSafe(format!(
                        "DROP SCHEMA IF EXISTS {schema} CASCADE"
                    )))
                    .statement()
                    .await;
            });
        })
        .join();
    }
}

pub fn orders() -> TableSchema {
    TableSchema::new("store_orders")
        .primary_key("id")
        .id_type(IdType::Integer)
        .tenant("tenant_id")
        .version_column("version")
        .soft_deletes(true)
        .userstamps(true)
        .column(ColumnDef::new("id", ColumnType::BigInt).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::BigInt).nullable(false))
        .column(ColumnDef::new("number", ColumnType::String).nullable(false))
        .column(ColumnDef::new("external_ref", ColumnType::String))
        .column(ColumnDef::new("status", ColumnType::String).nullable(false))
        .column(ColumnDef::new("total", ColumnType::Decimal).nullable(false))
        .column(ColumnDef::new("payload", ColumnType::Json))
        .column(ColumnDef::new("placed_at", ColumnType::DateTime))
        .column(ColumnDef::new("shipped_at", ColumnType::DateTime))
        .column(ColumnDef::new("created_by", ColumnType::BigInt))
        .column(ColumnDef::new("updated_by", ColumnType::BigInt))
        .column(ColumnDef::new("deleted_by", ColumnType::BigInt))
        .column(ColumnDef::new("version", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime))
        .relation(RelationDef::new(
            "lines",
            RelationKind::HasMany,
            "store_order_lines",
            "order_id",
            "id",
        ))
}

pub fn order_lines() -> TableSchema {
    TableSchema::new("store_order_lines")
        .primary_key("id")
        .id_type(IdType::Integer)
        .tenant("tenant_id")
        .soft_deletes(true)
        .column(ColumnDef::new("id", ColumnType::BigInt).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::BigInt).nullable(false))
        .column(ColumnDef::new("order_id", ColumnType::BigInt).nullable(false))
        .column(ColumnDef::new("sku", ColumnType::String).nullable(false))
        .column(ColumnDef::new("qty", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime))
}

pub fn docs() -> TableSchema {
    TableSchema::new("store_docs")
        .primary_key("id")
        .id_type(IdType::Uuid)
        .tenant("tenant_id")
        .version_column("version")
        .soft_deletes(true)
        .column(ColumnDef::new("id", ColumnType::Uuid).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::Uuid).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(false))
        .column(ColumnDef::new("body", ColumnType::Json))
        .column(ColumnDef::new("owner_id", ColumnType::Uuid))
        .column(ColumnDef::new("published_at", ColumnType::DateTime))
        .column(ColumnDef::new("version", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime))
}
