//! SPAPI-92: the `tenant_isolation` policy and the tenant context statements against a live
//! PostgreSQL, on ONE connection reused for every request, as a role that owns nothing.
//!
//! Ignored by default. Set `SP_API_TEST_PG_URL` to a throwaway database (the test creates and
//! drops three `sp_rls_*` tables and a `sp_rls_test_role` role in it) for a superuser or a role
//! with CREATEROLE, then run:
//!
//! ```bash
//! SP_API_TEST_PG_URL=postgres://... cargo test --features "permissions postgres" \
//!     --test rls_postgres_live -- --ignored
//! ```
//!
//! The URL is never printed. The policy statements and the tenant statements are the crate's own
//! (`PgRlsInspector::enable_statements`, `tenant_context_statement`), so a change to either is
//! tested here, which the offline tests cannot do: they pin the SQL text but not what PostgreSQL
//! does with it. The role is `SET ROLE` to a plain role because a superuser or the table owner
//! bypasses row-level security, which would make every assertion pass for the wrong reason.

use laravel::config::database::{ConnectionConfig, Database as DatabaseConfig};
use laravel::db::{AssertSqlSafe, Connection, DatabaseManager};
use sp_api_rust::auth::rls::PgRlsInspector;
use sp_api_rust::http::middleware::pg_tenant::{PgTenantContextMode, tenant_context_statement};
use sp_api_rust::query::compiler::{BindValue, CompiledWhere};

const ROLE: &str = "sp_rls_test_role";
const UUID_A: &str = "11111111-1111-1111-1111-111111111111";
const UUID_B: &str = "22222222-2222-2222-2222-222222222222";

/// table, tenant column cast, tenant A, tenant B
const TABLES: [(&str, &str, &str, &str); 3] = [
    ("sp_rls_big", "bigint", "1", "2"),
    ("sp_rls_uuid", "uuid", UUID_A, UUID_B),
    ("sp_rls_text", "text", "acme", "beta"),
];

struct LiveConn {
    conn: Connection,
    _manager: DatabaseManager,
}

async fn connect() -> LiveConn {
    let url = std::env::var("SP_API_TEST_PG_URL").expect("SP_API_TEST_PG_URL is not set");
    let manager = DatabaseManager::new(&DatabaseConfig::default(), env!("CARGO_MANIFEST_DIR"));
    let mut cfg = ConnectionConfig::new(url);
    cfg.max_connections = 1;
    let conn = manager
        .connect(cfg)
        .expect("could not connect to SP_API_TEST_PG_URL");
    LiveConn {
        conn,
        _manager: manager,
    }
}

async fn run(live: &mut LiveConn, sql: &str) {
    live.conn
        .query(AssertSqlSafe(sql.to_owned()))
        .statement()
        .await
        .unwrap_or_else(|e| panic!("`{sql}` failed: {e}"));
}

/// Runs one of the crate's tenant statements (`set_config($1, $2, is_local)`).
async fn apply(live: &mut LiveConn, statement: &CompiledWhere) {
    let mut query = live.conn.query(AssertSqlSafe(statement.sql.clone()));
    for bind in &statement.binds {
        query = match bind {
            BindValue::String(value) => query.bind(value.clone()),
            BindValue::Null => query.bind(Option::<String>::None),
            other => panic!("unexpected bind {other:?}"),
        };
    }
    query
        .statement()
        .await
        .unwrap_or_else(|e| panic!("`{}` failed: {e}", statement.sql));
}

/// The rows the role sees, or the database error (a cast error is the failure under test).
async fn rows(live: &mut LiveConn, table: &str) -> Result<Vec<String>, String> {
    live.conn
        .query(AssertSqlSafe(format!("SELECT v FROM {table} ORDER BY id")))
        .select()
        .await
        .map(|rows| {
            rows.iter()
                .map(|r| r.try_get::<String>("v").expect("v column"))
                .collect()
        })
        .map_err(|e| e.to_string())
}

async fn set(live: &mut LiveConn, mode: PgTenantContextMode, tenant: Option<&str>) {
    let statement = tenant_context_statement(mode, tenant).expect("mode is not off");
    apply(live, &statement).await;
}

async fn cleanup(live: &mut LiveConn) {
    run(live, "RESET ROLE").await;
    for (table, ..) in TABLES {
        run(live, &format!("DROP TABLE IF EXISTS {table}")).await;
    }
    run(live, &format!("DROP ROLE IF EXISTS {ROLE}")).await;
}

/// Creates the fixtures as the connecting user and enables RLS with the crate's own statements.
async fn fixtures(conn: &mut LiveConn) {
    cleanup(conn).await;
    run(conn, &format!("CREATE ROLE {ROLE} NOLOGIN")).await;
    for (table, cast, a, b) in TABLES {
        run(
            conn,
            &format!("CREATE TABLE {table} (id serial PRIMARY KEY, company_id {cast}, v text)"),
        )
        .await;
        run(
            conn,
            &format!("INSERT INTO {table} (company_id, v) VALUES ('{a}', 'a'), ('{b}', 'b')"),
        )
        .await;
        run(conn, &format!("GRANT SELECT ON {table} TO {ROLE}")).await;
        for sql in PgRlsInspector::enable_statements(table, "company_id", cast).unwrap() {
            run(conn, &sql).await;
        }
    }
}

#[tokio::test]
#[ignore = "needs SP_API_TEST_PG_URL, a throwaway PostgreSQL"]
async fn the_policy_and_the_tenant_statements_work_on_a_reused_connection() {
    let mut conn = connect().await;
    fixtures(&mut conn).await;
    run(&mut conn, &format!("SET ROLE {ROLE}")).await;

    // The queries must run as a role that row-level security applies to.
    let superuser: bool = conn
        .conn
        .query(AssertSqlSafe(
            "SELECT rolsuper FROM pg_roles WHERE rolname = current_user".to_owned(),
        ))
        .select_one()
        .await
        .unwrap()
        .expect("rolsuper row")
        .try_get("rolsuper")
        .unwrap();
    assert!(
        !superuser,
        "the test role must not bypass row-level security"
    );

    let mut failures = Vec::new();

    // A connection whose setting was never touched has no `app.tenant_id` at all (NULL): every row
    // is visible. This runs before any statement below sets it, for every table.
    for (table, cast, ..) in TABLES {
        let got = rows(&mut conn, table).await;
        if got.as_ref() != Ok(&vec!["a".to_owned(), "b".to_owned()]) {
            failures.push(format!(
                "{table} ({cast}) never-set connection: got {got:?}"
            ));
        }
    }

    for (table, cast, a, b) in TABLES {
        let mut check = |label: &str, got: Result<Vec<String>, String>, want: &[&str]| {
            let want: Vec<String> = want.iter().map(|s| (*s).to_owned()).collect();
            if got.as_ref() != Ok(&want) {
                failures.push(format!(
                    "{table} ({cast}) {label}: got {got:?}, want {want:?}"
                ));
            }
        };

        // Session modes: a tenant filters, another tenant filters differently, and no tenant on
        // the same connection afterwards shows every row without a cast error.
        for mode in [
            PgTenantContextMode::Session,
            PgTenantContextMode::SessionOnce,
        ] {
            let m = mode.as_str();
            set(&mut conn, mode, Some(a)).await;
            check(
                &format!("{m}: tenant A"),
                rows(&mut conn, table).await,
                &["a"],
            );
            set(&mut conn, mode, Some(b)).await;
            check(
                &format!("{m}: tenant B"),
                rows(&mut conn, table).await,
                &["b"],
            );
            set(&mut conn, mode, None).await;
            check(
                &format!("{m}: no tenant after a tenant"),
                rows(&mut conn, table).await,
                &["a", "b"],
            );
        }

        // transaction_local (the default): filtered inside the transaction, and the value is
        // gone afterwards, on the same connection, without a cast error.
        run(&mut conn, "BEGIN").await;
        set(&mut conn, PgTenantContextMode::TransactionLocal, Some(a)).await;
        check(
            "transaction_local: inside",
            rows(&mut conn, table).await,
            &["a"],
        );
        run(&mut conn, "COMMIT").await;
        check(
            "transaction_local: after commit",
            rows(&mut conn, table).await,
            &["a", "b"],
        );

        run(&mut conn, "BEGIN").await;
        set(&mut conn, PgTenantContextMode::TransactionLocal, None).await;
        check(
            "transaction_local: no tenant",
            rows(&mut conn, table).await,
            &["a", "b"],
        );
        run(&mut conn, "COMMIT").await;
    }

    cleanup(&mut conn).await;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
