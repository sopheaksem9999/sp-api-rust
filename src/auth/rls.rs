//! PostgreSQL row-level security for tenant tables (PHP `TenantRlsInspector` and
//! `EnablePgsqlRlsCommand`): which tables are tenant-scoped, the `tenant_isolation` policy
//! statements, and the coverage check `validate` reports.
//!
//! Everything here is pure: the statements and the coverage query are built as SQL with
//! binds, and the coverage rows are parsed from plain JSON rows, so the logic is tested
//! without a live PostgreSQL. A command runs them on the host's `pgsql` connection.
//!
//! The policy reads the setting [`crate::http::middleware::pg_tenant`] places on the
//! connection (`app.tenant_id`). PostgreSQL reads a custom setting back as NULL only until it
//! has been set or reset once on a connection; after that it is `''`, also after a
//! `transaction_local` value ends and after the crate binds `NULL` for a blank tenant. So the
//! policy treats an unset and an empty setting alike (`NULLIF(.., '')`) and only casts a real
//! value: with no tenant every row is visible, as in PHP (fails open), on a fresh and on a reused
//! pooled connection, whatever the tenant column type. There is no `FORCE ROW LEVEL SECURITY`,
//! so the table owner and superusers bypass the policy. See the SPAPI-70 and SPAPI-92 rulings in
//! `docs/rust/api-rust/modules-and-cli.md`.

#![allow(clippy::result_large_err)]

use serde_json::Value;

use crate::error::{HttpErrorCode, SpApiError};
use crate::query::compiler::{BindValue, CompiledWhere};
use crate::schema::TableSchema;

/// The policy name `enable-pgsql-rls` creates (PHP `TenantRlsInspector::POLICY_NAME`).
pub const TENANT_ISOLATION_POLICY: &str = "tenant_isolation";

/// The connection setting the policy compares the tenant column with.
pub const TENANT_SETTING: &str = "app.tenant_id";

/// Tenant tables found by [`PgRlsInspector::resolve`], each list sorted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantTables {
    /// Tenant-scoped tables whose tenant column exists.
    pub tables: Vec<String>,
    /// Tenant-scoped tables whose tenant column is missing in the database.
    pub skipped: Vec<String>,
}

/// Inspects and builds PostgreSQL row-level security for tenant tables.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgRlsInspector;

fn is_identifier(part: &str) -> bool {
    let mut chars = part.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A table name may be schema-qualified (`schema.table`); both parts plain identifiers.
fn is_table_name(name: &str) -> bool {
    let mut parts = name.split('.');
    let ok = parts.next().is_some_and(is_identifier);
    match (parts.next(), parts.next()) {
        (None, _) => ok,
        (Some(table), None) => ok && is_identifier(table),
        _ => false,
    }
}

fn invalid_identifier(kind: &str, value: &str) -> SpApiError {
    SpApiError::new(
        422,
        HttpErrorCode::InvalidRequest,
        format!("Invalid {kind} `{value}` for a row-level security statement."),
    )
}

impl PgRlsInspector {
    /// The cast of `current_setting('app.tenant_id', true)` for `record.tenant_column_type`
    /// (PHP `resolveCastType`): `integer` / `bigint` => `bigint`, `uuid` => `uuid`, anything
    /// else => `text`.
    pub fn cast_type(column_type: &str) -> &'static str {
        match column_type.trim().to_ascii_lowercase().as_str() {
            "integer" | "bigint" => "bigint",
            "uuid" => "uuid",
            _ => "text",
        }
    }

    /// The statements enabling RLS on `table` (PHP `buildStatements`): enable RLS, drop the
    /// policy so the command can be re-run, then create it. Names are spliced unquoted (as
    /// PHP does, so `search_path` and `schema.table` resolve the same way), so each must be a
    /// plain identifier; anything else is refused (`422`).
    pub fn enable_statements(
        table: &str,
        tenant_column: &str,
        cast: &str,
    ) -> Result<Vec<String>, SpApiError> {
        if !is_table_name(table) {
            return Err(invalid_identifier("table", table));
        }
        if !is_identifier(tenant_column) {
            return Err(invalid_identifier("tenant column", tenant_column));
        }
        if !is_identifier(cast) {
            return Err(invalid_identifier("cast type", cast));
        }
        Ok(vec![
            format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;"),
            format!("DROP POLICY IF EXISTS {TENANT_ISOLATION_POLICY} ON {table};"),
            // `''` is what the setting reads back as after any set or reset, and `''::bigint` /
            // `''::uuid` raise 22P02 (a `text` column would match no row), so the cast only ever
            // sees a non-empty value. The PHP package has the same policy since 1.2.4 (SPAPI-91).
            format!(
                "CREATE POLICY {TENANT_ISOLATION_POLICY} ON {table} USING (NULLIF(current_setting('{TENANT_SETTING}', true), '') IS NULL OR {tenant_column} = NULLIF(current_setting('{TENANT_SETTING}', true), '')::{cast});"
            ),
        ])
    }

    /// The tenant tables among `tables` (PHP `resolve`): those with a tenant column, limited
    /// to `only` when it is not empty. `has_column(table, column)` reports whether the
    /// database has the column; a table without it is `skipped`.
    pub fn resolve<'a>(
        tables: impl IntoIterator<Item = &'a TableSchema>,
        only: &[String],
        has_column: impl Fn(&str, &str) -> bool,
    ) -> TenantTables {
        let mut out = TenantTables::default();
        for schema in tables {
            let Some(column) = schema.tenant_column.as_deref() else {
                continue;
            };
            if !only.is_empty() && !only.contains(&schema.name) {
                continue;
            }
            if has_column(&schema.name, column) {
                out.tables.push(schema.name.clone());
            } else {
                out.skipped.push(schema.name.clone());
            }
        }
        out.tables.sort();
        out.skipped.sort();
        out
    }

    /// The query listing which of `tables` have RLS on and the `tenant_isolation` policy
    /// (PHP `coveredTables`), with Postgres placeholders; `None` for no tables. Each name is
    /// resolved by `to_regclass`, as the unquoted `ALTER TABLE` resolves it.
    pub fn covered_tables_query(tables: &[String]) -> Option<CompiledWhere> {
        if tables.is_empty() {
            return None;
        }
        let values: Vec<String> = (1..=tables.len())
            .map(|i| format!("(${i}::text)"))
            .collect();
        let mut binds: Vec<BindValue> = tables
            .iter()
            .map(|t| BindValue::String(t.clone()))
            .collect();
        binds.push(BindValue::String(TENANT_ISOLATION_POLICY.to_owned()));
        Some(CompiledWhere {
            sql: format!(
                "SELECT v.name FROM (VALUES {}) AS v(name) JOIN pg_class c ON c.oid = to_regclass(v.name) WHERE c.relkind IN ('r', 'p') AND c.relrowsecurity AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = ${})",
                values.join(", "),
                tables.len() + 1
            ),
            binds,
        })
    }

    /// The covered table names from the rows of [`Self::covered_tables_query`], sorted.
    /// A row without a string `name` is a `500`.
    pub fn parse_covered_rows(rows: &[Value]) -> Result<Vec<String>, SpApiError> {
        let mut covered = Vec::with_capacity(rows.len());
        for row in rows {
            let name = row.get("name").and_then(Value::as_str).ok_or_else(|| {
                SpApiError::new(
                    500,
                    HttpErrorCode::InternalServerError,
                    "Unexpected row from the row-level security coverage query.",
                )
            })?;
            covered.push(name.to_owned());
        }
        covered.sort();
        Ok(covered)
    }

    /// Tenant tables RLS does not cover (PHP `uncovered`), sorted.
    pub fn uncovered(tenant_tables: &[String], covered: &[String]) -> Vec<String> {
        let mut missing: Vec<String> = tenant_tables
            .iter()
            .filter(|t| !covered.contains(t))
            .cloned()
            .collect();
        missing.sort();
        missing
    }
}
