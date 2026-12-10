//! Startup check of the PostgreSQL record store (SPAPI-109).
//!
//! The host-declared [`TableRegistry`] stays authoritative (columns, version column, soft
//! deletes, owner, conflict keys). The database is only checked for what the store's SQL
//! needs: every declared table and column exists, and every declared conflict key
//! ([`TableSchema::conflict_key`]) is backed by a unique index, which is what makes
//! `INSERT .. ON CONFLICT (..)` valid. Every problem found is listed in one error, naming the
//! table, column or key.

// `SpApiError` is the crate's error type everywhere; this module only forwards it.
#![allow(clippy::result_large_err)]

use std::collections::BTreeSet;

use crate::crud::pg_store::PgRecordStore;
use crate::crud::service::RecordStore;
use crate::error::{HttpErrorCode, SpApiError};
use crate::query::compiler::BindValue;
use crate::schema::{TableRegistry, TableSchema};

/// The columns `schema`'s SQL reads or writes: the declared ones and the structural ones.
fn required_columns(schema: &TableSchema) -> BTreeSet<String> {
    let mut columns: BTreeSet<String> = schema.columns.keys().cloned().collect();
    columns.insert(schema.primary_key.clone());
    columns.extend(schema.tenant_column.clone());
    columns.extend(schema.version_column.clone());
    columns.extend(schema.owner_column.clone());
    if schema.soft_deletes {
        columns.insert("deleted_at".to_owned());
    }
    columns
}

/// Checks every table of `tables` against the database `store` is connected to.
///
/// # Errors
///
/// One `500` error listing every missing table, missing column and conflict key without a
/// unique index, or the database failure when the catalog cannot be read.
pub async fn validate_pg_schema(
    store: &PgRecordStore,
    tables: &TableRegistry,
) -> Result<(), SpApiError> {
    let mut tx = store.begin_tx().await?;
    let mut problems = Vec::new();
    let checked = check_tables(&mut tx, tables, &mut problems).await;
    store.rollback(tx).await?;
    checked?;
    if problems.is_empty() {
        return Ok(());
    }
    Err(SpApiError::new(
        500,
        HttpErrorCode::InternalServerError,
        format!(
            "The PostgreSQL record store does not match the database: {}",
            problems.join("; ")
        ),
    ))
}

async fn check_tables(
    tx: &mut crate::crud::pg_store::PgTx,
    tables: &TableRegistry,
    problems: &mut Vec<String>,
) -> Result<(), SpApiError> {
    for schema in tables.tables() {
        let table = BindValue::String(schema.name.clone());
        let present = tx
            .rows(
                "SELECT to_regclass($1::text) IS NOT NULL AS present".to_owned(),
                vec![table.clone()],
            )
            .await?;
        let present: bool = present
            .first()
            .ok_or_else(catalog_error)?
            .try_get("present")
            .map_err(|_| catalog_error())?;
        if !present {
            problems.push(format!("table `{}` does not exist", schema.name));
            continue;
        }

        let rows = tx
            .rows(
                "SELECT a.attname::text AS name FROM pg_attribute a \
                 WHERE a.attrelid = to_regclass($1::text) AND a.attnum > 0 AND NOT a.attisdropped"
                    .to_owned(),
                vec![table.clone()],
            )
            .await?;
        let existing: BTreeSet<String> = rows
            .iter()
            .map(|row| row.try_get::<String>("name").map_err(|_| catalog_error()))
            .collect::<Result<_, _>>()?;
        for column in required_columns(schema) {
            if !existing.contains(&column) {
                problems.push(format!("table `{}` has no column `{column}`", schema.name));
            }
        }

        if schema.conflict_keys.is_empty() {
            continue;
        }
        // Plain unique indexes (no predicate, no expression): the ones `ON CONFLICT (cols)`
        // can infer. The primary key is one of them.
        let rows = tx
            .rows(
                "SELECT jsonb_agg(a.attname::text ORDER BY k.ord) AS cols \
                 FROM pg_index i \
                 CROSS JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord) \
                 JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum \
                 WHERE i.indrelid = to_regclass($1::text) AND i.indisunique AND i.indisvalid \
                 AND i.indpred IS NULL AND i.indexprs IS NULL \
                 GROUP BY i.indexrelid"
                    .to_owned(),
                vec![table],
            )
            .await?;
        let unique: Vec<BTreeSet<String>> = rows
            .iter()
            .map(|row| {
                row.try_get::<serde_json::Value>("cols")
                    .ok()
                    .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
                    .map(|cols| cols.into_iter().collect())
                    .ok_or_else(catalog_error)
            })
            .collect::<Result<_, _>>()?;
        for key in &schema.conflict_keys {
            let wanted: BTreeSet<String> = key.iter().cloned().collect();
            if !unique.contains(&wanted) {
                problems.push(format!(
                    "table `{}`: conflict key ({}) has no unique index",
                    schema.name,
                    key.join(", ")
                ));
            }
        }
    }
    Ok(())
}

fn catalog_error() -> SpApiError {
    SpApiError::new(
        500,
        HttpErrorCode::InternalServerError,
        "The PostgreSQL catalog could not be read.",
    )
}
