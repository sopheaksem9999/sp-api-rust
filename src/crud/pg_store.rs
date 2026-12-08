//! PostgreSQL [`RecordStore`] (SPAPI-109): the SQL record store over `laravel::db`.
//!
//! One [`PgTx`] is one PostgreSQL transaction on its own pooled connection
//! (`Connection<Postgres>::begin`), so a request's statements all see the same
//! `set_config('app.tenant_id', .., true)` and it ends with the transaction (see the store
//! contract in [`crate::http::middleware::pg_tenant`] and `docs/store-requirements.md`).
//!
//! # Tenant context
//!
//! [`RecordStore::begin_tx`] has no tenant argument: the tenant arrives with each call. So the
//! transaction applies the tenant context lazily, as the first statement it runs and again
//! whenever a later call names another tenant (or none): every data statement therefore runs
//! under exactly the tenant its call carries, and no statement runs before a tenant context
//! has been set. A call with no tenant sets it to `NULL`, so the policy shows every row
//! (the own-records upsert probe needs that) and never casts an empty setting.
//!
//! # Rows
//!
//! Rows are read as `to_jsonb(row)`, so UUID, `jsonb`, `timestamptz` and `timestamp` values
//! keep PostgreSQL's own text form instead of passing through a Rust type. Two refinements:
//! `numeric` columns declared [`ColumnType::Decimal`] are read as text (`"120.50"`, PHP's PDO
//! form, instead of a lossy JSON number), and the transaction pins `TimeZone` to UTC so
//! `timestamptz` text is always `...+00:00` whatever the session zone is.

#![allow(clippy::result_large_err)]

use laravel::db::sqlx::postgres::PgRow;
use laravel::db::sqlx::{AssertSqlSafe, Postgres, Row};
use laravel::db::{Connection, Transaction};
use serde_json::{Map, Value};

use crate::crud::service::{RecordStore, StoreFuture, StoreListPage, related_join_columns};
use crate::error::{HttpErrorCode, SpApiError};
use crate::helpers::PaginatedQueryPlan;
use crate::http::middleware::pg_tenant::{PgTenantContextMode, tenant_context_statement};
use crate::query::catalog::DbDialect;
use crate::query::compiler::BindValue;
use crate::query::cursor::{CursorPaginator, json_to_bind};
use crate::query::relations::RelationLoader;
use crate::query::select::SelectTree;
use crate::schema::{ColumnType, IdType, RelationDef, RelationKind, TableSchema};

/// The statement that renders every `timestamptz` of the transaction in UTC.
const UTC_STATEMENT: &str = "SELECT set_config('TimeZone', 'UTC', true)";

/// A [`RecordStore`] over a PostgreSQL connection.
#[derive(Clone)]
pub struct PgRecordStore {
    connection: Connection<Postgres>,
    log_statements: bool,
}

impl PgRecordStore {
    /// A store on `connection` (for example `laravel::db::default_connection()?.typed()`, which
    /// fails when the connection is not PostgreSQL).
    pub fn new(connection: Connection<Postgres>) -> Self {
        Self {
            connection,
            log_statements: false,
        }
    }

    /// Records the SQL of every statement a transaction runs, readable with
    /// [`PgTx::statements`] (for tests; off by default).
    #[must_use]
    pub fn with_statement_log(mut self) -> Self {
        self.log_statements = true;
        self
    }
}

/// One open PostgreSQL transaction of a [`PgRecordStore`].
pub struct PgTx {
    tx: Transaction<'static, Postgres>,
    /// The tenant the context currently carries (`None`: nothing applied yet; `Some(None)`:
    /// applied as no tenant).
    tenant: Option<Option<String>>,
    log: Option<Vec<String>>,
}

impl PgTx {
    /// The SQL of every statement run so far, when the store logs statements.
    pub fn statements(&self) -> &[String] {
        self.log.as_deref().unwrap_or_default()
    }

    async fn rows(&mut self, sql: String, binds: Vec<BindValue>) -> Result<Vec<PgRow>, SpApiError> {
        if let Some(log) = &mut self.log {
            log.push(sql.clone());
        }
        let mut query = self.tx.query(AssertSqlSafe(sql));
        for bind in binds {
            query = match bind {
                BindValue::Null => query.bind(Option::<String>::None),
                BindValue::Bool(v) => query.bind(v),
                BindValue::Int(v) => query.bind(v),
                BindValue::Float(v) => query.bind(v),
                BindValue::String(v) => query.bind(v),
            };
        }
        query.select().await.map_err(db_error)
    }

    /// Runs the tenant context statement (and pins UTC) when the call's tenant is not the one
    /// already applied.
    async fn apply_tenant(&mut self, tenant: Option<&str>) -> Result<(), SpApiError> {
        let normalized = tenant
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        if self.tenant.as_ref() == Some(&normalized) {
            return Ok(());
        }
        let first = self.tenant.is_none();
        let statement =
            tenant_context_statement(PgTenantContextMode::TransactionLocal, normalized.as_deref())
                .ok_or_else(|| internal("the tenant context statement is unavailable"))?;
        self.rows(statement.sql, statement.binds).await?;
        if first {
            self.rows(UTC_STATEMENT.to_owned(), Vec::new()).await?;
        }
        self.tenant = Some(normalized);
        Ok(())
    }

    /// Applies the tenant context, then reads `record` rows (`to_jsonb`) of one statement.
    async fn records(
        &mut self,
        tenant: Option<&str>,
        sql: String,
        binds: Vec<BindValue>,
    ) -> Result<Vec<Value>, SpApiError> {
        self.apply_tenant(tenant).await?;
        let rows = self.rows(sql, binds).await?;
        rows.iter()
            .map(|row| row.try_get::<Value, _>("record").map_err(sqlx_error))
            .collect()
    }
}

fn internal(message: &str) -> SpApiError {
    SpApiError::new(500, HttpErrorCode::InternalServerError, message)
}

/// The database failure as a 500 that never carries the driver's message (it can name SQL,
/// tables and values).
fn db_error(_: laravel::Error) -> SpApiError {
    internal("Database error.")
}

fn sqlx_error(_: laravel::db::sqlx::Error) -> SpApiError {
    internal("Database error.")
}

fn not_implemented(what: &str) -> SpApiError {
    SpApiError::new(
        501,
        HttpErrorCode::InternalServerError,
        format!("PgRecordStore::{what} is not implemented yet."),
    )
}

/// A name spliced into SQL unquoted (as the query compiler does): a plain identifier, or
/// `schema.table` for a table.
fn identifier(name: &str, table: bool) -> Result<&str, SpApiError> {
    let plain = |part: &str| {
        let mut chars = part.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let ok = if table {
        match name.split_once('.') {
            Some((schema, table)) => plain(schema) && plain(table),
            None => plain(name),
        }
    } else {
        plain(name)
    };
    if ok {
        Ok(name)
    } else {
        Err(internal(
            "A table or column name is not a plain identifier.",
        ))
    }
}

/// The PostgreSQL cast of a bound text value for a column of `col_type` (`None`: text compares
/// as is).
fn cast_for(col_type: ColumnType) -> Option<&'static str> {
    match col_type {
        ColumnType::Integer | ColumnType::BigInt => Some("bigint"),
        ColumnType::Float => Some("double precision"),
        ColumnType::Decimal => Some("numeric"),
        ColumnType::Boolean => Some("boolean"),
        ColumnType::Date => Some("date"),
        ColumnType::DateTime => Some("timestamptz"),
        ColumnType::Uuid => Some("uuid"),
        ColumnType::Json => Some("jsonb"),
        ColumnType::String | ColumnType::Text => None,
    }
}

fn id_cast(id_type: IdType) -> &'static str {
    match id_type {
        IdType::Integer => "bigint",
        IdType::Uuid => "uuid",
    }
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Whether `text` can be cast to `cast` without a data exception, for the casts a caller's
/// value can break (`22P02`): such a value matches no row, it is not an error.
fn castable(cast: Option<&str>, text: &str) -> bool {
    match cast {
        Some("bigint") => text.parse::<i64>().is_ok(),
        Some("uuid") => is_uuid(text),
        Some("boolean") => matches!(text, "true" | "false"),
        Some("numeric" | "double precision") => text.parse::<f64>().is_ok_and(f64::is_finite),
        _ => true,
    }
}

/// A key or id value as the text bound for its cast; `None` when it is null or not a scalar
/// (a null never collides in a unique index, so it matches nothing).
fn text_of(value: &Value, json_column: bool) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(_) | Value::Object(_) => json_column.then(|| value.to_string()),
    }
}

/// `WHERE` clauses and binds of one read, placeholders numbered as PostgreSQL wants (`$n`).
#[derive(Default)]
struct Predicate {
    clauses: Vec<String>,
    binds: Vec<BindValue>,
}

impl Predicate {
    fn equals(&mut self, column: &str, cast: Option<&str>, text: String) {
        self.binds.push(BindValue::String(text));
        let placeholder = format!("${}", self.binds.len());
        self.clauses.push(match cast {
            Some(cast) => format!("t.{column} = {placeholder}::{cast}"),
            None => format!("t.{column} = {placeholder}"),
        });
    }

    fn sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", self.clauses.join(" AND "))
        }
    }
}

/// The row of `schema` as `jsonb`, read through `qualifier` (the alias or table name the
/// statement's `FROM` gives it).
fn row_expr(schema: &TableSchema, qualifier: &str) -> Result<String, SpApiError> {
    let mut decimals = Vec::new();
    for (name, column) in &schema.columns {
        if column.col_type == ColumnType::Decimal {
            let name = identifier(name, false)?;
            decimals.push(format!("'{name}', {qualifier}.{name}::text"));
        }
    }
    Ok(if decimals.is_empty() {
        format!("to_jsonb({qualifier})")
    } else {
        format!(
            "to_jsonb({qualifier}) || jsonb_build_object({})",
            decimals.join(", ")
        )
    })
}

/// `SELECT <row as jsonb> AS record FROM <table> t`.
fn select_row(schema: &TableSchema) -> Result<String, SpApiError> {
    let table = identifier(&schema.name, true)?;
    Ok(format!(
        "SELECT {} AS record FROM {table} t",
        row_expr(schema, "t")?
    ))
}

/// The name a table's rows are referred to by in its own `FROM` (the part after any schema).
fn bare_name(table: &str) -> &str {
    table.rsplit_once('.').map_or(table, |(_, name)| name)
}

/// The tenant predicate of `schema` for `tenant_id`; `Ok(false)` when the tenant value cannot
/// belong to any row (it does not cast to the tenant column's type).
fn tenant_predicate(
    schema: &TableSchema,
    tenant_id: Option<&str>,
    predicate: &mut Predicate,
) -> Result<bool, SpApiError> {
    let (Some(column), Some(tenant)) = (schema.tenant_column.as_deref(), tenant_id) else {
        return Ok(true);
    };
    let column = identifier(column, false)?;
    let cast = schema
        .columns
        .get(column)
        .and_then(|c| cast_for(c.col_type));
    if !castable(cast, tenant) {
        return Ok(false);
    }
    predicate.equals(column, cast, tenant.to_owned());
    Ok(true)
}

/// The `key = value` predicates of `keys` over `data`; `Ok(false)` when a key is missing,
/// null or cannot cast (the probe then matches no row).
fn key_predicates(
    schema: &TableSchema,
    data: &Map<String, Value>,
    keys: &[String],
    predicate: &mut Predicate,
) -> Result<bool, SpApiError> {
    for key in keys {
        let column = identifier(key, false)?;
        let (cast, json) = if *key == schema.primary_key {
            (Some(id_cast(schema.id_type)), false)
        } else {
            let col_type = schema.columns.get(key).map(|c| c.col_type);
            (
                col_type.and_then(cast_for),
                col_type == Some(ColumnType::Json),
            )
        };
        let Some(text) = data.get(key).and_then(|v| text_of(v, json)) else {
            return Ok(false);
        };
        if !castable(cast, &text) {
            return Ok(false);
        }
        predicate.equals(column, cast, text);
    }
    Ok(true)
}

impl RecordStore for PgRecordStore {
    type Tx = PgTx;

    fn begin_tx(&self) -> StoreFuture<'_, Self::Tx> {
        Box::pin(async move {
            let tx = self.connection.begin().await.map_err(db_error)?;
            Ok(PgTx {
                tx,
                tenant: None,
                log: self.log_statements.then(Vec::new),
            })
        })
    }

    fn commit(&self, tx: Self::Tx) -> StoreFuture<'_, ()> {
        Box::pin(async move { tx.tx.commit().await.map_err(db_error) })
    }

    fn rollback(&self, tx: Self::Tx) -> StoreFuture<'_, ()> {
        Box::pin(async move { tx.tx.rollback().await.map_err(db_error) })
    }

    fn find_by_id<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let mut predicate = Predicate::default();
            let key = std::slice::from_ref(&schema.primary_key);
            let data = Map::from_iter([(schema.primary_key.clone(), id.clone())]);
            if !key_predicates(schema, &data, key, &mut predicate)?
                || !tenant_predicate(schema, tenant_id, &mut predicate)?
            {
                return Ok(None);
            }
            if schema.soft_deletes && !include_trashed {
                predicate.clauses.push("t.deleted_at IS NULL".to_owned());
            }
            let sql = format!("{}{} LIMIT 1", select_row(schema)?, predicate.sql());
            Ok(tx
                .records(tenant_id, sql, predicate.binds)
                .await?
                .into_iter()
                .next())
        })
    }

    fn find_by_keys<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let keys = if conflict_keys.is_empty() {
                std::slice::from_ref(&schema.primary_key)
            } else {
                conflict_keys
            };
            let mut predicate = Predicate::default();
            if !key_predicates(schema, data, keys, &mut predicate)?
                || !tenant_predicate(schema, tenant_id, &mut predicate)?
            {
                return Ok(None);
            }
            if schema.soft_deletes {
                predicate.clauses.push("t.deleted_at IS NULL".to_owned());
            }
            let pk = identifier(&schema.primary_key, false)?;
            let sql = format!(
                "{}{} ORDER BY t.{pk} LIMIT 1",
                select_row(schema)?,
                predicate.sql()
            );
            Ok(tx
                .records(tenant_id, sql, predicate.binds)
                .await?
                .into_iter()
                .next())
        })
    }

    fn find_all_by_keys<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        keys: &'a [String],
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Vec<Value>> {
        Box::pin(async move {
            if keys.is_empty() {
                return Ok(Vec::new());
            }
            let mut predicate = Predicate::default();
            if !key_predicates(schema, data, keys, &mut predicate)?
                || !tenant_predicate(schema, tenant_id, &mut predicate)?
            {
                return Ok(Vec::new());
            }
            if schema.soft_deletes && !include_trashed {
                predicate.clauses.push("t.deleted_at IS NULL".to_owned());
            }
            let pk = identifier(&schema.primary_key, false)?;
            let sql = format!("{}{} ORDER BY t.{pk}", select_row(schema)?, predicate.sql());
            tx.records(tenant_id, sql, predicate.binds).await
        })
    }

    fn insert<'a>(
        &'a self,
        _tx: &'a mut Self::Tx,
        _schema: &'a TableSchema,
        _data: Map<String, Value>,
    ) -> StoreFuture<'a, Value> {
        Box::pin(async { Err(not_implemented("insert")) })
    }

    fn update<'a>(
        &'a self,
        _tx: &'a mut Self::Tx,
        _schema: &'a TableSchema,
        _id: &'a Value,
        _data: Map<String, Value>,
        _tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async { Err(not_implemented("update")) })
    }

    fn upsert<'a>(
        &'a self,
        _tx: &'a mut Self::Tx,
        _schema: &'a TableSchema,
        _data: Map<String, Value>,
        _conflict_keys: &'a [String],
        _tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, (Value, bool)> {
        Box::pin(async { Err(not_implemented("upsert")) })
    }

    fn soft_delete<'a>(
        &'a self,
        _tx: &'a mut Self::Tx,
        _schema: &'a TableSchema,
        _id: &'a Value,
        _deleted_by: Option<&'a str>,
        _tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async { Err(not_implemented("soft_delete")) })
    }

    fn restore<'a>(
        &'a self,
        _tx: &'a mut Self::Tx,
        _schema: &'a TableSchema,
        _id: &'a Value,
        _updated_by: Option<&'a str>,
        _tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async { Err(not_implemented("restore")) })
    }

    fn force_delete<'a>(
        &'a self,
        _tx: &'a mut Self::Tx,
        _schema: &'a TableSchema,
        _id: &'a Value,
        _tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async { Err(not_implemented("force_delete")) })
    }

    fn list<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        plan: &'a PaginatedQueryPlan,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, StoreListPage> {
        Box::pin(async move {
            let cursor = &plan.cursor_query;
            let table = identifier(&schema.name, true)?;
            let name = bare_name(table);
            let row = row_expr(schema, name)?;

            // The tenant scope of the store call, ANDed after the plan's own `WHERE` (which
            // already carries the request filter, trashed mode, own-records scope and, when
            // it was compiled with one, the tenant): `$n` continues after the plan's binds.
            let scoped = |where_clause: Option<&crate::query::compiler::CompiledWhere>| {
                let mut sql = where_clause.map(|w| w.sql.clone());
                let mut binds = where_clause.map(|w| w.binds.clone()).unwrap_or_default();
                let mut predicate = Predicate {
                    clauses: Vec::new(),
                    binds: Vec::new(),
                };
                let castable = tenant_predicate(schema, tenant_id, &mut predicate)?;
                if castable && let Some(clause) = predicate.clauses.first() {
                    // `tenant_predicate` numbered its single bind `$1`: renumber it.
                    let placeholder = format!("${}", binds.len() + 1);
                    let clause = clause.replacen("$1", &placeholder, 1).replacen("t.", "", 1);
                    binds.extend(predicate.binds);
                    sql = Some(match sql {
                        Some(existing) => format!("({existing}) AND {clause}"),
                        None => clause,
                    });
                }
                Ok::<_, SpApiError>((castable, sql, binds))
            };
            let (castable, base_sql, base_binds) = scoped(plan.list_query.where_clause.as_ref())?;
            if !castable {
                // The tenant does not cast to the tenant column's type: it owns no row.
                return Ok(StoreListPage {
                    rows: Vec::new(),
                    total: cursor.include_total.then_some(0),
                    boundary_rows: None,
                });
            }
            let (_, page_sql, page_binds) = scoped(plan.where_clause.as_ref())?;
            let where_of = |sql: &Option<String>| {
                sql.as_ref()
                    .map_or_else(String::new, |sql| format!(" WHERE {sql}"))
            };

            let total = if cursor.include_total {
                let sql = format!("SELECT count(*) AS n FROM {table}{}", where_of(&base_sql));
                tx.apply_tenant(tenant_id).await?;
                let rows = tx.rows(sql, base_binds.clone()).await?;
                let n: i64 = rows
                    .first()
                    .ok_or_else(|| internal("The count returned no row."))?
                    .try_get("n")
                    .map_err(sqlx_error)?;
                Some(u64::try_from(n).unwrap_or(0))
            } else {
                None
            };

            let boundary = CursorPaginator::compile_last_boundary(
                cursor,
                &plan.list_query.sort,
                schema,
                DbDialect::Postgres,
                total,
            )?;
            let boundary_rows = match boundary {
                Some(boundary) => {
                    let sql = format!(
                        "SELECT {row} AS record FROM {table}{} ORDER BY {} LIMIT {}",
                        where_of(&base_sql),
                        boundary.order_by,
                        boundary.limit
                    );
                    Some(tx.records(tenant_id, sql, base_binds).await?)
                }
                None => None,
            };

            let sql = format!(
                "SELECT {row} AS record FROM {table}{} ORDER BY {} LIMIT {}",
                where_of(&page_sql),
                plan.order_by,
                plan.limit
            );
            let rows = tx.records(tenant_id, sql, page_binds).await?;
            Ok(StoreListPage {
                rows,
                total,
                boundary_rows,
            })
        })
    }

    fn load_related<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        relation: &'a RelationDef,
        target: &'a TableSchema,
        keys: &'a [Value],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Vec<Value>> {
        Box::pin(async move {
            // Same refusals as the in-memory store: only BelongsTo, HasMany and MorphHasMany.
            related_join_columns(relation)?;
            let mut parents = Vec::new();
            for key in keys {
                if !key.is_null() {
                    parents.push(json_to_bind(key)?);
                }
            }
            if parents.is_empty() {
                return Ok(Vec::new());
            }
            let join_column = match relation.kind {
                RelationKind::BelongsTo => &relation.owner_key,
                _ => &relation.foreign_key,
            };
            let join_cast = target
                .columns
                .get(join_column)
                .and_then(|c| cast_for(c.col_type));
            if let Some(tenant) = tenant_id
                && target.tenant_column.is_some()
                && !castable(
                    target
                        .tenant_column
                        .as_ref()
                        .and_then(|c| target.columns.get(c))
                        .and_then(|c| cast_for(c.col_type)),
                    tenant,
                )
            {
                return Ok(Vec::new());
            }
            // A parent key that cannot cast to the join column's type matches nothing.
            parents.retain(|bind| match bind {
                BindValue::String(text) => castable(join_cast, text),
                _ => true,
            });
            if parents.is_empty() {
                return Ok(Vec::new());
            }
            let compiled = RelationLoader::compile_batch_query_scoped(
                relation,
                target,
                &SelectTree::default(),
                &parents,
                DbDialect::Postgres,
                tenant_id,
                None,
            )?;
            let mut sql = compiled.sql;
            let mut binds = compiled.binds;
            // The morph type, which the compiled batch query does not carry.
            let mut outer = String::new();
            if relation.kind == RelationKind::MorphHasMany
                && let Some((column, value)) = &relation.morph_type
            {
                let column = identifier(column, false)?;
                binds.push(BindValue::String(value.clone()));
                outer = format!(" WHERE q.{column} = ${}", binds.len());
            }
            sql = format!(
                "SELECT {} AS record FROM ({sql}) q{outer}",
                row_expr(target, "q")?
            );
            tx.records(tenant_id, sql, binds).await
        })
    }
}
