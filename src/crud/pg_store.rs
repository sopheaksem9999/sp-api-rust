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
//! # Writes
//!
//! Finding on the Laravel snapshot fixture (`tests/fixtures/laravel_snapshot.sql`, which mirrors
//! what the PHP migrations create): nothing in the database maintains `version`, `created_at`,
//! `updated_at` or `deleted_at`. There are no triggers, and the only default is `version`
//! `DEFAULT 1`. Laravel/Eloquent keeps the timestamps in PHP, so the store does it the way
//! [`InMemoryRecordStore`](crate::crud::service::InMemoryRecordStore) does: an insert fills
//! `created_at`/`updated_at` (`now()`, session zone UTC) and `version = 1` when the caller did
//! not send them; an update, restore or upsert-update sets `updated_at = now()` and bumps
//! `version` by one in the same statement; a soft delete sets `deleted_at = now()`. Timestamp
//! and version columns are touched only when the schema declares them.
//!
//! Every write is ONE statement with the tenant in its own `WHERE` (`UPDATE .. WHERE id AND
//! tenant [AND version] RETURNING`, `DELETE .. RETURNING`, `INSERT .. ON CONFLICT .. DO UPDATE
//! .. WHERE tenant RETURNING`), so the row lock and the tenant predicate are the same
//! statement. The trait carries no owner scope, so own-records restrictions stay with the
//! service's read before the write (Task 8 revisits the race between them).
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

use crate::auth::forbidden;
use crate::auth::own_records::CREATE_AUDIT_COLUMNS;
use crate::crud::service::{RecordStore, StoreFuture, StoreListPage, related_join_columns};
use crate::error::{HttpErrorCode, SpApiError};
use crate::helpers::PaginatedQueryPlan;
use crate::http::middleware::pg_tenant::{PgTenantContextMode, tenant_context_statement};
use crate::query::catalog::DbDialect;
use crate::query::compiler::BindValue;
use crate::query::cursor::{CursorPaginator, json_to_bind};
use crate::query::datetime;
use crate::query::relations::RelationLoader;
use crate::query::select::SelectTree;
use crate::schema::{ColumnType, IdType, RelationDef, RelationKind, TableSchema};

/// The statement that renders every `timestamptz` of the transaction in UTC.
const UTC_STATEMENT: &str = "SELECT set_config('TimeZone', 'UTC', true)";

/// Where a store gets its connection.
#[derive(Clone)]
enum Source {
    Fixed(Connection<Postgres>),
    /// The application's default `laravel::db` connection, resolved when a transaction begins
    /// (the store is built before the database manager is ready).
    Default,
}

/// A [`RecordStore`] over a PostgreSQL connection.
///
/// A transaction holds one pooled connection for its whole life, so the connection's pool must
/// have more than one (the host's own pool is used as it is).
#[derive(Clone)]
pub struct PgRecordStore {
    connection: Source,
    log_statements: bool,
}

impl PgRecordStore {
    /// A store on `connection` (for example `laravel::db::default_connection()?.typed()`, which
    /// fails when the connection is not PostgreSQL).
    pub fn new(connection: Connection<Postgres>) -> Self {
        Self {
            connection: Source::Fixed(connection),
            log_statements: false,
        }
    }

    /// A store on the application's default `laravel::db` connection, which must be PostgreSQL
    /// (checked by [`Self::connection`] and at boot).
    pub fn on_default_connection() -> Self {
        Self {
            connection: Source::Default,
            log_statements: false,
        }
    }

    /// The connection transactions run on; an error when the default connection is not
    /// PostgreSQL.
    pub fn connection(&self) -> Result<Connection<Postgres>, SpApiError> {
        match &self.connection {
            Source::Fixed(connection) => Ok(connection.clone()),
            Source::Default => laravel::db::default_connection()
                .and_then(|connection| connection.typed::<Postgres>())
                .map_err(db_error),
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

impl PgRecordStore {
    /// The number of rows `table` holds as this connection's role sees them (a tenant-less
    /// transaction: row-level security shows every row, trashed ones included).
    pub async fn count(&self, table: &str) -> Result<usize, SpApiError> {
        let sql = format!("SELECT count(*) AS n FROM {}", identifier(table, true)?);
        let mut tx = self.begin_tx().await?;
        let rows = tx.rows(sql, Vec::new()).await;
        self.rollback(tx).await?;
        let n: i64 = rows?
            .first()
            .ok_or_else(|| internal("The count returned no row."))?
            .try_get("n")
            .map_err(sqlx_error)?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// [`RecordStore::update`] that matches only a row still at `expected_version` (a number or
    /// digit string; `None` skips the check). `None` means no row matched: missing, another
    /// tenant's, trashed, or its version moved. The version check, the tenant predicate and the
    /// row lock are one `UPDATE`, so two updates expecting the same version cannot both win.
    pub async fn update_if_version(
        &self,
        tx: &mut PgTx,
        schema: &TableSchema,
        id: &Value,
        data: Map<String, Value>,
        tenant_id: Option<&str>,
        expected_version: Option<&Value>,
    ) -> Result<Option<Value>, SpApiError> {
        let set = update_assignments(schema, &data)?;
        let Some(mut predicate) = row_predicate(schema, id, tenant_id, set.binds.len())? else {
            return Ok(None);
        };
        if schema.soft_deletes {
            predicate.clauses.push("t.deleted_at IS NULL".to_owned());
        }
        if let (Some(version), Some(expected)) =
            (schema.version_column.as_deref(), expected_version)
        {
            let Some(text) = text_of(expected, false).filter(|t| castable(Some("bigint"), t))
            else {
                return Ok(None);
            };
            predicate.equals(identifier(version, false)?, Some("bigint"), text);
        }
        let sql = format!(
            "UPDATE {} AS t SET {}{} RETURNING {} AS record",
            identifier(&schema.name, true)?,
            set.set_list(schema),
            predicate.sql(),
            row_expr(schema, "t")?
        );
        let mut binds = set.binds;
        binds.extend(predicate.binds);
        Ok(tx.records(tenant_id, sql, binds).await?.into_iter().next())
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

    pub(crate) async fn rows(
        &mut self,
        sql: String,
        binds: Vec<BindValue>,
    ) -> Result<Vec<PgRow>, SpApiError> {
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

    /// For an insert (which carries no tenant argument): keeps a tenant the transaction already
    /// runs under, so row-level security refuses a row for another tenant; with none applied
    /// yet it applies the tenant of the row being written.
    async fn apply_insert_tenant(
        &mut self,
        schema: &TableSchema,
        data: &Map<String, Value>,
    ) -> Result<(), SpApiError> {
        if matches!(self.tenant, Some(Some(_))) {
            return Ok(());
        }
        let tenant = schema
            .tenant_column
            .as_ref()
            .and_then(|column| data.get(column))
            .and_then(|value| text_of(value, false));
        self.apply_tenant(tenant.as_deref()).await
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
fn db_error(error: laravel::Error) -> SpApiError {
    constraint_error(&error).unwrap_or_else(|| internal("Database error."))
}

/// A unique (`23505`) or foreign-key (`23503`) violation as a `422` validation error: the
/// request's data conflicts with a stored row, which is the caller's to fix. The message names
/// neither the constraint nor the values (they can reveal other tenants' data).
fn constraint_error(error: &laravel::Error) -> Option<SpApiError> {
    let code = error.chain().find_map(|cause| {
        match cause.downcast_ref::<laravel::db::sqlx::Error>()? {
            laravel::db::sqlx::Error::Database(db) => db.code().map(|c| c.into_owned()),
            _ => None,
        }
    })?;
    let message = match code.as_str() {
        "23505" => "A record with the same unique value already exists.",
        "23503" => {
            "The change conflicts with a related record (a referenced record is missing, or \
             other records still reference this one)."
        }
        _ => return None,
    };
    let mut errors = std::collections::BTreeMap::new();
    errors.insert("record".to_owned(), vec![message.to_owned()]);
    Some(SpApiError::validation("Validation failed", errors))
}

fn sqlx_error(_: laravel::db::sqlx::Error) -> SpApiError {
    internal("Database error.")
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

/// `WHERE` clauses and binds of one statement, placeholders numbered as PostgreSQL wants
/// (`$n`), continuing after `offset` binds the statement already holds.
struct Predicate {
    qualifier: String,
    offset: usize,
    clauses: Vec<String>,
    binds: Vec<BindValue>,
}

impl Default for Predicate {
    fn default() -> Self {
        Self::after(0, "t")
    }
}

impl Predicate {
    /// A predicate over columns read through `qualifier`, numbered after `offset` binds.
    fn after(offset: usize, qualifier: &str) -> Self {
        Self {
            qualifier: qualifier.to_owned(),
            offset,
            clauses: Vec::new(),
            binds: Vec::new(),
        }
    }

    fn equals(&mut self, column: &str, cast: Option<&str>, text: String) {
        self.binds.push(BindValue::String(text));
        let placeholder = format!("${}", self.offset + self.binds.len());
        let q = &self.qualifier;
        self.clauses.push(match cast {
            Some(cast) => format!("{q}.{column} = {placeholder}::{cast}"),
            None => format!("{q}.{column} = {placeholder}"),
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

fn first_record(rows: &[PgRow]) -> Result<Option<Value>, SpApiError> {
    rows.first()
        .map(|row| row.try_get::<Value, _>("record").map_err(sqlx_error))
        .transpose()
}

fn invalid(message: impl Into<String>) -> SpApiError {
    SpApiError::new(422, HttpErrorCode::InvalidRequest, message)
}

/// The declared type of `column` (the primary key is typed by the id type when undeclared).
fn column_type_of(schema: &TableSchema, column: &str) -> Result<ColumnType, SpApiError> {
    if let Some(def) = schema.columns.get(column) {
        return Ok(def.col_type);
    }
    if column == schema.primary_key {
        return Ok(match schema.id_type {
            IdType::Integer => ColumnType::BigInt,
            IdType::Uuid => ColumnType::Uuid,
        });
    }
    Err(invalid(format!(
        "Unknown column `{column}` on table `{}`",
        schema.name
    )))
}

/// A value to write to `column`: the bind (text, or NULL) and the cast its placeholder needs.
fn write_value(
    schema: &TableSchema,
    column: &str,
    value: &Value,
) -> Result<(BindValue, Option<&'static str>), SpApiError> {
    let col_type = column_type_of(schema, column)?;
    let cast = cast_for(col_type);
    if value.is_null() {
        return Ok((BindValue::Null, cast));
    }
    let bad = || invalid(format!("Invalid value for column `{column}`."));
    let mut text = match (col_type, value) {
        (ColumnType::Json, value) => value.to_string(),
        (ColumnType::Boolean, Value::Bool(b)) => b.to_string(),
        (ColumnType::Boolean, Value::Number(n)) if n.as_i64().is_some_and(|n| n == 0 || n == 1) => {
            (n.as_i64() == Some(1)).to_string()
        }
        (_, Value::String(s)) => s.clone(),
        (_, Value::Number(n)) => n.to_string(),
        _ => return Err(bad()),
    };
    if col_type == ColumnType::DateTime {
        text = datetime::normalize_for(&text, DbDialect::Postgres).ok_or_else(bad)?;
    }
    if !castable(cast, &text) {
        return Err(bad());
    }
    Ok((BindValue::String(text), cast))
}

/// `column = expression` pairs of an `INSERT` or `UPDATE` and the binds the expressions use.
#[derive(Default)]
struct Assignments {
    columns: Vec<String>,
    exprs: Vec<String>,
    binds: Vec<BindValue>,
}

impl Assignments {
    fn value(
        &mut self,
        schema: &TableSchema,
        column: &str,
        value: &Value,
    ) -> Result<(), SpApiError> {
        let column = identifier(column, false)?;
        let (bind, cast) = write_value(schema, column, value)?;
        self.binds.push(bind);
        let placeholder = format!("${}", self.binds.len());
        self.columns.push(column.to_owned());
        self.exprs.push(match cast {
            Some(cast) => format!("{placeholder}::{cast}"),
            None => placeholder,
        });
        Ok(())
    }

    fn raw(&mut self, column: &str, expr: String) {
        self.columns.push(column.to_owned());
        self.exprs.push(expr);
    }

    fn has(&self, column: &str) -> bool {
        self.columns.iter().any(|c| c == column)
    }

    /// `col = expr, ..` for an `UPDATE .. SET` (a no-op assignment when nothing changes, so the
    /// statement stays valid and still locks and returns the row).
    fn set_list(&self, schema: &TableSchema) -> String {
        if self.columns.is_empty() {
            let pk = &schema.primary_key;
            return format!("{pk} = t.{pk}");
        }
        self.columns
            .iter()
            .zip(&self.exprs)
            .map(|(column, expr)| format!("{column} = {expr}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The columns an update touches besides the caller's data: `updated_at = now()` and the
/// version bump, only when the schema declares them.
fn stamp_update(schema: &TableSchema, set: &mut Assignments) -> Result<(), SpApiError> {
    if schema.columns.contains_key("updated_at") && !set.has("updated_at") {
        set.raw("updated_at", "now()".to_owned());
    }
    if let Some(version) = schema.version_column.as_deref() {
        let version = identifier(version, false)?;
        set.raw(version, format!("COALESCE(t.{version}, 0) + 1"));
    }
    Ok(())
}

/// The assignments of an `UPDATE` from `data`: the caller's columns, except the primary key,
/// the version and `updated_at` (the store owns those), then the stamps.
fn update_assignments(
    schema: &TableSchema,
    data: &Map<String, Value>,
) -> Result<Assignments, SpApiError> {
    let mut set = Assignments::default();
    for (column, value) in data {
        if *column == schema.primary_key
            || schema.version_column.as_deref() == Some(column)
            || column == "updated_at"
        {
            continue;
        }
        set.value(schema, column, value)?;
    }
    stamp_update(schema, &mut set)?;
    Ok(set)
}

/// The columns and values of an `INSERT` from `data`: the caller's columns, a generated uuid
/// key (an integer key is left to the column's sequence), `created_at`/`updated_at` and the
/// version when the schema declares them and the caller sent none.
fn insert_assignments(
    schema: &TableSchema,
    data: &Map<String, Value>,
) -> Result<Assignments, SpApiError> {
    let mut set = Assignments::default();
    let pk = &schema.primary_key;
    if data.get(pk).is_none_or(Value::is_null) && schema.id_type == IdType::Uuid {
        let id = Value::String(laravel::str::uuid().to_string());
        set.value(schema, pk, &id)?;
    }
    for (column, value) in data {
        if column == pk && value.is_null() {
            continue;
        }
        set.value(schema, column, value)?;
    }
    for column in ["created_at", "updated_at"] {
        if schema.columns.contains_key(column) && !data.contains_key(column) {
            set.raw(column, "now()".to_owned());
        }
    }
    if let Some(version) = schema.version_column.as_deref()
        && !data.contains_key(version)
    {
        set.raw(identifier(version, false)?, "1".to_owned());
    }
    Ok(set)
}

fn insert_statement(schema: &TableSchema, set: &Assignments) -> Result<String, SpApiError> {
    let table = identifier(&schema.name, true)?;
    if set.columns.is_empty() {
        return Ok(format!("INSERT INTO {table} AS t DEFAULT VALUES"));
    }
    Ok(format!(
        "INSERT INTO {table} AS t ({}) VALUES ({})",
        set.columns.join(", "),
        set.exprs.join(", ")
    ))
}

/// `id` (and `tenant`, when given) predicates of a write; `Ok(None)` when the id or the tenant
/// cannot belong to any row.
fn row_predicate(
    schema: &TableSchema,
    id: &Value,
    tenant_id: Option<&str>,
    offset: usize,
) -> Result<Option<Predicate>, SpApiError> {
    let mut predicate = Predicate::after(offset, "t");
    let data = Map::from_iter([(schema.primary_key.clone(), id.clone())]);
    let key = std::slice::from_ref(&schema.primary_key);
    if !key_predicates(schema, &data, key, &mut predicate)?
        || !tenant_predicate(schema, tenant_id, &mut predicate)?
    {
        return Ok(None);
    }
    Ok(Some(predicate))
}

/// One row by id; with `lock` the row is locked (`FOR UPDATE`) and, under READ COMMITTED, read
/// as the latest committed version after any concurrent writer finishes.
async fn read_by_id(
    tx: &mut PgTx,
    schema: &TableSchema,
    id: &Value,
    tenant_id: Option<&str>,
    include_trashed: bool,
    lock: bool,
) -> Result<Option<Value>, SpApiError> {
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
    let sql = format!(
        "{}{} LIMIT 1{}",
        select_row(schema)?,
        predicate.sql(),
        if lock { " FOR UPDATE OF t" } else { "" }
    );
    Ok(tx
        .records(tenant_id, sql, predicate.binds)
        .await?
        .into_iter()
        .next())
}

/// The live row matching `conflict_keys` (the primary key when empty); see [`read_by_id`].
async fn read_by_keys(
    tx: &mut PgTx,
    schema: &TableSchema,
    data: &Map<String, Value>,
    conflict_keys: &[String],
    tenant_id: Option<&str>,
    lock: bool,
) -> Result<Option<Value>, SpApiError> {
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
        "{}{} ORDER BY t.{pk} LIMIT 1{}",
        select_row(schema)?,
        predicate.sql(),
        if lock { " FOR UPDATE OF t" } else { "" }
    );
    Ok(tx
        .records(tenant_id, sql, predicate.binds)
        .await?
        .into_iter()
        .next())
}

impl RecordStore for PgRecordStore {
    type Tx = PgTx;

    fn begin_tx(&self) -> StoreFuture<'_, Self::Tx> {
        Box::pin(async move {
            let tx = self.connection()?.begin().await.map_err(db_error)?;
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
        Box::pin(read_by_id(
            tx,
            schema,
            id,
            tenant_id,
            include_trashed,
            false,
        ))
    }

    fn find_by_id_for_update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
        include_trashed: bool,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(read_by_id(tx, schema, id, tenant_id, include_trashed, true))
    }

    fn find_by_keys<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(read_by_keys(
            tx,
            schema,
            data,
            conflict_keys,
            tenant_id,
            false,
        ))
    }

    fn find_by_keys_for_update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: &'a Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            // A row that does not exist yet has nothing to lock, so two upserts of one key
            // would both miss it and both insert (one then fails on the unique index). A
            // transaction-scoped advisory lock on (table, key values) makes the second wait
            // for the first, find its row and update it. The tenant is left out of the lock
            // on purpose: a unique key that does not include it is global.
            let mut lock_key = schema.name.clone();
            for key in conflict_keys {
                let value = match data.get(key) {
                    Some(Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                    None => String::new(),
                };
                lock_key.push('\u{1f}');
                lock_key.push_str(&value);
            }
            tx.apply_tenant(tenant_id).await?;
            tx.rows(
                "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))".to_owned(),
                vec![BindValue::String(lock_key)],
            )
            .await?;
            read_by_keys(tx, schema, data, conflict_keys, tenant_id, true).await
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
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: Map<String, Value>,
    ) -> StoreFuture<'a, Value> {
        Box::pin(async move {
            let set = insert_assignments(schema, &data)?;
            let sql = format!(
                "{} RETURNING {} AS record",
                insert_statement(schema, &set)?,
                row_expr(schema, "t")?
            );
            tx.apply_insert_tenant(schema, &data).await?;
            let rows = tx.rows(sql, set.binds).await?;
            first_record(&rows)?.ok_or_else(|| internal("The insert returned no row."))
        })
    }

    fn update<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        data: Map<String, Value>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            self.update_if_version(tx, schema, id, data, tenant_id, None)
                .await
        })
    }

    fn upsert<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        data: Map<String, Value>,
        conflict_keys: &'a [String],
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, (Value, bool)> {
        Box::pin(async move {
            let keys = if conflict_keys.is_empty() {
                std::slice::from_ref(&schema.primary_key)
            } else {
                conflict_keys
            };
            let target = keys
                .iter()
                .map(|key| identifier(key, false))
                .collect::<Result<Vec<_>, _>>()?
                .join(", ");
            let insert = insert_assignments(schema, &data)?;

            // On a conflict the row takes the caller's other columns, never its key, tenant or
            // author, and is stamped like an update.
            let mut update = Assignments::default();
            for column in data.keys() {
                let version = schema.version_column.as_deref() == Some(column);
                if keys.contains(column)
                    || *column == schema.primary_key
                    || schema.tenant_column.as_ref() == Some(column)
                    || CREATE_AUDIT_COLUMNS.contains(&column.as_str())
                    || column == "created_at"
                    || column == "updated_at"
                    || version
                {
                    continue;
                }
                let column = identifier(column, false)?;
                update.raw(column, format!("EXCLUDED.{column}"));
            }
            stamp_update(schema, &mut update)?;

            // A conflict with another tenant's row (a key that does not include the tenant)
            // updates nothing: the `WHERE` keeps the update inside the caller's tenant.
            let mut guard = Predicate::after(insert.binds.len(), "t");
            if !tenant_predicate(schema, tenant_id, &mut guard)? {
                return Err(forbidden());
            }
            let sql = format!(
                "{} ON CONFLICT ({target}) DO UPDATE SET {}{} RETURNING {} AS record, (t.xmax = 0) AS inserted",
                insert_statement(schema, &insert)?,
                update.set_list(schema),
                guard.sql(),
                row_expr(schema, "t")?
            );
            let mut binds = insert.binds;
            binds.extend(guard.binds);
            tx.apply_tenant(tenant_id).await?;
            let rows = tx.rows(sql, binds).await?;
            let Some(row) = rows.first() else {
                return Err(forbidden());
            };
            let inserted: bool = row.try_get("inserted").map_err(sqlx_error)?;
            let record =
                first_record(&rows)?.ok_or_else(|| internal("The upsert returned no row."))?;
            Ok((record, inserted))
        })
    }

    fn soft_delete<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        deleted_by: Option<&'a str>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let table = identifier(&schema.name, true)?;
            let row = row_expr(schema, "t")?;
            if !schema.soft_deletes {
                // Without soft deletes the row is removed (as the in-memory store does).
                let Some(predicate) = row_predicate(schema, id, tenant_id, 0)? else {
                    return Ok(None);
                };
                let sql = format!(
                    "DELETE FROM {table} AS t{} RETURNING {row} AS record",
                    predicate.sql()
                );
                return Ok(tx
                    .records(tenant_id, sql, predicate.binds)
                    .await?
                    .into_iter()
                    .next());
            }
            let mut set = Assignments::default();
            set.raw("deleted_at", "now()".to_owned());
            if schema.userstamps
                && let Some(actor) = deleted_by
                && schema.columns.contains_key("deleted_by")
            {
                set.value(schema, "deleted_by", &Value::String(actor.to_owned()))?;
            }
            let Some(mut predicate) = row_predicate(schema, id, tenant_id, set.binds.len())? else {
                return Ok(None);
            };
            predicate.clauses.push("t.deleted_at IS NULL".to_owned());
            let sql = format!(
                "UPDATE {table} AS t SET {}{} RETURNING {row} AS record",
                set.set_list(schema),
                predicate.sql()
            );
            let mut binds = set.binds;
            binds.extend(predicate.binds);
            Ok(tx.records(tenant_id, sql, binds).await?.into_iter().next())
        })
    }

    fn restore<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        updated_by: Option<&'a str>,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let mut set = Assignments::default();
            if schema.soft_deletes {
                set.raw("deleted_at", "NULL".to_owned());
            }
            if schema.userstamps
                && let Some(actor) = updated_by
                && schema.columns.contains_key("updated_by")
            {
                set.value(schema, "updated_by", &Value::String(actor.to_owned()))?;
            }
            stamp_update(schema, &mut set)?;
            // Trashed or not: restoring a live row only stamps it (as the in-memory store does).
            let Some(predicate) = row_predicate(schema, id, tenant_id, set.binds.len())? else {
                return Ok(None);
            };
            let sql = format!(
                "UPDATE {} AS t SET {}{} RETURNING {} AS record",
                identifier(&schema.name, true)?,
                set.set_list(schema),
                predicate.sql(),
                row_expr(schema, "t")?
            );
            let mut binds = set.binds;
            binds.extend(predicate.binds);
            Ok(tx.records(tenant_id, sql, binds).await?.into_iter().next())
        })
    }

    fn force_delete<'a>(
        &'a self,
        tx: &'a mut Self::Tx,
        schema: &'a TableSchema,
        id: &'a Value,
        tenant_id: Option<&'a str>,
    ) -> StoreFuture<'a, Option<Value>> {
        Box::pin(async move {
            let Some(predicate) = row_predicate(schema, id, tenant_id, 0)? else {
                return Ok(None);
            };
            let sql = format!(
                "DELETE FROM {} AS t{} RETURNING {} AS record",
                identifier(&schema.name, true)?,
                predicate.sql(),
                row_expr(schema, "t")?
            );
            Ok(tx
                .records(tenant_id, sql, predicate.binds)
                .await?
                .into_iter()
                .next())
        })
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
                let mut predicate = Predicate::after(binds.len(), name);
                let castable = tenant_predicate(schema, tenant_id, &mut predicate)?;
                if castable && let Some(clause) = predicate.clauses.first() {
                    sql = Some(match sql {
                        Some(existing) => format!("({existing}) AND {clause}"),
                        None => clause.clone(),
                    });
                    binds.extend(predicate.binds);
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
