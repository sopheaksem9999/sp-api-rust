//! Own-records scoping (PHP `Sopheak\Core\Utilities\OwnRecordsScope`).
//!
//! A caller who holds `{prefix}{separator}{pms_name}` (default `viewOwn:invoice`) on a table
//! is **restricted** to the rows whose owner column holds its principal id. Holding the
//! permission narrows access, it never widens it: the action itself still needs its normal
//! permission (`view:invoice`, `update:invoice`, ...). A super admin is never restricted.
//!
//! The owner column is the table's [`TableSchema::owner_column`] when the table declares it,
//! else the first declared column of [`OwnRecordsConfig::owner_columns`] (PHP
//! `record.own_records_owner_columns`, default `created_by_id`, `created_by`). A table that
//! declares none of them is not restricted.
//!
//! [`crate::crud::service::RecordService`] applies the scope to HTTP callers and RPC
//! handlers (`WriteOptions::scope_own_records`, on unless `WriteOptions::trusted`) on every
//! path PHP does: list (and its `total`,
//! `last_cursor`, aggregates), show, update, patch, delete, restore, force delete, bulk,
//! included relations, and relation filters (compiled SQL). Upsert refuses (`403`) an item
//! whose primary key or conflict keys match a row the caller does not own.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::query::catalog::DbDialect;
use crate::query::compiler::{BindValue, CompiledWhere};
use crate::schema::{ColumnType, TableSchema};

/// PHP `config('record.own_records_permission_prefix')` default.
pub const DEFAULT_OWN_RECORDS_PREFIX: &str = "viewOwn";

/// PHP `config('record.own_records_owner_columns')` default.
pub const DEFAULT_OWNER_COLUMNS: [&str; 2] = ["created_by_id", "created_by"];

/// PHP `RecordService::CREATE_AUDIT_COLUMNS`: owner columns the server stamps with the
/// caller on create (they are never client data).
pub const CREATE_AUDIT_COLUMNS: [&str; 2] = ["created_by", "created_by_id"];

/// PHP `RecordService::stampCreateAuditColumns`: on a create or an upsert insert, every
/// [`CREATE_AUDIT_COLUMNS`] entry `schema` declares holds `actor_id` (typed by the
/// column: an integer column gets an integer id), whatever the client sent, so a caller
/// can never author a row as someone else. Without an actor, `untrusted` callers (HTTP)
/// lose any client value; a trusted caller's explicit value (a seeder) is kept.
pub fn stamp_create_audit_columns(
    data: &mut serde_json::Map<String, Value>,
    schema: &TableSchema,
    actor_id: Option<&str>,
    untrusted: bool,
) {
    for column in CREATE_AUDIT_COLUMNS {
        let declared = schema.columns.get(column);
        let stamped = declared.is_some() || (column == "created_by" && schema.userstamps);
        if !stamped {
            continue;
        }
        match actor_id {
            Some(actor) => {
                let integer = declared
                    .is_some_and(|c| matches!(c.col_type, ColumnType::Integer | ColumnType::BigInt))
                    .then(|| actor.parse::<i64>().ok())
                    .flatten();
                data.insert(
                    column.to_owned(),
                    integer.map_or_else(|| Value::String(actor.to_owned()), Value::from),
                );
            }
            None if untrusted => {
                data.remove(column);
            }
            None => {}
        }
    }
}

/// Own-records settings (PHP `record.own_records_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnRecordsConfig {
    /// Permission prefix; `viewOwn` makes `viewOwn:invoice`. Empty switches scoping off.
    pub permission_prefix: String,
    /// Owner-column candidates for tables without an explicit owner column, in order.
    pub owner_columns: Vec<String>,
}

impl Default for OwnRecordsConfig {
    fn default() -> Self {
        Self {
            permission_prefix: DEFAULT_OWN_RECORDS_PREFIX.to_owned(),
            owner_columns: DEFAULT_OWNER_COLUMNS.map(str::to_owned).to_vec(),
        }
    }
}

/// The `viewOwn` permissions of `schema`: `{prefix}{separator}{name}` for each non-blank
/// `pms_name` entry. Empty when the prefix is empty or the table has no `pms_name`.
pub fn view_own_permissions(schema: &TableSchema, prefix: &str, separator: &str) -> Vec<String> {
    if prefix.is_empty() {
        return Vec::new();
    }
    let mut perms: Vec<String> = Vec::new();
    for name in schema.pms_name.iter().map(|n| n.trim()) {
        if name.is_empty() {
            continue;
        }
        let perm = format!("{prefix}{separator}{name}");
        if !perms.contains(&perm) {
            perms.push(perm);
        }
    }
    perms
}

/// The owner column of `schema` (PHP `resolveOwnerColumn`): the explicit owner column,
/// then each of `fallbacks`; the first one the table declares wins.
pub fn resolve_owner_column(schema: &TableSchema, fallbacks: &[String]) -> Option<String> {
    schema
        .owner_column
        .iter()
        .chain(fallbacks)
        .map(|c| c.trim())
        .find(|c| !c.is_empty() && schema.columns.contains_key(*c))
        .map(str::to_owned)
}

/// A resolved restriction: rows of `table` whose `column` holds `owner_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnRecordsScope {
    pub table: String,
    pub column: String,
    /// The caller's principal id.
    pub owner_id: String,
    /// The owner column's declared type: integer columns compare and bind as integers.
    pub column_type: Option<ColumnType>,
}

impl OwnRecordsScope {
    pub fn new(
        table: impl Into<String>,
        column: impl Into<String>,
        owner_id: impl Into<String>,
        column_type: Option<ColumnType>,
    ) -> Self {
        Self {
            table: table.into(),
            column: column.into(),
            owner_id: owner_id.into(),
            column_type,
        }
    }

    fn integer_owner(&self) -> Option<i64> {
        matches!(
            self.column_type,
            Some(ColumnType::Integer | ColumnType::BigInt)
        )
        .then(|| self.owner_id.parse::<i64>().ok())
        .flatten()
    }

    /// Whether `row` belongs to the caller. A missing or `null` owner is nobody's.
    pub fn matches(&self, row: &Value) -> bool {
        match row.get(&self.column) {
            Some(Value::String(s)) => *s == self.owner_id,
            Some(Value::Number(n)) => n.to_string() == self.owner_id,
            _ => false,
        }
    }

    /// The owner value written to the owner column on create.
    pub fn owner_value(&self) -> Value {
        self.integer_owner()
            .map_or_else(|| Value::String(self.owner_id.clone()), Value::from)
    }

    /// The owner value as a SQL bind.
    pub fn bind_value(&self) -> BindValue {
        self.integer_owner()
            .map_or_else(|| BindValue::String(self.owner_id.clone()), BindValue::Int)
    }

    /// `{qualifier.}{column} = <placeholder>` (PHP `apply` / `sqlCondition`). On PostgreSQL a
    /// text owner id on a column not declared text compares as `column::text`, so the owner
    /// column may be `uuid` or any type that prints as the id (PostgreSQL has no `uuid = text` operator).
    /// `binds_before` is the number of binds already placed, for Postgres `$n` numbering.
    pub fn sql_condition(
        &self,
        qualifier: Option<&str>,
        dialect: DbDialect,
        binds_before: usize,
    ) -> CompiledWhere {
        let column = match qualifier {
            Some(q) => format!("{q}.{}", self.column),
            None => self.column.clone(),
        };
        let placeholder = match dialect {
            DbDialect::Postgres => format!("${}", binds_before + 1),
            DbDialect::Mysql | DbDialect::Sqlite => "?".to_owned(),
        };
        let bind = self.bind_value();
        let column = owner_operand(&column, &bind, self.column_type, dialect);
        CompiledWhere {
            sql: format!("{column} = {placeholder}"),
            binds: vec![bind],
        }
    }

    /// Whether the owner column is a create-audit column the server stamps.
    pub fn is_audit_column(&self) -> bool {
        CREATE_AUDIT_COLUMNS.contains(&self.column.as_str())
    }
}

/// The left side of an owner comparison: on PostgreSQL a text bind compares with a column that
/// is not declared text cast to `text` (any other bind, and every other dialect, compares the column as is).
pub(crate) fn owner_operand(
    column: &str,
    bind: &BindValue,
    column_type: Option<ColumnType>,
    dialect: DbDialect,
) -> String {
    if dialect == DbDialect::Postgres
        && matches!(bind, BindValue::String(_))
        && !matches!(column_type, Some(ColumnType::String | ColumnType::Text))
    {
        format!("{column}::text")
    } else {
        column.to_owned()
    }
}

/// The restrictions of one request, by table name (root, relation-filter and include
/// targets).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnRecordsScopes {
    scopes: BTreeMap<String, OwnRecordsScope>,
}

impl OwnRecordsScopes {
    pub fn insert(&mut self, scope: OwnRecordsScope) -> &mut Self {
        self.scopes.insert(scope.table.clone(), scope);
        self
    }

    pub fn get(&self, table: &str) -> Option<&OwnRecordsScope> {
        self.scopes.get(table)
    }

    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    /// The restrictions, by table name.
    pub fn iter(&self) -> impl Iterator<Item = &OwnRecordsScope> {
        self.scopes.values()
    }
}
