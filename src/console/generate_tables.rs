//! `sp-api:generate-tables`: reads the database schema and prints `TableSchema` source
//! (PHP `sp-laravel-api:generate-all-configs`).
//!
//! The command is a thin wrapper: [`introspect`] reads tables, columns, primary keys and foreign
//! keys through `laravel::db`'s schema inspector (PostgreSQL, MySQL/MariaDB and SQLite), and
//! the pure functions [`build_schema`] and [`render`] turn them into Rust source. Output names
//! tables and columns only, never connection details.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::schema::{ColumnDef, ColumnType, IdType, RelationDef, RelationKind, TableSchema};

/// Tables that are never generated: the package's own, Laravel's and OAuth's (PHP `$ignoredTables`).
const IGNORED_TABLES: &[&str] = &[
    "sp_attachments",
    "sp_attachment_links",
    "sp_attachment_folders",
    "sp_webhook_endpoints",
    "sp_webhook_subscriptions",
    "sp_webhook_deliveries",
    "sp_roles",
    "sp_permissions",
    "sp_role_permissions",
    "sp_model_has_roles",
    "sp_model_has_permissions",
    "sp_model_permissions",
    "sp_audit_logs",
    "audit_logs",
    "migrations",
    "_sqlx_migrations",
    "failed_jobs",
    "jobs",
    "job_batches",
    "password_resets",
    "password_reset_tokens",
    "personal_access_tokens",
    "sessions",
    "cache",
    "cache_locks",
    "oauth_auth_codes",
    "oauth_access_tokens",
    "oauth_clients",
    "oauth_personal_access_clients",
    "oauth_refresh_tokens",
];

/// Columns that are never exposed by the API.
const HIDDEN_COLUMNS: &[&str] = &[
    "password",
    "remember_token",
    "two_factor_secret",
    "two_factor_recovery_codes",
];

/// A column as the database reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbColumn {
    pub name: String,
    pub type_name: String,
    pub nullable: bool,
}

/// A single-column foreign key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbForeignKey {
    pub column: String,
    pub table: String,
    pub referenced_column: String,
}

/// A table as the database reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbTable {
    pub name: String,
    pub columns: Vec<DbColumn>,
    pub primary_key: Vec<String>,
    pub foreign_keys: Vec<DbForeignKey>,
}

/// Whether a table is left out (package, framework and pivot tables).
pub fn is_ignored(table: &str) -> bool {
    table.starts_with("sqlite_") || table.contains("_has_") || IGNORED_TABLES.contains(&table)
}

/// The [`ColumnType`] for a database type name such as `character varying(255)`,
/// `timestamp without time zone` or `tinyint(1)`.
pub fn map_column_type(type_name: &str) -> ColumnType {
    let full = type_name.trim().to_ascii_lowercase();
    if full == "tinyint(1)" {
        return ColumnType::Boolean;
    }
    let base = full
        .split(|c: char| c == '(' || c.is_whitespace())
        .next()
        .unwrap_or_default();
    match base {
        "uuid" => ColumnType::Uuid,
        "bigint" | "bigserial" | "int8" => ColumnType::BigInt,
        "int" | "integer" | "smallint" | "mediumint" | "tinyint" | "serial" | "smallserial"
        | "int2" | "int4" => ColumnType::Integer,
        "bool" | "boolean" => ColumnType::Boolean,
        "decimal" | "numeric" | "money" => ColumnType::Decimal,
        "float" | "double" | "real" | "float4" | "float8" => ColumnType::Float,
        "timestamp" | "timestamptz" | "datetime" => ColumnType::DateTime,
        "date" => ColumnType::Date,
        "json" | "jsonb" => ColumnType::Json,
        "text" | "longtext" | "mediumtext" | "tinytext" => ColumnType::Text,
        _ => ColumnType::String,
    }
}

fn singular(name: &str) -> String {
    if let Some(stem) = name.strip_suffix("ies") {
        format!("{stem}y")
    } else if name.ends_with("ss") {
        name.to_owned()
    } else {
        name.strip_suffix('s').unwrap_or(name).to_owned()
    }
}

/// The `TableSchema` for one database table, or the reason it is skipped.
///
/// Detected: primary key and id type, tenant column, soft deletes (`deleted_at`), userstamps
/// (`created_by` + `updated_by`), hidden secrets, string columns as searchable and `belongs_to`
/// relations (declared foreign keys first, then the `*_id` naming convention like PHP).
pub fn build_schema(
    table: &DbTable,
    all_tables: &[String],
    tenant_column: &str,
) -> Result<TableSchema, String> {
    let primary_key = match table.primary_key.as_slice() {
        [one] => one.clone(),
        [] => return Err("no primary key".to_owned()),
        _ => return Err("composite primary key".to_owned()),
    };
    let has = |name: &str| table.columns.iter().any(|c| c.name == name);
    let pk_column = table
        .columns
        .iter()
        .find(|c| c.name == primary_key)
        .ok_or_else(|| "primary key column not found".to_owned())?;
    let uuid_pk = map_column_type(&pk_column.type_name) == ColumnType::Uuid
        || pk_column
            .type_name
            .to_ascii_lowercase()
            .replace(' ', "")
            .starts_with("char(36)");

    let mut schema = TableSchema::new(&table.name)
        .primary_key(&primary_key)
        .id_type(if uuid_pk {
            IdType::Uuid
        } else {
            IdType::Integer
        })
        .pms_name(singular(&table.name))
        .soft_deletes(has("deleted_at"))
        .userstamps(has("created_by") && has("updated_by"));
    if !tenant_column.is_empty() && has(tenant_column) {
        schema = schema.tenant(tenant_column);
    }

    let mut searchable = Vec::new();
    let mut hidden = Vec::new();
    for column in &table.columns {
        let mut col_type = map_column_type(&column.type_name);
        if column.name == primary_key && uuid_pk {
            col_type = ColumnType::Uuid;
        }
        let read_only = matches!(
            column.name.as_str(),
            "created_at" | "updated_at" | "deleted_at"
        ) || column.name == primary_key;
        schema = schema.column(
            ColumnDef::new(&column.name, col_type)
                .nullable(column.nullable)
                .read_only(read_only),
        );
        if HIDDEN_COLUMNS.contains(&column.name.as_str()) {
            hidden.push(column.name.clone());
        } else if col_type == ColumnType::String
            && column.name != primary_key
            && !column.name.ends_with("_id")
        {
            searchable.push(column.name.clone());
        }
    }
    if !searchable.is_empty() {
        schema = schema.searchable(searchable);
    }
    if !hidden.is_empty() {
        schema = schema.hidden(hidden);
    }

    let mut used = BTreeSet::new();
    for fk in &table.foreign_keys {
        let name = fk
            .column
            .strip_suffix("_id")
            .filter(|n| !n.is_empty())
            .unwrap_or(&fk.column)
            .to_owned();
        if used.insert(fk.column.clone()) && !has(&name) {
            schema = schema.relation(RelationDef::new(
                name,
                RelationKind::BelongsTo,
                &fk.table,
                &fk.column,
                &fk.referenced_column,
            ));
        }
    }
    for column in &table.columns {
        let Some(base) = column.name.strip_suffix("_id").filter(|b| !b.is_empty()) else {
            continue;
        };
        if used.contains(&column.name) || column.name == tenant_column || has(base) {
            continue;
        }
        let plural = format!("{base}s");
        if let Some(target) = [base, plural.as_str()]
            .into_iter()
            .find(|c| all_tables.iter().any(|t| t == c))
        {
            used.insert(column.name.clone());
            schema = schema.relation(RelationDef::new(
                base,
                RelationKind::BelongsTo,
                target,
                &column.name,
                "id",
            ));
        }
    }
    Ok(schema)
}

fn type_ident(t: ColumnType) -> &'static str {
    match t {
        ColumnType::Integer => "Integer",
        ColumnType::BigInt => "BigInt",
        ColumnType::Float => "Float",
        ColumnType::Decimal => "Decimal",
        ColumnType::Boolean => "Boolean",
        ColumnType::String => "String",
        ColumnType::Text => "Text",
        ColumnType::Date => "Date",
        ColumnType::DateTime => "DateTime",
        ColumnType::Uuid => "Uuid",
        ColumnType::Json => "Json",
    }
}

fn str_list(items: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    let quoted: Vec<String> = items
        .into_iter()
        .map(|s| format!("{:?}", s.as_ref()))
        .collect();
    format!("[{}]", quoted.join(", "))
}

/// One `TableSchema::new(..)...` expression, every line indented by `indent`.
pub(crate) fn render_table_expr(schema: &TableSchema, indent: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{indent}TableSchema::new({:?})", schema.name);
    let _ = writeln!(out, "{indent}    .primary_key({:?})", schema.primary_key);
    if schema.id_type == IdType::Uuid {
        let _ = writeln!(out, "{indent}    .id_type(IdType::Uuid)");
    }
    if let Some(tenant) = &schema.tenant_column {
        let _ = writeln!(out, "{indent}    .tenant({tenant:?})");
    }
    if schema.soft_deletes {
        let _ = writeln!(out, "{indent}    .soft_deletes(true)");
    }
    if schema.userstamps {
        let _ = writeln!(out, "{indent}    .userstamps(true)");
    }
    for pms in &schema.pms_name {
        let _ = writeln!(out, "{indent}    .pms_name({pms:?})");
    }
    for column in schema.columns.values() {
        let _ = writeln!(
            out,
            "{indent}    .column(ColumnDef::new({:?}, ColumnType::{}).nullable({}).read_only({}))",
            column.name,
            type_ident(column.col_type),
            column.nullable,
            column.read_only
        );
    }
    if !schema.searchable.is_empty() {
        let _ = writeln!(
            out,
            "{indent}    .searchable({})",
            str_list(&schema.searchable)
        );
    }
    if !schema.hidden.is_empty() {
        let _ = writeln!(out, "{indent}    .hidden({})", str_list(&schema.hidden));
    }
    for rel in schema.relations.values() {
        let _ = writeln!(
            out,
            "{indent}    .relation(RelationDef::new({:?}, RelationKind::BelongsTo, {:?}, {:?}, {:?}))",
            rel.name, rel.target_table, rel.foreign_key, rel.owner_key
        );
    }
    out
}

/// Rust source with a `generated_tables()` function returning the schemas.
pub fn render(schemas: &[TableSchema], _tenant_column: &str) -> String {
    let mut out = String::from(
        "// Generated by `sp-api:generate-tables`. Review it, then register each table with\n\
         // `registry.register_table(..)`. Tighten `filterable` / `sortable`, `auth_*` and\n\
         // permissions before exposing a table.\n\
         use sp_api_rust::schema::{ColumnDef, ColumnType, IdType, RelationDef, RelationKind, TableSchema};\n\n\
         pub fn generated_tables() -> Vec<TableSchema> {\n    vec![\n",
    );
    for schema in schemas {
        out.push_str(&render_table_expr(schema, "        "));
        out.push_str("        ,\n");
    }
    out.push_str("    ]\n}\n");
    out
}

/// Tables to generate and the ones skipped, with the reason.
pub struct Plan {
    pub schemas: Vec<TableSchema>,
    pub skipped: Vec<(String, String)>,
}

/// Builds the schemas for `tables`, leaving out ignored, already registered and `only`-filtered tables.
pub fn plan(
    tables: &[DbTable],
    registered: &BTreeSet<String>,
    only: &[String],
    tenant_column: &str,
) -> Plan {
    let names: Vec<String> = tables.iter().map(|t| t.name.clone()).collect();
    let mut schemas = Vec::new();
    let mut skipped = Vec::new();
    for table in tables {
        if is_ignored(&table.name)
            || registered.contains(&table.name)
            || (!only.is_empty() && !only.contains(&table.name))
        {
            continue;
        }
        match build_schema(table, &names, tenant_column) {
            Ok(schema) => schemas.push(schema),
            Err(reason) => skipped.push((table.name.clone(), reason)),
        }
    }
    schemas.sort_by(|a, b| a.name.cmp(&b.name));
    Plan { schemas, skipped }
}

/// Reads every table of `connection` through the schema inspector.
pub async fn introspect(
    connection: &laravel::db::Connection,
) -> Result<Vec<DbTable>, laravel::Error> {
    let mut out = Vec::new();
    for table in connection.schema().tables().await? {
        let columns = connection
            .schema()
            .columns(table.name.clone())
            .await?
            .into_iter()
            .map(|c| DbColumn {
                name: c.name,
                type_name: c.type_name,
                nullable: c.nullable,
            })
            .collect();
        let primary_key = connection
            .schema()
            .indexes(table.name.clone())
            .await?
            .into_iter()
            .find(|i| i.primary)
            .map(|i| i.columns)
            .unwrap_or_default();
        let foreign_keys = connection
            .schema()
            .foreign_keys(table.name.clone())
            .await?
            .into_iter()
            .filter(|fk| fk.columns.len() == 1 && fk.foreign_columns.len() == 1)
            .map(|fk| DbForeignKey {
                column: fk.columns[0].clone(),
                table: fk.foreign_table.clone(),
                referenced_column: fk.foreign_columns[0].clone(),
            })
            .collect();
        out.push(DbTable {
            name: table.name,
            columns,
            primary_key,
            foreign_keys,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col(name: &str, ty: &str, nullable: bool) -> DbColumn {
        DbColumn {
            name: name.into(),
            type_name: ty.into(),
            nullable,
        }
    }

    fn orders() -> DbTable {
        DbTable {
            name: "orders".into(),
            columns: vec![
                col("id", "bigint", false),
                col("tenant_id", "varchar(64)", false),
                col("customer_id", "bigint", false),
                col("product_id", "bigint", true),
                col("reference", "character varying(255)", false),
                col("notes", "text", true),
                col("password", "varchar(255)", true),
                col("created_by", "bigint", true),
                col("updated_by", "bigint", true),
                col("deleted_at", "timestamp without time zone", true),
            ],
            primary_key: vec!["id".into()],
            foreign_keys: vec![DbForeignKey {
                column: "customer_id".into(),
                table: "customers".into(),
                referenced_column: "id".into(),
            }],
        }
    }

    #[test]
    fn maps_database_types() {
        use ColumnType::*;
        for (db, want) in [
            ("bigint", BigInt),
            ("integer", Integer),
            ("tinyint(1)", Boolean),
            ("tinyint(4)", Integer),
            ("character varying(255)", String),
            ("timestamp without time zone", DateTime),
            ("datetime", DateTime),
            ("date", Date),
            ("numeric(10,2)", Decimal),
            ("double precision", Float),
            ("jsonb", Json),
            ("longtext", Text),
            ("uuid", Uuid),
            ("interval", String),
        ] {
            assert_eq!(map_column_type(db), want, "{db}");
        }
    }

    #[test]
    fn detects_tenant_soft_deletes_userstamps_hidden_and_relations() {
        let names = vec!["orders".into(), "customers".into(), "products".into()];
        let schema = build_schema(&orders(), &names, "tenant_id").unwrap();
        assert_eq!(schema.tenant_column.as_deref(), Some("tenant_id"));
        assert!(schema.soft_deletes && schema.userstamps);
        assert_eq!(schema.pms_name, vec!["order".to_owned()]);
        assert!(schema.hidden.contains("password"));
        assert!(!schema.searchable.contains("password"));
        assert!(schema.searchable.contains("reference"));
        assert!(!schema.searchable.contains("tenant_id"));
        let customer = &schema.relations["customer"];
        assert_eq!(customer.target_table, "customers");
        assert_eq!(customer.foreign_key, "customer_id");
        assert_eq!(
            schema.relations["product"].target_table, "products",
            "naming convention"
        );
        assert!(schema.columns["id"].read_only);
        assert_eq!(schema.columns["created_by"].col_type, ColumnType::BigInt);
    }

    #[test]
    fn uuid_keys_and_keyless_tables() {
        let mut table = orders();
        table.columns[0] = col("id", "uuid", false);
        let schema = build_schema(&table, &[], "tenant_id").unwrap();
        assert_eq!(schema.id_type, IdType::Uuid);
        table.primary_key.clear();
        assert_eq!(build_schema(&table, &[], "").unwrap_err(), "no primary key");
        table.primary_key = vec!["a".into(), "b".into()];
        assert_eq!(
            build_schema(&table, &[], "").unwrap_err(),
            "composite primary key"
        );
    }

    #[test]
    fn plan_skips_ignored_registered_and_unselected_tables() {
        let mut other = orders();
        other.name = "invoices".into();
        let mut internal = orders();
        internal.name = "sp_roles".into();
        let mut pivot = orders();
        pivot.name = "x_has_y".into();
        let tables = vec![orders(), other, internal, pivot];
        let none = BTreeSet::new();
        let all = plan(&tables, &none, &[], "tenant_id");
        let names: Vec<&str> = all.schemas.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["invoices", "orders"]);
        let registered: BTreeSet<String> = ["orders".to_owned()].into();
        assert_eq!(
            plan(&tables, &registered, &[], "tenant_id").schemas.len(),
            1
        );
        assert_eq!(
            plan(&tables, &none, &["orders".into()], "tenant_id")
                .schemas
                .len(),
            1
        );
    }

    #[test]
    fn renders_rust_source() {
        let names = vec!["orders".into(), "customers".into()];
        let schema = build_schema(&orders(), &names, "tenant_id").unwrap();
        let src = render(&[schema], "tenant_id");
        assert!(src.contains("pub fn generated_tables() -> Vec<TableSchema>"));
        assert!(src.contains("TableSchema::new(\"orders\")"));
        assert!(src.contains(".tenant(\"tenant_id\")"));
        assert!(src.contains(".soft_deletes(true)"));
        assert!(src.contains(".hidden([\"password\"])"));
        assert!(src.contains("RelationDef::new(\"customer\", RelationKind::BelongsTo, \"customers\", \"customer_id\", \"id\")"));
        assert!(src.contains(
            "ColumnDef::new(\"id\", ColumnType::BigInt).nullable(false).read_only(true)"
        ));
    }
}
