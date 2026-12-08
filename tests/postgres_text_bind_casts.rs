//! SPAPI-109: PostgreSQL has no `timestamptz = text`, `uuid = text` or `bigint = text`
//! operator, so every text bind compared with a typed column carries a cast in the compiled SQL
//! (found by running the compiled SQL against a live PostgreSQL). Other dialects are unchanged.

use serde_json::json;
use sp_api_rust::auth::own_records::OwnRecordsScope;
use sp_api_rust::query::catalog::DbDialect;
use sp_api_rust::query::compiler::{BindValue, CompileContext, compile_where};
use sp_api_rust::query::cursor::{CursorDirection, CursorPaginator, CursorQuery, CursorToken};
use sp_api_rust::query::parser::parse_query_filters;
use sp_api_rust::query::relations::RelationLoader;
use sp_api_rust::query::select::{SelectTree, SortOrder, SortSpec};
use sp_api_rust::schema::{ColumnDef, ColumnType, IdType, TableSchema};

fn schema() -> TableSchema {
    TableSchema::new("docs")
        .id_type(IdType::Uuid)
        .tenant("tenant_id")
        .column(ColumnDef::new("id", ColumnType::Uuid).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::Uuid).nullable(false))
        .column(ColumnDef::new("n", ColumnType::BigInt))
        .column(ColumnDef::new("at", ColumnType::DateTime))
        .column(ColumnDef::new("day", ColumnType::Date))
        .column(ColumnDef::new("amount", ColumnType::Decimal))
}

fn filter_sql(raw: &[(&str, &str)], dialect: DbDialect) -> String {
    let schema = schema();
    let expr = parse_query_filters(raw, dialect).unwrap().unwrap();
    let ctx = CompileContext {
        schema: &schema,
        registry: None,
        dialect,
        tenant_enabled: false,
        tenant_id: None,
        table_alias: None,
        own_records: None,
    };
    compile_where(&expr, &ctx).unwrap().sql
}

#[test]
fn filters_on_datetime_date_and_uuid_columns_cast_the_postgres_placeholder() {
    let pg = DbDialect::Postgres;
    assert_eq!(
        filter_sql(&[("at", "gte.2026-12-03T10:00:00Z")], pg),
        "at >= $1::timestamptz"
    );
    assert_eq!(
        filter_sql(&[("day", "eq.2026-12-03")], pg),
        "day = $1::date"
    );
    assert_eq!(
        filter_sql(&[("id", "eq.11111111-1111-4111-8111-111111111111")], pg),
        "id = $1::uuid"
    );
    // An integer filter binds an integer: nothing to cast.
    assert_eq!(filter_sql(&[("n", "eq.5")], pg), "n = $1");
    // Other dialects compare text with the column themselves.
    assert!(!filter_sql(&[("at", "gte.2026-12-03T10:00:00Z")], DbDialect::Sqlite).contains("::"));
}

#[test]
fn a_decimal_cursor_value_read_back_as_text_is_cast_to_numeric() {
    let schema = schema().primary_key("id");
    let sort = SortSpec {
        column: "amount".to_owned(),
        order: SortOrder::Desc,
    };
    let query = CursorQuery {
        cursor: Some(CursorToken {
            col: "amount".to_owned(),
            val: json!("7.00"),
            id: json!("11111111-1111-4111-8111-111111111111"),
        }),
        direction: CursorDirection::Next,
        cursor_column: "amount".to_owned(),
        per_page: 10,
        include_total: false,
    };
    let plan =
        CursorPaginator::compile_keyset(&query, &sort, &schema, DbDialect::Postgres).unwrap();
    let sql = plan.where_clause.unwrap().sql;
    assert!(
        sql.contains("amount < $1::numeric") && sql.contains("amount = $2::numeric"),
        "{sql}"
    );
}

#[test]
fn keyset_cursor_binds_cast_for_uuid_primary_keys_and_datetime_cursor_columns() {
    let schema = schema().primary_key("id");
    let sort = SortSpec {
        column: "at".to_owned(),
        order: SortOrder::Asc,
    };
    let query = CursorQuery {
        cursor: Some(CursorToken {
            col: "at".to_owned(),
            val: json!("2026-12-03T10:00:00.000000Z"),
            id: json!("11111111-1111-4111-8111-111111111111"),
        }),
        direction: CursorDirection::Next,
        cursor_column: "at".to_owned(),
        per_page: 10,
        include_total: false,
    };
    let plan =
        CursorPaginator::compile_keyset(&query, &sort, &schema, DbDialect::Postgres).unwrap();
    let sql = plan.where_clause.unwrap().sql;
    assert!(
        sql.contains("at > $1::timestamptz")
            && sql.contains("at = $2::timestamptz")
            && sql.contains("id > $3::uuid"),
        "{sql}"
    );
}

#[test]
fn tenant_and_owner_text_binds_are_typed_for_postgres_batch_loads() {
    let target = schema();
    let rel = sp_api_rust::schema::RelationDef::new(
        "docs",
        sp_api_rust::schema::RelationKind::HasMany,
        "docs",
        "id",
        "id",
    );
    let scope = OwnRecordsScope::new(
        "docs",
        "owner_id",
        "11111111-1111-4111-8111-111111111111",
        Some(ColumnType::Uuid),
    );
    let compiled = RelationLoader::compile_batch_query_scoped(
        &rel,
        &target,
        &SelectTree::default(),
        &[BindValue::String(
            "22222222-2222-4222-8222-222222222222".to_owned(),
        )],
        DbDialect::Postgres,
        Some("33333333-3333-4333-8333-333333333333"),
        Some(&scope),
    )
    .unwrap();
    assert!(
        compiled.sql.contains("id IN ($1::uuid)")
            && compiled.sql.contains("tenant_id = $2::uuid")
            && compiled.sql.contains("owner_id::text = $3"),
        "{}",
        compiled.sql
    );
}
