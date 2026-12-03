//! SPAPI-72: the compiled keyset SQL runs against a real SQLite (laravel-rust's in-memory
//! database) and pages every row exactly once, in order, with NULL cursor values, in both
//! directions. The SQL plans themselves are asserted as text in `cursor_pagination.rs`; this
//! proves the SQLite shapes (`NULLS FIRST/LAST`, NULL-aware `WHERE`, canonical DateTime text
//! binds) behave. PostgreSQL and MySQL are not covered here (see the SQL store requirements in
//! `docs/rust/api-rust/schema-and-query-engine.md`).

use laravel::db::sqlx::AssertSqlSafe;
use laravel::foundation::Application;
use serde_json::{Value as Json, json};
use sp_api_rust::query::catalog::DbDialect;
use sp_api_rust::query::compiler::BindValue;
use sp_api_rust::query::cursor::{CursorDirection, CursorPaginator, CursorQuery, CursorToken};
use sp_api_rust::query::select::{SortOrder, SortSpec};
use sp_api_rust::schema::{ColumnDef, ColumnType, TableSchema};

fn app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "sqlite::memory:")
        .create()
}

fn schema() -> TableSchema {
    TableSchema::new("items")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("amount", ColumnType::Integer))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
}

/// `(id, amount, created_at)` in the canonical text a SQLite store must write: `Y-m-d H:i:s`,
/// then `.fff` for whole milliseconds, else `.ffffff` (a spelling such as `.250000` would
/// compare as different text from the bound `.250`; see the SQL store requirements).
const ROWS: &[(i64, Option<i64>, Option<&str>)] = &[
    (1, Some(5), Some("2026-12-03 10:00:00")),
    (2, None, None),
    (3, Some(5), Some("2026-12-03 10:00:00.500")),
    (4, None, Some("2026-12-03 10:00:00.250")),
    (5, Some(1), Some("2026-12-02 23:59:59.999999")),
    (6, None, None),
    (7, Some(9), Some("2026-12-03 10:00:01")),
    (8, Some(5), None),
];

fn bind(
    query: laravel::db::AnyQuery<'static>,
    value: &BindValue,
) -> laravel::db::AnyQuery<'static> {
    match value {
        BindValue::Null => query.bind(None::<i64>),
        BindValue::Bool(b) => query.bind(*b),
        BindValue::Int(i) => query.bind(*i),
        BindValue::Float(f) => query.bind(*f),
        BindValue::String(s) => query.bind(s.as_str()),
    }
}

/// Run one keyset page; returns `(rows, has_more)` of `(id, cursor value)` in plan order.
async fn page(
    column: &str,
    order: SortOrder,
    direction: CursorDirection,
    cursor: Option<CursorToken>,
    per_page: u32,
) -> Vec<(i64, Json)> {
    let schema = schema();
    let sort = SortSpec {
        column: column.to_owned(),
        order,
    };
    let q = CursorQuery {
        cursor,
        direction,
        cursor_column: column.to_owned(),
        per_page,
        include_total: false,
    };
    let plan = CursorPaginator::compile_keyset(&q, &sort, &schema, DbDialect::Sqlite).unwrap();
    let mut sql = format!("SELECT id, {column} FROM items");
    let mut binds = Vec::new();
    if let Some(w) = &plan.where_clause {
        sql.push_str(&format!(" WHERE {}", w.sql));
        binds.extend(w.binds.iter().cloned());
    }
    sql.push_str(&format!(" ORDER BY {} LIMIT {}", plan.order_by, plan.limit));

    let db = laravel::db::default_connection().unwrap();
    let mut query = db.query(AssertSqlSafe(sql));
    for b in &binds {
        query = bind(query, b);
    }
    let rows = query.select().await.unwrap();
    rows.iter()
        .map(|row| {
            let id: i64 = row.try_get("id").unwrap();
            let val = if column == "amount" {
                row.try_get::<Option<i64>>(column)
                    .unwrap()
                    .map_or(Json::Null, |v| json!(v))
            } else {
                row.try_get::<Option<String>>(column)
                    .unwrap()
                    .map_or(Json::Null, |v| json!(v))
            };
            (id, val)
        })
        .collect()
}

/// Every row once, in order, reading `per_page` at a time (the extra row only signals more).
async fn walk(
    column: &str,
    order: SortOrder,
    direction: CursorDirection,
    start: Option<CursorToken>,
) -> Vec<i64> {
    let per_page = 3;
    let mut seen = Vec::new();
    let mut cursor = start;
    for _ in 0..10 {
        let rows = page(column, order, direction, cursor.clone(), per_page).await;
        let has_more = rows.len() > per_page as usize;
        let rows = &rows[..rows.len().min(per_page as usize)];
        seen.extend(rows.iter().map(|(id, _)| *id));
        let Some((id, val)) = rows.last().filter(|_| has_more) else {
            return seen;
        };
        cursor = Some(CursorToken {
            col: column.to_owned(),
            val: val.clone(),
            id: json!(id),
        });
    }
    panic!("paging did not terminate: {seen:?}");
}

#[laravel::test(app = app)]
async fn compiled_keyset_pages_every_row_once_including_null_cursor_values(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    db.query(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, amount INTEGER NULL, created_at TEXT NULL)",
    )
    .statement()
    .await
    .unwrap();
    for (id, amount, created_at) in ROWS {
        db.query("INSERT INTO items (id, amount, created_at) VALUES (?, ?, ?)")
            .bind(*id)
            .bind(*amount)
            .bind(created_at.map(str::to_owned))
            .statement()
            .await
            .unwrap();
    }
    // NULL is the largest value: last ascending, first descending; ties break on the key.
    let want_amount_asc = vec![5, 1, 3, 8, 7, 2, 4, 6];
    // (5: amount 1), then amount 5 by id (1, 3, 8), then 9 (7), then NULLs by id.
    assert_eq!(
        walk("amount", SortOrder::Asc, CursorDirection::Next, None).await,
        want_amount_asc
    );
    // Descending: NULLs first by id desc, then 9, 5 by id desc, 1.
    let want_amount_desc = vec![6, 4, 2, 7, 8, 3, 1, 5];
    assert_eq!(
        walk("amount", SortOrder::Desc, CursorDirection::Next, None).await,
        want_amount_desc
    );

    // Reading backwards from the end gives the reverse of the forward order.
    let back = walk(
        "amount",
        SortOrder::Desc,
        CursorDirection::Prev,
        Some(CursorToken {
            col: "amount".to_owned(),
            val: json!(1),
            id: json!(5),
        }),
    )
    .await;
    // Prev of a descending list from (1, id 5): the rows before it, nearest first.
    assert_eq!(back, vec![1, 3, 8, 7, 2, 4, 6]);

    // DateTime text: instants compare as text because the binds are the canonical SQLite form.
    let want_created_asc = vec![5, 1, 4, 3, 7, 2, 6, 8];
    assert_eq!(
        walk("created_at", SortOrder::Asc, CursorDirection::Next, None).await,
        want_created_asc,
        "created_at ascending: 23:59:59.999999 < 10:00:00 < .250 < .500 < 10:00:01, then NULLs by id"
    );
    let want_created_desc = vec![8, 6, 2, 7, 3, 4, 1, 5];
    assert_eq!(
        walk("created_at", SortOrder::Desc, CursorDirection::Next, None).await,
        want_created_desc
    );

    // A client token with an offset form binds as the stored text (a different spelling of the
    // same instant must resume at the same place).
    let resumed = page(
        "created_at",
        SortOrder::Asc,
        CursorDirection::Next,
        Some(CursorToken {
            col: "created_at".to_owned(),
            val: json!("2026-12-03T17:00:00.250000+07:00"),
            id: json!(4),
        }),
        10,
    )
    .await;
    assert_eq!(
        resumed.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec![3, 7, 2, 6, 8]
    );
}
