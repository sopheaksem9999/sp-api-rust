use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::SpRecordConfig;
use crate::error::{HttpErrorCode, SpApiError};
use crate::query::catalog::DbDialect;
use crate::query::compiler::{BindValue, CompiledWhere, text_bind_cast};
use crate::query::datetime;
use crate::query::select::{SortOrder, SortSpec};
use crate::schema::{ColumnType, TableSchema};

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CursorDirection {
    #[default]
    Next,
    Prev,
}

impl CursorDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Next => "next",
            Self::Prev => "prev",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorToken {
    pub col: String,
    pub val: Value,
    pub id: Value,
}

impl CursorToken {
    /// Encode this cursor token as RFC 4648 URL-safe unpadded base64 of its JSON representation.
    #[allow(clippy::result_large_err)]
    pub fn encode(&self) -> Result<String, SpApiError> {
        let json = serde_json::to_vec(self).map_err(|err| {
            SpApiError::new(
                500,
                HttpErrorCode::InternalServerError,
                format!("Failed to serialize cursor token: {err}"),
            )
        })?;
        Ok(base64url_encode_no_pad(&json))
    }

    /// Decode an RFC 4648 URL-safe unpadded base64 cursor token, returning 422 on invalid input.
    #[allow(clippy::result_large_err)]
    pub fn decode(token: &str) -> Result<Self, SpApiError> {
        let bytes = base64url_decode_no_pad(token)
            .ok_or_else(|| invalid_request("Invalid cursor token: malformed base64url"))?;

        let utf8 = std::str::from_utf8(&bytes)
            .map_err(|_| invalid_request("Invalid cursor token: invalid UTF-8"))?;

        let parsed: Self = serde_json::from_str(utf8)
            .map_err(|_| invalid_request("Invalid cursor token: malformed JSON"))?;

        if parsed.col.trim().is_empty() {
            return Err(invalid_request(
                "Invalid cursor token: `col` must not be empty",
            ));
        }

        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorOptions {
    pub default_per_page: u32,
    pub per_page_max: u32,
    pub skip_total_default: bool,
    pub ignore_page_param: bool,
}

impl Default for CursorOptions {
    fn default() -> Self {
        Self {
            default_per_page: 25,
            per_page_max: 10_000,
            skip_total_default: false,
            ignore_page_param: false,
        }
    }
}

impl CursorOptions {
    pub fn from_config(config: &SpRecordConfig) -> Self {
        Self {
            default_per_page: config.default_per_page,
            per_page_max: config.per_page_max,
            skip_total_default: config.skip_total_default,
            ignore_page_param: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorQuery {
    pub cursor: Option<CursorToken>,
    pub direction: CursorDirection,
    pub cursor_column: String,
    pub per_page: u32,
    pub include_total: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorMeta {
    /// Token of the last row on the page (alias of `next_cursor`); `null` only on an empty page.
    pub cursor: Option<String>,
    pub next_cursor: Option<String>,
    /// Token of the first row on the page.
    pub prev_cursor: Option<String>,
    pub direction: CursorDirection,
    pub cursor_column: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    /// Always `null` (kept for PHP wire parity).
    pub first_cursor: Option<String>,
    /// The row just before the last page: `cursor=<last_cursor>&direction=next` opens the last page.
    pub last_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CursorSqlPlan {
    pub where_clause: Option<CompiledWhere>,
    pub order_by: String,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CursorPage {
    pub rows: Vec<Value>,
    pub meta: CursorMeta,
    pub total_count_header: Option<u64>,
    /// Value of the `X-Cursor` header: the next cursor, or `""` when there is none.
    pub x_cursor: String,
}

/// Composite keyset SQL compiler and page builder for cursor pagination.
pub struct CursorPaginator;

impl CursorPaginator {
    /// Compile composite keyset `WHERE`, `ORDER BY`, and `LIMIT` (`per_page + 1`) for `query`.
    ///
    /// The order is `(cursor_column, pk)` in `sort.order` (flipped when reading backwards), with
    /// `NULL` as the largest value: last ascending, first descending, on every dialect (the
    /// PostgreSQL default and the in-memory store's order). The `WHERE` is NULL-aware to match: a
    /// token whose value is `null` continues through the remaining `NULL` rows by primary key and
    /// then (descending) into the values; an ascending read from a value continues into the
    /// `NULL` rows. A `NULL` is never bound (`col > NULL` would end paging).
    #[allow(clippy::result_large_err)]
    pub fn compile_keyset(
        query: &CursorQuery,
        sort: &SortSpec,
        schema: &TableSchema,
        dialect: DbDialect,
    ) -> Result<CursorSqlPlan, SpApiError> {
        let effective_asc = matches!(
            (sort.order, reads_backwards(query)),
            (SortOrder::Asc, false) | (SortOrder::Desc, true)
        );
        let op = if effective_asc { ">" } else { "<" };

        let cursor_col = &query.cursor_column;
        let pk = &schema.primary_key;
        let order_by = keyset_order_by(cursor_col, effective_asc, schema, dialect);

        let where_clause = match &query.cursor {
            Some(tok) => {
                if tok.col != *cursor_col {
                    return Err(invalid_request(format!(
                        "Cursor token column `{}` does not match active cursor column `{cursor_col}`",
                        tok.col
                    )));
                }
                reject_forged_null(tok, cursor_col, schema)?;
                if cursor_col == pk {
                    let pk_val = if tok.val.is_null() { &tok.id } else { &tok.val };
                    let bind = cursor_value_bind(pk_val, column_type(schema, pk), dialect)?;
                    let p1 = typed_placeholder(dialect, 1, &bind, column_type(schema, pk));
                    Some(CompiledWhere {
                        sql: format!("{pk} {op} {p1}"),
                        binds: vec![bind],
                    })
                } else if tok.val.is_null() {
                    let pk_bind = cursor_value_bind(&tok.id, column_type(schema, pk), dialect)?;
                    let p1 = typed_placeholder(dialect, 1, &pk_bind, column_type(schema, pk));
                    let sql = if effective_asc {
                        // NULLs are last: only the NULL rows after the cursor's key remain.
                        format!("({cursor_col} IS NULL AND {pk} > {p1})")
                    } else {
                        // NULLs are first: the NULL rows after the key, then every value.
                        format!(
                            "({cursor_col} IS NOT NULL OR ({cursor_col} IS NULL AND {pk} < {p1}))"
                        )
                    };
                    Some(CompiledWhere {
                        sql,
                        binds: vec![pk_bind],
                    })
                } else {
                    let col_bind =
                        cursor_value_bind(&tok.val, column_type(schema, cursor_col), dialect)?;
                    let pk_bind = cursor_value_bind(&tok.id, column_type(schema, pk), dialect)?;
                    let col_type = column_type(schema, cursor_col);
                    let p1 = typed_placeholder(dialect, 1, &col_bind, col_type);
                    let p2 = typed_placeholder(dialect, 2, &col_bind, col_type);
                    let p3 = typed_placeholder(dialect, 3, &pk_bind, column_type(schema, pk));
                    // Ascending, the NULL rows come after every value; descending they came
                    // before the cursor, and `<` already excludes them.
                    let nulls_after = if effective_asc && column_nullable(schema, cursor_col) {
                        format!(" OR {cursor_col} IS NULL")
                    } else {
                        String::new()
                    };
                    Some(CompiledWhere {
                        sql: format!(
                            "({cursor_col} {op} {p1} OR ({cursor_col} = {p2} AND {pk} {op} {p3}){nulls_after})"
                        ),
                        binds: vec![col_bind.clone(), col_bind, pk_bind],
                    })
                }
            }
            None => None,
        };

        Ok(CursorSqlPlan {
            where_clause,
            order_by,
            limit: query.per_page.saturating_add(1),
        })
    }

    /// Compile the read that finds the row just before the last page (PHP `last_cursor`):
    /// the list read from its end, `last_page_size + 1` rows (`last_page_size` is
    /// `total % per_page`, or `per_page` when divisible), no cursor `WHERE`.
    ///
    /// Returns `None` (no boundary read needed) when `query.include_total` is false, when
    /// `total` is `None` (including `include_total == true && total == None`: without a count
    /// there is no `last_cursor`), or when `total <= per_page`.
    ///
    /// Caller contract (violating it leaks data or yields a wrong `last_cursor`):
    /// - `total` must be the *filtered* count of the same base query the list uses.
    /// - The boundary read must run over that SAME base query as the list: same filters,
    ///   tenant scope, soft-delete/trashed mode and RLS. A boundary read over an unscoped
    ///   table would leak another tenant's cursor into `meta.last_cursor`.
    /// - It must select at least the cursor column and the primary key.
    /// - Pass the rows (in this plan's order) to [`Self::paginate_rows`] as `boundary_rows`.
    #[allow(clippy::result_large_err)]
    pub fn compile_last_boundary(
        query: &CursorQuery,
        sort: &SortSpec,
        schema: &TableSchema,
        dialect: DbDialect,
        total: Option<u64>,
    ) -> Result<Option<CursorSqlPlan>, SpApiError> {
        let Some(last_page_size) = last_page_size(query, total) else {
            return Ok(None);
        };

        // The list read from its end: the reverse of `sort.order`, NULL placement included.
        let order_by = keyset_order_by(
            &query.cursor_column,
            sort.order == SortOrder::Desc,
            schema,
            dialect,
        );
        let limit = u32::try_from(last_page_size.saturating_add(1)).unwrap_or(u32::MAX);
        Ok(Some(CursorSqlPlan {
            where_clause: None,
            order_by,
            limit,
        }))
    }

    /// Slice `fetched_rows` (fetched with `per_page + 1`), reverse if reading backwards, and
    /// build the [`CursorPage`]. This is the entry point for list handlers.
    ///
    /// `boundary_rows` are the rows from the [`Self::compile_last_boundary`] read, in its order
    /// (the last one yields `meta.last_cursor`). It must be `Some` (possibly empty) whenever
    /// `compile_last_boundary` returns a plan for `query`/`total`; otherwise this returns a 500
    /// error rather than silently emitting `last_cursor: null`. Pass `None` only when no
    /// boundary read is needed (no total requested, or the result fits one page).
    #[allow(clippy::result_large_err)]
    pub fn paginate_rows(
        mut fetched_rows: Vec<Value>,
        boundary_rows: Option<&[Value]>,
        query: &CursorQuery,
        schema: &TableSchema,
        total: Option<u64>,
    ) -> Result<CursorPage, SpApiError> {
        if boundary_rows.is_none() && last_page_size(query, total).is_some() {
            return Err(SpApiError::new(
                500,
                HttpErrorCode::InternalServerError,
                "Cursor boundary rows are required when total exceeds per_page; run compile_last_boundary",
            ));
        }
        let boundary_rows = boundary_rows.unwrap_or(&[]);
        fetched_rows.truncate(query.per_page as usize);

        if reads_backwards(query) {
            fetched_rows.reverse();
        }

        // PHP sets next/prev on every non-empty page: next = last row, prev = first row.
        let next_cursor = fetched_rows
            .last()
            .map(|row| encode_row_cursor(row, &query.cursor_column, &schema.primary_key))
            .transpose()?;
        let prev_cursor = fetched_rows
            .first()
            .map(|row| encode_row_cursor(row, &query.cursor_column, &schema.primary_key))
            .transpose()?;
        let last_cursor = if query.include_total {
            boundary_rows
                .last()
                .map(|row| encode_row_cursor(row, &query.cursor_column, &schema.primary_key))
                .transpose()?
        } else {
            None
        };

        let resolved_total = if query.include_total { total } else { None };
        let x_cursor = next_cursor.clone().unwrap_or_default();

        Ok(CursorPage {
            rows: fetched_rows,
            meta: CursorMeta {
                cursor: next_cursor.clone(),
                next_cursor,
                prev_cursor,
                direction: query.direction,
                cursor_column: query.cursor_column.clone(),
                total: resolved_total,
                first_cursor: None,
                last_cursor,
            },
            total_count_header: resolved_total,
            x_cursor,
        })
    }
}

/// Size of the last page when a boundary read is needed (total requested, known and > per_page).
fn last_page_size(query: &CursorQuery, total: Option<u64>) -> Option<u64> {
    let total = total.filter(|_| query.include_total)?;
    let per_page = u64::from(query.per_page);
    if per_page == 0 || total <= per_page {
        return None;
    }
    let rem = total % per_page;
    Some(if rem == 0 { per_page } else { rem })
}

/// PHP reads backwards only when a cursor is present and `direction=prev`.
pub(crate) fn reads_backwards(query: &CursorQuery) -> bool {
    query.cursor.is_some() && query.direction == CursorDirection::Prev
}

/// `ORDER BY` of the keyset: `(cursor_col, pk)`, ascending or descending, `NULL` largest.
fn keyset_order_by(
    cursor_col: &str,
    asc: bool,
    schema: &TableSchema,
    dialect: DbDialect,
) -> String {
    let pk = &schema.primary_key;
    let dir = if asc { "ASC" } else { "DESC" };
    if cursor_col == pk {
        return format!("{pk} {dir}");
    }
    let col_order = if !column_nullable(schema, cursor_col) {
        format!("{cursor_col} {dir}")
    } else {
        match dialect {
            // PostgreSQL already sorts NULL as the largest value.
            DbDialect::Postgres => format!("{cursor_col} {dir}"),
            // SQLite (3.30+) sorts NULL smallest by default but supports `NULLS FIRST/LAST`.
            DbDialect::Sqlite => {
                let nulls = if asc { "LAST" } else { "FIRST" };
                format!("{cursor_col} {dir} NULLS {nulls}")
            }
            // MySQL/MariaDB sort NULL smallest and have no `NULLS LAST`: order by `IS NULL` first.
            DbDialect::Mysql => format!("{cursor_col} IS NULL {dir}, {cursor_col} {dir}"),
        }
    };
    format!("{col_order}, {pk} {dir}")
}

/// A token that no list read could have issued: a `null` value for a `NOT NULL` cursor column
/// (it would restart or truncate the list silently, as the NULL-aware `WHERE` is not emitted for
/// such a column), or a `null` primary key. Forged: 422.
#[allow(clippy::result_large_err)]
pub(crate) fn reject_forged_null(
    token: &CursorToken,
    cursor_col: &str,
    schema: &TableSchema,
) -> Result<(), SpApiError> {
    let pk = &schema.primary_key;
    let forged_value = token.val.is_null()
        && cursor_col != pk
        && schema.columns.contains_key(cursor_col)
        && !column_nullable(schema, cursor_col);
    let no_key = token.id.is_null() && (cursor_col != pk || token.val.is_null());
    if forged_value || no_key {
        return Err(invalid_request(
            "Invalid cursor token: cursor value is not valid for this column",
        ));
    }
    Ok(())
}

/// Whether `column` may hold `NULL` (an undeclared column is assumed nullable).
fn column_nullable(schema: &TableSchema, column: &str) -> bool {
    schema.columns.get(column).is_none_or(|c| c.nullable)
}

/// [`placeholder`] plus the PostgreSQL cast a text bind needs against a typed column.
fn typed_placeholder(
    dialect: DbDialect,
    index: usize,
    bind: &BindValue,
    col_type: Option<ColumnType>,
) -> String {
    format!(
        "{}{}",
        placeholder(dialect, index),
        text_bind_cast(dialect, bind, col_type)
    )
}

fn placeholder(dialect: DbDialect, index: usize) -> String {
    match dialect {
        DbDialect::Postgres => format!("${index}"),
        DbDialect::Mysql | DbDialect::Sqlite => "?".to_owned(),
    }
}

#[allow(clippy::result_large_err)]
pub(crate) fn json_to_bind(value: &Value) -> Result<BindValue, SpApiError> {
    match value {
        Value::Null => Ok(BindValue::Null),
        Value::Bool(b) => Ok(BindValue::Bool(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(BindValue::Int(i))
            } else if let Some(u) = n.as_u64() {
                Ok(i64::try_from(u)
                    .map(BindValue::Int)
                    .unwrap_or_else(|_| BindValue::Float(u as f64)))
            } else if let Some(f) = n.as_f64() {
                Ok(BindValue::Float(f))
            } else {
                Err(invalid_request("Invalid cursor token: unsupported number"))
            }
        }
        Value::String(s) => Ok(BindValue::String(s.clone())),
        Value::Array(_) | Value::Object(_) => Err(invalid_request(
            "Invalid cursor token: cursor value must be a scalar",
        )),
    }
}

fn invalid_datetime_token() -> SpApiError {
    invalid_request("Invalid cursor token: cursor value is not a valid datetime")
}

pub(crate) fn column_type(schema: &TableSchema, column: &str) -> Option<ColumnType> {
    schema.columns.get(column).map(|c| c.col_type)
}

/// [`json_to_bind`] for a cursor token value of a column of type `col_type`: a `DateTime`
/// value must be `null` or a date-time string, and binds as UTC text in `dialect`'s form (see
/// [`datetime::format_for_dialect`]; the token itself keeps the row's text, so paging stays
/// lossless). Anything else is forged: 422.
#[allow(clippy::result_large_err)]
pub(crate) fn cursor_value_bind(
    value: &Value,
    col_type: Option<ColumnType>,
    dialect: DbDialect,
) -> Result<BindValue, SpApiError> {
    match (value, col_type) {
        (Value::String(s), Some(ColumnType::DateTime)) => datetime::normalize_for(s, dialect)
            .map(BindValue::String)
            .ok_or_else(invalid_datetime_token),
        (Value::Null, _) | (_, None) => json_to_bind(value),
        (_, Some(ColumnType::DateTime)) => Err(invalid_datetime_token()),
        _ => json_to_bind(value),
    }
}

#[allow(clippy::result_large_err)]
fn encode_row_cursor(
    row: &Value,
    cursor_column: &str,
    primary_key: &str,
) -> Result<String, SpApiError> {
    let val = row.get(cursor_column).cloned().unwrap_or(Value::Null);
    let id = row.get(primary_key).cloned().ok_or_else(|| {
        SpApiError::new(
            500,
            HttpErrorCode::InternalServerError,
            format!("Row is missing primary key `{primary_key}` for cursor encoding"),
        )
    })?;

    CursorToken {
        col: cursor_column.to_owned(),
        val,
        id,
    }
    .encode()
}

/// Parse and validate cursor pagination query parameters against `sort`, `schema`, and `opts`.
#[allow(clippy::result_large_err)]
pub fn parse_cursor_params(
    params: &[(&str, &str)],
    sort: &SortSpec,
    schema: &TableSchema,
    opts: &CursorOptions,
) -> Result<CursorQuery, SpApiError> {
    if !opts.ignore_page_param && params.iter().any(|(k, _)| *k == "page") {
        return Err(invalid_request(
            "Offset pagination is not supported; use cursor pagination",
        ));
    }

    let cursor_column = resolve_cursor_column(params, sort, schema)?;
    let cursor = parse_cursor_token(params, &cursor_column)?;
    if let Some(token) = &cursor {
        reject_forged_null(token, &cursor_column, schema)?;
    }
    let direction = parse_direction(params)?;
    let per_page = parse_per_page(params, opts)?;
    let include_total = resolve_include_total(params, opts)?;

    Ok(CursorQuery {
        cursor,
        direction,
        cursor_column,
        per_page,
        include_total,
    })
}

#[allow(clippy::result_large_err)]
fn resolve_cursor_column(
    params: &[(&str, &str)],
    sort: &SortSpec,
    schema: &TableSchema,
) -> Result<String, SpApiError> {
    if let Some(explicit) = find_last_non_empty(params, "cursor_column") {
        // A cursor token carries the cursor column's value in plain (base64) JSON.
        if schema.is_hidden_column(explicit) {
            return Err(invalid_request(format!(
                "Column `{explicit}` is hidden and cannot be a cursor_column on table `{}`",
                schema.name
            )));
        }
        if !schema.columns.contains_key(explicit) {
            return Err(invalid_request(format!(
                "Unknown cursor_column `{explicit}` on table `{}`",
                schema.name
            )));
        }
        return Ok(explicit.to_owned());
    }

    if !sort.column.trim().is_empty() {
        return Ok(sort.column.clone());
    }

    if schema.columns.contains_key("created_at") && !schema.is_hidden_column("created_at") {
        return Ok("created_at".to_owned());
    }

    Ok(schema.primary_key.clone())
}

#[allow(clippy::result_large_err)]
fn parse_cursor_token(
    params: &[(&str, &str)],
    cursor_column: &str,
) -> Result<Option<CursorToken>, SpApiError> {
    let Some(raw) = find_last_non_empty(params, "cursor") else {
        return Ok(None);
    };
    // PHP casts a digit string to int and treats 0 as "no cursor" (`0`, `00`, ...): the first
    // cursor page (the JS client sends `cursor=0`).
    if raw.bytes().all(|b| b == b'0') {
        return Ok(None);
    }

    let token = CursorToken::decode(raw)?;
    if token.col != cursor_column {
        return Err(invalid_request(format!(
            "Cursor token column `{}` does not match active cursor column `{cursor_column}`",
            token.col
        )));
    }

    Ok(Some(token))
}

#[allow(clippy::result_large_err)]
fn parse_direction(params: &[(&str, &str)]) -> Result<CursorDirection, SpApiError> {
    let Some(raw) = find_last_non_empty(params, "direction") else {
        return Ok(CursorDirection::Next);
    };

    match raw.to_ascii_lowercase().as_str() {
        "next" => Ok(CursorDirection::Next),
        "prev" => Ok(CursorDirection::Prev),
        _ => Err(invalid_request(format!(
            "Invalid cursor direction `{raw}`; expected `next` or `prev`"
        ))),
    }
}

#[allow(clippy::result_large_err)]
fn parse_per_page(params: &[(&str, &str)], opts: &CursorOptions) -> Result<u32, SpApiError> {
    let Some(raw) = find_last_non_empty(params, "per_page") else {
        // PHP `limit`: the most rows one unpaginated list returns, capped by the server. Here it
        // is the page size when `per_page` is absent, capped at `per_page_max`.
        return match find_last_non_empty(params, "limit") {
            None => Ok(opts.default_per_page),
            Some(raw) => {
                let limit = raw.parse::<u32>().ok().filter(|n| *n > 0).ok_or_else(|| {
                    invalid_request(format!(
                        "Invalid limit `{raw}`; expected a positive integer"
                    ))
                })?;
                Ok(limit.min(opts.per_page_max))
            }
        };
    };

    let parsed = raw.parse::<u32>().map_err(|_| {
        invalid_request(format!(
            "Invalid per_page `{raw}`; expected a positive integer"
        ))
    })?;

    if parsed == 0 || parsed > opts.per_page_max {
        return Err(invalid_request(format!(
            "per_page must be between 1 and {}",
            opts.per_page_max
        )));
    }

    Ok(parsed)
}

#[allow(clippy::result_large_err)]
fn resolve_include_total(
    params: &[(&str, &str)],
    opts: &CursorOptions,
) -> Result<bool, SpApiError> {
    let mut include_total = !opts.skip_total_default;

    for &(key, raw) in params {
        let trimmed = raw.trim();
        match key {
            // PHP `hasBooleanQueryParameter('total')`: only a boolean-like value is the flag;
            // anything else (`total=gte.100`) is a filter on a `total` column.
            "total" => {
                if let Some(flag) = boolean_like(trimmed) {
                    include_total = flag;
                }
            }
            "skip_total" => {
                include_total = !(trimmed.is_empty() || parse_bool_flag(trimmed, "skip_total")?);
            }
            "add_total" => {
                include_total = trimmed.is_empty() || parse_bool_flag(trimmed, "add_total")?;
            }
            _ => {}
        }
    }

    Ok(include_total)
}

/// PHP `isBooleanLikeValue`: `1/0/true/false/yes/no/on/off` (case-insensitive) as a bool.
pub(crate) fn boolean_like(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[allow(clippy::result_large_err)]
fn parse_bool_flag(raw: &str, name: &str) -> Result<bool, SpApiError> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(invalid_request(format!(
            "Invalid `{name}` value `{raw}`; expected boolean"
        ))),
    }
}

fn find_last_non_empty<'a>(params: &'a [(&str, &'a str)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .rev()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

fn invalid_request(message: impl Into<String>) -> SpApiError {
    SpApiError::new(422, HttpErrorCode::InvalidRequest, message)
}

fn base64url_encode_no_pad(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();

    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(BASE64URL_ALPHABET[(n & 0x3F) as usize] as char);
    }

    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
            out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }

    out
}

fn base64url_decode_no_pad(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let (chunks, remainder) = bytes.as_chunks::<4>();

    for chunk in chunks {
        let a = decode_sextet(chunk[0])?;
        let b = decode_sextet(chunk[1])?;
        let c = decode_sextet(chunk[2])?;
        let d = decode_sextet(chunk[3])?;
        let n = (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
    }

    match remainder {
        [] => {}
        [c0, c1] => {
            let a = decode_sextet(*c0)?;
            let b = decode_sextet(*c1)?;
            // Canonical RFC 4648 unpadded encoding requires unused trailing bits to be zero.
            if (b & 0x0F) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        }
        [c0, c1, c2] => {
            let a = decode_sextet(*c0)?;
            let b = decode_sextet(*c1)?;
            let c = decode_sextet(*c2)?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push(((b & 0x0F) << 4) | (c >> 2));
        }
        _ => return None,
    }

    Some(out)
}

const fn decode_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}
