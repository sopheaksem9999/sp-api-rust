//! Pure in-memory evaluation of a parsed request over `serde_json` rows.
//!
//! The in-memory record store cannot run the SQL that [`crate::query::compiler`] and
//! [`crate::query::cursor::CursorPaginator`] emit, so this module evaluates the same parsed
//! [`FilterExpr`], [`SortSpec`] and [`CursorQuery`] directly. Semantics follow the SQL the
//! compiler produces:
//!
//! - SQL three-valued logic: a `NULL` (or missing) column makes a comparison unknown, `NOT`
//!   of unknown stays unknown, `AND`/`OR` are Kleene, and a row matches only when the whole
//!   filter is true. So `neq`, `not_in`, `not_like`, `not.gt` ... never match a `NULL`.
//! - Filter values are typed by the column type exactly as the compiler binds them
//!   (`coerce_bind_value`): numeric columns compare numerically, others as strings.
//! - `like`/`contains`/`not_like`/`ilike` are contains searches (`%v%`, PHP parity); `ilike`
//!   alone treats `*` as a `%` alias. `starts_with`/`ends_with` wrap one side only. `%` and `_`
//!   in the value stay wildcards and `\` escapes the next character (the default LIKE escape).
//!   The patterns come from the compiler's builders, so both evaluators bind the same string.
//!   `like` is case-sensitive, `ilike` is not.
//! - `in.()` matches nothing and `not_in.()` matches everything (Laravel `whereIn([])` /
//!   `whereNotIn([])`).
//! - Operators that need a database (regex/match family, full-text search, array/range) and
//!   relation filters (`rel.col=...`) return 422 [`HttpErrorCode::InvalidRequest`] naming the
//!   operator or relation. They are rejected whatever the row data, so call
//!   [`validate_filter`] once before evaluating an empty row set.
//! - Ordering is a total order: `NULL` sorts after every value ascending and before every value
//!   descending (PostgreSQL's default), ties broken by the primary key in the same direction.
//!   The keyset predicate uses the same order, so pages never drop or repeat `NULL` rows.
//! - `DateTime` columns compare, sort and page by instant, not by text (SPAPI-67): filter values
//!   are bound as canonical UTC by `coerce_bind_value` (invalid ones are 422), row values and
//!   cursor values are parsed by [`crate::query::datetime::parse_instant`], and `date_*` take the
//!   UTC date of a row's instant.
//! - Values are bound in PostgreSQL's form ([`MEMORY_DIALECT`]): this evaluator follows
//!   PostgreSQL semantics wherever the dialects differ.

use std::cmp::Ordering;

use serde_json::{Map, Value};

use crate::error::{HttpErrorCode, SpApiError};
use crate::query::catalog::{DbDialect, FilterOperator};
use crate::query::compiler::{
    BindValue, coerce_bind_value, contains_pattern, ilike_pattern, validate_column,
};
use crate::query::cursor::{
    CursorPaginator, CursorQuery, CursorToken, column_type, cursor_value_bind, reads_backwards,
    reject_forged_null,
};
use crate::query::datetime::{date_prefix, parse_instant};
use crate::query::parser::{FilterCondition, FilterExpr, Quantifier};
use crate::query::select::{SortOrder, SortSpec};
use crate::schema::{ColumnType, TableSchema};

/// The dialect whose bind forms and semantics this evaluator mirrors.
const MEMORY_DIALECT: DbDialect = DbDialect::Postgres;

/// SQL truth value: `Some(true)`, `Some(false)` or `None` (unknown / `NULL`).
type Truth = Option<bool>;

fn invalid_request(message: impl Into<String>) -> SpApiError {
    SpApiError::new(422, HttpErrorCode::InvalidRequest, message)
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

/// Whether `row` satisfies `expr` (SQL semantics: only a `TRUE` filter matches).
///
/// Errors (422 / `10004`) for an unknown or non-filterable column, a value that does not fit
/// the column type, an empty group, a relation filter, or an operator the in-memory store
/// cannot evaluate. Errors never depend on the row data.
#[allow(clippy::result_large_err)]
pub fn row_matches(
    expr: &FilterExpr,
    row: &Value,
    schema: &TableSchema,
) -> Result<bool, SpApiError> {
    Ok(eval_expr(expr, row, schema)? == Some(true))
}

/// Check that `expr` can be evaluated in memory against `schema`, without any row.
///
/// Returns the same error [`row_matches`] would return for any row.
#[allow(clippy::result_large_err)]
pub fn validate_filter(expr: &FilterExpr, schema: &TableSchema) -> Result<(), SpApiError> {
    eval_expr(expr, &Value::Object(Map::new()), schema).map(|_| ())
}

#[allow(clippy::result_large_err)]
fn eval_expr(expr: &FilterExpr, row: &Value, schema: &TableSchema) -> Result<Truth, SpApiError> {
    match expr {
        FilterExpr::And(items) | FilterExpr::Or(items) => {
            if items.is_empty() {
                return Err(invalid_request("Filter group cannot be empty"));
            }
            let is_and = matches!(expr, FilterExpr::And(_));
            let mut acc = Some(is_and);
            // No short-circuit: every branch is validated whatever the data.
            for item in items {
                let t = eval_expr(item, row, schema)?;
                acc = if is_and {
                    kleene_and(acc, t)
                } else {
                    kleene_or(acc, t)
                };
            }
            Ok(acc)
        }
        FilterExpr::Condition(cond) => eval_condition(cond, row, schema),
    }
}

const fn kleene_and(a: Truth, b: Truth) -> Truth {
    match (a, b) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

const fn kleene_or(a: Truth, b: Truth) -> Truth {
    match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

const fn kleene_not(a: Truth) -> Truth {
    match a {
        Some(b) => Some(!b),
        None => None,
    }
}

#[allow(clippy::result_large_err)]
fn eval_condition(
    cond: &FilterCondition,
    row: &Value,
    schema: &TableSchema,
) -> Result<Truth, SpApiError> {
    if let Some(rel) = &cond.relation {
        if !schema.relations.contains_key(rel) {
            return Err(invalid_request(format!("Unknown relation `{rel}`")));
        }
        return Err(invalid_request(format!(
            "Relation filter `{rel}.{}` cannot be evaluated by the in-memory store",
            cond.column
        )));
    }

    ensure_operator_supported(cond.operator)?;
    validate_column(schema, &cond.column)?;
    let col_type = schema.columns.get(&cond.column).map(|c| c.col_type);
    let value = row.get(&cond.column).unwrap_or(&Value::Null);

    let truth = match cond.quantifier {
        Some(quantifier) => {
            if cond.values.is_empty() {
                return Err(invalid_request(
                    "Quantified filter condition requires at least one value",
                ));
            }
            let mut acc = Some(quantifier == Quantifier::All);
            for raw in &cond.values {
                let t = eval_op(cond.operator, std::slice::from_ref(raw), value, col_type)?;
                acc = match quantifier {
                    Quantifier::Any => kleene_or(acc, t),
                    Quantifier::All => kleene_and(acc, t),
                };
            }
            acc
        }
        None => eval_op(cond.operator, &cond.values, value, col_type)?,
    };

    Ok(if cond.negated {
        kleene_not(truth)
    } else {
        truth
    })
}

#[allow(clippy::result_large_err)]
fn ensure_operator_supported(op: FilterOperator) -> Result<(), SpApiError> {
    match op {
        FilterOperator::Regex
        | FilterOperator::Match
        | FilterOperator::Imatch
        | FilterOperator::Fts
        | FilterOperator::Plfts
        | FilterOperator::Phfts
        | FilterOperator::Wfts
        | FilterOperator::Cs
        | FilterOperator::Cd
        | FilterOperator::Ov
        | FilterOperator::Sl
        | FilterOperator::Sr
        | FilterOperator::Nxl
        | FilterOperator::Nxr
        | FilterOperator::Adj => Err(invalid_request(format!(
            "Filter operator `{}` is not supported by the in-memory store",
            op.as_str()
        ))),
        _ => Ok(()),
    }
}

#[allow(clippy::result_large_err)]
fn first_value(values: &[String], operator: FilterOperator) -> Result<&str, SpApiError> {
    values.first().map(String::as_str).ok_or_else(|| {
        invalid_request(format!(
            "Operator `{}` requires at least one value",
            operator.as_str()
        ))
    })
}

#[allow(clippy::result_large_err)]
fn eval_op(
    op: FilterOperator,
    values: &[String],
    value: &Value,
    col_type: Option<ColumnType>,
) -> Result<Truth, SpApiError> {
    let eq_to = |raw: &str| -> Result<Truth, SpApiError> {
        let bind = coerce_bind_value(raw, col_type, MEMORY_DIALECT)?;
        Ok(compare_typed(value, &bind, col_type).map(|o| o == Ordering::Equal))
    };
    let cmp_with = |raw: &str, accept: fn(Ordering) -> bool| -> Result<Truth, SpApiError> {
        let bind = coerce_bind_value(raw, col_type, MEMORY_DIALECT)?;
        Ok(compare_typed(value, &bind, col_type).map(accept))
    };
    let is_string_col = matches!(col_type, Some(ColumnType::String | ColumnType::Text));

    let truth = match op {
        FilterOperator::Eq if values.len() > 1 => eval_in(values, value, col_type)?,
        FilterOperator::Eq => eq_to(first_value(values, op)?)?,
        FilterOperator::Neq if values.len() > 1 => kleene_not(eval_in(values, value, col_type)?),
        FilterOperator::Neq => kleene_not(eq_to(first_value(values, op)?)?),
        FilterOperator::Is => Some(eval_is(first_value(values, op)?, value, op)?),
        FilterOperator::IsNot => Some(!eval_is(first_value(values, op)?, value, op)?),
        FilterOperator::Empty => Some(is_empty_value(value, is_string_col)),
        FilterOperator::NotEmpty => Some(!is_empty_value(value, is_string_col)),
        FilterOperator::In if values.is_empty() => Some(false),
        FilterOperator::NotIn if values.is_empty() => Some(true),
        FilterOperator::In => eval_in(values, value, col_type)?,
        FilterOperator::NotIn => kleene_not(eval_in(values, value, col_type)?),
        FilterOperator::Like | FilterOperator::Contains => {
            like_truth(value, &contains_pattern(first_value(values, op)?), false)
        }
        FilterOperator::NotLike => kleene_not(like_truth(
            value,
            &contains_pattern(first_value(values, op)?),
            false,
        )),
        FilterOperator::Ilike => like_truth(value, &ilike_pattern(first_value(values, op)?), true),
        FilterOperator::NotIlike => kleene_not(like_truth(
            value,
            &ilike_pattern(first_value(values, op)?),
            true,
        )),
        FilterOperator::StartsWith => {
            like_truth(value, &format!("{}%", first_value(values, op)?), false)
        }
        FilterOperator::NotStartsWith => kleene_not(like_truth(
            value,
            &format!("{}%", first_value(values, op)?),
            false,
        )),
        FilterOperator::EndsWith => {
            like_truth(value, &format!("%{}", first_value(values, op)?), false)
        }
        FilterOperator::NotEndsWith => kleene_not(like_truth(
            value,
            &format!("%{}", first_value(values, op)?),
            false,
        )),
        FilterOperator::Gt => cmp_with(first_value(values, op)?, |o| o == Ordering::Greater)?,
        FilterOperator::Gte => cmp_with(first_value(values, op)?, |o| o != Ordering::Less)?,
        FilterOperator::Lt => cmp_with(first_value(values, op)?, |o| o == Ordering::Less)?,
        FilterOperator::Lte => cmp_with(first_value(values, op)?, |o| o != Ordering::Greater)?,
        FilterOperator::Between => eval_between(values, value, col_type)?,
        FilterOperator::NotBetween => kleene_not(eval_between(values, value, col_type)?),
        FilterOperator::DateEq => eval_date(first_value(values, op)?, value, col_type, |o| {
            o == Ordering::Equal
        })?,
        FilterOperator::DateNeq => eval_date(first_value(values, op)?, value, col_type, |o| {
            o != Ordering::Equal
        })?,
        FilterOperator::DateGt => eval_date(first_value(values, op)?, value, col_type, |o| {
            o == Ordering::Greater
        })?,
        FilterOperator::DateGte => eval_date(first_value(values, op)?, value, col_type, |o| {
            o != Ordering::Less
        })?,
        FilterOperator::DateLt => eval_date(first_value(values, op)?, value, col_type, |o| {
            o == Ordering::Less
        })?,
        FilterOperator::DateLte => eval_date(first_value(values, op)?, value, col_type, |o| {
            o != Ordering::Greater
        })?,
        FilterOperator::Regex
        | FilterOperator::Match
        | FilterOperator::Imatch
        | FilterOperator::Fts
        | FilterOperator::Plfts
        | FilterOperator::Phfts
        | FilterOperator::Wfts
        | FilterOperator::Cs
        | FilterOperator::Cd
        | FilterOperator::Ov
        | FilterOperator::Sl
        | FilterOperator::Sr
        | FilterOperator::Nxl
        | FilterOperator::Nxr
        | FilterOperator::Adj => {
            ensure_operator_supported(op)?;
            None
        }
    };
    Ok(truth)
}

/// `value IN (values...)`: unknown for a `NULL` value, true on any equal item.
#[allow(clippy::result_large_err)]
fn eval_in(
    values: &[String],
    value: &Value,
    col_type: Option<ColumnType>,
) -> Result<Truth, SpApiError> {
    if values.is_empty() {
        return Err(invalid_request("Filter value list cannot be empty"));
    }
    let binds = values
        .iter()
        .map(|raw| coerce_bind_value(raw, col_type, MEMORY_DIALECT))
        .collect::<Result<Vec<_>, _>>()?;
    let mut acc = Some(false);
    for bind in &binds {
        acc = kleene_or(
            acc,
            compare_typed(value, bind, col_type).map(|o| o == Ordering::Equal),
        );
    }
    Ok(acc)
}

#[allow(clippy::result_large_err)]
fn eval_between(
    values: &[String],
    value: &Value,
    col_type: Option<ColumnType>,
) -> Result<Truth, SpApiError> {
    let [low, high] = values else {
        return Err(invalid_request(format!(
            "BETWEEN operator requires 2 values, got {}",
            values.len()
        )));
    };
    let low = coerce_bind_value(low, col_type, MEMORY_DIALECT)?;
    let high = coerce_bind_value(high, col_type, MEMORY_DIALECT)?;
    Ok(kleene_and(
        compare_typed(value, &low, col_type).map(|o| o != Ordering::Less),
        compare_typed(value, &high, col_type).map(|o| o != Ordering::Greater),
    ))
}

/// `IS NULL` / `IS TRUE` / `IS FALSE` (never unknown).
#[allow(clippy::result_large_err)]
fn eval_is(raw: &str, value: &Value, op: FilterOperator) -> Result<bool, SpApiError> {
    match raw {
        "null" => Ok(value.is_null()),
        "true" => Ok(sql_bool(value) == Some(true)),
        "false" => Ok(sql_bool(value) == Some(false)),
        other => Err(invalid_request(format!(
            "Invalid value `{other}` for `{}` operator",
            op.as_str()
        ))),
    }
}

fn sql_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_f64().map(|f| f != 0.0),
        Value::String(s) => parse_bool_str(s),
        _ => None,
    }
}

fn parse_bool_str(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// `empty`: `NULL` or `''` on string/text columns, `NULL` otherwise.
fn is_empty_value(value: &Value, is_string_col: bool) -> bool {
    value.is_null() || (is_string_col && value.as_str() == Some(""))
}

/// `DATE(col) <op> DATE(value)` on the `YYYY-MM-DD` prefix.
///
/// The value's date is its prefix (`DATE('...')` of a string ignores the time and offset). On a
/// `DateTime` column the row's date is the UTC date of its instant, as `DATE()` of a stored
/// timestamp is; text that is not a date-time falls back to its prefix.
#[allow(clippy::result_large_err)]
fn eval_date(
    raw: &str,
    value: &Value,
    col_type: Option<ColumnType>,
    accept: fn(Ordering) -> bool,
) -> Result<Truth, SpApiError> {
    let bind = date_prefix(raw.trim())
        .ok_or_else(|| invalid_request(format!("Invalid date filter value `{raw}`")))?;
    let row_date = match value {
        Value::String(s) => match col_type {
            Some(ColumnType::DateTime) => parse_instant(s)
                .map(|ts| ts.strftime("%Y-%m-%d").to_string())
                .or_else(|| date_prefix(s.trim()).map(str::to_owned)),
            _ => date_prefix(s.trim()).map(str::to_owned),
        },
        _ => None,
    };
    Ok(row_date.map(|d| accept(d.as_str().cmp(bind))))
}

/// [`compare`] for a column of type `col_type`: on a `DateTime` column a string row value and
/// the (canonical) bound string compare as instants; a row value that is not a date-time is
/// unknown, as the database could not have stored it.
fn compare_typed(
    value: &Value,
    bind: &BindValue,
    col_type: Option<ColumnType>,
) -> Option<Ordering> {
    match (col_type, value, bind) {
        (Some(ColumnType::DateTime), Value::String(s), BindValue::String(t)) => {
            Some(parse_instant(s)?.cmp(&parse_instant(t)?))
        }
        _ => compare(value, bind),
    }
}

/// Compare a row value with a typed filter value; `None` when either is `NULL` or the two
/// cannot be compared (SQL unknown).
fn compare(value: &Value, bind: &BindValue) -> Option<Ordering> {
    match (value, bind) {
        (Value::Null, _) | (_, BindValue::Null) => None,
        (Value::Number(n), BindValue::Int(i)) => match n.as_i64() {
            Some(x) => Some(x.cmp(i)),
            None => n.as_f64()?.partial_cmp(&(*i as f64)),
        },
        (Value::Number(n), BindValue::Float(f)) => n.as_f64()?.partial_cmp(f),
        (Value::String(s), BindValue::Int(i)) => {
            let s = s.trim();
            match s.parse::<i64>() {
                Ok(x) => Some(x.cmp(i)),
                Err(_) => s.parse::<f64>().ok()?.partial_cmp(&(*i as f64)),
            }
        }
        (Value::String(s), BindValue::Float(f)) => s.trim().parse::<f64>().ok()?.partial_cmp(f),
        (Value::Bool(b), BindValue::Int(i)) => Some(i64::from(*b).cmp(i)),
        (Value::Bool(b), BindValue::Float(f)) => f64::from(u8::from(*b)).partial_cmp(f),
        (_, BindValue::Bool(expected)) => sql_bool(value).map(|b| b.cmp(expected)),
        (Value::String(s), BindValue::String(t)) => Some(s.as_str().cmp(t.as_str())),
        (Value::Number(n), BindValue::String(t)) => match t.trim().parse::<f64>() {
            Ok(f) => n.as_f64()?.partial_cmp(&f),
            Err(_) => Some(n.to_string().as_str().cmp(t.as_str())),
        },
        (Value::Bool(b), BindValue::String(t)) => parse_bool_str(t).map(|x| b.cmp(&x)),
        (Value::Array(_) | Value::Object(_), BindValue::String(t)) => {
            Some(value.to_string().as_str().cmp(t.as_str()))
        }
        (Value::Array(_) | Value::Object(_), BindValue::Int(_) | BindValue::Float(_)) => None,
    }
}

/// SQL `LIKE` / `ILIKE` of a row value against an already-built pattern.
///
/// Assumes PostgreSQL semantics, which is what the compiler's SQL means on Postgres:
/// - `like` is case-sensitive (MySQL's default collations and SQLite's ASCII `LIKE` are not);
///   `ilike` (`case_insensitive`) lowercases both sides with Unicode rules.
/// - There is no escape character (SPAPI-71): `\` is a literal, as on SQLite (no default
///   escape) and as in PHP, which escapes nothing. `%` / `_` in the value stay wildcards.
/// - Non-string values are matched on their text (`1234`, `true`); `NULL` is unknown.
fn like_truth(value: &Value, pattern: &str, case_insensitive: bool) -> Truth {
    let text = match value {
        Value::Null => return None,
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    };
    Some(if case_insensitive {
        like_match(&text.to_lowercase(), &pattern.to_lowercase())
    } else {
        like_match(&text, pattern)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LikeToken {
    AnySeq,
    AnyChar,
    Lit(char),
}

fn like_tokens(pattern: &str) -> Vec<LikeToken> {
    let mut out = Vec::with_capacity(pattern.len());
    for c in pattern.chars() {
        let tok = match c {
            '%' => LikeToken::AnySeq,
            '_' => LikeToken::AnyChar,
            other => LikeToken::Lit(other),
        };
        if tok == LikeToken::AnySeq && out.last() == Some(&LikeToken::AnySeq) {
            continue;
        }
        out.push(tok);
    }
    out
}

/// SQL `LIKE` match: `%` any sequence, `_` one character, no escape character.
fn like_match(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let pat = like_tokens(pattern);
    let (mut t, mut p) = (0usize, 0usize);
    // (pattern index after the last `%`, text index that `%` currently absorbs up to)
    let mut star: Option<(usize, usize)> = None;

    while t < text.len() {
        match pat.get(p) {
            Some(LikeToken::AnySeq) => {
                star = Some((p + 1, t));
                p += 1;
                continue;
            }
            Some(LikeToken::AnyChar) => {
                t += 1;
                p += 1;
                continue;
            }
            Some(LikeToken::Lit(c)) if *c == text[t] => {
                t += 1;
                p += 1;
                continue;
            }
            _ => {}
        }
        match star {
            Some((after_star, absorbed)) => {
                p = after_star;
                t = absorbed + 1;
                star = Some((after_star, absorbed + 1));
            }
            None => return false,
        }
    }
    pat[p..].iter().all(|tok| *tok == LikeToken::AnySeq)
}

// ---------------------------------------------------------------------------
// Sort and keyset
// ---------------------------------------------------------------------------

/// Total order on JSON values used for sorting and keyset comparison.
///
/// `NULL` (or missing) is greater than every value. Different JSON types order by type
/// (`bool < number < string < array < object`) so the order stays total; within a type the
/// natural order applies (numbers numerically, strings by code point).
fn cmp_sort_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Greater,
        (_, Value::Null) => Ordering::Less,
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Number(x), Value::Number(y)) => match (x.as_i64(), y.as_i64()) {
            (Some(i), Some(j)) => i.cmp(&j),
            _ => match (x.as_u64(), y.as_u64()) {
                (Some(i), Some(j)) => i.cmp(&j),
                _ => x
                    .as_f64()
                    .unwrap_or(f64::NAN)
                    .total_cmp(&y.as_f64().unwrap_or(f64::NAN)),
            },
        },
        (Value::String(x), Value::String(y)) => x.cmp(y),
        _ => type_rank(a)
            .cmp(&type_rank(b))
            .then_with(|| a.to_string().cmp(&b.to_string())),
    }
}

/// [`cmp_sort_values`] for a column of type `col_type`. On a `DateTime` column, strings order by
/// instant (the same instant in two textual forms ties, then the primary key decides); a string
/// that is not a date-time sorts after every date-time string, by text. The order stays total.
fn cmp_column_values(a: &Value, b: &Value, col_type: Option<ColumnType>) -> Ordering {
    if col_type == Some(ColumnType::DateTime)
        && let (Value::String(x), Value::String(y)) = (a, b)
    {
        match (parse_instant(x), parse_instant(y)) {
            (Some(p), Some(q)) => return p.cmp(&q),
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (None, None) => {}
        }
    }
    cmp_sort_values(a, b)
}

const fn type_rank(v: &Value) -> u8 {
    match v {
        Value::Bool(_) => 0,
        Value::Number(_) => 1,
        Value::String(_) => 2,
        Value::Array(_) => 3,
        Value::Object(_) => 4,
        Value::Null => 5,
    }
}

fn field<'a>(row: &'a Value, column: &str) -> &'a Value {
    row.get(column).unwrap_or(&Value::Null)
}

/// `(column, pk)` order of two rows, ascending.
fn cmp_rows(a: &Value, b: &Value, column: &str, schema: &TableSchema) -> Ordering {
    let pk = schema.primary_key.as_str();
    let by_col = if column == pk {
        Ordering::Equal
    } else {
        cmp_column_values(
            field(a, column),
            field(b, column),
            column_type(schema, column),
        )
    };
    by_col.then_with(|| cmp_column_values(field(a, pk), field(b, pk), column_type(schema, pk)))
}

/// Sort `rows` by `sort.column` then by `pk`, both in `sort.order` (the order
/// `compile_keyset` emits: `col DIR, pk DIR`). `NULL` sorts last ascending, first descending.
///
/// On a `DateTime` column values order by instant, not by text (see [`crate::query::datetime`]).
pub fn sort_rows(rows: &mut [Value], sort: &SortSpec, schema: &TableSchema) {
    rows.sort_by(|a, b| {
        let ord = cmp_rows(a, b, &sort.column, schema);
        match sort.order {
            SortOrder::Asc => ord,
            SortOrder::Desc => ord.reverse(),
        }
    });
}

/// In-memory equivalent of the [`CursorPaginator::compile_keyset`] read: keep the rows after
/// the cursor, order them by `(cursor_column, pk)` and take `per_page + 1`.
///
/// Like the SQL plan, the order uses `q.cursor_column` in `sort.order`, flipped when reading
/// backwards (a cursor is present and `direction=prev`); a primary-key cursor whose value is
/// `null` falls back to the token id. Pass the result to [`CursorPaginator::paginate_rows`].
///
/// Errors exactly as `compile_keyset` does (422 / `10004`, same message) for a token whose
/// column is not `q.cursor_column` or whose bound `val`/`id` is not a scalar (a forged token):
/// with a non-pk cursor column both `val` and `id` are bound; with the pk as cursor column only
/// `val` (or `id` when `val` is `null`).
#[allow(clippy::result_large_err)]
pub fn apply_keyset(
    rows: Vec<Value>,
    q: &CursorQuery,
    sort: &SortSpec,
    schema: &TableSchema,
) -> Result<Vec<Value>, SpApiError> {
    apply_keyset_limit(
        rows,
        q,
        sort,
        schema,
        (q.per_page as usize).saturating_add(1),
    )
}

#[allow(clippy::result_large_err)]
pub(crate) fn apply_keyset_limit(
    rows: Vec<Value>,
    q: &CursorQuery,
    sort: &SortSpec,
    schema: &TableSchema,
    limit: usize,
) -> Result<Vec<Value>, SpApiError> {
    if let Some(token) = &q.cursor {
        validate_keyset_token(token, &q.cursor_column, schema)?;
    }

    let effective_asc = (sort.order == SortOrder::Asc) != reads_backwards(q);
    let mut rows = rows;

    if let Some(token) = &q.cursor {
        rows.retain(|row| {
            let ord = cmp_row_to_token(row, token, &q.cursor_column, schema);
            if effective_asc {
                ord == Ordering::Greater
            } else {
                ord == Ordering::Less
            }
        });
    }

    let order = SortSpec {
        column: q.cursor_column.clone(),
        order: if effective_asc {
            SortOrder::Asc
        } else {
            SortOrder::Desc
        },
    };
    sort_rows(&mut rows, &order, schema);
    rows.truncate(limit);
    Ok(rows)
}

/// The token checks `compile_keyset` performs, with its errors.
#[allow(clippy::result_large_err)]
fn validate_keyset_token(
    token: &CursorToken,
    cursor_column: &str,
    schema: &TableSchema,
) -> Result<(), SpApiError> {
    let pk = schema.primary_key.as_str();
    if token.col != cursor_column {
        return Err(invalid_request(format!(
            "Cursor token column `{}` does not match active cursor column `{cursor_column}`",
            token.col
        )));
    }
    reject_forged_null(token, cursor_column, schema)?;
    if cursor_column == pk {
        let pk_val = if token.val.is_null() {
            &token.id
        } else {
            &token.val
        };
        cursor_value_bind(pk_val, column_type(schema, pk), MEMORY_DIALECT)?;
    } else {
        cursor_value_bind(
            &token.val,
            column_type(schema, cursor_column),
            MEMORY_DIALECT,
        )?;
        cursor_value_bind(&token.id, column_type(schema, pk), MEMORY_DIALECT)?;
    }
    Ok(())
}

fn cmp_row_to_token(
    row: &Value,
    token: &CursorToken,
    cursor_column: &str,
    schema: &TableSchema,
) -> Ordering {
    let pk = schema.primary_key.as_str();
    let pk_type = column_type(schema, pk);
    if cursor_column == pk {
        let pivot = if token.val.is_null() {
            &token.id
        } else {
            &token.val
        };
        return cmp_column_values(field(row, pk), pivot, pk_type);
    }
    cmp_column_values(
        field(row, cursor_column),
        &token.val,
        column_type(schema, cursor_column),
    )
    .then_with(|| cmp_column_values(field(row, pk), &token.id, pk_type))
}

/// In-memory equivalent of the [`CursorPaginator::compile_last_boundary`] read over `rows`
/// (which must already be the tenant/filter/trashed-scoped base set, the one `total` counts).
///
/// Returns `Ok(None)` when no boundary read is needed, otherwise the rows to pass to
/// [`CursorPaginator::paginate_rows`] as `boundary_rows`.
#[allow(clippy::result_large_err)]
pub fn apply_last_boundary(
    rows: &[Value],
    q: &CursorQuery,
    sort: &SortSpec,
    schema: &TableSchema,
    total: Option<u64>,
) -> Result<Option<Vec<Value>>, SpApiError> {
    let Some(plan) =
        CursorPaginator::compile_last_boundary(q, sort, schema, MEMORY_DIALECT, total)?
    else {
        return Ok(None);
    };
    let order = SortSpec {
        column: q.cursor_column.clone(),
        order: match sort.order {
            SortOrder::Asc => SortOrder::Desc,
            SortOrder::Desc => SortOrder::Asc,
        },
    };
    let mut out = rows.to_vec();
    sort_rows(&mut out, &order, schema);
    out.truncate(plan.limit as usize);
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::cursor::CursorDirection;
    use crate::schema::ColumnDef;
    use serde_json::json;

    fn schema() -> TableSchema {
        TableSchema::new("t")
            .column(ColumnDef::new("id", ColumnType::Integer))
            .column(ColumnDef::new("name", ColumnType::String))
            .column(ColumnDef::new("amount", ColumnType::Decimal))
            .column(ColumnDef::new("flag", ColumnType::Boolean))
    }

    fn cond(column: &str, operator: FilterOperator, values: &[&str]) -> FilterExpr {
        FilterExpr::Condition(FilterCondition {
            relation: None,
            column: column.to_owned(),
            operator,
            negated: false,
            quantifier: None,
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        })
    }

    #[test]
    fn like_wildcards_and_escapes() {
        assert!(like_match("abc", "abc"));
        assert!(!like_match("abc", "ab"));
        assert!(like_match("abc", "a%"));
        assert!(like_match("abc", "%c"));
        assert!(like_match("abc", "%b%"));
        assert!(like_match("abc", "a_c"));
        assert!(!like_match("abbc", "a_c"));
        assert!(like_match("", "%"));
        assert!(!like_match("", "_"));
        // SPAPI-71: no escape character (PHP escapes nothing; SQLite has none): `\` is literal.
        assert!(like_match(r"100\%", r"100\%"));
        assert!(like_match(r"100\xyz", r"100\%"));
        assert!(!like_match("100%", r"100\%"));
        assert!(like_match(r"a\b", r"a\b"));
        assert!(!like_match(r"a\b", r"a\\b"));
        assert!(like_match(r"a\_b", r"a\_b") && like_match(r"a\xb", r"a\_b"));
        assert!(like_match("mississippi", "%iss%ppi"));
        assert!(like_match("mississippi", "m%%s_s%"));
        assert!(!like_match("mississippi", "%x%"));
        // Case-sensitive unless ilike.
        assert!(!like_match("ABC", "abc"));
        assert_eq!(like_truth(&json!("ABC"), "a%", true), Some(true));
        assert_eq!(like_truth(&Value::Null, "%", false), None);
        // Numbers are matched on their text.
        assert_eq!(like_truth(&json!(1234), "12%", false), Some(true));
    }

    #[test]
    fn not_ilike_equals_not_dot_ilike_including_null_and_case() {
        let s = schema();
        for (name, value, expected) in [
            (json!("ACME Corp"), "acme", false),
            (json!("Globex"), "acme", true),
            (json!("Ac me"), "ac*me", false),
            (json!("Acxxme"), "ac*me", false),
            (json!("Globex"), "ac*me", true),
            (Value::Null, "acme", false),
        ] {
            let row = json!({"id": 1, "name": name});
            let bare = cond("name", FilterOperator::NotIlike, &[value]);
            let mut dotted = cond("name", FilterOperator::Ilike, &[value]);
            if let FilterExpr::Condition(c) = &mut dotted {
                c.negated = true;
            }
            let got = row_matches(&bare, &row, &s).unwrap();
            assert_eq!(
                got,
                row_matches(&dotted, &row, &s).unwrap(),
                "{row} {value}"
            );
            assert_eq!(got, expected, "{row} {value}");
        }
    }

    #[test]
    fn kleene_logic() {
        assert_eq!(kleene_and(Some(true), None), None);
        assert_eq!(kleene_and(Some(false), None), Some(false));
        assert_eq!(kleene_or(Some(true), None), Some(true));
        assert_eq!(kleene_or(Some(false), None), None);
        assert_eq!(kleene_not(None), None);
        assert_eq!(kleene_not(Some(true)), Some(false));
    }

    #[test]
    fn typed_comparison() {
        assert_eq!(
            compare(&json!(50), &BindValue::Float(100.0)),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare(&json!("120.50"), &BindValue::Float(100.0)),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare(&json!(7), &BindValue::Int(7)),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare(&json!(7.0), &BindValue::Int(7)),
            Some(Ordering::Equal)
        );
        assert_eq!(compare(&Value::Null, &BindValue::Int(7)), None);
        assert_eq!(compare(&json!("abc"), &BindValue::Int(7)), None);
        assert_eq!(
            compare(&json!("b"), &BindValue::String("a".to_owned())),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare(&json!(1), &BindValue::Bool(true)),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare(&json!(false), &BindValue::Bool(true)),
            Some(Ordering::Less)
        );
    }

    #[test]
    fn null_never_matches_comparisons_or_their_negations() {
        let s = schema();
        let row = json!({"id": 1, "amount": null});
        for op in [
            FilterOperator::Eq,
            FilterOperator::Neq,
            FilterOperator::Gt,
            FilterOperator::Lte,
            FilterOperator::Like,
            FilterOperator::NotLike,
            FilterOperator::NotIlike,
        ] {
            let expr = cond("amount", op, &["1"]);
            assert!(!row_matches(&expr, &row, &s).unwrap(), "{op:?}");
            if let FilterExpr::Condition(mut c) = expr {
                c.negated = true;
                assert!(
                    !row_matches(&FilterExpr::Condition(c), &row, &s).unwrap(),
                    "not.{op:?}"
                );
            }
        }
    }

    #[test]
    fn empty_in_lists() {
        let s = schema();
        let row = json!({"id": 1, "name": null});
        assert!(!row_matches(&cond("id", FilterOperator::In, &[]), &row, &s).unwrap());
        assert!(row_matches(&cond("name", FilterOperator::NotIn, &[]), &row, &s).unwrap());
    }

    #[test]
    fn validate_filter_rejects_without_rows() {
        let s = schema();
        let err = validate_filter(&cond("name", FilterOperator::Wfts, &["x"]), &s).unwrap_err();
        assert_eq!(err.status_code(), 422);
        assert!(err.to_string().contains("`wfts`"));
        let err = validate_filter(&cond("amount", FilterOperator::Gt, &["x"]), &s).unwrap_err();
        assert_eq!(err.status_code(), 422);
        let err =
            validate_filter(&cond("name", FilterOperator::DateEq, &["soon"]), &s).unwrap_err();
        assert!(err.to_string().contains("soon"));
        assert!(validate_filter(&cond("amount", FilterOperator::Gt, &["1.5"]), &s).is_ok());
    }

    #[test]
    fn sort_order_is_total_across_mixed_types() {
        let mut rows = vec![
            json!({"id": 1, "v": "b"}),
            json!({"id": 2, "v": 10}),
            json!({"id": 3}),
            json!({"id": 4, "v": true}),
            json!({"id": 5, "v": 2.5}),
            json!({"id": 6, "v": "a"}),
            json!({"id": 7, "v": [1]}),
        ];
        let sort = SortSpec {
            column: "v".to_owned(),
            order: SortOrder::Asc,
        };
        sort_rows(&mut rows, &sort, &TableSchema::new("t"));
        let ids: Vec<i64> = rows.iter().map(|r| r["id"].as_i64().unwrap()).collect();
        assert_eq!(ids, vec![4, 5, 2, 6, 1, 7, 3]);
    }

    #[test]
    fn keyset_desc_with_null_cursor_value_continues_into_values() {
        let rows = vec![
            json!({"id": 1, "v": 1}),
            json!({"id": 2, "v": null}),
            json!({"id": 3, "v": null}),
            json!({"id": 4, "v": 2}),
        ];
        let q = CursorQuery {
            cursor: Some(CursorToken {
                col: "v".to_owned(),
                val: Value::Null,
                id: json!(3),
            }),
            direction: CursorDirection::Next,
            cursor_column: "v".to_owned(),
            per_page: 10,
            include_total: false,
        };
        let sort = SortSpec {
            column: "v".to_owned(),
            order: SortOrder::Desc,
        };
        // desc order: (null,3), (null,2), (2,4), (1,1); after (null,3) come the rest.
        let out = apply_keyset(rows, &q, &sort, &TableSchema::new("t")).unwrap();
        let ids: Vec<i64> = out.iter().map(|r| r["id"].as_i64().unwrap()).collect();
        assert_eq!(ids, vec![2, 4, 1]);
    }
}
