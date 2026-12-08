use crate::auth::own_records::OwnRecordsScopes;
use crate::error::{HttpErrorCode, SpApiError};
use crate::query::catalog::{DbDialect, FilterOperator};
use crate::query::datetime;
use crate::query::parser::{FilterCondition, FilterExpr, Quantifier};
use crate::schema::{ColumnType, RelationKind, TableRegistry, TableSchema};

#[derive(Debug, Clone, PartialEq)]
pub enum BindValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompiledWhere {
    pub sql: String,
    pub binds: Vec<BindValue>,
}

pub struct CompileContext<'a> {
    pub schema: &'a TableSchema,
    pub registry: Option<&'a TableRegistry>,
    pub dialect: DbDialect,
    pub tenant_enabled: bool,
    pub tenant_id: Option<&'a str>,
    pub table_alias: Option<&'a str>,
    /// The caller's own-records restrictions: a relation filter into a restricted table
    /// only sees the caller's rows (PHP `OwnRecordsScope::apply` on the `whereHas`
    /// subquery). `None`: unrestricted.
    pub own_records: Option<&'a OwnRecordsScopes>,
}

struct CompilerState<'a> {
    ctx: &'a CompileContext<'a>,
    binds: Vec<BindValue>,
}

impl<'a> CompilerState<'a> {
    fn new(ctx: &'a CompileContext<'a>) -> Self {
        Self {
            ctx,
            binds: Vec::new(),
        }
    }

    fn push_bind(&mut self, value: BindValue) -> String {
        self.binds.push(value);
        match self.ctx.dialect {
            DbDialect::Postgres => format!("${}", self.binds.len()),
            DbDialect::Mysql | DbDialect::Sqlite => "?".to_owned(),
        }
    }
}

fn invalid_request(message: impl Into<String>) -> SpApiError {
    SpApiError::new(422, HttpErrorCode::InvalidRequest, message)
}

#[allow(clippy::result_large_err)]
pub fn compile_where(
    expr: &FilterExpr,
    ctx: &CompileContext<'_>,
) -> Result<CompiledWhere, SpApiError> {
    let mut state = CompilerState::new(ctx);
    let sql = compile_expr(expr, &mut state)?;
    Ok(CompiledWhere {
        sql,
        binds: state.binds,
    })
}

#[allow(clippy::result_large_err)]
fn compile_expr(expr: &FilterExpr, state: &mut CompilerState<'_>) -> Result<String, SpApiError> {
    match expr {
        FilterExpr::And(items) => compile_group(items, " AND ", state),
        FilterExpr::Or(items) => compile_group(items, " OR ", state),
        FilterExpr::Condition(cond) => compile_condition(cond, state),
    }
}

#[allow(clippy::result_large_err)]
fn compile_group(
    items: &[FilterExpr],
    joiner: &str,
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    if items.is_empty() {
        return Err(invalid_request("Filter group cannot be empty"));
    }
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        parts.push(compile_expr(item, state)?);
    }
    if parts.len() == 1 {
        Ok(parts.into_iter().next().unwrap_or_default())
    } else {
        Ok(format!("({})", parts.join(joiner)))
    }
}

#[allow(clippy::result_large_err)]
fn compile_condition(
    cond: &FilterCondition,
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    if !cond.operator.supports_dialect(state.ctx.dialect) {
        return Err(invalid_request(format!(
            "Filter operator `{}` is not supported on `{}` dialect",
            cond.operator.as_str(),
            state.ctx.dialect.as_str()
        )));
    }

    if let Some(ref rel_name) = cond.relation {
        return compile_relation_condition(rel_name, cond, state);
    }

    validate_column(state.ctx.schema, &cond.column)?;
    let col_ref = qualify_column(state.ctx.table_alias, &cond.column);
    let col_type = state
        .ctx
        .schema
        .columns
        .get(&cond.column)
        .map(|c| c.col_type);

    compile_column_predicate(&col_ref, col_type, cond, state)
}

#[allow(clippy::result_large_err)]
fn compile_relation_condition(
    rel_name: &str,
    cond: &FilterCondition,
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    let rel = state
        .ctx
        .schema
        .relations
        .get(rel_name)
        .ok_or_else(|| invalid_request(format!("Unknown relation `{rel_name}`")))?;

    let target_schema = match state.ctx.registry {
        Some(reg) => Some(reg.get(&rel.target_table).map_err(|_| {
            invalid_request(format!(
                "Relation `{rel_name}` references unknown table `{}`",
                rel.target_table
            ))
        })?),
        None => None,
    };

    let target_has_tenant = target_schema.is_some_and(|s| s.tenant_column.is_some());
    if state.ctx.tenant_enabled
        && state.ctx.tenant_id.is_none()
        && (state.ctx.schema.tenant_column.is_some() || target_has_tenant)
    {
        return Err(invalid_request(format!(
            "Tenant ID is required when filtering on relation `{rel_name}`"
        )));
    }

    if let Some(target) = target_schema {
        validate_column(target, &cond.column)?;
    }

    let rel_alias = format!("_rel_{rel_name}");
    let outer_ref = state.ctx.table_alias.unwrap_or(&state.ctx.schema.name);
    let (target_join_col, outer_join_col) = match rel.kind {
        RelationKind::BelongsTo => (&rel.owner_key, &rel.foreign_key),
        RelationKind::HasMany
        | RelationKind::BelongsToMany
        | RelationKind::HasManyThrough
        | RelationKind::MorphToMany
        | RelationKind::MorphHasMany => (&rel.foreign_key, &rel.owner_key),
    };

    let inner_col_ref = qualify_column(Some(&rel_alias), &cond.column);
    let inner_col_type = target_schema
        .and_then(|s| s.columns.get(&cond.column))
        .map(|c| c.col_type);

    let inner_pred = compile_column_predicate(&inner_col_ref, inner_col_type, cond, state)?;

    let mut clauses = vec![
        format!("{rel_alias}.{target_join_col} = {outer_ref}.{outer_join_col}"),
        inner_pred,
    ];

    if state.ctx.tenant_enabled
        && let Some(tenant_id) = state.ctx.tenant_id
        && let Some(target_tenant_col) = target_schema.and_then(|s| s.tenant_column.as_deref())
    {
        let bind = BindValue::String(tenant_id.to_owned());
        let cast = text_bind_cast(
            state.ctx.dialect,
            &bind,
            target_schema
                .and_then(|s| s.columns.get(target_tenant_col))
                .map(|c| c.col_type),
        );
        let placeholder = state.push_bind(bind);
        clauses.push(format!(
            "{rel_alias}.{target_tenant_col} = {placeholder}{cast}"
        ));
    }

    if let Some(scope) = state
        .ctx
        .own_records
        .and_then(|scopes| scopes.get(&rel.target_table))
    {
        let bind = scope.bind_value();
        let lhs = crate::auth::own_records::owner_operand(
            &format!("{rel_alias}.{}", scope.column),
            &bind,
            scope.column_type,
            state.ctx.dialect,
        );
        let placeholder = state.push_bind(bind);
        clauses.push(format!("{lhs} = {placeholder}"));
    }

    Ok(format!(
        "EXISTS (SELECT 1 FROM {} AS {rel_alias} WHERE {})",
        rel.target_table,
        clauses.join(" AND ")
    ))
}

#[allow(clippy::result_large_err)]
pub(crate) fn validate_column(schema: &TableSchema, column: &str) -> Result<(), SpApiError> {
    if schema.is_hidden_column(column) {
        return Err(invalid_request(format!(
            "Column `{column}` is hidden and cannot be filtered on table `{}`",
            schema.name
        )));
    }
    let allowed = if !schema.filterable.is_empty() {
        schema.filterable.contains(column)
    } else {
        schema.columns.contains_key(column)
    };

    if allowed {
        Ok(())
    } else {
        Err(invalid_request(format!(
            "Column `{column}` is not filterable on table `{}`",
            schema.name
        )))
    }
}

fn qualify_column(alias: Option<&str>, column: &str) -> String {
    match alias {
        Some(a) => format!("{a}.{column}"),
        None => column.to_owned(),
    }
}

#[allow(clippy::result_large_err)]
fn compile_column_predicate(
    col_ref: &str,
    col_type: Option<ColumnType>,
    cond: &FilterCondition,
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    let sql = if let Some(quantifier) = cond.quantifier {
        if cond.values.is_empty() {
            return Err(invalid_request(
                "Quantified filter condition requires at least one value",
            ));
        }
        let joiner = match quantifier {
            Quantifier::Any => " OR ",
            Quantifier::All => " AND ",
        };
        let mut sub_preds = Vec::with_capacity(cond.values.len());
        for val in &cond.values {
            sub_preds.push(compile_single_op(
                col_ref,
                col_type,
                cond.operator,
                std::slice::from_ref(val),
                state,
            )?);
        }
        if sub_preds.len() == 1 {
            sub_preds.into_iter().next().unwrap_or_default()
        } else {
            format!("({})", sub_preds.join(joiner))
        }
    } else {
        compile_single_op(col_ref, col_type, cond.operator, &cond.values, state)?
    };

    if cond.negated {
        Ok(format!("NOT ({sql})"))
    } else {
        Ok(sql)
    }
}

#[allow(clippy::result_large_err)]
fn compile_single_op(
    col_ref: &str,
    col_type: Option<ColumnType>,
    operator: FilterOperator,
    values: &[String],
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    let dialect = state.ctx.dialect;
    match operator {
        FilterOperator::Eq => {
            if values.len() > 1 {
                let placeholders = push_typed_list(values, col_type, state)?;
                Ok(format!("{col_ref} IN ({})", placeholders.join(", ")))
            } else {
                let val = first_value(values, operator)?;
                let p = push_typed(val, col_type, state)?;
                Ok(format!("{col_ref} = {p}"))
            }
        }
        FilterOperator::Neq => {
            if values.len() > 1 {
                let placeholders = push_typed_list(values, col_type, state)?;
                Ok(format!("{col_ref} NOT IN ({})", placeholders.join(", ")))
            } else {
                let val = first_value(values, operator)?;
                let p = push_typed(val, col_type, state)?;
                Ok(format!("{col_ref} <> {p}"))
            }
        }
        FilterOperator::Is => {
            let val = first_value(values, operator)?;
            match val.as_str() {
                "null" => Ok(format!("{col_ref} IS NULL")),
                "true" => Ok(format!("{col_ref} IS TRUE")),
                "false" => Ok(format!("{col_ref} IS FALSE")),
                other => Err(invalid_request(format!(
                    "Invalid value `{other}` for `is` operator"
                ))),
            }
        }
        FilterOperator::IsNot => {
            let val = first_value(values, operator)?;
            match val.as_str() {
                "null" => Ok(format!("{col_ref} IS NOT NULL")),
                "true" => Ok(format!("{col_ref} IS NOT TRUE")),
                "false" => Ok(format!("{col_ref} IS NOT FALSE")),
                other => Err(invalid_request(format!(
                    "Invalid value `{other}` for `is_not` operator"
                ))),
            }
        }
        FilterOperator::Empty => {
            if matches!(col_type, Some(ColumnType::String | ColumnType::Text)) {
                Ok(format!("({col_ref} IS NULL OR {col_ref} = '')"))
            } else {
                Ok(format!("{col_ref} IS NULL"))
            }
        }
        FilterOperator::NotEmpty => {
            if matches!(col_type, Some(ColumnType::String | ColumnType::Text)) {
                Ok(format!("({col_ref} IS NOT NULL AND {col_ref} <> '')"))
            } else {
                Ok(format!("{col_ref} IS NOT NULL"))
            }
        }
        // An empty list (`in.()`) is valid: Laravel compiles `whereIn([])` to `0 = 1` and
        // `whereNotIn([])` to `1 = 1`.
        FilterOperator::In if values.is_empty() => Ok("1 = 0".to_owned()),
        FilterOperator::NotIn if values.is_empty() => Ok("1 = 1".to_owned()),
        FilterOperator::In => {
            let placeholders = push_typed_list(values, col_type, state)?;
            Ok(format!("{col_ref} IN ({})", placeholders.join(", ")))
        }
        FilterOperator::NotIn => {
            let placeholders = push_typed_list(values, col_type, state)?;
            Ok(format!("{col_ref} NOT IN ({})", placeholders.join(", ")))
        }
        FilterOperator::Like | FilterOperator::Contains => {
            let pat = contains_pattern(first_value(values, operator)?);
            let p = state.push_bind(BindValue::String(pat));
            Ok(format!("{col_ref} LIKE {p}"))
        }
        FilterOperator::NotLike => {
            let pat = contains_pattern(first_value(values, operator)?);
            let p = state.push_bind(BindValue::String(pat));
            Ok(format!("{col_ref} NOT LIKE {p}"))
        }
        FilterOperator::StartsWith => {
            let pat = format!("{}%", first_value(values, operator)?);
            let p = state.push_bind(BindValue::String(pat));
            Ok(format!("{col_ref} LIKE {p}"))
        }
        FilterOperator::NotStartsWith => {
            let pat = format!("{}%", first_value(values, operator)?);
            let p = state.push_bind(BindValue::String(pat));
            Ok(format!("{col_ref} NOT LIKE {p}"))
        }
        FilterOperator::EndsWith => {
            let pat = format!("%{}", first_value(values, operator)?);
            let p = state.push_bind(BindValue::String(pat));
            Ok(format!("{col_ref} LIKE {p}"))
        }
        FilterOperator::NotEndsWith => {
            let pat = format!("%{}", first_value(values, operator)?);
            let p = state.push_bind(BindValue::String(pat));
            Ok(format!("{col_ref} NOT LIKE {p}"))
        }
        FilterOperator::Ilike | FilterOperator::NotIlike => {
            // PHP's relation-filter `ilike` keeps `*` literal; Rust shares this path, so `*` -> `%` there too.
            let pat = ilike_pattern(first_value(values, operator)?);
            let p = state.push_bind(BindValue::String(pat));
            let positive = match dialect {
                DbDialect::Postgres => format!("{col_ref} ILIKE {p}"),
                DbDialect::Mysql | DbDialect::Sqlite => format!("LOWER({col_ref}) LIKE LOWER({p})"),
            };
            // Bare `not_ilike` is `not.ilike`: same wrapper, same NULL behaviour.
            if operator == FilterOperator::NotIlike {
                Ok(format!("NOT ({positive})"))
            } else {
                Ok(positive)
            }
        }
        FilterOperator::Regex | FilterOperator::Match => {
            let val = first_value(values, operator)?.to_owned();
            let p = state.push_bind(BindValue::String(val));
            match dialect {
                DbDialect::Postgres => Ok(format!("{col_ref} ~ {p}")),
                DbDialect::Mysql => Ok(format!("{col_ref} REGEXP {p}")),
                DbDialect::Sqlite => Err(invalid_request(format!(
                    "Operator `{}` is not supported on `sqlite` dialect",
                    operator.as_str()
                ))),
            }
        }
        FilterOperator::Imatch => {
            let val = first_value(values, operator)?.to_owned();
            let p = state.push_bind(BindValue::String(val));
            match dialect {
                DbDialect::Postgres => Ok(format!("{col_ref} ~* {p}")),
                DbDialect::Mysql => Ok(format!("LOWER({col_ref}) REGEXP LOWER({p})")),
                DbDialect::Sqlite => Err(invalid_request(
                    "Operator `imatch` is not supported on `sqlite` dialect",
                )),
            }
        }
        FilterOperator::Gt => compile_cmp(col_ref, ">", col_type, values, operator, state),
        FilterOperator::Gte => compile_cmp(col_ref, ">=", col_type, values, operator, state),
        FilterOperator::Lt => compile_cmp(col_ref, "<", col_type, values, operator, state),
        FilterOperator::Lte => compile_cmp(col_ref, "<=", col_type, values, operator, state),
        FilterOperator::Between => compile_between(col_ref, false, col_type, values, state),
        FilterOperator::NotBetween => compile_between(col_ref, true, col_type, values, state),
        FilterOperator::DateEq => compile_date_cmp(col_ref, "=", values, operator, state),
        FilterOperator::DateNeq => compile_date_cmp(col_ref, "<>", values, operator, state),
        FilterOperator::DateGt => compile_date_cmp(col_ref, ">", values, operator, state),
        FilterOperator::DateGte => compile_date_cmp(col_ref, ">=", values, operator, state),
        FilterOperator::DateLt => compile_date_cmp(col_ref, "<", values, operator, state),
        FilterOperator::DateLte => compile_date_cmp(col_ref, "<=", values, operator, state),
        FilterOperator::Fts => compile_pg_fts(col_ref, "to_tsquery", values, operator, state),
        FilterOperator::Plfts => {
            compile_pg_fts(col_ref, "plainto_tsquery", values, operator, state)
        }
        FilterOperator::Phfts => {
            compile_pg_fts(col_ref, "phraseto_tsquery", values, operator, state)
        }
        FilterOperator::Wfts => {
            compile_pg_fts(col_ref, "websearch_to_tsquery", values, operator, state)
        }
        FilterOperator::Cs => compile_pg_infix(col_ref, "@>", values, operator, state),
        FilterOperator::Cd => compile_pg_infix(col_ref, "<@", values, operator, state),
        FilterOperator::Ov => compile_pg_infix(col_ref, "&&", values, operator, state),
        FilterOperator::Sl => compile_pg_infix(col_ref, "<<", values, operator, state),
        FilterOperator::Sr => compile_pg_infix(col_ref, ">>", values, operator, state),
        FilterOperator::Nxl => compile_pg_infix(col_ref, "&<", values, operator, state),
        FilterOperator::Nxr => compile_pg_infix(col_ref, "&>", values, operator, state),
        FilterOperator::Adj => compile_pg_infix(col_ref, "-|-", values, operator, state),
    }
}

#[allow(clippy::result_large_err)]
fn first_value(values: &[String], operator: FilterOperator) -> Result<&String, SpApiError> {
    values.first().ok_or_else(|| {
        invalid_request(format!(
            "Operator `{}` requires at least one value",
            operator.as_str()
        ))
    })
}

/// `like` / `contains` / `not_like` pattern: a contains search, as PHP binds it
/// (`'%' . $value . '%'`). The value is used as given: `*` is a literal, `%` / `_` stay
/// wildcards and nothing is escaped (PHP does not escape either).
pub(crate) fn contains_pattern(raw: &str) -> String {
    format!("%{raw}%")
}

/// `ilike` pattern (also under `not.`): PHP `applyCaseInsensitiveLike`,
/// `'%' . str_replace('*', '%', $value) . '%'`.
pub(crate) fn ilike_pattern(raw: &str) -> String {
    contains_pattern(&raw.replace('*', "%"))
}

#[allow(clippy::result_large_err)]
fn compile_cmp(
    col_ref: &str,
    sql_op: &str,
    col_type: Option<ColumnType>,
    values: &[String],
    operator: FilterOperator,
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    let val = first_value(values, operator)?;
    let p = push_typed(val, col_type, state)?;
    Ok(format!("{col_ref} {sql_op} {p}"))
}

#[allow(clippy::result_large_err)]
fn compile_between(
    col_ref: &str,
    negated: bool,
    col_type: Option<ColumnType>,
    values: &[String],
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    if values.len() != 2 {
        return Err(invalid_request(format!(
            "BETWEEN operator requires 2 values, got {}",
            values.len()
        )));
    }
    let p1 = push_typed(&values[0], col_type, state)?;
    let p2 = push_typed(&values[1], col_type, state)?;
    if negated {
        Ok(format!("{col_ref} NOT BETWEEN {p1} AND {p2}"))
    } else {
        Ok(format!("{col_ref} BETWEEN {p1} AND {p2}"))
    }
}

#[allow(clippy::result_large_err)]
fn compile_date_cmp(
    col_ref: &str,
    sql_op: &str,
    values: &[String],
    operator: FilterOperator,
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    // Bind the value's date (its validated `YYYY-MM-DD` prefix), not the raw text: SQLite's
    // `DATE()` would apply a time and offset in it, and an invalid date must be a 422, not a
    // database error. The in-memory evaluator compares the same prefix.
    let raw = first_value(values, operator)?;
    let date = datetime::date_prefix(raw.trim())
        .ok_or_else(|| invalid_request(format!("Invalid date filter value `{raw}`")))?;
    let p = state.push_bind(BindValue::String(date.to_owned()));
    Ok(format!("DATE({col_ref}) {sql_op} DATE({p})"))
}

#[allow(clippy::result_large_err)]
fn compile_pg_fts(
    col_ref: &str,
    tsquery_fn: &str,
    values: &[String],
    operator: FilterOperator,
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    let val = first_value(values, operator)?.to_owned();
    let p = state.push_bind(BindValue::String(val));
    Ok(format!("to_tsvector({col_ref}) @@ {tsquery_fn}({p})"))
}

#[allow(clippy::result_large_err)]
fn compile_pg_infix(
    col_ref: &str,
    sql_op: &str,
    values: &[String],
    operator: FilterOperator,
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    let val = first_value(values, operator)?.to_owned();
    let p = state.push_bind(BindValue::String(val));
    Ok(format!("{col_ref} {sql_op} {p}"))
}

#[allow(clippy::result_large_err)]
fn push_typed_list(
    values: &[String],
    col_type: Option<ColumnType>,
    state: &mut CompilerState<'_>,
) -> Result<Vec<String>, SpApiError> {
    if values.is_empty() {
        return Err(invalid_request("Filter value list cannot be empty"));
    }
    let mut placeholders = Vec::with_capacity(values.len());
    for v in values {
        placeholders.push(push_typed(v, col_type, state)?);
    }
    Ok(placeholders)
}

#[allow(clippy::result_large_err)]
fn push_typed(
    raw: &str,
    col_type: Option<ColumnType>,
    state: &mut CompilerState<'_>,
) -> Result<String, SpApiError> {
    let bind = coerce_bind_value(raw, col_type, state.ctx.dialect)?;
    let cast = text_bind_cast(state.ctx.dialect, &bind, col_type);
    Ok(format!("{}{cast}", state.push_bind(bind)))
}

/// The cast a PostgreSQL placeholder needs when a text value is bound for a column that is not
/// text: PostgreSQL has no `timestamptz = text`, `uuid = text` or `bigint = text` operator, so
/// an uncast text parameter fails at execution (`42883`). Other dialects compare text with the
/// column's type themselves, so they get no cast.
pub(crate) fn text_bind_cast(
    dialect: DbDialect,
    bind: &BindValue,
    col_type: Option<ColumnType>,
) -> &'static str {
    if dialect != DbDialect::Postgres || !matches!(bind, BindValue::String(_)) {
        return "";
    }
    match col_type {
        Some(ColumnType::DateTime) => "::timestamptz",
        Some(ColumnType::Date) => "::date",
        Some(ColumnType::Uuid) => "::uuid",
        Some(ColumnType::Integer | ColumnType::BigInt) => "::bigint",
        // A `numeric` read back as text (`"7.00"`) is the cursor value of a decimal column.
        Some(ColumnType::Decimal) => "::numeric",
        Some(ColumnType::Float) => "::double precision",
        _ => "",
    }
}

#[allow(clippy::result_large_err)]
pub(crate) fn coerce_bind_value(
    raw: &str,
    col_type: Option<ColumnType>,
    dialect: DbDialect,
) -> Result<BindValue, SpApiError> {
    match col_type {
        Some(ColumnType::Integer | ColumnType::BigInt) => raw
            .parse::<i64>()
            .map(BindValue::Int)
            .map_err(|_| invalid_request(format!("Invalid integer filter value `{raw}`"))),
        Some(ColumnType::Float | ColumnType::Decimal) => {
            let v = raw
                .parse::<f64>()
                .map_err(|_| invalid_request(format!("Invalid numeric filter value `{raw}`")))?;
            if !v.is_finite() {
                return Err(invalid_request(format!(
                    "Invalid numeric filter value `{raw}`"
                )));
            }
            Ok(BindValue::Float(v))
        }
        Some(ColumnType::Boolean) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" => Ok(BindValue::Bool(true)),
            "false" | "0" => Ok(BindValue::Bool(false)),
            _ => Err(invalid_request(format!(
                "Invalid boolean filter value `{raw}`"
            ))),
        },
        // Bound as an instant in UTC text, the way the database casts the string: offsets
        // apply, no offset is UTC, a bare date is midnight (SPAPI-67). The text is in the
        // dialect's form (SPAPI-68): SQLite compares it with the stored text.
        Some(ColumnType::DateTime) => datetime::normalize_for(raw, dialect)
            .map(BindValue::String)
            .ok_or_else(|| invalid_request(format!("Invalid datetime filter value `{raw}`"))),
        _ => Ok(BindValue::String(raw.to_owned())),
    }
}
