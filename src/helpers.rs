use crate::auth::own_records::{OwnRecordsScope, OwnRecordsScopes};
use crate::error::{HttpErrorCode, SpApiError};
use crate::query::aggregates::{
    AggregateSpec, SearchSpec, TrashedMode, parse_aggregate, parse_trashed, trashed_clause,
};
use crate::query::catalog::DbDialect;
use crate::query::compiler::{BindValue, CompileContext, CompiledWhere, compile_where};
use crate::query::cursor::{
    CursorOptions, CursorPaginator, CursorQuery, boolean_like, parse_cursor_params,
};
use crate::query::parser::{FilterExpr, parse_query_filters};
use crate::query::relations::TenantScopedIncludes;
use crate::query::select::{SelectParser, SelectTree, SortSpec, parse_sort};
use crate::schema::{TableRegistry, TableSchema};

const RESERVED_QUERY_KEYS: &[&str] = &[
    "select",
    "with",
    "search",
    "s",
    "sortby",
    "order",
    "distinct",
    "trashed",
    "aggregate",
    "group_by",
    "cursor",
    "direction",
    "cursor_column",
    "per_page",
    "limit",
    "with_trashed",
    "only_trashed",
    "total",
    "skip_total",
    "add_total",
    "page",
];

/// The relation surface of a list request, parsed for syntax only (no schema, no registry):
/// the `select` / `with` include tree and the filter tree. A caller authorizes the relation
/// targets it names *before* [`apply_request_filters`] checks them against the schema, so
/// a caller without read access to a target never learns, through a `422`, which of its
/// columns or operators exist. Syntax errors still answer `422` first; they say nothing
/// about the schema.
#[allow(clippy::result_large_err)]
pub fn parse_relation_surface(
    params: &[(&str, &str)],
    dialect: DbDialect,
    max_depth: usize,
) -> Result<(SelectTree, Option<FilterExpr>), SpApiError> {
    let mut select_param: Option<&str> = None;
    let mut with_param: Option<&str> = None;
    let mut filter_params: Vec<(&str, &str)> = Vec::new();
    for &(raw_key, value) in params {
        match raw_key.trim() {
            "select" => select_param = Some(value),
            "with" => with_param = Some(value),
            "total" if !value.trim().is_empty() && boolean_like(value).is_none() => {
                filter_params.push((raw_key, value));
            }
            k if RESERVED_QUERY_KEYS.contains(&k) => {}
            _ => filter_params.push((raw_key, value)),
        }
    }
    Ok((
        SelectParser::parse(select_param, with_param, max_depth)?,
        parse_query_filters(&filter_params, dialect)?,
    ))
}

/// Fully parsed list/aggregate request query state produced by [`apply_request_filters`].
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedListQuery {
    pub select: SelectTree,
    pub sort: SortSpec,
    pub distinct: bool,
    pub trashed: TrashedMode,
    pub where_clause: Option<CompiledWhere>,
    /// The parsed request filter tree (filter params only: no search, tenant or trashed scope),
    /// kept for stores that cannot run `where_clause` (see [`crate::query::memory_eval`]).
    pub filter: Option<FilterExpr>,
    pub aggregate: Option<AggregateSpec>,
    /// The caller's own-records restriction on this table, already ANDed into
    /// `where_clause`; stores that evaluate `filter` in memory apply it to the base set.
    pub own_records: Option<OwnRecordsScope>,
}

/// Parse all SP API query parameters (`select`, `with`, `search`, `s`, `sortby`, `order`, `distinct`,
/// `trashed`, `aggregate`, `group_by`, and filter expressions) into a [`ParsedListQuery`].
#[allow(clippy::result_large_err)]
pub fn apply_request_filters(
    params: &[(&str, &str)],
    schema: &TableSchema,
    registry: Option<&TableRegistry>,
    dialect: DbDialect,
    max_depth: usize,
    tenant_enabled: bool,
    tenant_id: Option<&str>,
) -> Result<ParsedListQuery, SpApiError> {
    apply_request_filters_scoped(
        params,
        schema,
        registry,
        dialect,
        max_depth,
        tenant_enabled,
        tenant_id,
        None,
    )
}

/// [`apply_request_filters`] for a caller with own-records restrictions: the restriction of
/// `schema` is ANDed into the `WHERE` (after the tenant scope) and kept as
/// [`ParsedListQuery::own_records`], and relation filters into restricted tables only match
/// the caller's rows. `None` gives exactly [`apply_request_filters`].
#[allow(clippy::result_large_err, clippy::too_many_arguments)]
pub fn apply_request_filters_scoped(
    params: &[(&str, &str)],
    schema: &TableSchema,
    registry: Option<&TableRegistry>,
    dialect: DbDialect,
    max_depth: usize,
    tenant_enabled: bool,
    tenant_id: Option<&str>,
    own_records: Option<&OwnRecordsScopes>,
) -> Result<ParsedListQuery, SpApiError> {
    let mut select_param: Option<&str> = None;
    let mut with_param: Option<&str> = None;
    let mut search_param: Option<&str> = None;
    let mut fts_param: Option<&str> = None;
    let mut sortby_param: Option<&str> = None;
    let mut order_param: Option<&str> = None;
    let mut distinct_param: Option<&str> = None;
    let mut trashed_param: Option<&str> = None;
    let mut with_trashed = false;
    let mut only_trashed = false;
    let mut aggregate_param: Option<&str> = None;
    let mut group_by_param: Option<&str> = None;
    let mut filter_params: Vec<(&str, &str)> = Vec::new();

    for &(raw_key, value) in params {
        let key = raw_key.trim();
        match key {
            "select" => select_param = Some(value),
            "with" => with_param = Some(value),
            "search" => search_param = Some(value),
            "s" => fts_param = Some(value),
            "sortby" => sortby_param = Some(value),
            "order" => order_param = Some(value),
            "distinct" => distinct_param = Some(value),
            "trashed" => trashed_param = Some(value),
            // PHP's flags, which `@sokpheak/sp-laravel-api` sends for `trashed: 'with' | 'only'`.
            "with_trashed" => with_trashed = boolean_like(value).unwrap_or(false),
            "only_trashed" => only_trashed = boolean_like(value).unwrap_or(false),
            "aggregate" => aggregate_param = Some(value),
            "group_by" => group_by_param = Some(value),
            // `total` is the count flag only when boolean-like (PHP parity); otherwise it is
            // a filter on a `total` column (`total=gte.100`).
            "total" if !value.trim().is_empty() && boolean_like(value).is_none() => {
                filter_params.push((raw_key, value));
            }
            k if RESERVED_QUERY_KEYS.contains(&k) => {}
            _ => filter_params.push((raw_key, value)),
        }
    }

    if trashed_param.is_none() {
        trashed_param = if only_trashed {
            Some("only")
        } else if with_trashed {
            Some("with")
        } else {
            None
        };
    }

    let select = SelectParser::parse(select_param, with_param, max_depth)?;
    if !schema.columns.is_empty() {
        for col in &select.columns {
            if !schema.columns.contains_key(col) {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    format!("Unknown column `{col}` on table `{}`", schema.name),
                ));
            }
        }
    }
    if let Some(reg) = registry {
        TenantScopedIncludes::validate(&select, schema, reg, tenant_enabled, tenant_id)?;
    }

    let sort = parse_sort(sortby_param, order_param, schema)?;
    let distinct = parse_distinct(distinct_param)?;
    let trashed = parse_trashed(trashed_param, schema)?;
    let aggregate = parse_aggregate(aggregate_param, group_by_param, schema)?;

    let filter = parse_query_filters(&filter_params, dialect)?;
    let filter_where = match &filter {
        Some(expr) => {
            let ctx = CompileContext {
                schema,
                registry,
                dialect,
                tenant_enabled,
                tenant_id,
                table_alias: None,
                own_records,
            };
            Some(compile_where(expr, &ctx)?)
        }
        None => None,
    };

    let search_where = SearchSpec::compile_search_scoped(
        search_param,
        fts_param,
        schema,
        registry,
        dialect,
        tenant_enabled,
        tenant_id,
        own_records,
    )?;

    let tenant_where = if tenant_enabled
        && let Some(tid) = tenant_id
        && let Some(ref tenant_col) = schema.tenant_column
    {
        let placeholder = match dialect {
            DbDialect::Postgres => "$1",
            DbDialect::Mysql | DbDialect::Sqlite => "?",
        };
        let bind = BindValue::String(tid.to_owned());
        let cast = crate::query::compiler::text_bind_cast(
            dialect,
            &bind,
            schema.columns.get(tenant_col).map(|c| c.col_type),
        );
        Some(CompiledWhere {
            sql: format!("{tenant_col} = {placeholder}{cast}"),
            binds: vec![bind],
        })
    } else {
        None
    };

    let trashed_where = trashed_clause(trashed, schema).map(|sql| CompiledWhere {
        sql: sql.to_owned(),
        binds: Vec::new(),
    });

    let own_scope = own_records
        .and_then(|scopes| scopes.get(&schema.name))
        .cloned();
    let own_where = own_scope
        .as_ref()
        .map(|scope| scope.sql_condition(Some(&schema.name), dialect, 0));

    let where_clause = merge_where_clauses(
        [
            filter_where,
            search_where,
            tenant_where,
            trashed_where,
            own_where,
        ],
        dialect,
    );

    Ok(ParsedListQuery {
        select,
        sort,
        distinct,
        trashed,
        where_clause,
        filter,
        aggregate,
        own_records: own_scope,
    })
}

/// Combined filter, sort, and keyset cursor pagination plan produced by [`paginate_query`].
#[derive(Debug, Clone, PartialEq)]
pub struct PaginatedQueryPlan {
    pub list_query: ParsedListQuery,
    pub cursor_query: CursorQuery,
    pub where_clause: Option<CompiledWhere>,
    pub order_by: String,
    pub limit: u32,
}

/// Combine [`apply_request_filters`], [`parse_cursor_params`], and [`CursorPaginator::compile_keyset`],
/// merging filter `WHERE` and keyset `WHERE` with sequential `$1..$N` re-indexing for Postgres.
#[allow(clippy::result_large_err, clippy::too_many_arguments)]
pub fn paginate_query(
    params: &[(&str, &str)],
    schema: &TableSchema,
    registry: Option<&TableRegistry>,
    dialect: DbDialect,
    max_depth: usize,
    tenant_enabled: bool,
    tenant_id: Option<&str>,
    cursor_opts: &CursorOptions,
) -> Result<PaginatedQueryPlan, SpApiError> {
    paginate_query_scoped(
        params,
        schema,
        registry,
        dialect,
        max_depth,
        tenant_enabled,
        tenant_id,
        cursor_opts,
        None,
    )
}

/// [`paginate_query`] with the caller's own-records restrictions (see
/// [`apply_request_filters_scoped`]). The keyset, `total` and last-page boundary all read the
/// restricted set, so a cursor never reaches a row the caller does not own.
#[allow(clippy::result_large_err, clippy::too_many_arguments)]
pub fn paginate_query_scoped(
    params: &[(&str, &str)],
    schema: &TableSchema,
    registry: Option<&TableRegistry>,
    dialect: DbDialect,
    max_depth: usize,
    tenant_enabled: bool,
    tenant_id: Option<&str>,
    cursor_opts: &CursorOptions,
    own_records: Option<&OwnRecordsScopes>,
) -> Result<PaginatedQueryPlan, SpApiError> {
    let list_query = apply_request_filters_scoped(
        params,
        schema,
        registry,
        dialect,
        max_depth,
        tenant_enabled,
        tenant_id,
        own_records,
    )?;
    let cursor_query = parse_cursor_params(params, &list_query.sort, schema, cursor_opts)?;
    let sql_plan =
        CursorPaginator::compile_keyset(&cursor_query, &list_query.sort, schema, dialect)?;
    let where_clause = merge_where_clauses(
        [list_query.where_clause.clone(), sql_plan.where_clause],
        dialect,
    );

    Ok(PaginatedQueryPlan {
        list_query,
        cursor_query,
        where_clause,
        order_by: sql_plan.order_by,
        limit: sql_plan.limit,
    })
}

#[allow(clippy::result_large_err)]
fn parse_distinct(raw: Option<&str>) -> Result<bool, SpApiError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };

    match val.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(SpApiError::new(
            422,
            HttpErrorCode::InvalidRequest,
            format!("Invalid `distinct` value `{val}`; expected boolean"),
        )),
    }
}

fn merge_where_clauses<const N: usize>(
    clauses: [Option<CompiledWhere>; N],
    dialect: DbDialect,
) -> Option<CompiledWhere> {
    let mut sql_parts = Vec::new();
    let mut binds = Vec::new();

    for clause in clauses.into_iter().flatten() {
        if clause.sql.trim().is_empty() {
            continue;
        }
        let shifted_sql = match dialect {
            DbDialect::Postgres => shift_postgres_placeholders(&clause.sql, binds.len()),
            DbDialect::Mysql | DbDialect::Sqlite => clause.sql,
        };
        sql_parts.push(shifted_sql);
        binds.extend(clause.binds);
    }

    if sql_parts.is_empty() {
        None
    } else {
        Some(CompiledWhere {
            sql: sql_parts.join(" AND "),
            binds,
        })
    }
}

fn shift_postgres_placeholders(sql: &str, offset: usize) -> String {
    if offset == 0 {
        return sql.to_owned();
    }

    let mut out = String::with_capacity(sql.len() + 8);
    let bytes = sql.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && let Ok(num) = sql[start..end].parse::<usize>()
            {
                out.push('$');
                out.push_str(&(num + offset).to_string());
                i = end;
                continue;
            }
        }

        let ch = sql[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}
