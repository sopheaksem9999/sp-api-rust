use crate::auth::own_records::OwnRecordsScopes;
use crate::error::{HttpErrorCode, SpApiError};
use crate::query::catalog::DbDialect;
use crate::query::compiler::{BindValue, CompiledWhere};
use crate::schema::{RelationKind, TableRegistry, TableSchema};

/// Soft-delete visibility mode for list and aggregate queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrashedMode {
    /// Exclude soft-deleted rows (`deleted_at IS NULL`) when `schema.soft_deletes` is enabled.
    #[default]
    Active,
    /// Include both active and soft-deleted rows.
    With,
    /// Include only soft-deleted rows (`deleted_at IS NOT NULL`).
    Only,
}

/// Parse the `trashed` query parameter into a [`TrashedMode`].
#[allow(clippy::result_large_err)]
pub fn parse_trashed(
    trashed: Option<&str>,
    schema: &TableSchema,
) -> Result<TrashedMode, SpApiError> {
    let Some(raw) = trashed.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(TrashedMode::Active);
    };

    match raw.to_ascii_lowercase().as_str() {
        "with" => {
            if !schema.soft_deletes {
                return Err(invalid_request(format!(
                    "Soft deletes are not enabled on table `{}`",
                    schema.name
                )));
            }
            Ok(TrashedMode::With)
        }
        "only" => {
            if !schema.soft_deletes {
                return Err(invalid_request(format!(
                    "Soft deletes are not enabled on table `{}`",
                    schema.name
                )));
            }
            Ok(TrashedMode::Only)
        }
        _ => Err(invalid_request(format!(
            "Invalid `trashed` value `{raw}`; expected `with` or `only`"
        ))),
    }
}

/// Return the SQL soft-delete predicate for a [`TrashedMode`] and [`TableSchema`], if applicable.
pub const fn trashed_clause(mode: TrashedMode, schema: &TableSchema) -> Option<&'static str> {
    if !schema.soft_deletes {
        return None;
    }
    match mode {
        TrashedMode::Active => Some("deleted_at IS NULL"),
        TrashedMode::With => None,
        TrashedMode::Only => Some("deleted_at IS NOT NULL"),
    }
}

/// Supported SQL aggregate functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggregateFunc {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

impl AggregateFunc {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Sum => "sum",
            Self::Avg => "avg",
            Self::Min => "min",
            Self::Max => "max",
        }
    }

    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Count => "COUNT",
            Self::Sum => "SUM",
            Self::Avg => "AVG",
            Self::Min => "MIN",
            Self::Max => "MAX",
        }
    }
}

/// A single aggregate projection item (e.g. `SUM(total) AS sum_total` or `COUNT(*) AS count`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateItem {
    pub func: AggregateFunc,
    pub column: Option<String>,
    pub alias: String,
}

/// Parsed `aggregate` and `group_by` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateSpec {
    pub items: Vec<AggregateItem>,
    pub group_by: Vec<String>,
}

/// Parse `aggregate` (e.g. `count,sum:total`) and `group_by` (e.g. `status`) against `schema`.
#[allow(clippy::result_large_err)]
pub fn parse_aggregate(
    aggregate: Option<&str>,
    group_by: Option<&str>,
    schema: &TableSchema,
) -> Result<Option<AggregateSpec>, SpApiError> {
    let agg_raw = aggregate.map(str::trim).filter(|s| !s.is_empty());
    let gb_raw = group_by.map(str::trim).filter(|s| !s.is_empty());

    let Some(agg_str) = agg_raw else {
        if gb_raw.is_some() {
            return Err(invalid_request(
                "`group_by` cannot be used without `aggregate`",
            ));
        }
        return Ok(None);
    };

    let mut items = Vec::new();
    for raw_item in agg_str.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            return Err(invalid_request("Empty item in `aggregate` parameter"));
        }
        items.push(parse_aggregate_item(item, schema)?);
    }

    let mut parsed_group_by = Vec::new();
    if let Some(gb_str) = gb_raw {
        for raw_col in gb_str.split(',') {
            let col = raw_col.trim();
            if col.is_empty() {
                return Err(invalid_request("Empty column in `group_by` parameter"));
            }
            // A group key comes back in the result rows: grouping on a hidden column leaks it.
            if schema.is_hidden_column(col) {
                return Err(invalid_request(format!(
                    "Column `{col}` is hidden and cannot be grouped on table `{}`",
                    schema.name
                )));
            }
            if !schema.columns.contains_key(col) {
                return Err(invalid_request(format!(
                    "Unknown `group_by` column `{col}` on table `{}`",
                    schema.name
                )));
            }
            if !parsed_group_by.iter().any(|c| c == col) {
                parsed_group_by.push(col.to_owned());
            }
        }
    }

    Ok(Some(AggregateSpec {
        items,
        group_by: parsed_group_by,
    }))
}

#[allow(clippy::result_large_err)]
fn parse_aggregate_item(item: &str, schema: &TableSchema) -> Result<AggregateItem, SpApiError> {
    match item.split_once(':') {
        None => {
            let func_lower = item.to_ascii_lowercase();
            match func_lower.as_str() {
                "count" => Ok(AggregateItem {
                    func: AggregateFunc::Count,
                    column: None,
                    alias: "count".to_owned(),
                }),
                "sum" | "avg" | "min" | "max" => Err(invalid_request(format!(
                    "Aggregate function `{func_lower}` requires a column (e.g. `{func_lower}:column`)"
                ))),
                _ => Err(invalid_request(format!(
                    "Unknown aggregate function `{item}`"
                ))),
            }
        }
        Some((raw_func, raw_col)) => {
            let func_lower = raw_func.trim().to_ascii_lowercase();
            let col = raw_col.trim();
            let func = match func_lower.as_str() {
                "count" => AggregateFunc::Count,
                "sum" => AggregateFunc::Sum,
                "avg" => AggregateFunc::Avg,
                "min" => AggregateFunc::Min,
                "max" => AggregateFunc::Max,
                _ => {
                    return Err(invalid_request(format!(
                        "Unknown aggregate function `{}`",
                        raw_func.trim()
                    )));
                }
            };

            if col.is_empty() {
                return Err(invalid_request(format!(
                    "Aggregate function `{func_lower}` requires a column name"
                )));
            }

            // `min`/`max`/`sum` return the value and `count` its non-null count: an aggregate over
            // a hidden column would make the endpoint an oracle for it.
            if schema.is_hidden_column(col) {
                return Err(invalid_request(format!(
                    "Column `{col}` is hidden and cannot be aggregated on table `{}`",
                    schema.name
                )));
            }
            if !schema.columns.contains_key(col) {
                return Err(invalid_request(format!(
                    "Unknown aggregate column `{col}` on table `{}`",
                    schema.name
                )));
            }

            Ok(AggregateItem {
                func,
                column: Some(col.to_owned()),
                alias: format!("{}_{}", func.as_str(), col),
            })
        }
    }
}

/// Compile an [`AggregateSpec`] into a parameterized `SELECT ... FROM <table> [WHERE ...] [GROUP BY ...]` query.
pub fn compile_aggregate_select(
    spec: &AggregateSpec,
    table: &str,
    where_clause: Option<&CompiledWhere>,
    _dialect: DbDialect,
) -> CompiledWhere {
    let mut projections = Vec::with_capacity(spec.group_by.len() + spec.items.len());
    for col in &spec.group_by {
        projections.push(col.clone());
    }
    for item in &spec.items {
        let expr = match &item.column {
            Some(col) => format!("{}({col}) AS {}", item.func.as_sql(), item.alias),
            None => format!("COUNT(*) AS {}", item.alias),
        };
        projections.push(expr);
    }

    let mut sql = format!("SELECT {} FROM {table}", projections.join(", "));
    let mut binds = Vec::new();

    if let Some(wc) = where_clause
        && !wc.sql.trim().is_empty()
    {
        sql.push_str(" WHERE ");
        sql.push_str(&wc.sql);
        binds.extend(wc.binds.iter().cloned());
    }

    if !spec.group_by.is_empty() {
        sql.push_str(" GROUP BY ");
        sql.push_str(&spec.group_by.join(", "));
    }

    CompiledWhere { sql, binds }
}

/// Compiler for `search` and `s` (full-text) query parameters against `schema.searchable`.
pub struct SearchSpec;

impl SearchSpec {
    /// Compile `search` and/or `s` into a parameterized [`CompiledWhere`] predicate.
    #[allow(clippy::result_large_err)]
    pub fn compile_search(
        search: Option<&str>,
        s: Option<&str>,
        schema: &TableSchema,
        registry: Option<&TableRegistry>,
        dialect: DbDialect,
        tenant_enabled: bool,
        tenant_id: Option<&str>,
    ) -> Result<Option<CompiledWhere>, SpApiError> {
        compile_search(
            search,
            s,
            schema,
            registry,
            dialect,
            tenant_enabled,
            tenant_id,
            None,
        )
    }

    /// [`Self::compile_search`] for a caller with own-records restrictions: a search through a
    /// relation into a restricted table only matches that table's rows the caller can read, as a
    /// relation filter does (a user must not learn about, or match on, records they cannot see).
    #[allow(clippy::result_large_err, clippy::too_many_arguments)]
    pub fn compile_search_scoped(
        search: Option<&str>,
        s: Option<&str>,
        schema: &TableSchema,
        registry: Option<&TableRegistry>,
        dialect: DbDialect,
        tenant_enabled: bool,
        tenant_id: Option<&str>,
        own_records: Option<&OwnRecordsScopes>,
    ) -> Result<Option<CompiledWhere>, SpApiError> {
        compile_search(
            search,
            s,
            schema,
            registry,
            dialect,
            tenant_enabled,
            tenant_id,
            own_records,
        )
    }
}

/// Compile `search` and/or `s` into a parameterized [`CompiledWhere`] predicate.
#[allow(clippy::result_large_err, clippy::too_many_arguments)]
pub fn compile_search(
    search: Option<&str>,
    s: Option<&str>,
    schema: &TableSchema,
    registry: Option<&TableRegistry>,
    dialect: DbDialect,
    tenant_enabled: bool,
    tenant_id: Option<&str>,
    own_records: Option<&OwnRecordsScopes>,
) -> Result<Option<CompiledWhere>, SpApiError> {
    let search_term = search.map(str::trim).filter(|v| !v.is_empty());
    let fts_term = s.map(str::trim).filter(|v| !v.is_empty());

    if search_term.is_none() && fts_term.is_none() {
        return Ok(None);
    }

    if schema.searchable.is_empty() {
        return Err(invalid_request(format!(
            "Table `{}` has no searchable columns configured",
            schema.name
        )));
    }
    ensure_searchable_columns_visible(schema, registry)?;

    let mut binds = Vec::new();
    let mut parts = Vec::new();

    if let Some(term) = search_term {
        parts.push(compile_like_search(
            term,
            schema,
            registry,
            dialect,
            tenant_enabled,
            tenant_id,
            own_records,
            &mut binds,
        )?);
    }

    if let Some(term) = fts_term {
        let sql = match dialect {
            DbDialect::Postgres => compile_postgres_fts(
                term,
                schema,
                registry,
                tenant_enabled,
                tenant_id,
                own_records,
                &mut binds,
            )?,
            DbDialect::Mysql | DbDialect::Sqlite => compile_like_search(
                term,
                schema,
                registry,
                dialect,
                tenant_enabled,
                tenant_id,
                own_records,
                &mut binds,
            )?,
        };
        parts.push(sql);
    }

    let sql = if parts.len() == 1 {
        parts.into_iter().next().unwrap_or_default()
    } else {
        format!("({})", parts.join(" AND "))
    };

    Ok(Some(CompiledWhere { sql, binds }))
}

/// A search over a hidden column (direct, or `relation.column` into a table that hides it) is
/// an oracle for its value: reject it like a hidden filter. The column comes from the table's
/// `searchable` config, not the request, so the message does not name it.
#[allow(clippy::result_large_err)]
fn ensure_searchable_columns_visible(
    schema: &TableSchema,
    registry: Option<&TableRegistry>,
) -> Result<(), SpApiError> {
    // A relation column's visibility is the target table's: without a registry it cannot be
    // checked, so a relation searchable column fails closed (as an unreadable one would).
    if registry.is_none() && schema.searchable.iter().any(|spec| spec.contains('.')) {
        return Err(invalid_request(format!(
            "Search is not available on table `{}`: a relation searchable column cannot be verified without a table registry",
            schema.name
        )));
    }
    let hidden = schema
        .searchable
        .iter()
        .any(|spec| match spec.split_once('.') {
            None => schema.is_hidden_column(spec),
            Some((rel_name, rel_col)) => schema
                .relations
                .get(rel_name)
                .and_then(|rel| registry?.get(&rel.target_table).ok())
                .is_some_and(|target| target.is_hidden_column(rel_col)),
        });
    if hidden {
        return Err(invalid_request(format!(
            "Search is not available on table `{}`: a searchable column is hidden",
            schema.name
        )));
    }
    Ok(())
}

#[allow(clippy::result_large_err, clippy::too_many_arguments)]
fn compile_like_search(
    term: &str,
    schema: &TableSchema,
    registry: Option<&TableRegistry>,
    dialect: DbDialect,
    tenant_enabled: bool,
    tenant_id: Option<&str>,
    own_records: Option<&OwnRecordsScopes>,
    binds: &mut Vec<BindValue>,
) -> Result<String, SpApiError> {
    let pattern = format!("%{term}%");
    let mut predicates = Vec::with_capacity(schema.searchable.len());

    for col_spec in &schema.searchable {
        if let Some((rel_name, rel_col)) = col_spec.split_once('.') {
            let pred = compile_relation_search(
                rel_name,
                rel_col,
                schema,
                registry,
                tenant_enabled,
                tenant_id,
                own_records,
                |qualified_col, binds| {
                    let placeholder = push_bind(binds, BindValue::String(pattern.clone()), dialect);
                    format_like_pred(qualified_col, &placeholder, dialect)
                },
                binds,
                dialect,
            )?;
            predicates.push(pred);
        } else {
            let placeholder = push_bind(binds, BindValue::String(pattern.clone()), dialect);
            predicates.push(format_like_pred(col_spec, &placeholder, dialect));
        }
    }

    Ok(join_or(predicates))
}

#[allow(clippy::result_large_err)]
fn compile_postgres_fts(
    term: &str,
    schema: &TableSchema,
    registry: Option<&TableRegistry>,
    tenant_enabled: bool,
    tenant_id: Option<&str>,
    own_records: Option<&OwnRecordsScopes>,
    binds: &mut Vec<BindValue>,
) -> Result<String, SpApiError> {
    let mut direct_cols = Vec::new();
    let mut relation_cols = Vec::new();

    for col_spec in &schema.searchable {
        if let Some((rel_name, rel_col)) = col_spec.split_once('.') {
            relation_cols.push((rel_name, rel_col));
        } else {
            direct_cols.push(col_spec.as_str());
        }
    }

    let mut predicates = Vec::new();

    if !direct_cols.is_empty() {
        let doc_expr = direct_cols
            .iter()
            .map(|c| format!("coalesce({c}, '')"))
            .collect::<Vec<_>>()
            .join(" || ' ' || ");
        let placeholder = push_bind(
            binds,
            BindValue::String(term.to_owned()),
            DbDialect::Postgres,
        );
        predicates.push(format!(
            "to_tsvector('simple', {doc_expr}) @@ websearch_to_tsquery('simple', {placeholder})"
        ));
    }

    for (rel_name, rel_col) in relation_cols {
        let pred = compile_relation_search(
            rel_name,
            rel_col,
            schema,
            registry,
            tenant_enabled,
            tenant_id,
            own_records,
            |qualified_col, binds| {
                let placeholder = push_bind(
                    binds,
                    BindValue::String(term.to_owned()),
                    DbDialect::Postgres,
                );
                format!(
                    "to_tsvector('simple', coalesce({qualified_col}, '')) @@ websearch_to_tsquery('simple', {placeholder})"
                )
            },
            binds,
            DbDialect::Postgres,
        )?;
        predicates.push(pred);
    }

    Ok(join_or(predicates))
}

#[allow(clippy::result_large_err, clippy::too_many_arguments)]
fn compile_relation_search<F>(
    rel_name: &str,
    rel_col: &str,
    root_schema: &TableSchema,
    registry: Option<&TableRegistry>,
    tenant_enabled: bool,
    tenant_id: Option<&str>,
    own_records: Option<&OwnRecordsScopes>,
    build_inner_pred: F,
    binds: &mut Vec<BindValue>,
    dialect: DbDialect,
) -> Result<String, SpApiError>
where
    F: FnOnce(&str, &mut Vec<BindValue>) -> String,
{
    let rel = root_schema
        .relations
        .get(rel_name)
        .ok_or_else(|| invalid_request(format!("Unknown relation `{rel_name}`")))?;

    let target_schema = match registry {
        Some(reg) => Some(reg.get(&rel.target_table).map_err(|_| {
            invalid_request(format!(
                "Relation `{rel_name}` references unknown table `{}`",
                rel.target_table
            ))
        })?),
        None => None,
    };

    let target_has_tenant = target_schema.is_some_and(|s| s.tenant_column.is_some());
    if tenant_enabled
        && tenant_id.is_none()
        && (root_schema.tenant_column.is_some() || target_has_tenant)
    {
        return Err(invalid_request(format!(
            "Tenant ID is required when searching on relation `{rel_name}`"
        )));
    }

    if let Some(target) = target_schema
        && !target.columns.contains_key(rel_col)
    {
        return Err(invalid_request(format!(
            "Unknown searchable column `{rel_col}` on relation `{rel_name}`"
        )));
    }

    let rel_alias = format!("_rel_{rel_name}");
    let (target_join_col, outer_join_col) = match rel.kind {
        RelationKind::BelongsTo => (&rel.owner_key, &rel.foreign_key),
        RelationKind::HasMany
        | RelationKind::BelongsToMany
        | RelationKind::HasManyThrough
        | RelationKind::MorphToMany
        | RelationKind::MorphHasMany => (&rel.foreign_key, &rel.owner_key),
    };

    let qualified_col = format!("{rel_alias}.{rel_col}");
    let inner_pred = build_inner_pred(&qualified_col, binds);

    let mut clauses = vec![
        format!(
            "{rel_alias}.{target_join_col} = {}.{}",
            root_schema.name, outer_join_col
        ),
        inner_pred,
    ];

    if tenant_enabled
        && let Some(tid) = tenant_id
        && let Some(target_tenant_col) = target_schema.and_then(|s| s.tenant_column.as_deref())
    {
        let placeholder = push_bind(binds, BindValue::String(tid.to_owned()), dialect);
        clauses.push(format!("{rel_alias}.{target_tenant_col} = {placeholder}"));
    }

    // The same own-records restriction a relation filter applies: the search must not match
    // (or reveal) records through a related row the caller cannot read.
    if let Some(scope) = own_records.and_then(|scopes| scopes.get(&rel.target_table)) {
        let placeholder = push_bind(binds, scope.bind_value(), dialect);
        clauses.push(format!("{rel_alias}.{} = {placeholder}", scope.column));
    }

    Ok(format!(
        "EXISTS (SELECT 1 FROM {} AS {rel_alias} WHERE {})",
        rel.target_table,
        clauses.join(" AND ")
    ))
}

fn format_like_pred(col: &str, placeholder: &str, dialect: DbDialect) -> String {
    match dialect {
        DbDialect::Postgres => format!("{col} ILIKE {placeholder}"),
        DbDialect::Mysql | DbDialect::Sqlite => format!("LOWER({col}) LIKE LOWER({placeholder})"),
    }
}

fn join_or(predicates: Vec<String>) -> String {
    if predicates.len() == 1 {
        predicates.into_iter().next().unwrap_or_default()
    } else {
        format!("({})", predicates.join(" OR "))
    }
}

fn push_bind(binds: &mut Vec<BindValue>, value: BindValue, dialect: DbDialect) -> String {
    binds.push(value);
    match dialect {
        DbDialect::Postgres => format!("${}", binds.len()),
        DbDialect::Mysql | DbDialect::Sqlite => "?".to_owned(),
    }
}

fn invalid_request(message: impl Into<String>) -> SpApiError {
    SpApiError::new(422, HttpErrorCode::InvalidRequest, message)
}
