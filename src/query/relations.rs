use serde_json::Value;

use crate::auth::own_records::{OwnRecordsScope, owner_operand};
use crate::error::{HttpErrorCode, SpApiError};
use crate::query::catalog::DbDialect;
use crate::query::compiler::{BindValue, CompiledWhere, text_bind_cast};
use crate::query::select::SelectTree;
use crate::schema::{RelationDef, RelationKind, TableRegistry, TableSchema};

/// Validates included relations against the schema registry and tenant isolation rules.
pub struct TenantScopedIncludes;

impl TenantScopedIncludes {
    /// Recursively verify every relation in `tree` exists on its parent schema and that
    /// tenant-scoped target tables are not included without an active `tenant_id`.
    #[allow(clippy::result_large_err)]
    pub fn validate(
        tree: &SelectTree,
        root_schema: &TableSchema,
        registry: &TableRegistry,
        tenant_enabled: bool,
        tenant_id: Option<&str>,
    ) -> Result<(), SpApiError> {
        for (rel_name, child_tree) in &tree.relations {
            let rel = root_schema.relations.get(rel_name).ok_or_else(|| {
                invalid_request(format!(
                    "Unknown relation `{rel_name}` on table `{}`",
                    root_schema.name
                ))
            })?;

            let target_schema = registry.get(&rel.target_table).map_err(|_| {
                invalid_request(format!(
                    "Relation `{rel_name}` references unknown table `{}`",
                    rel.target_table
                ))
            })?;

            if tenant_enabled && tenant_id.is_none() && target_schema.tenant_column.is_some() {
                return Err(invalid_request(format!(
                    "Tenant ID is required when including tenant-scoped relation `{rel_name}`"
                )));
            }

            Self::validate(
                child_tree,
                target_schema,
                registry,
                tenant_enabled,
                tenant_id,
            )?;
        }

        Ok(())
    }
}

/// Compiles batched relation queries and strips hidden/soft-delete columns across nested JSON trees.
pub struct RelationLoader;

impl RelationLoader {
    /// Compile a batched `SELECT ... FROM <target> WHERE <join_col> IN (...)` query for a relation.
    #[allow(clippy::result_large_err)]
    pub fn compile_batch_query(
        rel: &RelationDef,
        target_schema: &TableSchema,
        select: &SelectTree,
        parent_ids: &[BindValue],
        dialect: DbDialect,
        tenant_id: Option<&str>,
    ) -> Result<CompiledWhere, SpApiError> {
        Self::compile_batch_query_scoped(
            rel,
            target_schema,
            select,
            parent_ids,
            dialect,
            tenant_id,
            None,
        )
    }

    /// [`Self::compile_batch_query`] restricted to the caller's own rows of the target table
    /// when `own_records` is set (PHP `OwnRecordsScope::apply` on the eager-load query).
    #[allow(clippy::result_large_err)]
    pub fn compile_batch_query_scoped(
        rel: &RelationDef,
        target_schema: &TableSchema,
        select: &SelectTree,
        parent_ids: &[BindValue],
        dialect: DbDialect,
        tenant_id: Option<&str>,
        own_records: Option<&OwnRecordsScope>,
    ) -> Result<CompiledWhere, SpApiError> {
        if parent_ids.is_empty() {
            return Err(invalid_request("parent_ids cannot be empty"));
        }

        let target_join_col = match rel.kind {
            RelationKind::BelongsTo => &rel.owner_key,
            RelationKind::HasMany
            | RelationKind::BelongsToMany
            | RelationKind::HasManyThrough
            | RelationKind::MorphToMany
            | RelationKind::MorphHasMany => &rel.foreign_key,
        };

        let select_cols = if select.include_all || select.columns.is_empty() {
            "*".to_owned()
        } else {
            let mut cols = Vec::with_capacity(select.columns.len() + 1);
            for col in &select.columns {
                if !target_schema.columns.contains_key(col) && col != &target_schema.primary_key {
                    return Err(invalid_request(format!(
                        "Unknown column `{col}` on table `{}`",
                        target_schema.name
                    )));
                }
                if !cols.contains(col) {
                    cols.push(col.clone());
                }
            }
            if !cols.iter().any(|c| c == target_join_col) {
                cols.push(target_join_col.clone());
            }
            cols.join(", ")
        };

        let mut binds = Vec::with_capacity(parent_ids.len() + 1);
        let mut placeholders = Vec::with_capacity(parent_ids.len());
        let join_type = target_schema
            .columns
            .get(target_join_col)
            .map(|c| c.col_type);
        for val in parent_ids {
            let cast = text_bind_cast(dialect, val, join_type);
            placeholders.push(format!(
                "{}{cast}",
                push_bind(&mut binds, val.clone(), dialect)
            ));
        }

        let mut clauses = vec![format!(
            "{target_join_col} IN ({})",
            placeholders.join(", ")
        )];

        if let Some(tid) = tenant_id
            && let Some(ref tenant_col) = target_schema.tenant_column
        {
            let bind = BindValue::String(tid.to_owned());
            let cast = text_bind_cast(
                dialect,
                &bind,
                target_schema.columns.get(tenant_col).map(|c| c.col_type),
            );
            let p = push_bind(&mut binds, bind, dialect);
            clauses.push(format!("{tenant_col} = {p}{cast}"));
        }

        if let Some(scope) = own_records {
            let bind = scope.bind_value();
            let column = owner_operand(&scope.column, &bind, scope.column_type, dialect);
            let p = push_bind(&mut binds, bind, dialect);
            clauses.push(format!("{column} = {p}"));
        }

        if target_schema.soft_deletes {
            clauses.push("deleted_at IS NULL".to_owned());
        }

        let sql = format!(
            "SELECT {select_cols} FROM {} WHERE {}",
            target_schema.name,
            clauses.join(" AND ")
        );

        Ok(CompiledWhere { sql, binds })
    }

    /// Recursively strip `hidden` columns (table-level and column-level) and `deleted_at`
    /// from a JSON record or array of records across all included relations in `tree`.
    pub fn strip_record_tree(
        value: Value,
        schema: &TableSchema,
        tree: &SelectTree,
        registry: &TableRegistry,
    ) -> Value {
        match value {
            Value::Array(items) => Value::Array(
                items
                    .into_iter()
                    .map(|item| Self::strip_record_tree(item, schema, tree, registry))
                    .collect(),
            ),
            Value::Object(mut map) => {
                for hidden_col in &schema.hidden {
                    map.remove(hidden_col);
                }
                for (col_name, col_def) in &schema.columns {
                    if col_def.hidden {
                        map.remove(col_name);
                    }
                }
                map.remove("deleted_at");

                for (rel_name, child_tree) in &tree.relations {
                    if let Some(rel_def) = schema.relations.get(rel_name)
                        && let Ok(target_schema) = registry.get(&rel_def.target_table)
                        && let Some(child_val) = map.remove(rel_name)
                    {
                        let stripped =
                            Self::strip_record_tree(child_val, target_schema, child_tree, registry);
                        map.insert(rel_name.clone(), stripped);
                    }
                }

                Value::Object(map)
            }
            other => other,
        }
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
