use std::collections::{BTreeMap, BTreeSet};

use crate::error::{HttpErrorCode, SpApiError};

/// Supported column data types in a dynamic [`TableSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    Integer,
    BigInt,
    Float,
    Decimal,
    Boolean,
    String,
    Text,
    Date,
    DateTime,
    Uuid,
    Json,
}

/// Primary key identifier type for a [`TableSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IdType {
    #[default]
    Integer,
    Uuid,
}

/// Supported relationship kinds between dynamic tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationKind {
    BelongsTo,
    HasMany,
    BelongsToMany,
    HasManyThrough,
    MorphToMany,
    MorphHasMany,
}

/// Relationship definition for a [`TableSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationDef {
    pub name: String,
    pub kind: RelationKind,
    pub target_table: String,
    pub foreign_key: String,
    pub owner_key: String,
    /// For `MorphHasMany`: `(type column, type value)` set on created children.
    pub morph_type: Option<(String, String)>,
}

impl RelationDef {
    pub fn new(
        name: impl Into<String>,
        kind: RelationKind,
        target_table: impl Into<String>,
        foreign_key: impl Into<String>,
        owner_key: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind,
            target_table: target_table.into(),
            foreign_key: foreign_key.into(),
            owner_key: owner_key.into(),
            morph_type: None,
        }
    }

    /// Sets the polymorphic type column and value for morph relations.
    pub fn morph_type(mut self, column: impl Into<String>, value: impl Into<String>) -> Self {
        self.morph_type = Some((column.into(), value.into()));
        self
    }
}

/// Column definition within a [`TableSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDef {
    pub name: String,
    pub col_type: ColumnType,
    pub nullable: bool,
    pub read_only: bool,
    pub hidden: bool,
}

impl ColumnDef {
    pub fn new(name: impl Into<String>, col_type: ColumnType) -> Self {
        Self {
            name: name.into(),
            col_type,
            nullable: true,
            read_only: false,
            hidden: false,
        }
    }

    pub fn nullable(mut self, nullable: bool) -> Self {
        self.nullable = nullable;
        self
    }

    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }
}

/// Trait implemented by model types that provide a base [`TableSchema`].
pub trait SpModelSchema {
    fn base_schema() -> TableSchema;
}

/// Schema metadata for a registered dynamic table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSchema {
    pub name: String,
    pub primary_key: String,
    pub id_type: IdType,
    pub tenant_column: Option<String>,
    pub version_column: Option<String>,
    pub columns: BTreeMap<String, ColumnDef>,
    pub searchable: BTreeSet<String>,
    pub filterable: BTreeSet<String>,
    pub sortable: BTreeSet<String>,
    pub hidden: BTreeSet<String>,
    pub relations: BTreeMap<String, RelationDef>,
    pub soft_deletes: bool,
    pub userstamps: bool,
    pub auth_read: bool,
    pub auth_write: bool,
}

impl TableSchema {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            primary_key: "id".to_owned(),
            id_type: IdType::Integer,
            tenant_column: None,
            version_column: None,
            columns: BTreeMap::new(),
            searchable: BTreeSet::new(),
            filterable: BTreeSet::new(),
            sortable: BTreeSet::new(),
            hidden: BTreeSet::new(),
            relations: BTreeMap::new(),
            soft_deletes: false,
            userstamps: false,
            auth_read: true,
            auth_write: true,
        }
    }

    pub fn primary_key(mut self, pk: impl Into<String>) -> Self {
        self.primary_key = pk.into();
        self
    }

    pub fn id_type(mut self, id_type: IdType) -> Self {
        self.id_type = id_type;
        self
    }

    pub fn column(mut self, col: ColumnDef) -> Self {
        self.columns.insert(col.name.clone(), col);
        self
    }

    pub fn tenant(mut self, col: impl Into<String>) -> Self {
        self.tenant_column = Some(col.into());
        self
    }

    pub fn version_column(mut self, col: impl Into<String>) -> Self {
        self.version_column = Some(col.into());
        self
    }

    pub fn searchable<I, S>(mut self, cols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.searchable.extend(cols.into_iter().map(Into::into));
        self
    }

    pub fn filterable<I, S>(mut self, cols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.filterable.extend(cols.into_iter().map(Into::into));
        self
    }

    pub fn sortable<I, S>(mut self, cols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.sortable.extend(cols.into_iter().map(Into::into));
        self
    }

    pub fn hidden<I, S>(mut self, cols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.hidden.extend(cols.into_iter().map(Into::into));
        self
    }

    pub fn relation(mut self, rel: RelationDef) -> Self {
        self.relations.insert(rel.name.clone(), rel);
        self
    }

    pub fn soft_deletes(mut self, enabled: bool) -> Self {
        self.soft_deletes = enabled;
        self
    }

    pub fn userstamps(mut self, enabled: bool) -> Self {
        self.userstamps = enabled;
        self
    }

    pub fn auth_read(mut self, required: bool) -> Self {
        self.auth_read = required;
        self
    }

    pub fn auth_write(mut self, required: bool) -> Self {
        self.auth_write = required;
        self
    }

    /// Whether `column` never leaves the API: `deleted_at`, a name in [`Self::hidden`], or a
    /// column flagged `hidden`. Such columns are stripped from responses and cannot be
    /// filtered, sorted or used as a cursor column (their values would leak through the
    /// result set or the cursor token).
    pub fn is_hidden_column(&self, column: &str) -> bool {
        column == "deleted_at"
            || self.hidden.contains(column)
            || self.columns.get(column).is_some_and(|col| col.hidden)
    }
}

/// Registry of dynamic [`TableSchema`] definitions keyed by table name.
#[derive(Debug, Default, Clone)]
pub struct TableRegistry {
    tables: BTreeMap<String, TableSchema>,
}

impl TableRegistry {
    pub fn register_table(&mut self, schema: TableSchema) -> &mut Self {
        self.tables.insert(schema.name.clone(), schema);
        self
    }

    pub fn register_model<M: SpModelSchema>(
        &mut self,
        configure: impl FnOnce(TableSchema) -> TableSchema,
    ) -> &mut Self {
        let schema = configure(M::base_schema());
        self.register_table(schema)
    }

    #[allow(clippy::result_large_err)]
    pub fn get(&self, table: &str) -> Result<&TableSchema, SpApiError> {
        self.tables.get(table).ok_or_else(|| {
            SpApiError::new(
                404,
                HttpErrorCode::ResourceNotFound,
                format!("Dynamic Table [{table}] not found."),
            )
        })
    }
}
