pub mod schema_type;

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
    /// For `BelongsToMany`: the pivot table joining the two sides (PHP
    /// `RecordMetaBelongsToManyType::$table` / `foreignPivotKey` / `relatedPivotKey`).
    pub pivot: Option<PivotDef>,
}

/// Pivot table of a `BelongsToMany` [`RelationDef`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PivotDef {
    pub table: String,
    /// Pivot column holding the parent's key.
    pub foreign_pivot_key: String,
    /// Pivot column holding the related row's key.
    pub related_pivot_key: String,
    pub with_timestamps: bool,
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
            pivot: None,
        }
    }

    /// Sets the pivot table of a `BelongsToMany` relation.
    pub fn pivot(
        mut self,
        table: impl Into<String>,
        foreign_pivot_key: impl Into<String>,
        related_pivot_key: impl Into<String>,
        with_timestamps: bool,
    ) -> Self {
        self.pivot = Some(PivotDef {
            table: table.into(),
            foreign_pivot_key: foreign_pivot_key.into(),
            related_pivot_key: related_pivot_key.into(),
            with_timestamps,
        });
        self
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
    /// Column a soft delete writes the acting user into, set with
    /// [`TableSchema::deleted_by_column`].
    pub deleted_by_column: Option<String>,
    /// `true`: reads require an authenticated caller (`401` / `10002` otherwise).
    /// `false` makes reads public (PHP `isAuthRead`).
    pub auth_read: bool,
    /// `true`: writes require an authenticated caller (PHP `isAuthWrite`).
    pub auth_write: bool,
    /// Permission resources (PHP `pmsName`): action `read` on `invoice` needs
    /// `view:invoice`. Empty: an authenticated caller needs no permission.
    pub pms_name: Vec<String>,
    /// Per-action permission overrides (PHP `RecordTableType::$permissions`), e.g.
    /// `read => ["reports.view"]`. Wins over [`Self::pms_name`] for that action.
    pub permissions: BTreeMap<String, Vec<String>>,
    /// Endpoint switches (PHP `canRead` / `canCreate` / ...). A disabled endpoint answers
    /// `404` "Resource not available" before any authorization.
    pub can_read: bool,
    pub can_create: bool,
    pub can_update: bool,
    pub can_delete: bool,
    pub can_upsert: bool,
    /// Column holding the record owner's user id for `viewOwn:{pms_name}` scoping (PHP
    /// `RecordTableType::$ownerColumn`). `None`: the first declared column of
    /// [`crate::auth::own_records::OwnRecordsConfig::owner_columns`] is used.
    pub owner_column: Option<String>,
    /// `true` (the default, PHP `disableCache: true`): reads of this table are never cached.
    /// Query caching is opt-in per table: set `false` and enable `SpCacheConfig::enabled`.
    pub disable_cache: bool,
    /// `true`: writes to this table never reach the audit trail (PHP `disableAuditLog`,
    /// default `false`).
    pub disable_audit_log: bool,
    /// `true`: writes to this table are never broadcast (PHP `disableBroadcast`, default
    /// `false`).
    pub disable_broadcast: bool,
    /// `true`: reads of this table are never cached, whatever `disable_cache` or the cache
    /// config say (the audit trail filters its reads per caller, which a cache key cannot).
    pub never_cached: bool,
    /// PHP `mcp`: `Some(false)` hides the table from MCP agents, `Some(true)` exposes it
    /// (the only way in `allowlist` mode), `None` follows `SpMcpConfig::mode`. HTTP routes
    /// are not affected.
    pub mcp: Option<bool>,
    /// PHP `mcpActions`: the actions (`list`, `read`, `create`, `update`, `delete`) agents
    /// may call; `None` allows all of them.
    pub mcp_actions: Option<Vec<String>>,
    /// Overrides generic MCP exposure for the dedicated attachment tools.
    pub mcp_attachment_tools: Option<bool>,
    /// Column sets the table upserts on (`INSERT .. ON CONFLICT (cols)`), declared with
    /// [`TableSchema::conflict_key`]. The SQL store checks at startup that each is backed by a
    /// unique index of the database, which is what makes `ON CONFLICT` safe.
    pub conflict_keys: Vec<Vec<String>>,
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
            deleted_by_column: None,
            auth_read: true,
            auth_write: true,
            pms_name: Vec::new(),
            permissions: BTreeMap::new(),
            can_read: true,
            can_create: true,
            can_update: true,
            can_delete: true,
            can_upsert: true,
            owner_column: None,
            disable_cache: true,
            disable_audit_log: false,
            disable_broadcast: false,
            never_cached: false,
            mcp: None,
            mcp_actions: None,
            mcp_attachment_tools: None,
            conflict_keys: Vec::new(),
        }
    }

    /// Declares a column set this table upserts on; the SQL store validates it against the
    /// database's unique indexes at startup.
    pub fn conflict_key<I, S>(mut self, columns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.conflict_keys
            .push(columns.into_iter().map(Into::into).collect());
        self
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

    /// The column a soft delete records the actor in: [`Self::deleted_by_column`], else
    /// `deleted_by` with userstamps on.
    pub(crate) fn deleter_column(&self) -> Option<&str> {
        self.deleted_by_column
            .as_deref()
            .or_else(|| self.userstamps.then_some("deleted_by"))
    }

    /// Declares the column a soft delete writes the acting user into, in the same statement as
    /// `deleted_at`; a restore clears it. It works without [`Self::userstamps`] and takes the
    /// place of `deleted_by`. Client payloads cannot write it. `column`'s type is the one of
    /// the database column (the actor id is cast to it). Without soft deletes it is unused,
    /// and a delete with no actor leaves it as it is.
    pub fn deleted_by_column(mut self, column: ColumnDef) -> Self {
        self.deleted_by_column = Some(column.name.clone());
        self.column(column.read_only(true).nullable(true))
    }

    pub fn auth_read(mut self, required: bool) -> Self {
        self.auth_read = required;
        self
    }

    pub fn auth_write(mut self, required: bool) -> Self {
        self.auth_write = required;
        self
    }

    /// Sets the single permission resource (PHP `pmsName: 'invoice'`).
    pub fn pms_name(mut self, resource: impl Into<String>) -> Self {
        self.pms_name = vec![resource.into()];
        self
    }

    /// Sets several permission resources (PHP `pmsName: ['a', 'b']`): any one grants.
    pub fn pms_names<I, S>(mut self, resources: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.pms_name = resources.into_iter().map(Into::into).collect();
        self
    }

    /// Overrides the permissions of `action` (`read`, `create`, `update`, `delete`,
    /// `restore`, `force_delete`); holding any one of them grants the action.
    pub fn permission<I, S>(mut self, action: impl Into<String>, permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.permissions.insert(
            action.into(),
            permissions.into_iter().map(Into::into).collect(),
        );
        self
    }

    pub fn can_read(mut self, enabled: bool) -> Self {
        self.can_read = enabled;
        self
    }

    pub fn can_create(mut self, enabled: bool) -> Self {
        self.can_create = enabled;
        self
    }

    pub fn can_update(mut self, enabled: bool) -> Self {
        self.can_update = enabled;
        self
    }

    pub fn can_delete(mut self, enabled: bool) -> Self {
        self.can_delete = enabled;
        self
    }

    pub fn can_upsert(mut self, enabled: bool) -> Self {
        self.can_upsert = enabled;
        self
    }

    /// Sets the owner column used by own-records scoping (PHP `ownerColumn`).
    pub fn owner_column(mut self, column: impl Into<String>) -> Self {
        self.owner_column = Some(column.into());
        self
    }

    /// Opts the table in (`false`) or out (`true`, default) of query caching
    /// (PHP `disableCache`).
    /// Forbids caching this table's reads for good (see [`Self::never_cached`]).
    pub fn never_cached(mut self) -> Self {
        self.never_cached = true;
        self
    }

    /// PHP `disableAuditLog`: keeps this table's writes out of the audit trail.
    pub fn disable_audit_log(mut self, disabled: bool) -> Self {
        self.disable_audit_log = disabled;
        self
    }

    /// PHP `disableBroadcast`: keeps this table's writes out of the realtime broadcast.
    pub fn disable_broadcast(mut self, disabled: bool) -> Self {
        self.disable_broadcast = disabled;
        self
    }

    /// PHP `mcp`: exposes (`true`) or hides (`false`) the table to MCP agents.
    pub fn mcp(mut self, exposed: bool) -> Self {
        self.mcp = Some(exposed);
        self
    }

    /// PHP `mcpActions`: narrows the actions MCP agents may call on the table.
    pub fn mcp_actions<I, S>(mut self, actions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.mcp_actions = Some(actions.into_iter().map(Into::into).collect());
        self
    }

    pub fn mcp_attachment_tools(mut self, exposed: bool) -> Self {
        self.mcp_attachment_tools = Some(exposed);
        self
    }

    pub fn disable_cache(mut self, disabled: bool) -> Self {
        self.disable_cache = disabled;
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

    /// Every registered table, by name.
    pub fn tables(&self) -> impl Iterator<Item = &TableSchema> {
        self.tables.values()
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
