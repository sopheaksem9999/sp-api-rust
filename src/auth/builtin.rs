//! Built-in `sp_permissions` / `sp_roles` table schemas (PHP `config/sp-permissions.php`
//! `tables`), served through the generic CRUD routes.
//!
//! - `sp_permissions`: `can_create = false` (permissions are auto-registered from table
//!   config), `can_delete = false`, `can_upsert = false`, never tenant-scoped.
//! - `sp_roles`: `can_create = true`, `can_upsert = false`, tenant-scoped when tenancy is on.
//!
//! `is_system` / `is_master` / `is_default` are nullable here: the PHP migration declares
//! them `nullable()->default(false)` and this crate's schema has no column defaults, so a
//! non-nullable flag would make every role create without them fail validation.
//!
//! Both require authentication for reads and writes and are gated by the `permission` /
//! `role` permission resources (`view:role`, `create:role`, ...). The matching DDL is
//! `database/migrations/2026_12_02_000001_create_sp_permissions_tables.rs`, registered by the
//! provider.

use crate::schema::{ColumnDef, ColumnType, IdType, RelationDef, RelationKind, TableSchema};

pub const SP_PERMISSIONS: &str = "sp_permissions";
pub const SP_ROLES: &str = "sp_roles";
pub const SP_ROLE_PERMISSIONS: &str = "sp_role_permissions";
pub const SP_MODEL_HAS_ROLES: &str = "sp_model_has_roles";
pub const SP_MODEL_PERMISSIONS: &str = "sp_model_permissions";

/// PHP `config('sp-laravel-api.auth.guard', 'api')`: the guard a role gets when it names none.
pub const DEFAULT_GUARD_NAME: &str = "api";

/// Whether a committed write to `table` can change what a principal is granted: the role and
/// permission tables and their pivots (PHP `Role::saved` / `deleted` and the pivot models
/// call `forgetAllCachedPermissions`).
pub fn affects_grants(table: &str) -> bool {
    matches!(
        table,
        SP_PERMISSIONS | SP_ROLES | SP_ROLE_PERMISSIONS | SP_MODEL_HAS_ROLES | SP_MODEL_PERMISSIONS
    )
}

fn id_column(id_type: IdType) -> ColumnDef {
    let col_type = match id_type {
        IdType::Integer => ColumnType::BigInt,
        IdType::Uuid => ColumnType::Uuid,
    };
    ColumnDef::new("id", col_type).nullable(false)
}

/// `sp_permissions` (PHP `pmsName: 'permission'`).
pub fn sp_permissions_table(id_type: IdType) -> TableSchema {
    TableSchema::new(SP_PERMISSIONS)
        // Never an agent tool, even with SP_MCP_MODE=all (secrets, grants, audit).
        .mcp(false)
        .id_type(id_type)
        .pms_name("permission")
        .auth_read(true)
        .auth_write(true)
        .can_read(true)
        .can_create(false)
        .can_update(true)
        .can_delete(false)
        .can_upsert(false)
        .column(id_column(id_type))
        .column(ColumnDef::new("name", ColumnType::String).nullable(false))
        .column(ColumnDef::new("group", ColumnType::String))
        .column(ColumnDef::new("guard_name", ColumnType::String).nullable(false))
        .column(ColumnDef::new("description", ColumnType::Text))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime))
        .relation(
            RelationDef::new("roles", RelationKind::BelongsToMany, SP_ROLES, "id", "id").pivot(
                SP_ROLE_PERMISSIONS,
                "permission_id",
                "role_id",
                true,
            ),
        )
}

/// `sp_roles` (PHP `pmsName: 'role'`). `tenant_column` is `Some` when tenancy is on
/// (PHP `record.enable_tenant_id`), adding that column and scoping the table by it.
pub fn sp_roles_table(id_type: IdType, tenant_column: Option<&str>) -> TableSchema {
    let mut table = TableSchema::new(SP_ROLES)
        // Never an agent tool, even with SP_MCP_MODE=all (secrets, grants, audit).
        .mcp(false)
        .id_type(id_type)
        .pms_name("role")
        .auth_read(true)
        .auth_write(true)
        .can_read(true)
        .can_create(true)
        .can_update(true)
        .can_delete(true)
        .can_upsert(false)
        .column(id_column(id_type))
        .column(ColumnDef::new("name", ColumnType::String).nullable(false))
        .column(ColumnDef::new("key", ColumnType::String))
        .column(ColumnDef::new("guard_name", ColumnType::String))
        .column(ColumnDef::new("description", ColumnType::Text))
        .column(ColumnDef::new("is_system", ColumnType::Boolean))
        .column(ColumnDef::new("is_master", ColumnType::Boolean))
        .column(ColumnDef::new("is_default", ColumnType::Boolean))
        .column(ColumnDef::new("created_at", ColumnType::DateTime))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime))
        .relation(
            RelationDef::new(
                "permissions",
                RelationKind::BelongsToMany,
                SP_PERMISSIONS,
                "id",
                "id",
            )
            .pivot(SP_ROLE_PERMISSIONS, "role_id", "permission_id", true),
        );
    if let Some(tenant) = tenant_column {
        table = table
            .tenant(tenant)
            .column(ColumnDef::new(tenant, ColumnType::String));
    }
    table
}

/// Both built-in tables.
pub fn permission_tables(id_type: IdType, tenant_column: Option<&str>) -> [TableSchema; 2] {
    [
        sp_permissions_table(id_type),
        sp_roles_table(id_type, tenant_column),
    ]
}
