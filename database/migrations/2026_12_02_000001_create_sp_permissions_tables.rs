//! SPAPI-31: built-in role / permission tables.
//!
//! Port of sp-laravel-api `database/migrations/2026_05_13_000000_create_sp_permissions_tables.php`
//! (the contract owner): `sp_permissions`, `sp_roles`, `sp_role_permissions`,
//! `sp_model_has_roles` and `sp_model_permissions`.
//!
//! Like PHP's `MigrationIdHelper`, `SP_ID_TYPE=uuid` makes every `id`, `role_id` and
//! `permission_id` a UUID (`integer`: auto-incrementing / unsigned big integers), and
//! `SP_ENABLE_TENANT_ID=true` adds the nullable tenant column (`SP_TENANT_COLUMN`) to
//! `sp_roles` and the three pivots, where it joins their unique indexes. `sp_permissions` is
//! never tenant-scoped. Indexed string columns are bounded to 191 characters (PHP
//! `INDEX_SAFE_LENGTH`).

use laravel::db::AnyTransaction;
use laravel::db::schema::{Blueprint, ColumnDefinition};

use crate::config::SpRecordConfig;

/// PHP `MigrationIdHelper::INDEX_SAFE_LENGTH`.
const INDEX_SAFE_LENGTH: u32 = 191;

#[derive(Clone)]
struct Layout {
    uuid: bool,
    tenant: Option<String>,
}

impl Layout {
    fn from_config() -> Self {
        let config = laravel::config();
        let record = config.get::<SpRecordConfig>();
        Self {
            uuid: record.is_some_and(|r| r.id_type.eq_ignore_ascii_case("uuid")),
            tenant: record
                .filter(|r| r.enable_tenant_id)
                .map(|r| r.tenant_column.clone()),
        }
    }

    /// `MigrationIdHelper::primary`.
    fn primary(&self, table: &mut Blueprint) {
        if self.uuid {
            table.uuid("id").primary();
        } else {
            table.id();
        }
    }

    /// `MigrationIdHelper::foreign`.
    fn foreign<'t>(&self, table: &'t mut Blueprint, column: &str) -> &'t mut ColumnDefinition {
        if self.uuid {
            table.uuid(column)
        } else {
            table.foreign_id(column)
        }
    }

    /// The tenant column (nullable, indexed) when tenancy is on.
    fn tenant_column(&self, table: &mut Blueprint) {
        if let Some(tenant) = &self.tenant {
            table
                .string(tenant.as_str())
                .length(INDEX_SAFE_LENGTH)
                .nullable()
                .index();
        }
    }

    /// `columns` plus the tenant column when tenancy is on.
    fn with_tenant(&self, columns: &[&str]) -> Vec<String> {
        let mut columns: Vec<String> = columns.iter().map(|c| (*c).to_owned()).collect();
        columns.extend(self.tenant.clone());
        columns
    }
}

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let layout = Layout::from_config();

    let l = layout.clone();
    if !tx.schema().has_table("sp_permissions").await? {
        tx.schema()
            .create("sp_permissions", move |table| {
                l.primary(table);
                table.string("name").length(INDEX_SAFE_LENGTH);
                table.string("group").nullable();
                table.string("guard_name");
                table.text("description").nullable();
                table.timestamps();

                table.unique(["name"]);
                table.index(["group"]);
                table.index(["guard_name", "name"]);
            })
            .await?;
    }

    let l = layout.clone();
    if !tx.schema().has_table("sp_roles").await? {
        tx.schema()
            .create("sp_roles", move |table| {
                l.primary(table);
                if let Some(tenant) = &l.tenant {
                    table
                        .string(tenant.as_str())
                        .length(INDEX_SAFE_LENGTH)
                        .nullable();
                    table
                        .unique(["key".to_owned(), tenant.clone()])
                        .name("sp_roles_key_tenant_unique");
                } else {
                    table.unique(["key"]).name("sp_roles_key_unique");
                }
                table.string("name");
                table.string("key").length(INDEX_SAFE_LENGTH).nullable();
                table.string("guard_name");
                table.text("description").nullable();
                table.boolean("is_system").nullable().default(false);
                table.boolean("is_master").nullable().default(false);
                table.boolean("is_default").nullable().default(false);
                table.timestamps();

                table.index(["guard_name", "name"]);
                table.index(["name"]);
                table.index(["is_default"]);
            })
            .await?;
    }

    let l = layout.clone();
    if !tx.schema().has_table("sp_role_permissions").await? {
        tx.schema()
            .create("sp_role_permissions", move |table| {
                l.primary(table);
                l.foreign(table, "role_id");
                l.foreign(table, "permission_id");
                l.tenant_column(table);
                table.timestamps();

                table
                    .unique(l.with_tenant(&["role_id", "permission_id"]))
                    .name("sp_role_permissions_unique");
                table
                    .foreign(["role_id"])
                    .references("sp_roles", ["id"])
                    .cascade_on_delete();
                table
                    .foreign(["permission_id"])
                    .references("sp_permissions", ["id"])
                    .cascade_on_delete();
            })
            .await?;
    }

    let l = layout.clone();
    if !tx.schema().has_table("sp_model_has_roles").await? {
        tx.schema()
            .create("sp_model_has_roles", move |table| {
                l.primary(table);
                table.string("model_type").length(INDEX_SAFE_LENGTH);
                // A string: it holds an integer or a uuid key of the host's user model.
                table.string("model_id").length(INDEX_SAFE_LENGTH);
                l.foreign(table, "role_id");
                l.tenant_column(table);
                table.timestamps();

                table.index(["model_type", "model_id"]);
                table.index(["role_id"]);
                table
                    .unique(l.with_tenant(&["model_type", "model_id", "role_id"]))
                    .name("sp_model_has_roles_unique");
                table
                    .foreign(["role_id"])
                    .references("sp_roles", ["id"])
                    .cascade_on_delete();
            })
            .await?;
    }

    let l = layout;
    if tx.schema().has_table("sp_model_permissions").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_model_permissions", move |table| {
            l.primary(table);
            table.string("model_type").length(INDEX_SAFE_LENGTH);
            table.string("model_id").length(INDEX_SAFE_LENGTH);
            l.foreign(table, "permission_id");
            l.tenant_column(table);
            table.timestamps();

            table.index(["model_type", "model_id"]);
            table
                .unique(l.with_tenant(&["model_type", "model_id", "permission_id"]))
                .name("sp_model_permissions_unique");
            table
                .foreign(["permission_id"])
                .references("sp_permissions", ["id"])
                .cascade_on_delete();
        })
        .await
}
