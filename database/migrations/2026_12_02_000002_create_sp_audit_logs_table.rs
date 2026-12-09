//! SPAPI-33: the `sp_audit_logs` table.
//!
//! Port of sp-laravel-api `2025_01_27_000000_create_audit_logs_table.php` plus the
//! `ip_address` / `user_agent` / `request_id` columns of
//! `2025_02_27_000000_rename_and_enhance_sp_audit_logs_table.php`. Like PHP it is created only
//! when audit is on (`SP_AUDIT_ENABLED`, and the crate's `audit` feature). The key follows
//! `SP_ID_TYPE` (auto-incrementing integer, or UUID), `entity_id` / `user_id` are strings (a
//! client record's key may be a uuid or an integer) and `SP_ENABLE_TENANT_ID=true` adds the
//! nullable, indexed tenant column (`SP_TENANT_COLUMN`).

use laravel::db::AnyTransaction;

#[cfg(feature = "audit")]
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    use crate::config::{SpAuditConfig, SpRecordConfig};

    let config = laravel::config();
    let audit_on = config.get::<SpAuditConfig>().is_none_or(|a| a.enabled);
    if !audit_on {
        return Ok(());
    }
    let record = config.get::<SpRecordConfig>();
    let uuid = record.is_some_and(|r| r.id_type.eq_ignore_ascii_case("uuid"));
    let tenant = record
        .filter(|r| r.enable_tenant_id)
        .map(|r| r.tenant_column.clone());
    let table_name = config
        .get::<SpAuditConfig>()
        .map_or_else(|| "sp_audit_logs".to_owned(), |a| a.table.clone());

    if tx.schema().has_table(table_name.as_str()).await? {
        return Ok(());
    }
    tx.schema()
        .create(table_name.as_str(), move |table| {
            if uuid {
                table.uuid("id").primary();
            } else {
                table.id();
            }
            if let Some(tenant) = &tenant {
                table.string(tenant.as_str()).length(191).nullable().index();
            }
            table.string("entity_name").nullable();
            table.string("entity_type").nullable();
            table.string("entity_id").nullable();
            table.string("user_id").nullable();
            table.string("event").nullable();
            table.string("title").nullable();
            table.string("subject").nullable();
            table.text("recap").nullable();
            table.json("old_data").nullable();
            table.json("new_data").nullable();
            table.json("metadata").nullable();
            table.string("ip_address").nullable();
            table.string("user_agent").nullable();
            table.string("request_id").nullable();
            table.timestamps();

            table.index(["entity_type", "entity_id"]);
            table.index(["user_id"]);
            table.index(["event"]);
            table.index(["created_at"]);
        })
        .await
}

#[cfg(not(feature = "audit"))]
pub async fn migrate(_tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    Ok(())
}
