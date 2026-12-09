//! SPAPI-34: the `sp_webhook_endpoints`, `sp_webhook_subscriptions` and
//! `sp_webhook_deliveries` tables.
//!
//! Port of sp-laravel-api `2024_01_01_000001_create_sp_webhooks_tables.php`. Unlike PHP's
//! `MigrationIdHelper::primary` (which follows `record.id_type`) every `id` and `endpoint_id`
//! is a UUID: PHP's own docs say `sp_webhook_*` "always use uuid" and the Rust tables do not
//! follow `SP_ID_TYPE`. `SP_ENABLE_TENANT_ID=true` adds the nullable, indexed tenant column
//! (`SP_TENANT_COLUMN`). Like PHP the tables are created whether or not
//! `SP_WEBHOOKS_ENABLED` is on; without the crate's `webhooks` feature this is a no-op.

use laravel::db::AnyTransaction;

#[cfg(feature = "webhooks")]
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    use crate::config::SpRecordConfig;

    let config = laravel::config();
    let record = config.get::<SpRecordConfig>();
    let tenant = record
        .filter(|r| r.enable_tenant_id)
        .map(|r| r.tenant_column.clone());

    let t = tenant.clone();
    if !tx.schema().has_table("sp_webhook_endpoints").await? {
        tx.schema()
            .create("sp_webhook_endpoints", move |table| {
                table.uuid("id").primary();
                if let Some(tenant) = &t {
                    table.string(tenant.as_str()).length(191).nullable().index();
                }
                table.string("name");
                table.string("url");
                table.string("secret");
                table.boolean("is_active").default(true);
                table.timestamps();
            })
            .await?;
    }

    let t = tenant.clone();
    if !tx.schema().has_table("sp_webhook_subscriptions").await? {
        tx.schema()
            .create("sp_webhook_subscriptions", move |table| {
                table.uuid("id").primary();
                if let Some(tenant) = &t {
                    table.string(tenant.as_str()).length(191).nullable().index();
                }
                table.uuid("endpoint_id").index();
                table.string("table_name").index();
                table.string("event").index();
                table.timestamps();
            })
            .await?;
    }

    if tx.schema().has_table("sp_webhook_deliveries").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_webhook_deliveries", move |table| {
            table.uuid("id").primary();
            if let Some(tenant) = &tenant {
                table.string(tenant.as_str()).length(191).nullable().index();
            }
            table.uuid("endpoint_id").index();
            table.string("event").index();
            table.json("payload");
            table.integer("response_status").nullable();
            table.text("response_body").nullable();
            // pending, success, failed
            table.string("status").default("pending").index();
            table.timestamps();
        })
        .await
}

#[cfg(not(feature = "webhooks"))]
pub async fn migrate(_tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    Ok(())
}
