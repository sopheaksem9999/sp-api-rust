//! SPAPI-36: the `sp_attachments`, `sp_attachment_folders` and `sp_attachment_links` tables.
//!
//! Port of sp-laravel-api `2024_01_01_000000_create_sp_attachments_tables.php` (with the
//! `sp_document_folders` -> `sp_attachment_folders` rename applied). `sp_attachments` and
//! `sp_attachment_folders` use a UUID primary key and `sp_attachment_links` an auto-increment
//! integer, as the PHP config declares them (PHP's migration follows `record.id_type`; the
//! Rust tables do not follow `SP_ID_TYPE`). `SP_ENABLE_TENANT_ID=true` adds the nullable,
//! indexed tenant column (`SP_TENANT_COLUMN`) to all three.
//!
//! Additions over PHP: `sp_attachments.created_by` (the uploader, which the file ACL uses)
//! a unique `(disk, path)` index and a unique `(attachment_id, record_type, record_id,
//! collection_name)` index on the links (SPAPI-76; bounded column lengths keep it within MySQL's
//! key size). Like PHP the tables are created whether or not
//! `SP_ATTACHMENTS_ENABLED` is on; without the crate's `attachments` feature this is a no-op.

use laravel::db::AnyTransaction;

#[cfg(feature = "attachments")]
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    use crate::config::SpRecordConfig;

    let config = laravel::config();
    let record = config.get::<SpRecordConfig>();
    let tenant = record
        .filter(|r| r.enable_tenant_id)
        .map(|r| r.tenant_column.clone());

    let t = tenant.clone();
    if !tx.schema().has_table("sp_attachment_folders").await? {
        tx.schema()
            .create("sp_attachment_folders", move |table| {
                table.uuid("id").primary();
                if let Some(tenant) = &t {
                    table.string(tenant.as_str()).length(191).nullable().index();
                }
                table.string("name");
                table.string("parent_id").nullable().index();
                table.string("scope").default("internal");
                // private, public, temp_private, temp_public
                table.string("visibility").default("private");
                table.string("owner_type").nullable();
                table.string("owner_id").nullable();
                table.json("metadata").nullable();
                table.timestamps();
            })
            .await?;
    }

    let t = tenant.clone();
    if !tx.schema().has_table("sp_attachments").await? {
        tx.schema()
            .create("sp_attachments", move |table| {
                table.uuid("id").primary();
                if let Some(tenant) = &t {
                    table.string(tenant.as_str()).length(191).nullable().index();
                }
                table.string("folder_id").nullable().index();
                table.string("title").nullable();
                table.text("caption").nullable();
                table.string("disk");
                table.string("path");
                table.string("filename");
                table.string("mime_type");
                table.big_integer("size");
                // private, public, temp_private, temp_public
                table.string("visibility").default("private").index();
                table.timestamp("temp_timeout").nullable().index();
                table.string("created_by").nullable().index();
                table.timestamps();
                // One row per stored object: two rows can never share (and delete) one file.
                table.unique(["disk", "path"]);
            })
            .await?;
    }

    if tx.schema().has_table("sp_attachment_links").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_attachment_links", move |table| {
            table.id();
            if let Some(tenant) = &tenant {
                table.string(tenant.as_str()).length(191).nullable().index();
            }
            // Bounded lengths keep the composite unique key within MySQL's 3072-byte limit.
            table.string("attachment_id").length(64).index();
            table.string("record_id").length(128);
            table.string("record_type").length(128);
            table.string("collection_name").length(128).nullable();
            table.timestamps();
            table.index(["record_type", "record_id", "collection_name"]);
            // One link per (attachment, record, collection): SPAPI-76.
            table.unique([
                "attachment_id",
                "record_type",
                "record_id",
                "collection_name",
            ]);
        })
        .await
}

#[cfg(not(feature = "attachments"))]
pub async fn migrate(_tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    Ok(())
}
