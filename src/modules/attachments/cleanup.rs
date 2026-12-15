//! Scheduled removal of expired temporary attachments (PHP `CleanTempAttachmentsCommand`).
//!
//! Only rows whose `visibility` is `temp_private` / `temp_public` are ever considered, in
//! every tenant. Each is removed together with its file and links; a file that cannot be
//! deleted keeps its row so the next run retries it.

use laravel::console::{Console, clap};
use laravel::container::Inject;
use serde_json::Value;

use super::{
    AttachmentRuntime, SP_ATTACHMENT_LINKS, SP_ATTACHMENTS, handlers::is_safe_relative_path,
    is_temp_visibility,
};
use crate::crud::active::ActiveRecordStore;
use crate::crud::service::{ListOptions, RecordService};
use crate::crud::validation::WriteOptions;
use crate::error::SpApiError;
use crate::query::datetime::parse_instant;

/// What one run did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanReport {
    /// Expired temporary attachments found.
    pub found: usize,
    pub deleted: usize,
    /// Rows left for the next run (their file could not be removed).
    pub failed: usize,
}

/// PHP `hasAttachmentExpired` / the command's cutoff: a temporary row expires at
/// `temp_timeout`, or without one `lifetime` minutes after `created_at` (`lifetime == 0`
/// never expires). Rows that are not temporary never expire.
pub(super) fn is_expired(
    rt: &AttachmentRuntime,
    row: &Value,
    now: i64,
    lifetime_override: Option<u64>,
) -> bool {
    let visibility = row.get("visibility").and_then(Value::as_str).unwrap_or("");
    if !is_temp_visibility(visibility) {
        return false;
    }
    let text = |key: &str| {
        row.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    if let Some(timeout) = text("temp_timeout") {
        return parse_instant(timeout).is_some_and(|ts| ts.as_second() <= now);
    }
    let lifetime = lifetime_override.unwrap_or(rt.settings.temp_lifetime_minutes);
    if lifetime == 0 {
        return false;
    }
    let Some(created) = text("created_at").and_then(parse_instant) else {
        return false;
    };
    let lifetime = i64::try_from(lifetime).unwrap_or(i64::MAX / 120);
    created
        .as_second()
        .saturating_add(lifetime.saturating_mul(60))
        <= now
}

/// Removes every expired temporary attachment of every tenant.
///
/// `minutes` overrides the fallback lifetime of rows without a `temp_timeout`.
pub async fn clean_temp_attachments(
    rt: &AttachmentRuntime,
    records: &RecordService<ActiveRecordStore>,
    dry_run: bool,
    minutes: Option<u64>,
) -> Result<CleanReport, SpApiError> {
    // No tenant on purpose: the sweep covers all tenants. Every id comes from the list.
    let global = WriteOptions::trusted();
    let now = rt.now();
    let mut expired: Vec<String> = Vec::new();
    let mut cursor = String::new();
    for _ in 0..1_000 {
        let mut params = vec![
            ("visibility", "in.temp_private,temp_public"),
            ("per_page", "500"),
            ("skip_total", "true"),
        ];
        if !cursor.is_empty() {
            params.push(("cursor", cursor.as_str()));
        }
        let page = records
            .list(SP_ATTACHMENTS, &params, &global, &ListOptions::default())
            .await?;
        let next = page.x_cursor.clone();
        for row in &page.rows {
            if is_expired(rt, row, now, minutes)
                && let Some(id) = row.get("id").and_then(Value::as_str)
            {
                expired.push(id.to_owned());
            }
        }
        if next.is_empty() {
            break;
        }
        cursor = next;
    }

    let mut report = CleanReport {
        found: expired.len(),
        ..CleanReport::default()
    };
    if dry_run {
        return Ok(report);
    }
    for id in expired {
        match remove_one(rt, records, &global, &id, now, minutes).await {
            Ok(true) => report.deleted += 1,
            Ok(false) => {}
            Err(()) => report.failed += 1,
        }
    }
    Ok(report)
}

/// `Ok(true)` removed, `Ok(false)` skipped (vanished or no longer expired), `Err` failed.
async fn remove_one(
    rt: &AttachmentRuntime,
    records: &RecordService<ActiveRecordStore>,
    global: &WriteOptions,
    id: &str,
    now: i64,
    minutes: Option<u64>,
) -> Result<bool, ()> {
    let row = match records
        .show(SP_ATTACHMENTS, &Value::String(id.to_owned()), global, false)
        .await
    {
        Ok(row) => row,
        Err(e) if e.status() == 404 => return Ok(false),
        Err(_) => return Err(()),
    };
    // Re-checked on the full row: never remove anything that is not an expired temp file.
    if !is_expired(rt, &row, now, minutes) {
        return Ok(false);
    }
    let (disk, path) = (
        row.get("disk").and_then(Value::as_str).unwrap_or(""),
        row.get("path").and_then(Value::as_str).unwrap_or(""),
    );
    if is_safe_relative_path(path) && rt.storage.delete(disk, path).await.is_err() {
        return Err(());
    }
    // Links and the row are scoped to the row's own tenant.
    let scoped = match rt
        .settings
        .tenant_column
        .as_deref()
        .and_then(|col| row.get(col).and_then(Value::as_str).map(str::to_owned))
    {
        Some(tenant) => WriteOptions {
            tenant_enabled: true,
            tenant_id: Some(tenant),
            ..WriteOptions::trusted()
        },
        None => WriteOptions::trusted(),
    };
    let filter = format!("eq.{id}");
    let params = [
        ("attachment_id", filter.as_str()),
        ("per_page", "500"),
        ("skip_total", "true"),
    ];
    if let Ok(links) = records
        .list(
            SP_ATTACHMENT_LINKS,
            &params,
            &scoped,
            &ListOptions::default(),
        )
        .await
    {
        for link in links.rows {
            if let Some(link_id) = link.get("id") {
                let _ = records
                    .delete(SP_ATTACHMENT_LINKS, link_id, &scoped, None)
                    .await;
            }
        }
    }
    super::core::purge_row(
        records,
        SP_ATTACHMENTS,
        &Value::String(id.to_owned()),
        &scoped,
    )
    .await
    .map(|()| true)
    .map_err(|_| ())
}

/// `sp-api:clean-temp-attachments` (PHP `sp-laravel-api:clean-temp-attachments`).
#[derive(clap::Parser)]
#[command(name = "sp-api:clean-temp-attachments", aliases = ["sp-laravel-api:clean-temp-attachments"])]
pub(crate) struct CleanTempAttachments {
    /// Show what would be deleted without deleting.
    #[arg(long)]
    dry_run: bool,
    /// Delete without a dry run (required: this command never prompts).
    #[arg(long)]
    force: bool,
    /// Override the fallback retention (minutes) of rows without a `temp_timeout`.
    #[arg(long)]
    minutes: Option<u64>,
}

#[laravel::console::command]
impl CleanTempAttachments {
    async fn handle(
        self,
        console: &mut Console,
        runtime: Inject<AttachmentRuntime>,
        records: Inject<RecordService<ActiveRecordStore>>,
    ) -> laravel::Result<u8> {
        if self.minutes == Some(0) {
            console.error("Retention minutes must be greater than 0.");
            return Ok(1);
        }
        if !self.dry_run && !self.force {
            console.error("Pass --dry-run to preview or --force to delete.");
            return Ok(1);
        }
        match clean_temp_attachments(&runtime, &records, self.dry_run, self.minutes).await {
            Ok(report) => {
                console.info(format!(
                    "Found {} expired temporary attachment(s); deleted {}; failed {}.",
                    report.found, report.deleted, report.failed
                ));
                Ok(0)
            }
            Err(_) => {
                console.error("The cleanup failed.");
                Ok(1)
            }
        }
    }
}
