//! The `sp_attachments` functions (PHP `AttachmentUploadController`).

use laravel::axum::body::Bytes;
use laravel::time::Timestamp;
use serde_json::{Map, Value, json};

use super::form::{Input, UploadedFile, Validator};
use super::image::{
    Fit, ImageFormat, ResizeSpec, count_frames, probe_dimensions, within_animation_cap,
    within_pixel_cap,
};
use super::multipart::PartEtag;
use super::security::{
    UploadReject, UploadTokenClaims, classify_upload, file_headers, is_active_mime,
    is_blocked_mime, issue_upload_token, normalize_mime, safe_extension, sanitize_filename,
    verify_preview, verify_upload_token,
};
use super::storage::{StorageError, generate_key, is_valid_key};
use super::{
    AttachmentAccess, AttachmentRuntime, SP_ATTACHMENT_FOLDERS, SP_ATTACHMENT_LINKS,
    SP_ATTACHMENTS, TargetAction, VISIBILITIES, is_temp_visibility,
};
use crate::auth::{Action, AuthenticatedPrincipal, forbidden, unauthenticated};
use crate::crud::sanitize::sanitize_record;
use crate::crud::service::ListOptions;
use crate::crud::validation::WriteOptions;
use crate::error::{HttpErrorCode, SpApiError};
use crate::http::handlers::records::parse_path_id;
use crate::modules::rpc::{JsonReply, RawReply, RpcContext};
use crate::query::datetime::format_instant;

type Rt = AttachmentRuntime;
type Res<T> = Result<T, SpApiError>;

// ---------------------------------------------------------------------------
// Errors and small helpers
// ---------------------------------------------------------------------------

fn rejected(message: impl Into<String>) -> SpApiError {
    SpApiError::new(422, HttpErrorCode::InvalidRequest, message)
}

fn not_found(message: impl Into<String>) -> SpApiError {
    SpApiError::new(404, HttpErrorCode::ResourceNotFound, message)
}

fn conflict(message: impl Into<String>) -> SpApiError {
    SpApiError::new(409, HttpErrorCode::GeneralError, message)
}

fn gone(message: impl Into<String>) -> SpApiError {
    SpApiError::new(410, HttpErrorCode::GeneralError, message)
}

fn unavailable(message: impl Into<String>) -> SpApiError {
    SpApiError::new(501, HttpErrorCode::GeneralError, message)
}

fn server_error() -> SpApiError {
    SpApiError::new(
        500,
        HttpErrorCode::InternalServerError,
        "The server could not complete the request.",
    )
}

fn storage_error(error: &StorageError) -> SpApiError {
    match error {
        StorageError::NotFound => not_found("File not found on disk"),
        StorageError::TooLarge => rejected("The file is too large."),
        StorageError::Failed => server_error(),
    }
}

fn principal(ctx: &RpcContext) -> Res<AuthenticatedPrincipal> {
    ctx.user
        .as_ref()
        .map(|user| AuthenticatedPrincipal {
            id: user.id.clone(),
        })
        .ok_or_else(unauthenticated)
}

/// The caller's own options: tenant, own-records scope, userstamp.
fn caller_opts(ctx: &RpcContext) -> WriteOptions {
    ctx.write_options()
}

/// Internal reads and writes: tenant scoped but not narrowed to the caller's own rows (the
/// handlers do their own access decision first).
fn tenant_opts(ctx: &RpcContext) -> WriteOptions {
    WriteOptions {
        scope_own_records: false,
        ..ctx.write_options()
    }
}

fn valid_uuid(value: &str) -> bool {
    value.len() == 36 && uuid::Uuid::parse_str(value).is_ok()
}

/// The canonical (lower-case, hyphenated) form of a UUID; anything else is returned as it
/// is. Ids are canonicalised at every boundary so a mixed-case spelling can neither dodge a
/// string comparison (folder cycles) nor store a link that no lookup finds.
fn canon(value: &str) -> String {
    if valid_uuid(value) {
        value.to_ascii_lowercase()
    } else {
        value.to_owned()
    }
}

/// A storage path read back from a row: relative, no `..`, no NUL, no backslash.
pub(super) fn is_safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\0', '\\'])
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn s(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn row_id(row: &Value) -> Res<String> {
    row.get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(server_error)
}

async fn find_row(
    ctx: &RpcContext,
    table: &str,
    id: Value,
    opts: &WriteOptions,
) -> Res<Option<Value>> {
    match ctx.records().show(table, &id, opts, false).await {
        Ok(row) => Ok(Some(row)),
        Err(e) if e.status() == 404 => Ok(None),
        Err(e) => Err(e),
    }
}

/// Every row of `table` matching `filters`, following the cursor (rows are sanitised: hidden
/// columns are absent, so callers needing them `find_row` the id afterwards).
async fn list_rows(
    ctx: &RpcContext,
    table: &str,
    filters: &[(&str, String)],
    opts: &WriteOptions,
) -> Res<Vec<Value>> {
    let mut out = Vec::new();
    let mut cursor = String::new();
    for _ in 0..200 {
        let mut params: Vec<(&str, &str)> = filters.iter().map(|(k, v)| (*k, v.as_str())).collect();
        params.push(("per_page", "500"));
        params.push(("skip_total", "true"));
        if !cursor.is_empty() {
            params.push(("cursor", cursor.as_str()));
        }
        let page = ctx
            .records()
            .list(table, &params, opts, &ListOptions::default())
            .await?;
        let next = page.x_cursor.clone();
        out.extend(page.rows);
        if next.is_empty() {
            break;
        }
        cursor = next;
    }
    Ok(out)
}

fn eq(value: &str) -> String {
    format!("eq.{value}")
}

/// The attachment as the API shows it. `created_by` (the uploader's user id) is only for the
/// uploader and for callers who may read every attachment (`view:attachment`); a reader who
/// reached the file through a linked record gets the file's metadata without it.
fn attachment_json(rt: &Rt, ctx: &RpcContext, row: Value, reads_all: bool) -> Value {
    let reveal_creator = reads_all
        || ctx.user.as_ref().is_some_and(|user| {
            row.get("created_by").and_then(Value::as_str) == Some(user.id.as_str())
        });
    let id = row
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let visibility = s(&row, "visibility");
    let tenant = rt
        .settings
        .tenant_column
        .as_deref()
        .map(|col| s(&row, col))
        .unwrap_or_default();
    let mut out = match ctx.records().registry().get(SP_ATTACHMENTS) {
        Ok(schema) => sanitize_record(row, schema, ctx.records().registry()),
        Err(_) => row,
    };
    if let Some(map) = out.as_object_mut() {
        // The coordinates of the file in storage never leave the server.
        map.remove("disk");
        map.remove("path");
        if !reveal_creator {
            map.remove("created_by");
        }
        map.insert(
            "download_url".to_owned(),
            Value::String(rt.settings.attachment_url(&id, "download")),
        );
        map.insert(
            "url".to_owned(),
            Value::String(rt.settings.attachment_url(&id, "view")),
        );
        let previewable = rt.settings.preview_url_enabled
            && !rt.settings.signing_key.is_empty()
            && visibility != "public"
            && (visibility != "temp_public" || rt.settings.protect_temp_public_via_download);
        if previewable {
            let expires = rt.now()
                + i64::try_from(rt.settings.preview_url_ttl_seconds).unwrap_or(i64::MAX / 4);
            let signature = super::security::preview_signature(
                &rt.settings.signing_key,
                &id,
                &tenant,
                expires,
                "",
            );
            map.insert(
                "preview_url".to_owned(),
                Value::String(format!(
                    "{}?tenant={}&expires={expires}&signature={signature}",
                    rt.settings.attachment_url(&id, "preview"),
                    percent_encode(&tenant),
                )),
            );
        }
    }
    out
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn sanitize_row(ctx: &RpcContext, table: &str, row: Value) -> Value {
    match ctx.records().registry().get(table) {
        Ok(schema) => sanitize_record(row, schema, ctx.records().registry()),
        Err(_) => row,
    }
}

fn require_signing_key(rt: &Rt) -> Res<()> {
    if rt.settings.signing_key.is_empty() {
        return Err(server_error());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------

/// Whether the caller may touch the attachments of record `table`/`record_id`: the host
/// authorizer, the table permission pipeline (`read`, or `update` to link/unlink) and the
/// record itself (tenant, own-records). `403` before `404`, as in PHP.
async fn authorize_target(
    rt: &Rt,
    ctx: &RpcContext,
    action: TargetAction,
    table: &str,
    record_id: &str,
) -> Res<()> {
    let principal = principal(ctx)?;
    if let Some(authorizer) = &rt.authorizer
        && !authorizer.authorize(&AttachmentAccess {
            principal: &principal.id,
            action,
            table,
            record_id,
            tenant: ctx.tenant.as_deref(),
        })
    {
        return Err(forbidden());
    }
    let registry = ctx.records().registry();
    let schema = registry
        .get(table)
        .map_err(|_| not_found("Target record not found"))?
        .clone();
    let acted = match action {
        TargetAction::Read => Action::Read,
        TargetAction::Link | TargetAction::Unlink => Action::Update,
    };
    ctx.records()
        .access()
        .authorize_action(&schema, acted, Some(&principal), ctx.tenant.as_deref())
        .await?;
    let id = parse_path_id(record_id, &schema);
    match ctx
        .records()
        .show(table, &id, &caller_opts(ctx), false)
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.status() == 404 => Err(not_found("Target record not found")),
        Err(e) => Err(e),
    }
}

/// Whether the caller may read the attachment `row` (already loaded within the tenant): its
/// uploader, a reader of any record it is linked to, or a holder of the table's read
/// permission.
async fn can_read_attachment(rt: &Rt, ctx: &RpcContext, row: &Value) -> Res<bool> {
    let principal = principal(ctx)?;
    let tenant = ctx.tenant.as_deref();
    if row
        .get("created_by")
        .and_then(Value::as_str)
        .is_some_and(|owner| owner == principal.id)
    {
        return Ok(true);
    }
    let registry = ctx.records().registry();
    if let Ok(schema) = registry.get(SP_ATTACHMENTS)
        && ctx
            .records()
            .access()
            .authorize_action(schema, Action::Read, Some(&principal), tenant)
            .await
            .is_ok()
    {
        return Ok(true);
    }
    let id = row_id(row)?;
    let links = list_rows(
        ctx,
        SP_ATTACHMENT_LINKS,
        &[("attachment_id", eq(&id))],
        &tenant_opts(ctx),
    )
    .await?;
    // The table-level permission is decided once per table, not once per link; only the
    // record itself (and the host hook) is looked at per link.
    let mut tables: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    for link in links {
        let (table, record_id) = (s(&link, "record_type"), s(&link, "record_id"));
        if !seen.insert((table.clone(), record_id.clone())) {
            continue;
        }
        let readable = match tables.get(&table) {
            Some(readable) => *readable,
            None => {
                let readable = match registry.get(&table) {
                    Ok(schema) => ctx
                        .records()
                        .access()
                        .authorize_action(schema, Action::Read, Some(&principal), tenant)
                        .await
                        .is_ok(),
                    Err(_) => false,
                };
                tables.insert(table.clone(), readable);
                readable
            }
        };
        if readable
            && authorize_target(rt, ctx, TargetAction::Read, &table, &record_id)
                .await
                .is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn load_attachment(ctx: &RpcContext, id: &str) -> Res<Value> {
    if !valid_uuid(id) {
        return Err(not_found("Attachment not found"));
    }
    find_row(ctx, SP_ATTACHMENTS, json!(canon(id)), &tenant_opts(ctx))
        .await?
        .ok_or_else(|| not_found("Attachment not found"))
}

// ---------------------------------------------------------------------------
// Shared request fields
// ---------------------------------------------------------------------------

/// Width of `record_id`, `record_type` and `collection_name` in `sp_attachment_links`.
const LINK_COLUMN_MAX: usize = 128;
/// Width of `sp_attachment_links.attachment_id`.
const LINK_ATTACHMENT_MAX: usize = 64;

#[derive(Debug, Default)]
struct Common {
    folder_id: Option<String>,
    title: Option<String>,
    caption: Option<String>,
    record_id: Option<String>,
    record_type: Option<String>,
    collection_name: Option<String>,
    replace_old: bool,
    as_temp: Option<bool>,
    visibility: Option<String>,
    temp_at: Option<Timestamp>,
    temp_minutes: Option<i64>,
}

fn read_common(v: &mut Validator<'_>, rt: &Rt) -> Common {
    let max_minutes = i64::try_from(rt.settings.max_temp_timeout_minutes).unwrap_or(i64::MAX);
    Common {
        folder_id: v.string("folder_id", 255).map(|f| canon(&f)),
        title: v.string("title", 255),
        caption: v.string("caption", 65_535),
        // The link columns are 128 wide in the migration: refuse longer values here (422)
        // instead of leaving them to a database error or silent truncation.
        record_id: v.string("record_id", LINK_COLUMN_MAX),
        record_type: v.string("record_type", LINK_COLUMN_MAX),
        collection_name: v.string("collection_name", LINK_COLUMN_MAX),
        replace_old: v.boolean("replace_old").unwrap_or(false),
        as_temp: v.boolean("as_temp"),
        visibility: v.one_of("visibility", &VISIBILITIES),
        temp_at: v.date("temp_timeout_at"),
        temp_minutes: v.integer("temp_timeout_minutes", 1, max_minutes),
    }
}

impl Common {
    fn link_target(&self) -> Option<(&str, &str)> {
        match (&self.record_type, &self.record_id) {
            (Some(t), Some(i)) => Some((t, i)),
            _ => None,
        }
    }

    /// PHP `resolveVisibility`: `as_temp` replaces a non-temp visibility with the default
    /// temporary one.
    fn visibility(&self, rt: &Rt, default: &str, default_as_temp: bool) -> String {
        let as_temp = self.as_temp.unwrap_or(default_as_temp);
        match &self.visibility {
            Some(requested) if as_temp && !is_temp_visibility(requested) => {
                rt.settings.default_temp_visibility.clone()
            }
            Some(requested) => requested.clone(),
            None if as_temp => rt.settings.default_temp_visibility.clone(),
            None => default.to_owned(),
        }
    }

    /// PHP `resolveTempTimeout`.
    fn temp_timeout(&self, rt: &Rt, visibility: &str) -> Option<String> {
        if !is_temp_visibility(visibility) {
            return None;
        }
        let secs = if let Some(at) = self.temp_at {
            at.as_second()
        } else if let Some(minutes) = self.temp_minutes {
            rt.now().saturating_add(minutes.saturating_mul(60))
        } else {
            let lifetime =
                i64::try_from(rt.settings.temp_lifetime_minutes.max(1)).unwrap_or(i64::MAX / 120);
            rt.now().saturating_add(lifetime.saturating_mul(60))
        };
        Timestamp::from_second(secs).ok().map(format_instant)
    }

    fn timeout_exceeds_maximum(&self, rt: &Rt) -> bool {
        let max =
            i64::try_from(rt.settings.max_temp_timeout_minutes.max(1)).unwrap_or(i64::MAX / 120);
        self.temp_at
            .is_some_and(|at| at.as_second() > rt.now().saturating_add(max.saturating_mul(60)))
    }
}

async fn check_folder(ctx: &RpcContext, folder_id: Option<&str>) -> Res<()> {
    let Some(folder_id) = folder_id else {
        return Ok(());
    };
    if !valid_uuid(folder_id) {
        return Err(rejected("Folder not found"));
    }
    match find_row(
        ctx,
        SP_ATTACHMENT_FOLDERS,
        json!(folder_id),
        &tenant_opts(ctx),
    )
    .await?
    {
        Some(_) => Ok(()),
        None => Err(rejected("Folder not found")),
    }
}

async fn check_requested_link(rt: &Rt, ctx: &RpcContext, common: &Common) -> Res<()> {
    if let Some((table, id)) = common.link_target() {
        authorize_target(rt, ctx, TargetAction::Link, table, id).await?;
    }
    Ok(())
}

fn reject_message(reject: &UploadReject) -> SpApiError {
    rejected(reject.message())
}

// ---------------------------------------------------------------------------
// Row creation, linking, replace_old
// ---------------------------------------------------------------------------

struct NewFile<'a> {
    disk: &'a str,
    path: &'a str,
    filename: &'a str,
    mime: &'a str,
    size: u64,
    visibility: &'a str,
}

async fn insert_attachment(
    ctx: &RpcContext,
    common: &Common,
    rt: &Rt,
    file: &NewFile<'_>,
) -> Res<Value> {
    let mut payload = Map::new();
    payload.insert("folder_id".into(), json!(common.folder_id));
    payload.insert("title".into(), json!(common.title));
    payload.insert("caption".into(), json!(common.caption));
    payload.insert("disk".into(), json!(file.disk));
    payload.insert("path".into(), json!(file.path));
    payload.insert("filename".into(), json!(file.filename));
    payload.insert("mime_type".into(), json!(file.mime));
    payload.insert("size".into(), json!(file.size));
    payload.insert("visibility".into(), json!(file.visibility));
    payload.insert(
        "temp_timeout".into(),
        json!(common.temp_timeout(rt, file.visibility)),
    );
    ctx.records()
        .create(SP_ATTACHMENTS, Value::Object(payload), &caller_opts(ctx))
        .await
}

/// Removes an attachment's links and row; the row's delete trigger then removes the file, so
/// a row is never left pointing at a missing file (an orphaned file is the worse-case
/// leftover, and the next cleanup cannot see it either way).
async fn discard_attachment(ctx: &RpcContext, id: &str) {
    let opts = tenant_opts(ctx);
    if let Ok(Some(_)) = find_row(ctx, SP_ATTACHMENTS, json!(id), &opts).await {
        if let Ok(links) = list_rows(
            ctx,
            SP_ATTACHMENT_LINKS,
            &[("attachment_id", eq(id))],
            &opts,
        )
        .await
        {
            for link in links {
                if let Some(link_id) = link.get("id") {
                    let _ = ctx
                        .records()
                        .delete(SP_ATTACHMENT_LINKS, link_id, &opts, None)
                        .await;
                }
            }
        }
        let _ = ctx
            .records()
            .delete(SP_ATTACHMENTS, &json!(id), &opts, None)
            .await;
    }
}

async fn create_link(
    ctx: &RpcContext,
    attachment_id: &str,
    table: &str,
    record_id: &str,
    collection: &str,
) -> Res<Value> {
    // The unique `(attachment, record, collection)` index is the real guard; checking first
    // keeps the in-memory store (and a racing request) from creating a twin.
    let existing = list_rows(
        ctx,
        SP_ATTACHMENT_LINKS,
        &[
            ("attachment_id", eq(attachment_id)),
            ("record_type", eq(table)),
            ("record_id", eq(record_id)),
            ("collection_name", eq(collection)),
        ],
        &tenant_opts(ctx),
    )
    .await?;
    if let Some(first) = existing.into_iter().next() {
        return Ok(first);
    }
    ctx.records()
        .create(
            SP_ATTACHMENT_LINKS,
            json!({
                "attachment_id": attachment_id,
                "record_id": record_id,
                "record_type": table,
                "collection_name": collection,
            }),
            &tenant_opts(ctx),
        )
        .await
}

/// Puts a removed link back exactly as it was: same id, same timestamps.
async fn restore_link(ctx: &RpcContext, link: &Value) -> Res<()> {
    let mut payload = json!({
        "id": link.get("id"),
        "attachment_id": link.get("attachment_id"),
        "record_id": link.get("record_id"),
        "record_type": link.get("record_type"),
        "collection_name": link.get("collection_name"),
    });
    if let Some(map) = payload.as_object_mut() {
        for stamp in ["created_at", "updated_at"] {
            if let Some(value) = link.get(stamp).filter(|v| !v.is_null()) {
                map.insert(stamp.to_owned(), value.clone());
            }
        }
    }
    let opts = WriteOptions {
        override_timestamps: true,
        ..tenant_opts(ctx)
    };
    ctx.records()
        .create(SP_ATTACHMENT_LINKS, payload, &opts)
        .await
        .map(|_| ())
}

/// Links a new attachment to the requested record and, with `replace_old`, then removes the
/// other links of the same `(record_type, record_id, collection_name)` (whoever made them:
/// PHP's tenant-wide scope) and the attachments nothing else links to.
///
/// The new attachment and its link are created first. The old state is read next, then the
/// old links are removed one by one; if anything in that sequence fails, the old links
/// already removed are put back and the new attachment is removed, so the caller sees the
/// error and the record keeps exactly what it had. Only when every old link is gone are the
/// attachments left without a link deleted (row first, then the file), best effort.
async fn link_if_requested(ctx: &RpcContext, common: &Common, attachment_id: &str) -> Res<()> {
    let Some((table, record_id)) = common.link_target() else {
        return Ok(());
    };
    let collection = common.collection_name.as_deref().unwrap_or("default");
    let new_link = match create_link(ctx, attachment_id, table, record_id, collection).await {
        Ok(link) => link,
        Err(e) => {
            discard_attachment(ctx, attachment_id).await;
            return Err(e);
        }
    };
    if !common.replace_old {
        return Ok(());
    }
    let new_link_id = new_link.get("id").cloned();
    let (old_links, orphans) = match plan_replacement(
        ctx,
        (table, record_id, collection),
        attachment_id,
        new_link_id.as_ref(),
    )
    .await
    {
        Ok(plan) => plan,
        Err(e) => {
            roll_back_new(ctx, attachment_id, new_link_id.as_ref()).await;
            return Err(e);
        }
    };
    let opts = tenant_opts(ctx);
    let mut removed: Vec<&Value> = Vec::new();
    for old in &old_links {
        let Some(old_id) = old.get("id") else {
            continue;
        };
        if let Err(e) = ctx
            .records()
            .delete(SP_ATTACHMENT_LINKS, old_id, &opts, None)
            .await
        {
            let mut lost = 0usize;
            for gone in removed {
                if restore_link(ctx, gone).await.is_err() {
                    lost += 1;
                }
            }
            roll_back_new(ctx, attachment_id, new_link_id.as_ref()).await;
            // A link that cannot be put back is a data loss the caller must hear about.
            if lost > 0 {
                return Err(SpApiError::new(
                    500,
                    HttpErrorCode::InternalServerError,
                    // Fixed text: the original failure class (its HTTP status) and the count.
                    format!(
                        "The replacement failed (HTTP {}) and {lost} previous link(s) could not be restored.",
                        e.status()
                    ),
                ));
            }
            return Err(e);
        }
        removed.push(old);
    }
    for orphan in orphans {
        discard_attachment(ctx, &orphan).await;
    }
    Ok(())
}

/// The links to remove and the attachments that nothing else will link to afterwards.
async fn plan_replacement(
    ctx: &RpcContext,
    (table, record_id, collection): (&str, &str, &str),
    attachment_id: &str,
    new_link_id: Option<&Value>,
) -> Res<(Vec<Value>, Vec<String>)> {
    let opts = tenant_opts(ctx);
    let old_links: Vec<Value> = list_rows(
        ctx,
        SP_ATTACHMENT_LINKS,
        &[
            ("record_type", eq(table)),
            ("record_id", eq(record_id)),
            ("collection_name", eq(collection)),
        ],
        &opts,
    )
    .await?
    .into_iter()
    .filter(|l| l.get("id").is_some() && l.get("id") != new_link_id)
    .collect();
    let removing: Vec<&Value> = old_links.iter().filter_map(|l| l.get("id")).collect();
    let mut orphans: Vec<String> = Vec::new();
    for old in &old_links {
        let old_attachment = s(old, "attachment_id");
        if old_attachment.is_empty()
            || old_attachment == attachment_id
            || orphans.contains(&old_attachment)
        {
            continue;
        }
        let others = list_rows(
            ctx,
            SP_ATTACHMENT_LINKS,
            &[("attachment_id", eq(&old_attachment))],
            &opts,
        )
        .await?;
        if others
            .iter()
            .all(|l| l.get("id").is_some_and(|id| removing.contains(&id)))
        {
            orphans.push(old_attachment);
        }
    }
    Ok((old_links, orphans))
}

async fn roll_back_new(ctx: &RpcContext, attachment_id: &str, new_link_id: Option<&Value>) {
    if let Some(id) = new_link_id {
        let _ = ctx
            .records()
            .delete(SP_ATTACHMENT_LINKS, id, &tenant_opts(ctx), None)
            .await;
    }
    discard_attachment(ctx, attachment_id).await;
}

async fn finish_new_attachment(
    rt: &Rt,
    ctx: &RpcContext,
    common: &Common,
    row: Value,
) -> Res<Value> {
    let id = row_id(&row)?;
    link_if_requested(ctx, common, &id).await?;
    // The caller just uploaded it.
    Ok(attachment_json(rt, ctx, row, true))
}

// ---------------------------------------------------------------------------
// upload / clone-temp
// ---------------------------------------------------------------------------

fn kilobytes(rt: &Rt) -> u64 {
    rt.settings.max_upload_bytes / 1024
}

fn require_file<'a>(rt: &Rt, v: &mut Validator<'_>, input: &'a Input) -> Option<&'a UploadedFile> {
    if input.file_too_large {
        v.fail(
            "file",
            format!(
                "The file may not be greater than {} kilobytes.",
                kilobytes(rt)
            ),
        );
        return None;
    }
    if input.file.is_none() {
        v.fail("file", "The file field is required.");
    }
    input.file.as_ref()
}

pub(super) async fn upload(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    gate(rt, &ctx, Action::Create).await?;
    let input = Input::from_ctx(&ctx, rt.settings.max_upload_bytes).await?;
    let mut v = Validator::new(&input);
    let file = require_file(rt, &mut v, &input);
    let size_name = v.string("size_name", 255);
    let width = v.integer("w", 10, 3000);
    let height = v.integer("h", 10, 3000);
    let fit = v.one_of("fit", &["crop", "contain"]);
    let common = read_common(&mut v, rt);
    v.finish()?;
    gate_replace(rt, &ctx, &common).await?;
    let file = file.ok_or_else(server_error)?;
    if common.timeout_exceeds_maximum(rt) {
        return Err(rejected(
            "Temporary timeout exceeds maximum allowed minutes",
        ));
    }

    let filename = sanitize_filename(&file.name);
    let head = &file.bytes[..file.bytes.len().min(8192)];
    let mime = classify_upload(
        &file.name,
        file.content_type.as_deref(),
        head,
        &rt.settings.blocked_extensions,
        &rt.settings.allowed_extensions,
    )
    .map_err(|r| reject_message(&r))?;

    check_folder(&ctx, common.folder_id.as_deref()).await?;
    check_requested_link(rt, &ctx, &common).await?;

    let visibility = common.visibility(rt, "private", false);
    let disk = rt.settings.disk_for(&visibility).to_owned();

    // size_name overrides w / h / fit (PHP: only where the configured size sets them).
    let mut width = width.and_then(|w| u32::try_from(w).ok());
    let mut height = height.and_then(|h| u32::try_from(h).ok());
    let mut fit = fit.as_deref().and_then(Fit::parse).unwrap_or(Fit::Contain);
    if let Some(name) = size_name
        && let Some(size) = rt.settings.image_sizes.get(&name)
    {
        width = size.width.or(width);
        height = size.height.or(height);
        fit = size.fit.unwrap_or(fit);
    }

    let mut bytes = file.bytes.clone();
    let mut mime = mime;
    if mime.starts_with("image/")
        && mime != "image/svg+xml"
        && (width.is_some() || height.is_some())
    {
        let spec = ResizeSpec {
            width,
            height,
            fit,
            format: None,
        };
        let resized = resize_checked(rt, bytes.clone(), &spec).await?;
        bytes = Bytes::from(resized.bytes);
        mime = resized.mime;
    }

    let secs = rt.now();
    let key = generate_key(
        &rt.settings.storage_prefix,
        matches!(visibility.as_str(), "public" | "temp_public"),
        ctx.tenant.as_deref(),
        rt.ymd(secs),
        safe_extension(&file.name).as_deref(),
    );
    let size = bytes.len() as u64;
    rt.storage
        .put(&disk, &key, bytes, Some(&mime))
        .await
        .map_err(|e| storage_error(&e))?;
    let row = match insert_attachment(
        &ctx,
        &common,
        rt,
        &NewFile {
            disk: &disk,
            path: &key,
            filename: &filename,
            mime: &mime,
            size,
            visibility: &visibility,
        },
    )
    .await
    {
        Ok(row) => row,
        Err(e) => {
            let _ = rt.storage.delete(&disk, &key).await;
            return Err(e);
        }
    };
    finish_new_attachment(rt, &ctx, &common, row).await
}

/// Probes the header, enforces the pixel cap, then hands the bytes to the resizer.
/// Probes the header, enforces the pixel cap, then hands the bytes to the resizer on the
/// blocking pool, at most [`super::RESIZE_CONCURRENCY`] at a time (a decode can take seconds
/// and must neither stall the async workers nor be started without bound).
pub(super) async fn resize_checked(
    rt: &Rt,
    bytes: Bytes,
    spec: &ResizeSpec,
) -> Res<super::image::ResizedImage> {
    let Some((w, h)) = probe_dimensions(&bytes) else {
        return Err(rejected("The image could not be processed"));
    };
    if !within_pixel_cap(w, h, rt.settings.max_image_pixels) {
        return Err(rejected("The image dimensions exceed the allowed maximum"));
    }
    // An animation decodes every frame: frames x width x height is what the host pays.
    if !within_animation_cap(w, h, count_frames(&bytes), rt.settings.max_animation_pixels) {
        return Err(rejected("The animation exceeds the allowed maximum"));
    }
    let resizer = rt
        .resizer
        .clone()
        .ok_or_else(|| unavailable("Image resizing is not available on this server"))?;
    // The permit moves into the blocking task: it is released when the decode ends, not when
    // the request is dropped (a client disconnect cannot free a slot a decode still uses).
    // Waiting is bounded, so a burst cannot pile up requests holding their buffers.
    let slot = tokio::time::timeout(rt.resize_wait, rt.resize_slots.clone().acquire_owned())
        .await
        .map_err(|_| {
            SpApiError::new(
                503,
                HttpErrorCode::GeneralError,
                "Image processing is busy, try again shortly.",
            )
        })?
        .map_err(|_| server_error())?;
    let spec = *spec;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        resizer.resize(&bytes, &spec)
    })
    .await
    .map_err(|_| rejected("The image could not be processed"))?
    .map_err(|_| rejected("The image could not be processed"))
}

pub(super) async fn clone_temp(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    gate(rt, &ctx, Action::Create).await?;
    let input = Input::from_ctx(&ctx, 0).await?;
    let mut v = Validator::new(&input);
    let source_id = v.required_string("attachment_id", 255);
    let common = read_common(&mut v, rt);
    v.finish()?;
    gate_replace(rt, &ctx, &common).await?;
    let source_id = source_id.ok_or_else(server_error)?;
    if common.timeout_exceeds_maximum(rt) {
        return Err(rejected(
            "Temporary timeout exceeds maximum allowed minutes",
        ));
    }
    check_folder(&ctx, common.folder_id.as_deref()).await?;
    check_requested_link(rt, &ctx, &common).await?;

    // Tenant scoped lookup: another tenant's attachment is simply not found.
    let source = load_attachment(&ctx, &source_id).await?;
    if !can_read_attachment(rt, &ctx, &source).await? {
        return Err(forbidden());
    }
    if has_expired(rt, &source) {
        return Err(gone("Attachment has expired"));
    }
    let source_disk = s(&source, "disk");
    let source_path = s(&source, "path");
    // Defence in depth: the stored path must be a key this module made for this tenant.
    if !is_safe_relative_path(&source_path)
        || !is_valid_key(
            &rt.settings.storage_prefix,
            ctx.tenant.as_deref(),
            &source_path,
        )
    {
        return Err(not_found("File not found on disk"));
    }

    let visibility = common.visibility(rt, &s(&source, "visibility"), true);
    let disk = rt.settings.disk_for(&visibility).to_owned();
    let source_filename = s(&source, "filename");
    let data = rt
        .storage
        .get(&source_disk, &source_path, rt.settings.max_upload_bytes)
        .await
        .map_err(|e| match e {
            StorageError::TooLarge => rejected("The file is too large to clone."),
            other => storage_error(&other),
        })?;
    // A policy tightened after the upload applies to a copy too.
    classify_upload(
        &source_filename,
        Some(&s(&source, "mime_type")),
        &data[..data.len().min(8192)],
        &rt.settings.blocked_extensions,
        &rt.settings.allowed_extensions,
    )
    .map_err(|r| reject_message(&r))?;
    let key = generate_key(
        &rt.settings.storage_prefix,
        matches!(visibility.as_str(), "public" | "temp_public"),
        ctx.tenant.as_deref(),
        rt.ymd(rt.now()),
        safe_extension(&source_filename)
            .or_else(|| safe_extension(&source_path))
            .as_deref(),
    );
    let size = data.len() as u64;
    let mime = s(&source, "mime_type");
    rt.storage
        .put(&disk, &key, data, Some(&mime))
        .await
        .map_err(|e| storage_error(&e))?;
    let merged = Common {
        folder_id: common
            .folder_id
            .clone()
            .or_else(|| opt_s(&source, "folder_id")),
        title: common.title.clone().or_else(|| opt_s(&source, "title")),
        caption: common.caption.clone().or_else(|| opt_s(&source, "caption")),
        ..common
    };
    let filename = if source_filename.is_empty() {
        "file".to_owned()
    } else {
        source_filename
    };
    let row = match insert_attachment(
        &ctx,
        &merged,
        rt,
        &NewFile {
            disk: &disk,
            path: &key,
            filename: &filename,
            mime: if mime.is_empty() {
                "application/octet-stream"
            } else {
                &mime
            },
            size,
            visibility: &visibility,
        },
    )
    .await
    {
        Ok(row) => row,
        Err(e) => {
            let _ = rt.storage.delete(&disk, &key).await;
            return Err(e);
        }
    };
    finish_new_attachment(rt, &ctx, &merged, row).await
}

fn opt_s(row: &Value, key: &str) -> Option<String> {
    row.get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn has_expired(rt: &Rt, row: &Value) -> bool {
    super::cleanup::is_expired(rt, row, rt.now(), None)
}

// ---------------------------------------------------------------------------
// Direct upload: create-upload-url / complete-upload
// ---------------------------------------------------------------------------

fn direct_enabled(rt: &Rt) -> Res<()> {
    if rt.settings.direct_upload_enabled {
        Ok(())
    } else {
        Err(not_found("Direct upload is disabled"))
    }
}

/// `content_type` as handed to the storage driver: a normalised `type/subtype` that is not on
/// the blocked list (so no header injection or `text/html` reaches a presigned header).
fn read_driver_content_type(v: &mut Validator<'_>) -> Option<String> {
    let raw = v.string("content_type", 255)?;
    match normalize_mime(&raw) {
        Some(mime) if !is_blocked_mime(&mime) && !is_active_mime(&mime) => Some(mime),
        _ => {
            v.fail("content_type", "The content type is invalid.");
            None
        }
    }
}

fn ttl(rt: &Rt) -> i64 {
    i64::try_from(rt.settings.presign_ttl_seconds.max(1)).unwrap_or(i64::MAX / 4)
}

fn tenant_str(ctx: &RpcContext) -> &str {
    ctx.tenant.as_deref().unwrap_or("")
}

fn claims<'a>(
    rt: &Rt,
    ctx: &'a RpcContext,
    key: &'a str,
    disk: &'a str,
    upload_id: &'a str,
    user: &'a str,
    expires: i64,
    max_bytes: u64,
) -> UploadTokenClaims<'a> {
    let _ = rt;
    UploadTokenClaims {
        key,
        disk,
        tenant: tenant_str(ctx),
        user,
        upload_id,
        max_bytes,
        expires,
    }
}

fn new_key(rt: &Rt, ctx: &RpcContext, visibility: &str, filename: &str) -> String {
    generate_key(
        &rt.settings.storage_prefix,
        matches!(visibility, "public" | "temp_public"),
        ctx.tenant.as_deref(),
        rt.ymd(rt.now()),
        safe_extension(filename).as_deref(),
    )
}

/// The extension rules of [`classify_upload`] applied to a name alone (a presigned upload
/// has no bytes yet).
fn check_name(rt: &Rt, filename: &str) -> Res<()> {
    classify_upload(
        filename,
        None,
        &[],
        &rt.settings.blocked_extensions,
        &rt.settings.allowed_extensions,
    )
    .map(|_| ())
    .map_err(|r| reject_message(&r))
}

pub(super) async fn create_upload_url(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    gate(rt, &ctx, Action::Create).await?;
    direct_enabled(rt)?;
    let input = Input::from_ctx(&ctx, 0).await?;
    let mut v = Validator::new(&input);
    let filename = v.required_string("filename", 255);
    let content_type = read_driver_content_type(&mut v);
    let common = read_common(&mut v, rt);
    v.finish()?;
    let filename = filename.ok_or_else(server_error)?;
    require_signing_key(rt)?;
    let user = principal(&ctx)?.id;
    check_folder(&ctx, common.folder_id.as_deref()).await?;
    check_name(rt, &filename)?;

    let visibility = common.visibility(rt, "private", false);
    let disk = rt.settings.disk_for(&visibility).to_owned();
    let key = new_key(rt, &ctx, &visibility, &filename);
    let expires = rt.now() + ttl(rt);
    let token = issue_upload_token(
        &rt.settings.signing_key,
        &claims(
            rt,
            &ctx,
            &key,
            &disk,
            "",
            &user,
            expires,
            rt.settings.max_upload_bytes,
        ),
    );

    if let Some(driver) = rt.direct.as_ref().filter(|d| d.supports(&disk)) {
        let signed = driver
            .presign_put(&disk, &key, content_type.as_deref(), expires)
            .await
            .map_err(|e| rejected(e.0))?;
        return Ok(json!({
            "key": key,
            "upload_url": signed.url,
            "headers": signed.headers,
            "method": "PUT",
            "disk": disk,
            "upload_token": token,
            "expires_at": expires,
        }));
    }
    Ok(json!({
        "key": key,
        "upload_url": null,
        "method": "POST",
        "disk": disk,
        "upload_token": token,
        "expires_at": expires,
        "complete_endpoint": rt.settings.function_url("complete-upload"),
    }))
}

/// Checks `key`, the visibility/key agreement and the token; shared by every completion.
fn verify_token_for(
    rt: &Rt,
    ctx: &RpcContext,
    key: &str,
    disk: &str,
    visibility: &str,
    upload_id: &str,
    expires: i64,
    token: &str,
    max_bytes: u64,
) -> Res<()> {
    require_signing_key(rt)?;
    let public_key = key.split('/').nth(1) == Some("public");
    let public_visibility = matches!(visibility, "public" | "temp_public");
    if !is_valid_key(&rt.settings.storage_prefix, ctx.tenant.as_deref(), key)
        || public_key != public_visibility
    {
        return Err(rejected("Invalid upload key"));
    }
    let user = principal(ctx)?.id;
    if !verify_upload_token(
        &rt.settings.signing_key,
        &claims(rt, ctx, key, disk, upload_id, &user, expires, max_bytes),
        token,
        rt.now(),
    ) {
        return Err(rejected("Invalid or expired upload token"));
    }
    Ok(())
}

async fn path_in_use(ctx: &RpcContext, disk: &str, path: &str) -> Res<bool> {
    let records = ctx.records();
    let schema = records.registry().get(SP_ATTACHMENTS)?.clone();
    let opts = tenant_opts(ctx);
    let mut data = Map::new();
    data.insert("disk".into(), json!(disk));
    data.insert("path".into(), json!(path));
    let keys = ["disk".to_owned(), "path".to_owned()];
    let _ = opts;
    use crate::crud::service::RecordStore as _;
    let store = records.store();
    let mut tx = store.begin_tx().await?;
    let found = store
        .find_all_by_keys(&mut tx, &schema, &data, &keys, None, false)
        .await;
    store.rollback(tx).await?;
    Ok(!found?.is_empty())
}

pub(super) async fn complete_upload(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    gate(rt, &ctx, Action::Create).await?;
    direct_enabled(rt)?;
    let input = Input::from_ctx(&ctx, rt.settings.max_upload_bytes).await?;
    let mut v = Validator::new(&input);
    let key = v.required_string("key", 1024);
    let token = v.required_string("upload_token", 1024);
    let expires = v.integer("expires_at", i64::MIN, i64::MAX);
    if input.get("expires_at").is_none() {
        v.fail("expires_at", "The expires_at field is required.");
    }
    let filename = v.string("filename", 255);
    let content_type = v.string("content_type", 255);
    let file = if input.file_too_large {
        v.fail(
            "file",
            format!(
                "The file may not be greater than {} kilobytes.",
                kilobytes(rt)
            ),
        );
        None
    } else {
        input.file.as_ref()
    };
    let common = read_common(&mut v, rt);
    v.finish()?;
    gate_replace(rt, &ctx, &common).await?;
    let (key, token, expires) = (
        key.ok_or_else(server_error)?,
        token.ok_or_else(server_error)?,
        expires.ok_or_else(server_error)?,
    );
    if common.timeout_exceeds_maximum(rt) {
        return Err(rejected(
            "Temporary timeout exceeds maximum allowed minutes",
        ));
    }

    let visibility = common.visibility(rt, "private", false);
    let disk = rt.settings.disk_for(&visibility).to_owned();
    let path = key.trim_start_matches('/').to_owned();
    // Token first, before any lookup, so a caller without one cannot probe folders or records.
    verify_token_for(
        rt,
        &ctx,
        &path,
        &disk,
        &visibility,
        "",
        expires,
        &token,
        rt.settings.max_upload_bytes,
    )?;
    check_folder(&ctx, common.folder_id.as_deref()).await?;
    check_requested_link(rt, &ctx, &common).await?;

    let display_name = sanitize_filename(
        &filename
            .clone()
            .or_else(|| file.map(|f| f.name.clone()))
            .unwrap_or_else(|| path.rsplit('/').next().unwrap_or("file").to_owned()),
    );
    let declared = content_type
        .as_deref()
        .or_else(|| file.and_then(|f| f.content_type.as_deref()));
    // One completion per token: the token (and so the key inside it) is claimed in a short
    // in-memory step, and every storage / database call runs outside any shared lock.
    let Some(claim) = rt.claim_token(&token, expires) else {
        return Err(rejected("This upload has already been completed"));
    };
    let row = match complete_single(
        rt,
        &ctx,
        &common,
        &claim,
        &Single {
            disk: &disk,
            path: &path,
            visibility: &visibility,
            display_name: &display_name,
            declared,
            file,
        },
    )
    .await
    {
        Ok(row) => row,
        // The claim is released on drop (here, or when the request is cancelled earlier).
        Err(e) => return Err(e),
    };
    match finish_new_attachment(rt, &ctx, &common, row).await {
        Ok(json) => Ok(json),
        Err(e) => {
            // Linking failed and the new attachment (and its object) was discarded: the token
            // created nothing, so a retry gets the real error.
            rt.release_token(&token);
            Err(e)
        }
    }
}

struct Single<'a> {
    disk: &'a str,
    path: &'a str,
    visibility: &'a str,
    display_name: &'a str,
    declared: Option<&'a str>,
    file: Option<&'a UploadedFile>,
}

/// The body of `complete-upload`, run after the token was claimed.
///
/// An object a client put through a presigned URL stays writable through that URL until it
/// expires, so it is never trusted in place: its bytes are read, checked and copied to a
/// fresh server-made key, and the original is deleted. A later write to the old key only
/// creates an orphan nobody references.
async fn complete_single(
    rt: &Rt,
    ctx: &RpcContext,
    common: &Common,
    claim: &super::TokenClaim<'_>,
    single: &Single<'_>,
) -> Res<Value> {
    let Single {
        disk,
        path,
        visibility,
        display_name,
        declared,
        file,
    } = single;
    if path_in_use(ctx, disk, path).await? {
        return Err(rejected("File already exists at key"));
    }
    // The presigned object that was copied; removed only once the row exists, so a failed or
    // cancelled completion leaves it for the retry.
    let mut original: Option<&str> = None;
    let (final_path, mime, size) = if let Some(file) = file {
        // Local / non-presigned disks: the client posts the bytes here.
        if rt
            .storage
            .head(disk, path)
            .await
            .map_err(|e| storage_error(&e))?
            .is_some()
        {
            return Err(rejected("File already exists at key"));
        }
        let mime = classify_upload(
            display_name,
            *declared,
            &file.bytes[..file.bytes.len().min(8192)],
            &rt.settings.blocked_extensions,
            &rt.settings.allowed_extensions,
        )
        .map_err(|r| reject_message(&r))?;
        rt.storage
            .put(disk, path, file.bytes.clone(), Some(&mime))
            .await
            .map_err(|e| storage_error(&e))?;
        ((*path).to_owned(), mime, file.bytes.len() as u64)
    } else {
        let meta = rt
            .storage
            .head(disk, path)
            .await
            .map_err(|e| storage_error(&e))?
            .ok_or_else(|| not_found("File not found on disk"))?;
        // A presigned PUT cannot carry a size limit: enforce it on the stored object.
        if meta.size > rt.settings.max_upload_bytes {
            let _ = rt.storage.delete(disk, path).await;
            return Err(rejected("File exceeds the maximum allowed size"));
        }
        let data = rt
            .storage
            .get(disk, path, rt.settings.max_upload_bytes)
            .await
            .map_err(|e| storage_error(&e))?;
        let mime = match classify_upload(
            display_name,
            declared.or(meta.content_type.as_deref()),
            &data[..data.len().min(8192)],
            &rt.settings.blocked_extensions,
            &rt.settings.allowed_extensions,
        ) {
            Ok(mime) => mime,
            Err(reject) => {
                let _ = rt.storage.delete(disk, path).await;
                return Err(reject_message(&reject));
            }
        };
        let fresh = new_key(rt, ctx, visibility, display_name);
        let size = data.len() as u64;
        rt.storage
            .put(disk, &fresh, data, Some(&mime))
            .await
            .map_err(|e| storage_error(&e))?;
        original = Some(path);
        (fresh, mime, size)
    };
    match insert_attachment(
        ctx,
        common,
        rt,
        &NewFile {
            disk,
            path: &final_path,
            filename: display_name,
            mime: &mime,
            size,
            visibility,
        },
    )
    .await
    {
        Ok(row) => {
            claim.commit();
            if let Some(original) = original {
                let _ = rt.storage.delete(disk, original).await;
            }
            Ok(row)
        }
        Err(e) => {
            // The token was claimed by this request alone and the key is fresh or was free.
            let _ = rt.storage.delete(disk, &final_path).await;
            Err(e)
        }
    }
}

/// Sniffs the stored object and applies the upload policy; a refused object is deleted.
async fn verify_object(
    rt: &Rt,
    disk: &str,
    path: &str,
    filename: &str,
    declared: Option<&str>,
) -> Res<String> {
    let head = rt
        .storage
        .read_prefix(disk, path, 8192)
        .await
        .map_err(|e| storage_error(&e))?;
    match classify_upload(
        filename,
        declared,
        &head,
        &rt.settings.blocked_extensions,
        &rt.settings.allowed_extensions,
    ) {
        Ok(mime) => Ok(mime),
        Err(reject) => {
            let _ = rt.storage.delete(disk, path).await;
            Err(reject_message(&reject))
        }
    }
}

// ---------------------------------------------------------------------------
// Multipart
// ---------------------------------------------------------------------------

fn driver_for<'a>(
    rt: &'a Rt,
    disk: &str,
) -> Res<&'a std::sync::Arc<dyn super::multipart::DirectUploadDriver>> {
    rt.direct
        .as_ref()
        .filter(|d| d.supports(disk))
        .ok_or_else(|| rejected("Multipart upload is not supported for this disk"))
}

pub(super) async fn create_multipart_upload(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    gate(rt, &ctx, Action::Create).await?;
    direct_enabled(rt)?;
    let input = Input::from_ctx(&ctx, 0).await?;
    let mut v = Validator::new(&input);
    let filename = v.required_string("filename", 255);
    let content_type = read_driver_content_type(&mut v);
    let common = read_common(&mut v, rt);
    v.finish()?;
    let filename = filename.ok_or_else(server_error)?;
    require_signing_key(rt)?;
    let user = principal(&ctx)?.id;
    check_folder(&ctx, common.folder_id.as_deref()).await?;
    check_name(rt, &filename)?;

    let visibility = common.visibility(rt, "private", false);
    let disk = rt.settings.disk_for(&visibility).to_owned();
    let key = new_key(rt, &ctx, &visibility, &filename);
    let driver = driver_for(rt, &disk)?;
    let upload_id = driver
        .create_multipart(&disk, &key, content_type.as_deref())
        .await
        .map_err(|e| rejected(e.0))?;
    let expires = rt.now() + ttl(rt);
    let token = issue_upload_token(
        &rt.settings.signing_key,
        &claims(
            rt,
            &ctx,
            &key,
            &disk,
            &upload_id,
            &user,
            expires,
            rt.settings.max_multipart_bytes,
        ),
    );
    Ok(json!({
        "key": key,
        "upload_id": upload_id,
        "disk": disk,
        "part_size": rt.settings.multipart_part_size,
        "upload_token": token,
        "expires_at": expires,
    }))
}

struct MultipartRef {
    key: String,
    upload_id: String,
    expires: i64,
    token: String,
}

fn read_multipart_ref(v: &mut Validator<'_>, input: &Input) -> Option<MultipartRef> {
    let key = v.required_string("key", 1024);
    let upload_id = v.required_string("upload_id", 1024);
    let token = v.required_string("upload_token", 1024);
    let expires = v.integer("expires_at", i64::MIN, i64::MAX);
    if input.get("expires_at").is_none() {
        v.fail("expires_at", "The expires_at field is required.");
    }
    Some(MultipartRef {
        key: key?,
        upload_id: upload_id?,
        expires: expires?,
        token: token?,
    })
}

pub(super) async fn sign_multipart_part(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    gate(rt, &ctx, Action::Create).await?;
    direct_enabled(rt)?;
    let input = Input::from_ctx(&ctx, 0).await?;
    let mut v = Validator::new(&input);
    let reference = read_multipart_ref(&mut v, &input);
    let part_number = v.integer("part_number", 1, 10_000);
    if input.get("part_number").is_none() {
        v.fail("part_number", "The part_number field is required.");
    }
    let common = read_common(&mut v, rt);
    v.finish()?;
    let (reference, part_number) = (
        reference.ok_or_else(server_error)?,
        part_number.ok_or_else(server_error)?,
    );
    let visibility = common.visibility(rt, "private", false);
    let disk = rt.settings.disk_for(&visibility).to_owned();
    let path = reference.key.trim_start_matches('/').to_owned();
    verify_token_for(
        rt,
        &ctx,
        &path,
        &disk,
        &visibility,
        &reference.upload_id,
        reference.expires,
        &reference.token,
        rt.settings.max_multipart_bytes,
    )
    .map_err(|e| {
        if e.status() == 500 {
            e
        } else {
            rejected("Invalid or expired upload token")
        }
    })?;
    let expires = rt.now() + ttl(rt);
    let signed = driver_for(rt, &disk)?
        .presign_part(
            &disk,
            &path,
            &reference.upload_id,
            u32::try_from(part_number).unwrap_or(1),
            expires,
        )
        .await
        .map_err(|e| rejected(e.0))?;
    Ok(json!({
        "url": signed.url,
        "headers": signed.headers,
        "part_number": part_number,
        "expires_at": expires,
    }))
}

pub(super) async fn abort_multipart_upload(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    gate(rt, &ctx, Action::Create).await?;
    direct_enabled(rt)?;
    let input = Input::from_ctx(&ctx, 0).await?;
    let mut v = Validator::new(&input);
    let reference = read_multipart_ref(&mut v, &input);
    if input.get("visibility").is_none() {
        v.fail("visibility", "The visibility field is required.");
    }
    let visibility = v.one_of("visibility", &VISIBILITIES);
    v.finish()?;
    let (reference, visibility) = (
        reference.ok_or_else(server_error)?,
        visibility.ok_or_else(server_error)?,
    );
    let disk = rt.settings.disk_for(&visibility).to_owned();
    let path = reference.key.trim_start_matches('/').to_owned();
    verify_token_for(
        rt,
        &ctx,
        &path,
        &disk,
        &visibility,
        &reference.upload_id,
        reference.expires,
        &reference.token,
        rt.settings.max_multipart_bytes,
    )
    .map_err(|e| {
        if e.status() == 500 {
            e
        } else {
            rejected("Invalid or expired upload token")
        }
    })?;
    driver_for(rt, &disk)?
        .abort_multipart(&disk, &path, &reference.upload_id)
        .await
        .map_err(|e| rejected(e.0))?;
    Ok(Value::Null)
}

pub(super) async fn complete_multipart_upload(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    gate(rt, &ctx, Action::Create).await?;
    direct_enabled(rt)?;
    let input = Input::from_ctx(&ctx, 0).await?;
    let mut v = Validator::new(&input);
    let reference = read_multipart_ref(&mut v, &input);
    let filename = v.string("filename", 255);
    let common = read_common(&mut v, rt);
    let parts = read_parts(&mut v, &input);
    v.finish()?;
    gate_replace(rt, &ctx, &common).await?;
    let (reference, parts) = (
        reference.ok_or_else(server_error)?,
        parts.ok_or_else(server_error)?,
    );
    if common.timeout_exceeds_maximum(rt) {
        return Err(rejected(
            "Temporary timeout exceeds maximum allowed minutes",
        ));
    }
    let visibility = common.visibility(rt, "private", false);
    let disk = rt.settings.disk_for(&visibility).to_owned();
    let path = reference.key.trim_start_matches('/').to_owned();
    verify_token_for(
        rt,
        &ctx,
        &path,
        &disk,
        &visibility,
        &reference.upload_id,
        reference.expires,
        &reference.token,
        rt.settings.max_multipart_bytes,
    )
    .map_err(|e| {
        if e.status() == 500 {
            e
        } else {
            rejected("Invalid or expired upload token")
        }
    })?;
    check_folder(&ctx, common.folder_id.as_deref()).await?;
    check_requested_link(rt, &ctx, &common).await?;

    let display_name = sanitize_filename(
        &filename.unwrap_or_else(|| path.rsplit('/').next().unwrap_or("file").to_owned()),
    );
    // Same rule as `complete-upload`: the token is claimed in memory, the I/O is lock free.
    let Some(claim) = rt.claim_token(&reference.token, reference.expires) else {
        return Err(rejected("This upload has already been completed"));
    };
    let row = match complete_multipart_locked(
        rt,
        &ctx,
        &common,
        &claim,
        &disk,
        &path,
        &reference.upload_id,
        &visibility,
        &display_name,
        &parts,
    )
    .await
    {
        Ok(row) => row,
        // Before the store closed the upload id the claim is released on drop; after it the
        // token stays used (a retry could only fail at the store), refusal or cancellation.
        Err(e) => return Err(e),
    };
    finish_new_attachment(rt, &ctx, &common, row).await
}

/// Completes the multipart upload and records it, after the token was claimed. Once the store
/// has completed the upload its id is closed, so no part URL can change the object later.
async fn complete_multipart_locked(
    rt: &Rt,
    ctx: &RpcContext,
    common: &Common,
    claim: &super::TokenClaim<'_>,
    disk: &str,
    path: &str,
    upload_id: &str,
    visibility: &str,
    display_name: &str,
    parts: &[PartEtag],
) -> Res<Value> {
    if path_in_use(ctx, disk, path).await? {
        return Err(rejected("File already exists at key"));
    }
    let done = driver_for(rt, disk)?
        .complete_multipart(disk, path, upload_id, parts)
        .await
        .map_err(|e| rejected(e.0))?;
    // The store has closed the upload id: nothing can be retried with this token any more,
    // so a cancellation from here on must not hand it back.
    claim.commit();
    if done.content_length > rt.settings.max_multipart_bytes {
        let _ = rt.storage.delete(disk, path).await;
        return Err(rejected("File exceeds the maximum allowed size"));
    }
    let mime = verify_object(rt, disk, path, display_name, Some(&done.content_type)).await?;
    match insert_attachment(
        ctx,
        common,
        rt,
        &NewFile {
            disk,
            path,
            filename: display_name,
            mime: &mime,
            size: done.content_length,
            visibility,
        },
    )
    .await
    {
        Ok(row) => Ok(row),
        Err(e) => {
            // The key was checked free above and only this token's holder can complete it.
            let _ = rt.storage.delete(disk, path).await;
            Err(e)
        }
    }
}

fn read_parts(v: &mut Validator<'_>, input: &Input) -> Option<Vec<PartEtag>> {
    let Some(Value::Array(items)) = input.get("parts") else {
        v.fail("parts", "The parts field is required.");
        return None;
    };
    if items.is_empty() || items.len() > 10_000 {
        v.fail("parts", "The parts must have between 1 and 10000 items.");
        return None;
    }
    let mut parts = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let number = item.get("part_number").and_then(|n| match n {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        });
        let etag = item
            .get("etag")
            .and_then(Value::as_str)
            .filter(|e| !e.is_empty());
        match (number.filter(|n| (1..=10_000).contains(n)), etag) {
            (Some(n), Some(etag)) => parts.push(PartEtag {
                part_number: u32::try_from(n).unwrap_or(1),
                etag: etag.to_owned(),
            }),
            (None, _) => v.fail(
                &format!("parts.{i}.part_number"),
                "The part number must be between 1 and 10000.",
            ),
            (_, None) => v.fail(&format!("parts.{i}.etag"), "The etag field is required."),
        }
    }
    parts.sort_by_key(|p| p.part_number);
    if parts
        .windows(2)
        .any(|w| w[0].part_number == w[1].part_number)
    {
        v.fail("parts", "Part numbers must be unique.");
    }
    Some(parts)
}

// ---------------------------------------------------------------------------
// Folders
// ---------------------------------------------------------------------------

async fn authorize_table(ctx: &RpcContext, table: &str, action: Action) -> Res<()> {
    let principal = principal(ctx)?;
    let schema = ctx.records().registry().get(table)?.clone();
    ctx.records()
        .access()
        .authorize_action(&schema, action, Some(&principal), ctx.tenant.as_deref())
        .await
}

/// The opt-in `SP_ATTACHMENTS_REQUIRE_PERMISSION` gate: with it on, the caller needs the
/// attachment permission of `action` (`create:attachment`, `delete:attachment`) before the
/// request body is read or anything is stored. Off, authentication alone is enough (PHP).
/// `replace_old` deletes links and, when nothing else links them, attachments: with the gate
/// on that needs `delete:attachment` as well, not just `create:attachment`.
async fn gate_replace(rt: &Rt, ctx: &RpcContext, common: &Common) -> Res<()> {
    if common.replace_old && common.link_target().is_some() {
        gate(rt, ctx, Action::Delete).await?;
    }
    Ok(())
}

async fn gate(rt: &Rt, ctx: &RpcContext, action: Action) -> Res<()> {
    if rt.settings.require_permission {
        authorize_table(ctx, SP_ATTACHMENTS, action).await?;
    }
    Ok(())
}

pub(super) async fn folders(rt: &Rt, ctx: RpcContext) -> Res<JsonReply> {
    let _ = rt;
    if ctx.method == laravel::axum::http::Method::GET {
        authorize_table(&ctx, SP_ATTACHMENT_FOLDERS, Action::Read).await?;
        let params: Vec<(&str, &str)> = ctx
            .query
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let page = ctx
            .records()
            .list(
                SP_ATTACHMENT_FOLDERS,
                &params,
                &caller_opts(&ctx),
                &ListOptions::default(),
            )
            .await?;
        let mut reply = JsonReply {
            data: Value::Array(page.rows),
            ..JsonReply::default()
        };
        if let Ok(Value::Object(meta)) = serde_json::to_value(&page.meta) {
            reply.meta.extend(meta);
        }
        if let Some(total) = page.total {
            reply
                .headers
                .push(("X-Total-Count".to_owned(), total.to_string()));
        }
        reply.headers.push(("X-Cursor".to_owned(), page.x_cursor));
        return Ok(reply);
    }
    authorize_table(&ctx, SP_ATTACHMENT_FOLDERS, Action::Create).await?;
    let input = Input::from_ctx(&ctx, 0).await?;
    let fields = folder_fields(&input, true)?;
    check_parent(&ctx, fields.get("parent_id"), None).await?;
    let mut payload = fields;
    payload
        .entry("scope".to_owned())
        .or_insert_with(|| json!("internal"));
    payload
        .entry("visibility".to_owned())
        .or_insert_with(|| json!("private"));
    let row = ctx
        .records()
        .create(
            SP_ATTACHMENT_FOLDERS,
            Value::Object(payload),
            &caller_opts(&ctx),
        )
        .await?;
    Ok(JsonReply {
        data: sanitize_row(&ctx, SP_ATTACHMENT_FOLDERS, row),
        ..JsonReply::default()
    })
}

fn folder_fields(input: &Input, create: bool) -> Res<Map<String, Value>> {
    let mut v = Validator::new(input);
    let name = if create {
        v.required_string("name", 255)
    } else {
        v.string("name", 255)
    };
    let parent_id = v.string("parent_id", 255).map(|p| canon(&p));
    let scope = v.string("scope", 64);
    let visibility = v.one_of("visibility", &VISIBILITIES);
    let owner_type = v.string("owner_type", 255);
    let owner_id = v.string("owner_id", 255);
    let metadata = match input.get("metadata") {
        None => None,
        Some(m @ (Value::Object(_) | Value::Array(_))) => Some(m.clone()),
        Some(_) => {
            v.fail("metadata", "The metadata must be an array.");
            None
        }
    };
    v.finish()?;
    let mut out = Map::new();
    let mut put = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            out.insert(key.to_owned(), value);
        }
    };
    put("name", name.map(Value::String));
    put("parent_id", parent_id.map(Value::String));
    put("scope", scope.map(Value::String));
    put("visibility", visibility.map(Value::String));
    put("owner_type", owner_type.map(Value::String));
    put("owner_id", owner_id.map(Value::String));
    put("metadata", metadata);
    // An explicit null parent moves a folder to the root.
    if input.fields.get("parent_id").is_some_and(Value::is_null) {
        out.insert("parent_id".to_owned(), Value::Null);
    }
    Ok(out)
}

/// The parent must exist in the tenant, must not be the folder itself and must not be one of
/// its descendants (no cycles).
async fn check_parent(ctx: &RpcContext, parent: Option<&Value>, folder: Option<&str>) -> Res<()> {
    let Some(parent) = parent.and_then(Value::as_str) else {
        return Ok(());
    };
    if !valid_uuid(parent) {
        return Err(rejected("Parent folder not found"));
    }
    let opts = tenant_opts(ctx);
    let folder = folder.map(canon);
    let mut current = canon(parent);
    for _ in 0..100 {
        if folder.as_deref() == Some(current.as_str()) {
            return Err(rejected("A folder cannot be moved into itself"));
        }
        let Some(row) = find_row(ctx, SP_ATTACHMENT_FOLDERS, json!(current), &opts).await? else {
            return Err(rejected("Parent folder not found"));
        };
        match opt_s(&row, "parent_id") {
            Some(next) if folder.is_some() => current = canon(&next),
            _ => return Ok(()),
        }
    }
    Err(rejected("The folder hierarchy is too deep"))
}

pub(super) async fn folder_item(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    let id = ctx
        .params
        .get("id")
        .cloned()
        .ok_or_else(|| not_found("Folder not found"))?;
    if !valid_uuid(&id) {
        return Err(not_found("Folder not found"));
    }
    let id = canon(&id);
    if ctx.method == laravel::axum::http::Method::DELETE {
        authorize_table(&ctx, SP_ATTACHMENT_FOLDERS, Action::Delete).await?;
        if rt.settings.restrict_folder_delete {
            let opts = tenant_opts(&ctx);
            let children = list_rows(
                &ctx,
                SP_ATTACHMENT_FOLDERS,
                &[("parent_id", eq(&id))],
                &opts,
            )
            .await?;
            let files = list_rows(&ctx, SP_ATTACHMENTS, &[("folder_id", eq(&id))], &opts).await?;
            if !children.is_empty() || !files.is_empty() {
                return Err(conflict("Folder is not empty"));
            }
        }
        ctx.records()
            .delete(SP_ATTACHMENT_FOLDERS, &json!(id), &caller_opts(&ctx), None)
            .await?;
        return Ok(Value::Null);
    }
    authorize_table(&ctx, SP_ATTACHMENT_FOLDERS, Action::Update).await?;
    let input = Input::from_ctx(&ctx, 0).await?;
    let fields = folder_fields(&input, false)?;
    check_parent(&ctx, fields.get("parent_id"), Some(&id)).await?;
    let row = if ctx.method == laravel::axum::http::Method::PUT {
        ctx.records()
            .update(
                SP_ATTACHMENT_FOLDERS,
                &json!(id),
                Value::Object(fields),
                &caller_opts(&ctx),
                None,
            )
            .await?
    } else {
        ctx.records()
            .patch(
                SP_ATTACHMENT_FOLDERS,
                &json!(id),
                Value::Object(fields),
                &caller_opts(&ctx),
                None,
            )
            .await?
    };
    Ok(sanitize_row(&ctx, SP_ATTACHMENT_FOLDERS, row))
}

// ---------------------------------------------------------------------------
// Record links
// ---------------------------------------------------------------------------

/// The `collection_name` filter of a query string, within the column's width.
fn query_collection(ctx: &RpcContext) -> Res<Option<&String>> {
    match ctx.query.get("collection_name").filter(|c| !c.is_empty()) {
        Some(c) if c.len() > LINK_COLUMN_MAX => Err(rejected(format!(
            "The collection_name may not be greater than {LINK_COLUMN_MAX} characters."
        ))),
        other => Ok(other),
    }
}

fn path_params(ctx: &RpcContext) -> Res<(String, String)> {
    match (ctx.params.get("table"), ctx.params.get("record_id")) {
        (Some(t), Some(r)) if t.len() > LINK_COLUMN_MAX || r.len() > LINK_COLUMN_MAX => {
            Err(rejected(format!(
                "The record type and id may not be greater than {LINK_COLUMN_MAX} characters."
            )))
        }
        (Some(t), Some(r)) => Ok((t.clone(), r.clone())),
        _ => Err(not_found("Target record not found")),
    }
}

/// Most attachments one link call may name (each costs lookups and permission checks).
const MAX_LINK_BATCH: usize = 100;

pub(super) async fn record(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    let (table, record_id) = path_params(&ctx)?;
    if ctx.method == laravel::axum::http::Method::GET {
        return get_for_record(rt, &ctx, &table, &record_id).await;
    }
    gate(rt, &ctx, Action::Create).await?;
    link_to_record(rt, &ctx, &table, &record_id).await
}

/// Attachment ids fetched per query when listing the attachments of a record.
const ATTACHMENT_BATCH: usize = 100;

async fn get_for_record(rt: &Rt, ctx: &RpcContext, table: &str, record_id: &str) -> Res<Value> {
    authorize_target(rt, ctx, TargetAction::Read, table, record_id).await?;
    let mut filters = vec![("record_type", eq(table)), ("record_id", eq(record_id))];
    if let Some(collection) = query_collection(ctx)? {
        filters.push(("collection_name", eq(collection)));
    }
    let opts = tenant_opts(ctx);
    let links = list_rows(ctx, SP_ATTACHMENT_LINKS, &filters, &opts).await?;
    // One query per batch of attachment ids instead of one per link.
    let mut attachments: std::collections::HashMap<String, Value> =
        std::collections::HashMap::new();
    let mut wanted: Vec<String> = links
        .iter()
        .filter_map(|link| opt_s(link, "attachment_id"))
        .filter(|id| valid_uuid(id))
        .map(|id| canon(&id))
        .collect();
    wanted.sort();
    wanted.dedup();
    for batch in wanted.chunks(ATTACHMENT_BATCH) {
        let filter = format!("in.({})", batch.join(","));
        for row in list_rows(ctx, SP_ATTACHMENTS, &[("id", filter)], &opts).await? {
            attachments.insert(canon(&s(&row, "id")), row);
        }
    }
    let reads_all = authorize_table(ctx, SP_ATTACHMENTS, Action::Read)
        .await
        .is_ok();
    let mut out = Vec::with_capacity(links.len());
    for link in links {
        let attachment = opt_s(&link, "attachment_id")
            .and_then(|id| attachments.get(&canon(&id)).cloned())
            .map(|row| attachment_json(rt, ctx, row, reads_all));
        let mut link = sanitize_row(ctx, SP_ATTACHMENT_LINKS, link);
        if let Some(map) = link.as_object_mut() {
            map.insert("attachment".to_owned(), attachment.unwrap_or(Value::Null));
        }
        out.push(link);
    }
    Ok(Value::Array(out))
}

async fn link_to_record(rt: &Rt, ctx: &RpcContext, table: &str, record_id: &str) -> Res<Value> {
    let input = Input::from_ctx(ctx, 0).await?;
    let mut v = Validator::new(&input);
    let single = v
        .string("attachment_id", LINK_ATTACHMENT_MAX)
        .map(|id| canon(&id));
    let collection = v.string("collection_name", LINK_COLUMN_MAX);
    let many = match input.get("attachment_ids") {
        None => None,
        Some(Value::Array(items)) if items.len() > MAX_LINK_BATCH => {
            v.fail(
                "attachment_ids",
                format!("The attachment_ids may not have more than {MAX_LINK_BATCH} items."),
            );
            None
        }
        Some(Value::Array(items)) if !items.is_empty() => {
            let mut ids = Vec::new();
            for item in items {
                match item {
                    Value::String(s) if s.len() > LINK_ATTACHMENT_MAX => v.fail(
                        "attachment_ids",
                        format!(
                            "Each attachment id may not be greater than {LINK_ATTACHMENT_MAX} characters."
                        ),
                    ),
                    Value::String(s) if !s.is_empty() => ids.push(canon(s)),
                    Value::Number(n) => ids.push(n.to_string()),
                    _ => v.fail("attachment_ids", "Each attachment id must be a string."),
                }
            }
            Some(ids)
        }
        Some(_) => {
            v.fail(
                "attachment_ids",
                "The attachment_ids must be a non-empty array.",
            );
            None
        }
    };
    if single.is_none() && many.is_none() {
        v.fail(
            "attachment_id",
            "The attachment_id field is required when attachment_ids is not present.",
        );
    }
    v.finish()?;
    authorize_target(rt, ctx, TargetAction::Link, table, record_id).await?;
    let collection = collection.unwrap_or_else(|| "default".to_owned());

    let Some(ids) = many else {
        let id = single.ok_or_else(server_error)?;
        let link = link_attachment(rt, ctx, &id, table, record_id, &collection)
            .await?
            .ok_or_else(|| not_found("Attachment not found"))?;
        return Ok(sanitize_row(ctx, SP_ATTACHMENT_LINKS, link));
    };
    let mut unique: Vec<String> = Vec::new();
    for id in ids {
        if !unique.contains(&id) {
            unique.push(id);
        }
    }
    // Every id is checked first, so a bad id never leaves a partial batch linked.
    for id in &unique {
        let row = load_attachment(ctx, id).await.map_err(|e| {
            if e.status() == 404 {
                not_found("Attachment not found")
            } else {
                e
            }
        })?;
        if !can_read_attachment(rt, ctx, &row).await? {
            return Err(forbidden());
        }
    }
    let mut links = Vec::new();
    for id in &unique {
        if let Some(link) = link_attachment(rt, ctx, id, table, record_id, &collection).await? {
            links.push(sanitize_row(ctx, SP_ATTACHMENT_LINKS, link));
        }
    }
    Ok(Value::Array(links))
}

/// Idempotently links one attachment; `None` when it does not exist in the tenant.
async fn link_attachment(
    rt: &Rt,
    ctx: &RpcContext,
    attachment_id: &str,
    table: &str,
    record_id: &str,
    collection: &str,
) -> Res<Option<Value>> {
    let Ok(row) = load_attachment(ctx, attachment_id).await else {
        return Ok(None);
    };
    if !can_read_attachment(rt, ctx, &row).await? {
        return Err(forbidden());
    }
    let existing = list_rows(
        ctx,
        SP_ATTACHMENT_LINKS,
        &[
            ("attachment_id", eq(attachment_id)),
            ("record_type", eq(table)),
            ("record_id", eq(record_id)),
            ("collection_name", eq(collection)),
        ],
        &tenant_opts(ctx),
    )
    .await?;
    if let Some(first) = existing.into_iter().next() {
        return Ok(Some(first));
    }
    create_link(ctx, attachment_id, table, record_id, collection)
        .await
        .map(Some)
}

pub(super) async fn unlink_from_record(rt: &Rt, ctx: RpcContext) -> Res<Value> {
    gate(rt, &ctx, Action::Delete).await?;
    let (table, record_id) = path_params(&ctx)?;
    let attachment_id = ctx
        .params
        .get("attachment_id")
        .map(|id| canon(id))
        .ok_or_else(|| not_found("Link not found"))?;
    authorize_target(rt, &ctx, TargetAction::Unlink, &table, &record_id).await?;
    let mut filters = vec![
        ("attachment_id", eq(&attachment_id)),
        ("record_type", eq(&table)),
        ("record_id", eq(&record_id)),
    ];
    if let Some(collection) = query_collection(&ctx)? {
        filters.push(("collection_name", eq(collection)));
    }
    let opts = tenant_opts(&ctx);
    let links = list_rows(&ctx, SP_ATTACHMENT_LINKS, &filters, &opts).await?;
    if links.is_empty() {
        return Err(not_found("Link not found"));
    }
    for link in links {
        if let Some(id) = link.get("id") {
            ctx.records()
                .delete(SP_ATTACHMENT_LINKS, id, &opts, None)
                .await?;
        }
    }
    Ok(Value::Null)
}

// ---------------------------------------------------------------------------
// view / download / preview
// ---------------------------------------------------------------------------

struct ReadResize {
    spec: ResizeSpec,
}

/// PHP `resolveReadResize`: `None` when no transformation is asked for or possible.
fn resolve_read_resize(rt: &Rt, ctx: &RpcContext, mime: &str) -> Res<Option<ReadResize>> {
    if !rt.settings.read_resizing || !mime.starts_with("image/") || mime == "image/svg+xml" {
        return Ok(None);
    }
    let q = &ctx.query;
    if !["w", "h", "format", "size_name"]
        .iter()
        .any(|k| q.contains_key(*k))
    {
        return Ok(None);
    }
    let mut width = q.get("w").cloned();
    let mut height = q.get("h").cloned();
    let mut fit = q
        .get("fit")
        .cloned()
        .unwrap_or_else(|| "contain".to_owned());
    let format = q.get("format").cloned().unwrap_or_default();
    let size_name = q.get("size_name").cloned().unwrap_or_default();
    if !size_name.is_empty() {
        let size = rt
            .settings
            .image_sizes
            .get(&size_name)
            .ok_or_else(|| rejected("Unknown size_name"))?;
        if let Some(w) = size.width {
            width = Some(w.to_string());
        }
        if let Some(h) = size.height {
            height = Some(h.to_string());
        }
        if let Some(f) = size.fit {
            fit = if f == Fit::Crop { "crop" } else { "contain" }.to_owned();
        }
    }
    let fit = Fit::parse(&fit).ok_or_else(|| rejected("Invalid fit value"))?;
    let (min, max) = (rt.settings.read_resizing_min, rt.settings.read_resizing_max);
    let dimension = |value: Option<String>| -> Res<Option<u32>> {
        let Some(raw) = value.filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        raw.parse::<u32>()
            .ok()
            .filter(|n| (min..=max).contains(n))
            .map(Some)
            .ok_or_else(|| rejected(format!("Dimension must be between {min} and {max}")))
    };
    let (width, height) = (dimension(width)?, dimension(height)?);
    if width.is_none() && height.is_none() {
        return Ok(None);
    }
    let format = if format.is_empty() {
        "jpg".to_owned()
    } else {
        format
    };
    if !rt.settings.read_resizing_formats.contains(&format) {
        return Err(rejected("Invalid format value"));
    }
    let format = ImageFormat::parse(&format).ok_or_else(|| rejected("Invalid format value"))?;
    Ok(Some(ReadResize {
        spec: ResizeSpec {
            width,
            height,
            fit,
            format: Some(format),
        },
    }))
}

pub(super) async fn serve(rt: &Rt, ctx: RpcContext, inline: bool) -> Res<RawReply> {
    let id = ctx.params.get("id").cloned().unwrap_or_default();
    let row = load_attachment(&ctx, &id).await?;
    if !can_read_attachment(rt, &ctx, &row).await? {
        return Err(forbidden());
    }
    serve_row(rt, &ctx, &row, inline).await
}

pub(super) async fn preview(rt: &Rt, ctx: RpcContext) -> Res<RawReply> {
    if !rt.settings.preview_url_enabled {
        return Err(not_found("Attachment not found"));
    }
    require_signing_key(rt)?;
    let id = ctx.params.get("id").cloned().unwrap_or_default();
    let tenant = ctx.query.get("tenant").cloned().unwrap_or_default();
    let expires = ctx
        .query
        .get("expires")
        .and_then(|e| e.parse::<i64>().ok())
        .unwrap_or(0);
    let signature = ctx.query.get("signature").cloned().unwrap_or_default();
    // Verified before any lookup, so the route never reveals whether an attachment exists.
    // Any transform parameter is part of what was signed: the issued links carry none, so
    // the public route cannot be driven with `w`, `h`, `fit`, `format` or `size_name`.
    let params = ["w", "h", "fit", "format", "size_name"]
        .iter()
        .filter_map(|k| ctx.query.get(*k).map(|v| format!("{k}={v}")))
        .collect::<Vec<_>>()
        .join("&");
    if !verify_preview(
        &rt.settings.signing_key,
        &id,
        &tenant,
        expires,
        &params,
        &signature,
        rt.now(),
    ) {
        return Err(gone("Invalid or expired preview URL"));
    }
    let row = load_attachment(&ctx, &id).await?;
    // A signed link cannot reach a public-by-design file through a different visibility.
    serve_row(rt, &ctx, &row, true).await
}

async fn serve_row(rt: &Rt, ctx: &RpcContext, row: &Value, inline: bool) -> Res<RawReply> {
    if has_expired(rt, row) {
        return Err(gone("Attachment has expired"));
    }
    let (disk, path) = (s(row, "disk"), s(row, "path"));
    if !is_safe_relative_path(&path) {
        return Err(not_found("File not found on disk"));
    }
    let mime = {
        let m = s(row, "mime_type");
        if m.is_empty() {
            "application/octet-stream".to_owned()
        } else {
            m
        }
    };
    let filename = s(row, "filename");
    let resize = if inline {
        resolve_read_resize(rt, ctx, &mime)?
    } else {
        None
    };
    // A single byte range of an untransformed file: the answer is bounded by the serve cap,
    // so even an object far above it can be read piece by piece. Only reached after the
    // caller's access to this exact attachment was decided.
    if resize.is_none()
        && let Some(range) = ctx
            .headers
            .get("range")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_range)
    {
        return serve_range(rt, (&disk, &path), &mime, &filename, inline, range).await;
    }
    let data = rt
        .storage
        .get(&disk, &path, rt.settings.max_serve_bytes)
        .await
        .map_err(|e| match e {
            StorageError::TooLarge => SpApiError::new(
                413,
                HttpErrorCode::GeneralError,
                "The file is too large to be served.",
            ),
            other => storage_error(&other),
        })?;
    if let Some(resize) = resize {
        let resized = resize_checked(rt, data.clone(), &resize.spec).await?;
        return Ok(RawReply {
            status: 200,
            headers: file_headers(
                true,
                &resized.mime,
                &resized_filename(&filename, &resize.spec, &resized.mime),
                resized.bytes.len(),
            ),
            body: Bytes::from(resized.bytes),
        });
    }
    let mut headers = file_headers(inline, &mime, &filename, data.len());
    headers.push(("Accept-Ranges".to_owned(), "bytes".to_owned()));
    Ok(RawReply {
        status: 200,
        headers,
        body: data,
    })
}

/// A parsed single `Range: bytes=...` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteRange {
    /// `start-` or `start-end` (inclusive).
    From(u64, Option<u64>),
    /// `-n`: the last `n` bytes.
    Suffix(u64),
    /// A number too large for any object: answered `416`.
    Unsatisfiable,
}

/// `None` (serve the whole object, RFC 9110 lets a server ignore `Range`) for another unit,
/// a syntax error, a reversed range or a multi-range set: a set would need a
/// `multipart/byteranges` body, which is not offered. The unit is case-insensitive.
fn parse_range(header: &str) -> Option<ByteRange> {
    let header = header.trim();
    let (unit, spec) = header.split_once('=')?;
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return None;
    }
    let spec = spec.trim();
    if spec.is_empty() || spec.contains(',') {
        return None;
    }
    let (first, last) = spec.split_once('-')?;
    // `Err` is "digits that overflow u64".
    let number = |raw: &str| -> Option<Result<u64, ()>> {
        (!raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()))
            .then(|| raw.parse::<u64>().map_err(|_| ()))
    };
    match (first.trim(), last.trim()) {
        ("", n) => Some(number(n)?.map_or(ByteRange::Unsatisfiable, ByteRange::Suffix)),
        (a, "") => Some(number(a)?.map_or(ByteRange::Unsatisfiable, |a| ByteRange::From(a, None))),
        (a, b) => match (number(a)?, number(b)?) {
            (Ok(a), Ok(b)) if a <= b => Some(ByteRange::From(a, Some(b))),
            (Ok(_), Ok(_)) => None,
            _ => Some(ByteRange::Unsatisfiable),
        },
    }
}

fn range_too_deep() -> SpApiError {
    SpApiError::new(
        413,
        HttpErrorCode::GeneralError,
        "The requested range is too large or too far into the file to be served.",
    )
}

/// Answers a byte range: `206` with `Content-Range`, or `416` with `bytes */size`. The size
/// comes from the store and the length is capped at `max_serve_bytes`. A store that cannot
/// seek is only asked for ranges that end within that cap, so a request never costs more than
/// serving a whole file of the cap's size; a larger window (a suffix over the cap, a range
/// deeper into the object) is `413`.
async fn serve_range(
    rt: &Rt,
    (disk, path): (&str, &str),
    mime: &str,
    filename: &str,
    inline: bool,
    range: ByteRange,
) -> Res<RawReply> {
    let size = rt
        .storage
        .head(disk, path)
        .await
        .map_err(|e| storage_error(&e))?
        .ok_or_else(|| not_found("File not found on disk"))?
        .size;
    let unsatisfiable = || RawReply {
        status: 416,
        headers: vec![
            ("Content-Range".to_owned(), format!("bytes */{size}")),
            ("Content-Length".to_owned(), "0".to_owned()),
            ("Accept-Ranges".to_owned(), "bytes".to_owned()),
            ("Cache-Control".to_owned(), "private, no-store".to_owned()),
            ("X-Content-Type-Options".to_owned(), "nosniff".to_owned()),
        ],
        body: Bytes::new(),
    };
    let cap = rt.settings.max_serve_bytes.max(1);
    let last_byte = size.saturating_sub(1);
    let (start, end) = match range {
        ByteRange::Unsatisfiable | ByteRange::Suffix(0) => return Ok(unsatisfiable()),
        ByteRange::From(start, end) => (start, end.map_or(last_byte, |e| e.min(last_byte))),
        // A suffix longer than the object is the whole object (RFC 9110).
        ByteRange::Suffix(n) => (size.saturating_sub(n), last_byte),
    };
    if size == 0 || start >= size {
        return Ok(unsatisfiable());
    }
    let wanted = end - start + 1;
    // A suffix is a request for the *tail*: a shorter window would be the wrong bytes.
    if matches!(range, ByteRange::Suffix(_)) && wanted > cap {
        return Err(range_too_deep());
    }
    // Any other longer range is shortened (a server may answer less than asked).
    let len = wanted.min(cap);
    if !rt.storage.supports_seek() && start.saturating_add(len) > cap {
        return Err(range_too_deep());
    }
    let body = rt
        .storage
        .get_range(disk, path, start, len)
        .await
        .map_err(|e| match e {
            StorageError::TooLarge => range_too_deep(),
            other => storage_error(&other),
        })?;
    if body.is_empty() {
        return Ok(unsatisfiable());
    }
    // `get_range` never returns more than asked; anything else is a store bug, not a leak.
    let body = if body.len() as u64 > len {
        body.slice(..usize::try_from(len).unwrap_or(0))
    } else {
        body
    };
    let last = start + body.len() as u64 - 1;
    let mut headers = file_headers(inline, mime, filename, body.len());
    headers.push((
        "Content-Range".to_owned(),
        format!("bytes {start}-{last}/{size}"),
    ));
    headers.push(("Accept-Ranges".to_owned(), "bytes".to_owned()));
    Ok(RawReply {
        status: 206,
        headers,
        body,
    })
}

/// `photo.png` resized to 100x80 as jpeg is named `photo-100x80.jpg`.
fn resized_filename(filename: &str, spec: &ResizeSpec, mime: &str) -> String {
    let stem = filename.rsplit_once('.').map_or(filename, |(stem, _)| stem);
    let stem = if stem.is_empty() { "image" } else { stem };
    let size = match (spec.width, spec.height) {
        (Some(w), Some(h)) => format!("{w}x{h}"),
        (Some(w), None) => format!("w{w}"),
        (None, Some(h)) => format!("h{h}"),
        (None, None) => String::new(),
    };
    let ext = match mime {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/gif" => "gif",
        "image/webp" => "webp",
        _ => return filename.to_owned(),
    };
    if size.is_empty() {
        format!("{stem}.{ext}")
    } else {
        format!("{stem}-{size}.{ext}")
    }
}
