//! Context-free attachment core shared by the HTTP RPC handlers and MCP attachment tools.
//!
//! Decision: extract core functions taking `&AttachmentRuntime`, `&RecordService<S>`, and
//! `&CoreCaller` rather than synthesizing an `RpcContext`, because `RpcContext` holds HTTP
//! headers, a multipart body, and a non-generic `ActiveRecordStore` handle that the MCP path
//! does not have.

use laravel::axum::body::Bytes;
use laravel::time::Timestamp;
use serde_json::{Map, Value, json};

use super::image::{Fit, ResizeSpec};
use super::security::{
    UploadTokenClaims, is_blocked_mime, issue_upload_token, preview_signature, safe_extension,
    sniff_mime, verify_upload_token,
};
use super::storage::{StorageError, generate_key, is_valid_key, is_valid_key_layout};
use super::{
    AttachmentAccess, AttachmentRuntime, SP_ATTACHMENT_FOLDERS, SP_ATTACHMENT_LINKS,
    SP_ATTACHMENTS, TargetAction, VISIBILITIES, is_temp_visibility,
};
use crate::auth::{Action, AuthenticatedPrincipal, forbidden, unauthenticated};
use crate::crud::service::{ListOptions, RecordService, RecordStore};
use crate::crud::validation::WriteOptions;
use crate::error::{HttpErrorCode, SpApiError};
use crate::http::handlers::records::parse_path_id;
use crate::modules::rpc::RpcContext;
use crate::query::datetime::format_instant;

/// Maximum prefix read from a completed direct upload when re-sniffing its MIME type.
pub const COMPLETE_SNIFF_PREFIX_BYTES: usize = 524_288;

/// Caller identity and tenant context, independent of HTTP or MCP transport.
#[derive(Debug, Clone, Default)]
pub struct CoreCaller {
    pub user_id: Option<String>,
    pub tenant: Option<String>,
    pub tenant_enabled: bool,
    pub request_id: Option<String>,
}

impl CoreCaller {
    pub fn from_rpc(ctx: &RpcContext) -> Self {
        let opts = ctx.write_options();
        Self {
            user_id: ctx.user.as_ref().map(|u| u.id.clone()),
            tenant: ctx.tenant.as_deref().map(str::to_owned),
            tenant_enabled: opts.tenant_enabled,
            request_id: Some(ctx.request_id.clone()),
        }
    }

    pub fn principal(&self) -> Option<AuthenticatedPrincipal> {
        self.user_id
            .as_deref()
            .map(|id| AuthenticatedPrincipal { id: id.to_owned() })
    }

    pub fn require_principal(&self) -> Result<AuthenticatedPrincipal, CoreError> {
        self.principal().ok_or(CoreError::Unauthenticated)
    }

    /// The caller's own options: tenant, own-records scope, userstamp.
    pub fn caller_opts(&self) -> WriteOptions {
        WriteOptions::for_http(
            self.tenant_enabled,
            self.tenant.clone(),
            self.user_id.clone(),
        )
    }

    /// Internal reads and writes: tenant scoped but not narrowed to the caller's own rows.
    pub fn tenant_opts(&self) -> WriteOptions {
        WriteOptions {
            scope_own_records: false,
            ..self.caller_opts()
        }
    }
}

/// Transport-independent error returned by core attachment operations.
#[derive(Debug)]
pub enum CoreError {
    Unauthenticated,
    Forbidden,
    NotFound(&'static str),
    Invalid(String),
    TooLarge(&'static str),
    Disabled(&'static str),
    Unavailable(&'static str),
    Conflict(&'static str),
    Gone(&'static str),
    Store(StorageError),
    Record(SpApiError),
    Internal,
}

impl CoreError {
    pub fn into_sp_api_error(self) -> SpApiError {
        match self {
            Self::Unauthenticated => unauthenticated(),
            Self::Forbidden => forbidden(),
            Self::NotFound(msg) => SpApiError::new(404, HttpErrorCode::ResourceNotFound, msg),
            Self::Invalid(msg) => SpApiError::new(422, HttpErrorCode::InvalidRequest, msg),
            Self::TooLarge(msg) => SpApiError::new(413, HttpErrorCode::InvalidRequest, msg),
            Self::Disabled(msg) => SpApiError::new(403, HttpErrorCode::GeneralError, msg),
            Self::Unavailable(msg) => SpApiError::new(501, HttpErrorCode::GeneralError, msg),
            Self::Conflict(msg) => SpApiError::new(409, HttpErrorCode::GeneralError, msg),
            Self::Gone(msg) => SpApiError::new(410, HttpErrorCode::GeneralError, msg),
            Self::Store(StorageError::NotFound) => SpApiError::new(
                404,
                HttpErrorCode::ResourceNotFound,
                "File not found on disk",
            ),
            Self::Store(StorageError::TooLarge) => {
                SpApiError::new(422, HttpErrorCode::InvalidRequest, "The file is too large.")
            }
            Self::Store(StorageError::Failed) | Self::Internal => SpApiError::new(
                500,
                HttpErrorCode::InternalServerError,
                "The server could not complete the request.",
            ),
            Self::Record(e) => e,
        }
    }
}

impl From<SpApiError> for CoreError {
    fn from(err: SpApiError) -> Self {
        Self::Record(err)
    }
}

impl From<StorageError> for CoreError {
    fn from(err: StorageError) -> Self {
        Self::Store(err)
    }
}

pub(crate) fn valid_uuid(value: &str) -> bool {
    value.len() == 36 && uuid::Uuid::parse_str(value).is_ok()
}

pub(crate) fn canon(value: &str) -> String {
    if valid_uuid(value) {
        value.to_ascii_lowercase()
    } else {
        value.to_owned()
    }
}

pub(crate) fn is_safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\0', '\\'])
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

pub(crate) fn s(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

pub(crate) fn eq(value: &str) -> String {
    format!("eq.{value}")
}

pub(crate) fn row_id(row: &Value) -> Result<String, CoreError> {
    row.get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(CoreError::Internal)
}

pub(crate) fn percent_encode(raw: &str) -> String {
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

pub(crate) fn has_expired(rt: &AttachmentRuntime, row: &Value) -> bool {
    let vis = s(row, "visibility");
    is_temp_visibility(&vis)
        && row
            .get("temp_timeout")
            .and_then(Value::as_str)
            .and_then(crate::query::datetime::parse_instant)
            .is_some_and(|at| at.as_second() <= rt.now())
}

pub async fn find_row<S: RecordStore>(
    records: &RecordService<S>,
    table: &str,
    id: Value,
    opts: &WriteOptions,
) -> Result<Option<Value>, CoreError> {
    match records.show(table, &id, opts, false).await {
        Ok(row) => Ok(Some(row)),
        Err(e) if e.status() == 404 => Ok(None),
        Err(e) => Err(CoreError::Record(e)),
    }
}

pub async fn list_rows<S: RecordStore>(
    records: &RecordService<S>,
    table: &str,
    filters: &[(&str, String)],
    opts: &WriteOptions,
) -> Result<Vec<Value>, CoreError> {
    let mut out = Vec::new();
    let mut cursor = String::new();
    for _ in 0..200 {
        let mut params: Vec<(&str, &str)> = filters.iter().map(|(k, v)| (*k, v.as_str())).collect();
        params.push(("per_page", "500"));
        params.push(("skip_total", "true"));
        if !cursor.is_empty() {
            params.push(("cursor", cursor.as_str()));
        }
        let page = records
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

/// Whether the caller may touch the attachments of record `table`/`record_id`.
pub async fn authorize_target<S: RecordStore>(
    rt: &AttachmentRuntime,
    records: &RecordService<S>,
    caller: &CoreCaller,
    action: TargetAction,
    table: &str,
    record_id: &str,
) -> Result<(), CoreError> {
    let principal = caller.require_principal()?;
    if let Some(authorizer) = &rt.authorizer
        && !authorizer.authorize(&AttachmentAccess {
            principal: &principal.id,
            action,
            table,
            record_id,
            tenant: caller.tenant.as_deref(),
        })
    {
        return Err(CoreError::Forbidden);
    }
    let registry = records.registry();
    let schema = registry
        .get(table)
        .map_err(|_| CoreError::NotFound("Target record not found"))?
        .clone();
    let acted = match action {
        TargetAction::Read => Action::Read,
        TargetAction::Link | TargetAction::Unlink => Action::Update,
    };
    records
        .access()
        .authorize_action(&schema, acted, Some(&principal), caller.tenant.as_deref())
        .await?;
    let id = parse_path_id(record_id, &schema);
    match records.show(table, &id, &caller.caller_opts(), false).await {
        Ok(_) => Ok(()),
        Err(e) if e.status() == 404 => Err(CoreError::NotFound("Target record not found")),
        Err(e) => Err(CoreError::Record(e)),
    }
}

/// Whether the caller may read the attachment `row` (uploader, table read permission, or linked record reader).
pub async fn can_read_attachment<S: RecordStore>(
    rt: &AttachmentRuntime,
    records: &RecordService<S>,
    caller: &CoreCaller,
    row: &Value,
) -> Result<bool, CoreError> {
    let principal = caller.require_principal()?;
    let tenant = caller.tenant.as_deref();
    if row
        .get("created_by")
        .and_then(Value::as_str)
        .is_some_and(|owner| owner == principal.id)
    {
        return Ok(true);
    }
    let registry = records.registry();
    if let Ok(schema) = registry.get(SP_ATTACHMENTS)
        && records
            .access()
            .authorize_action(schema, Action::Read, Some(&principal), tenant)
            .await
            .is_ok()
    {
        return Ok(true);
    }
    let id = row_id(row)?;
    let links = list_rows(
        records,
        SP_ATTACHMENT_LINKS,
        &[("attachment_id", eq(&id))],
        &caller.tenant_opts(),
    )
    .await?;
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
                    Ok(schema) => records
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
            && authorize_target(rt, records, caller, TargetAction::Read, &table, &record_id)
                .await
                .is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Loads an attachment row visible to `caller` via HTTP rules (uploader, `view:attachment`, or linked record).
pub async fn find_visible<S: RecordStore>(
    rt: &AttachmentRuntime,
    records: &RecordService<S>,
    caller: &CoreCaller,
    id: &str,
) -> Result<Value, CoreError> {
    let row = find_row(records, SP_ATTACHMENTS, json!(id), &caller.tenant_opts())
        .await?
        .ok_or(CoreError::NotFound("Attachment not found"))?;
    if !can_read_attachment(rt, records, caller, &row).await? {
        return Err(CoreError::NotFound("Attachment not found"));
    }
    Ok(row)
}

pub async fn check_folder<S: RecordStore>(
    records: &RecordService<S>,
    caller: &CoreCaller,
    folder_id: Option<&str>,
) -> Result<(), CoreError> {
    let Some(folder_id) = folder_id else {
        return Ok(());
    };
    if !valid_uuid(folder_id) {
        return Err(CoreError::Invalid("Folder not found".to_owned()));
    }
    match find_row(
        records,
        SP_ATTACHMENT_FOLDERS,
        json!(folder_id),
        &caller.tenant_opts(),
    )
    .await?
    {
        Some(_) => Ok(()),
        None => Err(CoreError::Invalid("Folder not found".to_owned())),
    }
}

pub async fn check_requested_link<S: RecordStore>(
    rt: &AttachmentRuntime,
    records: &RecordService<S>,
    caller: &CoreCaller,
    record_type: Option<&str>,
    record_id: Option<&str>,
) -> Result<(), CoreError> {
    if let (Some(table), Some(id)) = (record_type, record_id) {
        authorize_target(rt, records, caller, TargetAction::Link, table, id).await?;
    }
    Ok(())
}

/// Builds a signed preview URL and its ISO-8601 expiry timestamp when preview signing is enabled
/// and allowed by the attachment's visibility policy.
pub fn signed_preview_url(
    rt: &AttachmentRuntime,
    row: &Value,
    tenant: Option<&str>,
) -> Option<(String, String)> {
    let id = row.get("id").and_then(Value::as_str)?;
    let visibility = s(row, "visibility");
    let previewable = rt.settings.preview_url_enabled
        && !rt.settings.signing_key.is_empty()
        && visibility != "public"
        && (visibility != "temp_public" || rt.settings.protect_temp_public_via_download);
    if !previewable {
        return None;
    }
    let effective_tenant = rt
        .settings
        .tenant_column
        .as_deref()
        .map(|col| s(row, col))
        .filter(|v| !v.is_empty())
        .or_else(|| tenant.map(str::to_owned))
        .unwrap_or_default();
    let expires =
        rt.now() + i64::try_from(rt.settings.preview_url_ttl_seconds).unwrap_or(i64::MAX / 4);
    let signature = preview_signature(&rt.settings.signing_key, id, &effective_tenant, expires, "");
    let url = format!(
        "{}?tenant={}&expires={expires}&signature={signature}",
        rt.settings.attachment_url(id, "preview"),
        percent_encode(&effective_tenant),
    );
    let expires_iso = Timestamp::from_second(expires)
        .ok()
        .map(format_instant)
        .unwrap_or_default();
    Some((url, expires_iso))
}

/// Slice returned by [`read_range`].
#[derive(Debug, Clone)]
pub struct ReadSlice {
    pub bytes: Bytes,
    pub total: u64,
}

/// Reads `offset..offset + length` from the stored attachment without buffering the whole object.
pub async fn read_range(
    rt: &AttachmentRuntime,
    row: &Value,
    offset: u64,
    length: u64,
) -> Result<ReadSlice, CoreError> {
    if has_expired(rt, row) {
        return Err(CoreError::NotFound("Attachment not found"));
    }
    let disk = s(row, "disk");
    let path = s(row, "path");
    if disk.is_empty() || !is_safe_relative_path(&path) {
        return Err(CoreError::NotFound("Attachment not found"));
    }
    let meta = rt
        .storage
        .head(&disk, &path)
        .await
        .map_err(CoreError::Store)?
        .ok_or(CoreError::NotFound("Attachment not found"))?;
    let total = meta.size;
    if total == 0 {
        if offset == 0 {
            return Ok(ReadSlice {
                bytes: Bytes::new(),
                total: 0,
            });
        }
        return Err(CoreError::Invalid("Range not satisfiable.".to_owned()));
    }
    if offset >= total {
        return Err(CoreError::Invalid("Range not satisfiable.".to_owned()));
    }
    let remaining = total - offset;
    let to_read = length.min(remaining);
    if to_read == 0 {
        return Ok(ReadSlice {
            bytes: Bytes::new(),
            total,
        });
    }
    if !rt.storage.supports_seek()
        && offset.saturating_add(to_read) > rt.settings.max_serve_bytes.max(1)
    {
        return Err(CoreError::TooLarge(
            "The requested range is too large or too far into the file to be served.",
        ));
    }
    let bytes = rt
        .storage
        .get_range(&disk, &path, offset, to_read)
        .await
        .map_err(CoreError::Store)?;
    let clamped = if bytes.len() as u64 > to_read {
        bytes.slice(..usize::try_from(to_read).unwrap_or(0))
    } else {
        bytes
    };
    Ok(ReadSlice {
        bytes: clamped,
        total,
    })
}

/// Options for [`store_bytes`].
#[derive(Debug, Clone)]
pub struct StoreBytesRequest {
    pub file_name: String,
    pub bytes: Bytes,
    pub declared_content_type: Option<String>,
    pub folder_id: Option<String>,
    pub title: Option<String>,
    pub caption: Option<String>,
    pub record_type: Option<String>,
    pub record_id: Option<String>,
    pub collection_name: Option<String>,
    pub visibility: Option<String>,
    pub replace_old: bool,
    pub resize: Option<ResizeOptions>,
}

#[derive(Debug, Clone)]
pub struct ResizeOptions {
    pub size_name: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub fit: Fit,
}

fn is_printable_utf8(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    !s.chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
}

fn mcp_extension(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

fn classify_mcp_upload(
    filename: &str,
    head: &[u8],
    blocked_extensions: &[String],
    allowed_extensions: &[String],
) -> Result<String, CoreError> {
    let ext = mcp_extension(filename);
    if !ext.is_empty() && blocked_extensions.iter().any(|b| b == &ext) {
        return Err(CoreError::Invalid(
            "File type not allowed for upload".to_owned(),
        ));
    }
    if !allowed_extensions.is_empty() && (ext.is_empty() || !allowed_extensions.contains(&ext)) {
        return Err(CoreError::Invalid(
            "File type not allowed for upload".to_owned(),
        ));
    }
    let sniffed = sniff_mime(head).unwrap_or_else(|| {
        if is_printable_utf8(head) {
            "text/plain".to_owned()
        } else {
            "application/octet-stream".to_owned()
        }
    });
    if is_blocked_mime(&sniffed) {
        return Err(CoreError::Invalid(
            "File type not allowed for upload".to_owned(),
        ));
    }
    Ok(sniffed)
}
pub(crate) fn resolve_visibility(requested: Option<&str>) -> String {
    match requested {
        Some(v) if VISIBILITIES.contains(&v) => v.to_owned(),
        _ => "private".to_owned(),
    }
}

pub(crate) fn resolve_temp_timeout(rt: &AttachmentRuntime, visibility: &str) -> Option<String> {
    if !is_temp_visibility(visibility) {
        return None;
    }
    let lifetime =
        i64::try_from(rt.settings.temp_lifetime_minutes.max(1)).unwrap_or(i64::MAX / 120);
    let secs = rt.now().saturating_add(lifetime.saturating_mul(60));
    Timestamp::from_second(secs).ok().map(format_instant)
}

/// Validates, sniffs, stores bytes into storage, inserts the `sp_attachments` row and links it.
pub async fn store_bytes<S: RecordStore>(
    rt: &AttachmentRuntime,
    records: &RecordService<S>,
    caller: &CoreCaller,
    req: StoreBytesRequest,
) -> Result<Value, CoreError> {
    let _ = caller.require_principal()?;
    if req.bytes.len() as u64 > rt.settings.max_upload_bytes {
        return Err(CoreError::TooLarge("The file is too large."));
    }
    let filename = req.file_name.clone();
    let head = &req.bytes[..req.bytes.len().min(8192)];
    let mut mime = classify_mcp_upload(
        &filename,
        head,
        &rt.settings.blocked_extensions,
        &rt.settings.allowed_extensions,
    )?;

    check_folder(records, caller, req.folder_id.as_deref()).await?;
    check_requested_link(
        rt,
        records,
        caller,
        req.record_type.as_deref(),
        req.record_id.as_deref(),
    )
    .await?;

    let mut bytes = req.bytes;
    if let Some(resize) = req.resize
        && mime.starts_with("image/")
        && mime != "image/svg+xml"
    {
        let mut width = resize.width;
        let mut height = resize.height;
        let mut fit = resize.fit;
        if let Some(name) = resize.size_name
            && let Some(size) = rt.settings.image_sizes.get(&name)
        {
            width = size.width.or(width);
            height = size.height.or(height);
            fit = size.fit.unwrap_or(fit);
        }
        if width.is_some() || height.is_some() {
            let spec = ResizeSpec {
                width,
                height,
                fit,
                format: None,
            };
            let resized = super::handlers::resize_checked(rt, bytes.clone(), &spec).await?;
            bytes = Bytes::from(resized.bytes);
            mime = resized.mime;
        }
    }

    let visibility = resolve_visibility(req.visibility.as_deref());
    let disk = rt.settings.disk_for(&visibility).to_owned();
    let secs = rt.now();
    let key = generate_key(
        &rt.settings.storage_prefix,
        matches!(visibility.as_str(), "public" | "temp_public"),
        caller.tenant.as_deref(),
        rt.ymd(secs),
        safe_extension(&req.file_name).as_deref(),
    );
    let size = bytes.len() as u64;
    rt.storage
        .put(&disk, &key, bytes, Some(&mime))
        .await
        .map_err(CoreError::Store)?;

    let mut payload = Map::new();
    payload.insert("folder_id".into(), json!(req.folder_id.map(|f| canon(&f))));
    payload.insert("title".into(), json!(req.title));
    payload.insert("caption".into(), json!(req.caption));
    payload.insert("disk".into(), json!(disk));
    payload.insert("path".into(), json!(key));
    payload.insert("filename".into(), json!(filename));
    payload.insert("mime_type".into(), json!(mime));
    payload.insert("size".into(), json!(size));
    payload.insert("visibility".into(), json!(visibility));
    payload.insert(
        "temp_timeout".into(),
        json!(resolve_temp_timeout(rt, &visibility)),
    );

    let row = match records
        .create(
            SP_ATTACHMENTS,
            Value::Object(payload),
            &caller.caller_opts(),
        )
        .await
    {
        Ok(row) => row,
        Err(e) => {
            let _ = rt.storage.delete(&disk, &key).await;
            return Err(CoreError::Record(e));
        }
    };

    let attachment_id = row_id(&row)?;
    if let (Some(table), Some(record_id)) = (req.record_type.as_deref(), req.record_id.as_deref()) {
        let collection = req.collection_name.as_deref().unwrap_or("default");
        link_if_requested(
            records,
            caller,
            &attachment_id,
            table,
            record_id,
            collection,
            req.replace_old,
        )
        .await?;
    }
    Ok(row)
}

/// Permanently removes a row this module itself created or expired (a rolled-back upload, an
/// expired temp file). With soft deletes on (SPAPI-170) a plain `delete` would only trash it and
/// leave a tombstone for a file that is gone, so these removals force.
pub(crate) async fn purge_row<S: RecordStore>(
    records: &RecordService<S>,
    table: &str,
    id: &Value,
    opts: &WriteOptions,
) -> Result<(), SpApiError> {
    if records.registry().get(table)?.soft_deletes {
        records.force_delete(table, id, opts).await.map(|_| ())
    } else {
        records.delete(table, id, opts, None).await.map(|_| ())
    }
}

pub(crate) async fn discard_attachment<S: RecordStore>(
    records: &RecordService<S>,
    caller: &CoreCaller,
    id: &str,
) {
    let opts = caller.tenant_opts();
    if let Ok(Some(_)) = find_row(records, SP_ATTACHMENTS, json!(id), &opts).await {
        if let Ok(links) = list_rows(
            records,
            SP_ATTACHMENT_LINKS,
            &[("attachment_id", eq(id))],
            &opts,
        )
        .await
        {
            for link in links {
                if let Some(link_id) = link.get("id") {
                    let _ = records
                        .delete(SP_ATTACHMENT_LINKS, link_id, &opts, None)
                        .await;
                }
            }
        }
        let _ = purge_row(records, SP_ATTACHMENTS, &json!(id), &opts).await;
    }
}

pub(crate) async fn create_link<S: RecordStore>(
    records: &RecordService<S>,
    caller: &CoreCaller,
    attachment_id: &str,
    table: &str,
    record_id: &str,
    collection: &str,
) -> Result<Value, CoreError> {
    let existing = list_rows(
        records,
        SP_ATTACHMENT_LINKS,
        &[
            ("attachment_id", eq(attachment_id)),
            ("record_type", eq(table)),
            ("record_id", eq(record_id)),
            ("collection_name", eq(collection)),
        ],
        &caller.tenant_opts(),
    )
    .await?;
    if let Some(first) = existing.into_iter().next() {
        return Ok(first);
    }
    Ok(records
        .create(
            SP_ATTACHMENT_LINKS,
            json!({
                "attachment_id": attachment_id,
                "record_id": record_id,
                "record_type": table,
                "collection_name": collection,
            }),
            &caller.tenant_opts(),
        )
        .await?)
}

async fn restore_link<S: RecordStore>(
    records: &RecordService<S>,
    caller: &CoreCaller,
    link: &Value,
) -> Result<(), CoreError> {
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
        ..caller.tenant_opts()
    };
    records
        .create(SP_ATTACHMENT_LINKS, payload, &opts)
        .await
        .map(|_| ())
        .map_err(CoreError::Record)
}

pub(crate) async fn link_if_requested<S: RecordStore>(
    records: &RecordService<S>,
    caller: &CoreCaller,
    attachment_id: &str,
    table: &str,
    record_id: &str,
    collection: &str,
    replace_old: bool,
) -> Result<(), CoreError> {
    let new_link =
        match create_link(records, caller, attachment_id, table, record_id, collection).await {
            Ok(link) => link,
            Err(e) => {
                discard_attachment(records, caller, attachment_id).await;
                return Err(e);
            }
        };
    if !replace_old {
        return Ok(());
    }
    let new_link_id = new_link.get("id").cloned();
    let (old_links, orphans) = match plan_replacement(
        records,
        caller,
        (table, record_id, collection),
        attachment_id,
        new_link_id.as_ref(),
    )
    .await
    {
        Ok(plan) => plan,
        Err(e) => {
            roll_back_new(records, caller, attachment_id, new_link_id.as_ref()).await;
            return Err(e);
        }
    };
    let opts = caller.tenant_opts();
    let mut removed: Vec<&Value> = Vec::new();
    for old in &old_links {
        let Some(old_id) = old.get("id") else {
            continue;
        };
        if let Err(e) = records
            .delete(SP_ATTACHMENT_LINKS, old_id, &opts, None)
            .await
        {
            let mut lost = 0usize;
            for gone in removed {
                if restore_link(records, caller, gone).await.is_err() {
                    lost += 1;
                }
            }
            roll_back_new(records, caller, attachment_id, new_link_id.as_ref()).await;
            if lost > 0 {
                return Err(CoreError::Record(SpApiError::new(
                    500,
                    HttpErrorCode::InternalServerError,
                    format!(
                        "The replacement failed (HTTP {}) and {lost} previous link(s) could not be restored.",
                        e.status()
                    ),
                )));
            }
            return Err(CoreError::Record(e));
        }
        removed.push(old);
    }
    for orphan in orphans {
        discard_attachment(records, caller, &orphan).await;
    }
    Ok(())
}

async fn plan_replacement<S: RecordStore>(
    records: &RecordService<S>,
    caller: &CoreCaller,
    (table, record_id, collection): (&str, &str, &str),
    attachment_id: &str,
    new_link_id: Option<&Value>,
) -> Result<(Vec<Value>, Vec<String>), CoreError> {
    let opts = caller.tenant_opts();
    let old_links: Vec<Value> = list_rows(
        records,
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
            records,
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

async fn roll_back_new<S: RecordStore>(
    records: &RecordService<S>,
    caller: &CoreCaller,
    attachment_id: &str,
    new_link_id: Option<&Value>,
) {
    if let Some(id) = new_link_id {
        let _ = records
            .delete(SP_ATTACHMENT_LINKS, id, &caller.tenant_opts(), None)
            .await;
    }
    discard_attachment(records, caller, attachment_id).await;
}

/// Request for [`create_upload_url`].
#[derive(Debug, Clone)]
pub struct CreateUploadUrlRequest {
    pub file_name: String,
    pub content_type: Option<String>,
    pub size: u64,
    pub folder_id: Option<String>,
    pub record_type: Option<String>,
    pub record_id: Option<String>,
    pub visibility: Option<String>,
    pub context: String,
}

/// Result of [`create_upload_url`].
#[derive(Debug, Clone)]
pub struct CreateUploadUrlResult {
    pub key: String,
    pub upload_url: String,
    pub headers: Value,
    pub upload_token: String,
    pub expires_at: i64,
}

/// Validates and presigns a direct-upload PUT URL (used by MCP `attachment_create_upload_url`).
pub async fn create_upload_url<S: RecordStore>(
    rt: &AttachmentRuntime,
    records: &RecordService<S>,
    caller: &CoreCaller,
    req: CreateUploadUrlRequest,
) -> Result<CreateUploadUrlResult, CoreError> {
    if !rt.settings.direct_upload_enabled {
        return Err(CoreError::Disabled("Direct upload is disabled."));
    }
    let user = caller.require_principal()?.id;
    if req.size > rt.settings.max_upload_bytes {
        return Err(CoreError::TooLarge("File exceeds the maximum allowed size"));
    }
    if rt.settings.signing_key.is_empty() {
        return Err(CoreError::Internal);
    }
    // Check blocked extension and declared content_type.
    let ext = mcp_extension(&req.file_name);
    if !ext.is_empty() && rt.settings.blocked_extensions.iter().any(|b| b == &ext) {
        return Err(CoreError::Invalid(
            "File type not allowed for upload".to_owned(),
        ));
    }
    if !rt.settings.allowed_extensions.is_empty()
        && (ext.is_empty() || !rt.settings.allowed_extensions.iter().any(|a| a == &ext))
    {
        return Err(CoreError::Invalid(
            "File type not allowed for upload".to_owned(),
        ));
    }
    if let Some(ct) = req.content_type.as_deref() {
        let normalized = normalize_mime_param_strip(ct);
        if is_blocked_mime(&normalized) {
            return Err(CoreError::Invalid(
                "File type not allowed for upload".to_owned(),
            ));
        }
    }

    check_folder(records, caller, req.folder_id.as_deref()).await?;
    check_requested_link(
        rt,
        records,
        caller,
        req.record_type.as_deref(),
        req.record_id.as_deref(),
    )
    .await?;

    let visibility = resolve_visibility(req.visibility.as_deref());
    let disk = rt.settings.disk_for(&visibility).to_owned();
    let driver = rt
        .direct
        .as_ref()
        .filter(|d| d.supports(&disk))
        .ok_or(CoreError::Unavailable(
            "Direct upload is not available for this storage.",
        ))?;

    let secs = rt.now();
    let key = generate_key(
        &rt.settings.storage_prefix,
        matches!(visibility.as_str(), "public" | "temp_public"),
        caller.tenant.as_deref(),
        rt.ymd(secs),
        safe_extension(&req.file_name).as_deref(),
    );
    let ttl = i64::try_from(rt.settings.presign_ttl_seconds.max(1)).unwrap_or(1800);
    let expires = secs.saturating_add(ttl);
    let claims = UploadTokenClaims {
        tenant: caller.tenant.as_deref().unwrap_or(""),
        user: &user,
        key: &key,
        disk: &disk,
        upload_id: &req.context,
        max_bytes: rt.settings.max_upload_bytes,
        expires,
    };
    let token = issue_upload_token(&rt.settings.signing_key, &claims);
    let signed = driver
        .presign_put(&disk, &key, req.content_type.as_deref(), expires)
        .await
        .map_err(|_| CoreError::Unavailable("Upload URL could not be created."))?;

    Ok(CreateUploadUrlResult {
        key,
        upload_url: signed.url,
        headers: Value::Object(
            signed
                .headers
                .into_iter()
                .map(|(k, v)| (k, Value::String(v)))
                .collect(),
        ),
        upload_token: token,
        expires_at: expires,
    })
}

fn normalize_mime_param_strip(raw: &str) -> String {
    let before_semi = raw.split(';').next().unwrap_or(raw);
    before_semi.trim().to_ascii_lowercase()
}

/// Request for [`complete_upload_mcp`].
#[derive(Debug, Clone)]
pub struct CompleteUploadMcpRequest {
    pub key: String,
    pub upload_token: String,
    pub expires_at: i64,
    pub title: Option<String>,
    pub folder_id: Option<String>,
    pub record_type: Option<String>,
    pub record_id: Option<String>,
    pub collection_name: Option<String>,
    /// Context string generator per visibility (e.g. `mcp:<sha256>`).
    pub contexts: Vec<(String, String)>,
}

/// Completes a direct upload for MCP: verifies key & token, claims single-use token, verifies
/// object, copies to a fresh server key, deletes original, re-sniffs 512 KB prefix, inserts row + link.
pub async fn complete_upload_mcp<S: RecordStore>(
    rt: &AttachmentRuntime,
    records: &RecordService<S>,
    caller: &CoreCaller,
    req: CompleteUploadMcpRequest,
) -> Result<Value, CoreError> {
    if !rt.settings.direct_upload_enabled {
        return Err(CoreError::Disabled("Direct upload is disabled."));
    }
    let user = caller.require_principal()?.id;
    if rt.settings.signing_key.is_empty() {
        return Err(CoreError::Internal);
    }
    let path = req.key.trim_start_matches('/').to_owned();
    if !is_valid_key_layout(&rt.settings.storage_prefix, &path) {
        return Err(CoreError::Invalid("Invalid upload key".to_owned()));
    }
    let public_key = path.split('/').nth(1) == Some("public");
    // Try each visibility whose public/private matches the key and whose context verifies the token.
    let mut matched: Option<(String, String)> = None;
    for (vis, ctx_str) in &req.contexts {
        let public_vis = matches!(vis.as_str(), "public" | "temp_public");
        if public_vis != public_key {
            continue;
        }
        let disk = rt.settings.disk_for(vis);
        let claims = UploadTokenClaims {
            tenant: caller.tenant.as_deref().unwrap_or(""),
            user: &user,
            key: &path,
            disk,
            upload_id: ctx_str,
            max_bytes: rt.settings.max_upload_bytes,
            expires: req.expires_at,
        };
        if verify_upload_token(
            &rt.settings.signing_key,
            &claims,
            &req.upload_token,
            rt.now(),
        ) {
            matched = Some((vis.clone(), disk.to_owned()));
            break;
        }
    }
    let (visibility, disk) =
        matched.ok_or_else(|| CoreError::Invalid("Invalid or expired upload token".to_owned()))?;
    if !is_valid_key(&rt.settings.storage_prefix, caller.tenant.as_deref(), &path) {
        return Err(CoreError::Invalid("Invalid upload key".to_owned()));
    }

    check_folder(records, caller, req.folder_id.as_deref()).await?;
    check_requested_link(
        rt,
        records,
        caller,
        req.record_type.as_deref(),
        req.record_id.as_deref(),
    )
    .await?;

    let Some(claim) = rt.claim_token(&req.upload_token, req.expires_at) else {
        return Err(CoreError::NotFound("File not found"));
    };

    let meta = match rt.storage.head(&disk, &path).await {
        Ok(Some(meta)) => meta,
        Ok(None) => {
            // Object not uploaded yet: release claim so client can PUT and retry.
            drop(claim);
            return Err(CoreError::NotFound("File not found"));
        }
        Err(e) => {
            claim.commit();
            return Err(CoreError::Store(e));
        }
    };

    if meta.size < 1 {
        claim.commit();
        let _ = rt.storage.delete(&disk, &path).await;
        return Err(CoreError::NotFound("File not found"));
    }
    if meta.size > rt.settings.max_upload_bytes {
        claim.commit();
        let _ = rt.storage.delete(&disk, &path).await;
        return Err(CoreError::TooLarge("File exceeds the maximum allowed size"));
    }

    // Check extension from the key.
    let key_basename = path.rsplit('/').next().unwrap_or("file").to_owned();
    if let Some(ext) = safe_extension(&key_basename) {
        if rt.settings.blocked_extensions.iter().any(|b| b == &ext) {
            claim.commit();
            let _ = rt.storage.delete(&disk, &path).await;
            return Err(CoreError::Invalid(
                "File type not allowed for upload".to_owned(),
            ));
        }
        if !rt.settings.allowed_extensions.is_empty()
            && !rt.settings.allowed_extensions.iter().any(|a| a == &ext)
        {
            claim.commit();
            let _ = rt.storage.delete(&disk, &path).await;
            return Err(CoreError::Invalid(
                "File type not allowed for upload".to_owned(),
            ));
        }
    } else if !rt.settings.allowed_extensions.is_empty() {
        claim.commit();
        let _ = rt.storage.delete(&disk, &path).await;
        return Err(CoreError::Invalid(
            "File type not allowed for upload".to_owned(),
        ));
    }

    // Copy to a fresh key, then delete the original.
    let bytes = match rt
        .storage
        .get(&disk, &path, rt.settings.max_upload_bytes)
        .await
    {
        Ok(b) => b,
        Err(StorageError::NotFound) => {
            drop(claim);
            return Err(CoreError::NotFound("File not found"));
        }
        Err(StorageError::TooLarge) => {
            claim.commit();
            let _ = rt.storage.delete(&disk, &path).await;
            return Err(CoreError::TooLarge("File exceeds the maximum allowed size"));
        }
        Err(StorageError::Failed) => {
            drop(claim);
            return Err(CoreError::Store(StorageError::Failed));
        }
    };

    let fresh_key = generate_key(
        &rt.settings.storage_prefix,
        public_key,
        caller.tenant.as_deref(),
        rt.ymd(rt.now()),
        safe_extension(&key_basename).as_deref(),
    );
    if let Err(e) = rt
        .storage
        .put(
            &disk,
            &fresh_key,
            bytes.clone(),
            meta.content_type.as_deref(),
        )
        .await
    {
        drop(claim);
        return Err(CoreError::Store(e));
    }
    let _ = rt.storage.delete(&disk, &path).await;
    claim.commit();

    let copy_meta = match rt.storage.head(&disk, &fresh_key).await {
        Ok(Some(m)) if m.size >= 1 => m,
        _ => {
            let _ = rt.storage.delete(&disk, &fresh_key).await;
            return Err(CoreError::Store(StorageError::Failed));
        }
    };
    if copy_meta.size > rt.settings.max_upload_bytes {
        let _ = rt.storage.delete(&disk, &fresh_key).await;
        return Err(CoreError::TooLarge("File exceeds the maximum allowed size"));
    }

    let prefix_len = bytes.len().min(COMPLETE_SNIFF_PREFIX_BYTES);
    let fresh_basename = fresh_key.rsplit('/').next().unwrap_or("file").to_owned();
    let mime = match classify_mcp_upload(
        &fresh_basename,
        &bytes[..prefix_len],
        &rt.settings.blocked_extensions,
        &rt.settings.allowed_extensions,
    ) {
        Ok(m) => m,
        Err(e) => {
            let _ = rt.storage.delete(&disk, &fresh_key).await;
            return Err(e);
        }
    };

    let mut payload = Map::new();
    payload.insert("folder_id".into(), json!(req.folder_id.map(|f| canon(&f))));
    payload.insert("title".into(), json!(req.title));
    payload.insert("caption".into(), json!(None::<String>));
    payload.insert("disk".into(), json!(disk));
    payload.insert("path".into(), json!(fresh_key));
    payload.insert("filename".into(), json!(fresh_basename));
    payload.insert("mime_type".into(), json!(mime));
    payload.insert("size".into(), json!(copy_meta.size));
    payload.insert("visibility".into(), json!(visibility));
    payload.insert(
        "temp_timeout".into(),
        json!(resolve_temp_timeout(rt, &visibility)),
    );

    let row = match records
        .create(
            SP_ATTACHMENTS,
            Value::Object(payload),
            &caller.caller_opts(),
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            let _ = rt.storage.delete(&disk, &fresh_key).await;
            return Err(CoreError::Store(StorageError::Failed));
        }
    };

    let attachment_id = row_id(&row)?;
    if let (Some(table), Some(record_id)) = (req.record_type.as_deref(), req.record_id.as_deref()) {
        let collection = req.collection_name.as_deref().unwrap_or("default");
        if link_if_requested(
            records,
            caller,
            &attachment_id,
            table,
            record_id,
            collection,
            false,
        )
        .await
        .is_err()
        {
            return Err(CoreError::Store(StorageError::Failed));
        }
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use laravel::axum::body::Bytes;

    use super::*;
    use crate::crud::service::InMemoryRecordStore;
    use crate::modules::attachments::storage::{AttachmentStorage, ObjectMeta, StorageFuture};
    use crate::modules::attachments::{AttachmentSettings, InMemoryStorage, attachment_tables};
    use crate::schema::{ColumnDef, ColumnType, TableRegistry, TableSchema};

    struct CountingStorage {
        inner: InMemoryStorage,
        prefix_calls: AtomicUsize,
        last_range: std::sync::Mutex<Option<(u64, u64)>>,
    }

    impl CountingStorage {
        fn new() -> Self {
            Self {
                inner: InMemoryStorage::new(),
                prefix_calls: AtomicUsize::new(0),
                last_range: std::sync::Mutex::new(None),
            }
        }
    }

    impl AttachmentStorage for CountingStorage {
        fn put<'a>(
            &'a self,
            disk: &'a str,
            key: &'a str,
            data: Bytes,
            content_type: Option<&'a str>,
        ) -> StorageFuture<'a, ()> {
            self.inner.put(disk, key, data, content_type)
        }
        fn get<'a>(
            &'a self,
            disk: &'a str,
            key: &'a str,
            max_bytes: u64,
        ) -> StorageFuture<'a, Bytes> {
            self.inner.get(disk, key, max_bytes)
        }
        fn read_prefix<'a>(
            &'a self,
            disk: &'a str,
            key: &'a str,
            n: usize,
        ) -> StorageFuture<'a, Bytes> {
            self.prefix_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.read_prefix(disk, key, n)
        }
        fn head<'a>(
            &'a self,
            disk: &'a str,
            key: &'a str,
        ) -> StorageFuture<'a, Option<ObjectMeta>> {
            self.inner.head(disk, key)
        }
        fn supports_seek(&self) -> bool {
            true
        }
        fn get_range<'a>(
            &'a self,
            disk: &'a str,
            key: &'a str,
            start: u64,
            len: u64,
        ) -> StorageFuture<'a, Bytes> {
            *self.last_range.lock().expect("lock") = Some((start, len));
            self.inner.get_range(disk, key, start, len)
        }
        fn delete<'a>(&'a self, disk: &'a str, key: &'a str) -> StorageFuture<'a, ()> {
            self.inner.delete(disk, key)
        }
    }

    fn setup_service(
        storage: Arc<dyn AttachmentStorage>,
    ) -> (AttachmentRuntime, RecordService<InMemoryRecordStore>) {
        let mut reg = TableRegistry::default();
        for t in attachment_tables(Some("tenant_id")) {
            reg.register_table(t);
        }
        reg.register_table(
            TableSchema::new("notes").column(ColumnDef::new("title", ColumnType::String)),
        );
        let service = RecordService::new(InMemoryRecordStore::default(), reg);
        let mut settings = AttachmentSettings::from_config(
            &crate::config::SpAttachmentsConfig::default(),
            &crate::config::SpRecordConfig {
                enable_tenant_id: true,
                ..Default::default()
            },
            "http://localhost",
            Some("test-signing-key-at-least-32-bytes-long"),
        );
        settings.max_upload_bytes = 2048;
        let rt = AttachmentRuntime::new(settings, storage);
        (rt, service)
    }

    #[tokio::test]
    async fn core_store_bytes_blocks_extension_sniffs_mime_and_enforces_size() {
        let storage = Arc::new(CountingStorage::new());
        let (rt, service) = setup_service(storage);
        let caller = CoreCaller {
            user_id: Some("u1".into()),
            tenant: Some("t1".into()),
            tenant_enabled: true,
            request_id: None,
        };

        let err = store_bytes(
            &rt,
            &service,
            &caller,
            StoreBytesRequest {
                file_name: "evil.php".into(),
                bytes: Bytes::from_static(b"hello"),
                declared_content_type: Some("text/plain".into()),
                folder_id: None,
                title: None,
                caption: None,
                record_type: None,
                record_id: None,
                collection_name: None,
                visibility: None,
                replace_old: false,
                resize: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, CoreError::Invalid(_)));

        let err = store_bytes(
            &rt,
            &service,
            &caller,
            StoreBytesRequest {
                file_name: "big.txt".into(),
                bytes: Bytes::from(vec![b'a'; 3000]),
                declared_content_type: Some("text/plain".into()),
                folder_id: None,
                title: None,
                caption: None,
                record_type: None,
                record_id: None,
                collection_name: None,
                visibility: None,
                replace_old: false,
                resize: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, CoreError::TooLarge(_)));

        // Sniffed type beats declared type (HTML bytes declared as text/plain)
        let row = store_bytes(
            &rt,
            &service,
            &caller,
            StoreBytesRequest {
                file_name: "pic.png".into(),
                bytes: Bytes::from_static(b"<!doctype html><html><body>hi</body></html>"),
                declared_content_type: Some("text/plain".into()),
                folder_id: None,
                title: Some("t".into()),
                caption: None,
                record_type: None,
                record_id: None,
                collection_name: None,
                visibility: None,
                replace_old: false,
                resize: None,
            },
        )
        .await
        .expect("upload succeeds");
        assert_eq!(
            row.get("mime_type").and_then(Value::as_str),
            Some("text/html")
        );
    }

    #[tokio::test]
    async fn core_find_visible_cross_tenant_is_not_found_and_read_range_reads_only_slice() {
        let storage = Arc::new(CountingStorage::new());
        let (rt, service) = setup_service(storage.clone());
        let t1 = CoreCaller {
            user_id: Some("u1".into()),
            tenant: Some("t1".into()),
            tenant_enabled: true,
            request_id: None,
        };
        let t2 = CoreCaller {
            user_id: Some("u2".into()),
            tenant: Some("t2".into()),
            tenant_enabled: true,
            request_id: None,
        };

        let row = store_bytes(
            &rt,
            &service,
            &t1,
            StoreBytesRequest {
                file_name: "hello.txt".into(),
                bytes: Bytes::from_static(b"0123456789abcdef"),
                declared_content_type: None,
                folder_id: None,
                title: None,
                caption: None,
                record_type: None,
                record_id: None,
                collection_name: None,
                visibility: None,
                replace_old: false,
                resize: None,
            },
        )
        .await
        .expect("stored");
        let id = row.get("id").and_then(Value::as_str).unwrap();

        let err = find_visible(&rt, &service, &t2, id).await.unwrap_err();
        assert!(matches!(err, CoreError::NotFound("Attachment not found")));

        let visible = find_visible(&rt, &service, &t1, id)
            .await
            .expect("t1 visible");
        let slice = read_range(&rt, &visible, 4, 5).await.expect("slice");
        assert_eq!(slice.bytes.as_ref(), b"45678");
        assert_eq!(slice.total, 16);
        assert_eq!(*storage.last_range.lock().unwrap(), Some((4, 5)));
    }
}
