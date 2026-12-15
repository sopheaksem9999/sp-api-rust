//! SPAPI-36: attachments (`sp_attachments`, `sp_attachment_folders`, `sp_attachment_links`).
//!
//! Port of sp-laravel-api's `AttachmentUploadController` and services. Everything is mounted
//! as functions of the `sp_attachments` table, so the URLs are
//! `/{api}/sp_attachments/{rpc_prefix}/{function}` exactly as the JS and Dart clients call
//! them (see [`register_rpc`]).
//!
//! # Security model
//!
//! - **Authorization before storage.** Every function needs an authenticated caller (the RPC
//!   dispatcher answers `401` / `10002` first; only the signed `preview` link is public).
//!   Attaching to, listing or unlinking from a record runs the table permission pipeline
//!   and the own-records scope on the *target record* (`403` / `10008`, `404`), then the
//!   host's optional [`AttachmentAuthorizer`]. Reading a file (`view`, `download`) is
//!   allowed for its uploader, for anyone who can read a record it is linked to, and for
//!   holders of the table's read permission; nobody else.
//! - **Tenancy.** Every row carries the tenant column, every lookup is tenant scoped, and
//!   every storage key has an opaque per-tenant segment that is re-checked whenever a key
//!   comes back from a client.
//! - **Keys are server made.** `{prefix}/{public|private}/{tenant}/{Y}/{m}/{d}/{uuid}[.ext]`:
//!   the client's file name is sanitised for display only and contributes at most a
//!   validated extension.
//! - **Content policy.** Extension block / allow list on every dot-part of the name, MIME
//!   sniffing that overrules the declared type, executables and scripts refused, raster
//!   images must be what they claim; sizes are enforced while the body streams in and
//!   image headers are read (pixel cap) before any decode.
//! - **Serving.** Only raster images are sent inline; everything else is a download with
//!   `nosniff` and a `default-src 'none'; sandbox` CSP, so HTML or SVG never runs in the
//!   API's origin.
//! - **Tokens.** `upload_token` and preview signatures are HMAC-SHA256 over length-prefixed
//!   fields (tenant, user, key, disk, upload id, size limit, expiry), verified in constant
//!   time. Presigned URLs are never logged ([`multipart::SignedRequest`] redacts them).
//!
//! Storage goes through [`AttachmentStorage`] (production: `laravel::storage` disks via
//! [`LaravelDiskStorage`]; tests: [`InMemoryStorage`]). S3 direct and multipart uploads go
//! through [`DirectUploadDriver`] and image resizing through [`ImageResizer`]; the crate
//! ships neither an S3 client nor an image codec (see those modules).

#![allow(clippy::result_large_err, clippy::too_many_arguments)]

pub mod cleanup;
pub mod core;
pub mod form;
mod handlers;
pub mod image;
pub mod multipart;
pub mod security;
pub mod storage;

use std::collections::BTreeMap;
use std::sync::Arc;

use laravel::time::Timestamp;
use laravel::time::tz::TimeZone;
use serde_json::Value;

use crate::config::{SpAttachmentsConfig, SpRecordConfig};
use crate::modules::rpc::{RpcFunction, RpcRegistry};
use crate::schema::{ColumnDef, ColumnType, IdType, TableSchema};
use crate::triggers::{RecordTrigger, TriggerFuture};

pub use cleanup::{CleanReport, clean_temp_attachments};
pub use image::{
    Fit, ImageFormat, ImageResizer, ResizeError, ResizeSpec, ResizedImage, probe_dimensions,
};
pub use multipart::{
    CompletedObject, DirectUploadDriver, DriverError, FakeDirectDriver, PartEtag, SignedRequest,
};
pub use storage::{
    AttachmentStorage, InMemoryStorage, LaravelDiskStorage, ObjectMeta, StorageError,
};

pub const SP_ATTACHMENTS: &str = "sp_attachments";
pub const SP_ATTACHMENT_FOLDERS: &str = "sp_attachment_folders";
pub const SP_ATTACHMENT_LINKS: &str = "sp_attachment_links";

/// Hard ceiling of `read_resizing_max` (pixels per side).
pub const MAX_READ_RESIZING: u32 = 10_000;

pub const VISIBILITIES: [&str; 4] = ["private", "public", "temp_private", "temp_public"];

pub fn is_temp_visibility(visibility: &str) -> bool {
    matches!(visibility, "temp_private" | "temp_public")
}

/// A configured named size (PHP `attachments.image_sizes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImageSize {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub fit: Option<Fit>,
}

/// Host-supplied parts of the module, set through `SpApiRegistry::attachment_*`.
#[derive(Clone, Default)]
pub struct AttachmentHooks {
    pub storage: Option<Arc<dyn AttachmentStorage>>,
    pub direct: Option<Arc<dyn DirectUploadDriver>>,
    pub resizer: Option<Arc<dyn ImageResizer>>,
    pub authorizer: Option<Arc<dyn AttachmentAuthorizer>>,
    pub image_sizes: BTreeMap<String, ImageSize>,
    pub signing_key: Option<Vec<u8>>,
    pub clock: Option<Clock>,
    /// Extra record triggers (table, trigger), registered after the module's own.
    pub triggers: Vec<(String, Arc<dyn RecordTrigger>)>,
}

impl std::fmt::Debug for AttachmentHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttachmentHooks")
    }
}

/// What the module needs from the configuration.
#[derive(Debug, Clone)]
pub struct AttachmentSettings {
    pub max_upload_bytes: u64,
    pub max_multipart_bytes: u64,
    /// Largest stored object served (whole-object, in memory); larger is `413`.
    pub max_serve_bytes: u64,
    pub default_temp_visibility: String,
    pub max_temp_timeout_minutes: u64,
    pub temp_lifetime_minutes: u64,
    pub disk_public: String,
    pub disk_private: String,
    pub protect_temp_public_via_download: bool,
    pub preview_url_enabled: bool,
    pub preview_url_ttl_seconds: u64,
    pub read_resizing: bool,
    pub read_resizing_min: u32,
    pub read_resizing_max: u32,
    pub read_resizing_formats: Vec<String>,
    pub restrict_folder_delete: bool,
    pub direct_upload_enabled: bool,
    pub presign_ttl_seconds: u64,
    pub multipart_part_size: u64,
    pub storage_prefix: String,
    pub blocked_extensions: Vec<String>,
    pub allowed_extensions: Vec<String>,
    pub max_image_pixels: u64,
    /// Frames x width x height ceiling for animated images.
    pub max_animation_pixels: u64,
    /// Opt-in `create:attachment` / `delete:attachment` gate on the upload and link functions.
    pub require_permission: bool,
    pub image_sizes: BTreeMap<String, ImageSize>,
    pub api_prefix: String,
    pub rpc_prefix: String,
    pub app_url: String,
    /// HMAC key of upload tokens and preview signatures (`APP_KEY`). Empty disables every
    /// signed flow (they answer `500`, never sign with an empty key).
    pub signing_key: Vec<u8>,
    pub tenant_column: Option<String>,
}

impl Default for AttachmentSettings {
    fn default() -> Self {
        Self {
            max_upload_bytes: 10_240 * 1024,
            max_multipart_bytes: 5_120 * 1024 * 1024,
            max_serve_bytes: 50 * 1024 * 1024,
            default_temp_visibility: "temp_private".to_owned(),
            max_temp_timeout_minutes: 43_200,
            temp_lifetime_minutes: 1_440,
            disk_public: "public".to_owned(),
            disk_private: "local".to_owned(),
            protect_temp_public_via_download: false,
            preview_url_enabled: false,
            preview_url_ttl_seconds: 300,
            read_resizing: false,
            read_resizing_min: 32,
            read_resizing_max: 2_000,
            read_resizing_formats: ["webp", "jpg", "jpeg", "png", "gif"]
                .map(str::to_owned)
                .to_vec(),
            restrict_folder_delete: false,
            direct_upload_enabled: false,
            presign_ttl_seconds: 1_800,
            multipart_part_size: 104_857_600,
            storage_prefix: "attachments".to_owned(),
            blocked_extensions: security::DEFAULT_BLOCKED_EXTENSIONS
                .map(str::to_owned)
                .to_vec(),
            allowed_extensions: Vec::new(),
            max_image_pixels: 50_000_000,
            max_animation_pixels: 250_000_000,
            require_permission: false,
            image_sizes: BTreeMap::new(),
            api_prefix: "api/v1".to_owned(),
            rpc_prefix: "rpc".to_owned(),
            app_url: String::new(),
            signing_key: Vec::new(),
            tenant_column: None,
        }
    }
}

impl AttachmentSettings {
    pub fn from_config(
        config: &SpAttachmentsConfig,
        record: &SpRecordConfig,
        app_url: &str,
        app_key: Option<&str>,
    ) -> Self {
        let default_temp = if is_temp_visibility(&config.default_temp_visibility) {
            config.default_temp_visibility.clone()
        } else {
            "temp_private".to_owned()
        };
        let lower = |items: &[String]| {
            items
                .iter()
                .map(|i| i.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|i| !i.is_empty())
                .collect::<Vec<_>>()
        };
        Self {
            max_upload_bytes: config.max_upload_kb.saturating_mul(1024),
            max_multipart_bytes: config.max_multipart_mb.saturating_mul(1024 * 1024),
            max_serve_bytes: config.max_serve_mb.max(1).saturating_mul(1024 * 1024),
            default_temp_visibility: default_temp,
            max_temp_timeout_minutes: config.max_temp_timeout_minutes.max(1),
            temp_lifetime_minutes: config.temp_lifetime_minutes,
            disk_public: config.disk_public.clone(),
            disk_private: config.disk_private.clone(),
            protect_temp_public_via_download: config.protect_temp_public_via_download,
            preview_url_enabled: config.preview_url_enabled,
            preview_url_ttl_seconds: config.preview_url_ttl_seconds.max(1),
            read_resizing: config.read_resizing,
            // A zero floor would admit `w=0`, a huge ceiling a transform the host cannot run.
            read_resizing_min: config.read_resizing_min.clamp(1, MAX_READ_RESIZING),
            read_resizing_max: config.read_resizing_max.clamp(
                config.read_resizing_min.clamp(1, MAX_READ_RESIZING),
                MAX_READ_RESIZING,
            ),
            read_resizing_formats: lower(&config.read_resizing_formats),
            restrict_folder_delete: config
                .folder_delete_strategy
                .eq_ignore_ascii_case("restrict"),
            direct_upload_enabled: config.direct_upload_enabled,
            presign_ttl_seconds: config.presign_ttl_seconds.max(1),
            multipart_part_size: config.multipart_part_size,
            storage_prefix: {
                let prefix = config.storage_prefix.trim().trim_matches('/');
                if prefix.is_empty()
                    || prefix.contains("..")
                    || !prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/'))
                {
                    "attachments".to_owned()
                } else {
                    prefix.to_owned()
                }
            },
            blocked_extensions: lower(&config.blocked_extensions),
            allowed_extensions: lower(&config.allowed_extensions),
            max_image_pixels: config.max_image_pixels,
            max_animation_pixels: config.max_animation_pixels,
            require_permission: config.require_permission,
            image_sizes: BTreeMap::new(),
            api_prefix: record.api_prefix.trim_matches('/').to_owned(),
            rpc_prefix: record.rpc_prefix.trim_matches('/').to_owned(),
            app_url: app_url.trim_end_matches('/').to_owned(),
            // A short key is refused (the signed flows then answer 500) rather than used.
            signing_key: app_key
                .filter(|k| k.len() >= 16)
                .map(|k| k.as_bytes().to_vec())
                .unwrap_or_default(),
            tenant_column: record
                .enable_tenant_id
                .then(|| record.tenant_column.clone()),
        }
    }

    /// Adds a named size (PHP `attachments.image_sizes`).
    pub fn with_image_size(mut self, name: impl Into<String>, size: ImageSize) -> Self {
        self.image_sizes.insert(name.into(), size);
        self
    }

    pub fn disk_for(&self, visibility: &str) -> &str {
        if matches!(visibility, "public" | "temp_public") {
            &self.disk_public
        } else {
            &self.disk_private
        }
    }

    /// `{app_url}/{api}/sp_attachments[/{rpc}]/{id}/{suffix}`.
    pub fn attachment_url(&self, id: &str, suffix: &str) -> String {
        let mut parts: Vec<&str> = vec![];
        if !self.api_prefix.is_empty() {
            parts.push(&self.api_prefix);
        }
        parts.push(SP_ATTACHMENTS);
        if !self.rpc_prefix.is_empty() {
            parts.push(&self.rpc_prefix);
        }
        parts.push(id);
        parts.push(suffix);
        format!("{}/{}", self.app_url, parts.join("/"))
    }

    /// `{app_url}/{api}/sp_attachments[/{rpc}]/{function}`.
    pub fn function_url(&self, function: &str) -> String {
        let mut parts: Vec<&str> = vec![];
        if !self.api_prefix.is_empty() {
            parts.push(&self.api_prefix);
        }
        parts.push(SP_ATTACHMENTS);
        if !self.rpc_prefix.is_empty() {
            parts.push(&self.rpc_prefix);
        }
        parts.push(function);
        format!("{}/{}", self.app_url, parts.join("/"))
    }
}

/// The access an [`AttachmentAuthorizer`] is asked about (PHP `record_authorizer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAction {
    Read,
    Link,
    Unlink,
}

/// A request to touch the attachments of a record.
#[derive(Debug, Clone)]
pub struct AttachmentAccess<'a> {
    pub principal: &'a str,
    pub action: TargetAction,
    pub table: &'a str,
    pub record_id: &'a str,
    pub tenant: Option<&'a str>,
}

/// Host policy for record attachments (PHP `attachments.access.record_authorizer`). It runs
/// **in addition to** the table permission pipeline and can only refuse.
pub trait AttachmentAuthorizer: Send + Sync {
    fn authorize(&self, access: &AttachmentAccess<'_>) -> bool;
}

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Everything the endpoints share.
#[derive(Clone)]
pub struct AttachmentRuntime {
    pub settings: AttachmentSettings,
    pub storage: Arc<dyn AttachmentStorage>,
    pub direct: Option<Arc<dyn DirectUploadDriver>>,
    pub resizer: Option<Arc<dyn ImageResizer>>,
    pub authorizer: Option<Arc<dyn AttachmentAuthorizer>>,
    clock: Clock,
    /// The upload tokens already used. Only ever locked for a map operation, never across
    /// I/O: the key is inside the signed token, so one winner per token is one winner per key.
    pub(crate) completions: Arc<std::sync::Mutex<ConsumedTokens>>,
    /// Bounds concurrent image transforms (each runs on the blocking pool).
    pub(crate) resize_slots: Arc<tokio::sync::Semaphore>,
    /// How long a resize request may wait for a slot before it answers `503`.
    pub(crate) resize_wait: std::time::Duration,
}

/// Runs the configured resizer the way the endpoints do: header probe and pixel cap first,
/// then on the blocking pool behind the [`RESIZE_CONCURRENCY`] semaphore.
pub async fn resize_with_limits(
    runtime: &AttachmentRuntime,
    bytes: laravel::axum::body::Bytes,
    spec: &ResizeSpec,
) -> Result<ResizedImage, crate::error::SpApiError> {
    handlers::resize_checked(runtime, bytes, spec).await
}

/// Concurrent image transforms allowed at once.
pub const RESIZE_CONCURRENCY: usize = 4;

/// Default wait for a resize slot before `503`.
pub const RESIZE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Upload tokens already used to complete an upload, with their expiry (unix seconds).
/// In-process: a multi-instance deployment still relies on the unique `(disk, path)` index.
#[derive(Debug, Default)]
pub struct ConsumedTokens(pub(crate) std::collections::HashMap<String, i64>);

impl ConsumedTokens {
    /// Marks `token` used; `false` when it already was. Entries past their expiry are dropped.
    pub fn consume(&mut self, token: &str, expires: i64, now: i64) -> bool {
        self.0.retain(|_, exp| *exp >= now);
        self.0.insert(token.to_owned(), expires).is_none()
    }

    /// Frees `token` again (the completion failed before it created anything).
    pub fn release(&mut self, token: &str) {
        self.0.remove(token);
    }
}

/// A claimed upload token that is given back if the request is cancelled before it is
/// committed. A completion future is dropped when the client disconnects or times out;
/// without this the token would stay consumed with nothing created and the retry would be
/// refused. [`TokenClaim::commit`] ends the guard (the row exists, or the point of no return
/// was passed), after which the token stays consumed.
pub(crate) struct TokenClaim<'a> {
    runtime: &'a AttachmentRuntime,
    token: String,
    live: std::sync::atomic::AtomicBool,
}

impl TokenClaim<'_> {
    pub(crate) fn commit(&self) {
        self.live.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for TokenClaim<'_> {
    fn drop(&mut self) {
        if self.live.load(std::sync::atomic::Ordering::SeqCst) {
            self.runtime.release_token(&self.token);
        }
    }
}

impl std::fmt::Debug for AttachmentRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentRuntime")
            .field("settings", &"<settings>")
            .finish_non_exhaustive()
    }
}

impl AttachmentRuntime {
    pub fn new(settings: AttachmentSettings, storage: Arc<dyn AttachmentStorage>) -> Self {
        Self {
            settings,
            storage,
            direct: None,
            resizer: None,
            authorizer: None,
            clock: Arc::new(|| Timestamp::now().as_second()),
            completions: Arc::default(),
            resize_slots: Arc::new(tokio::sync::Semaphore::new(RESIZE_CONCURRENCY)),
            resize_wait: RESIZE_WAIT,
        }
    }

    pub fn with_direct_driver(mut self, driver: Arc<dyn DirectUploadDriver>) -> Self {
        self.direct = Some(driver);
        self
    }

    pub fn with_resizer(mut self, resizer: Arc<dyn ImageResizer>) -> Self {
        self.resizer = Some(resizer);
        self
    }

    pub fn with_authorizer(mut self, authorizer: Arc<dyn AttachmentAuthorizer>) -> Self {
        self.authorizer = Some(authorizer);
        self
    }

    /// Changes how long a resize waits for a free slot before answering `503`.
    pub fn with_resize_wait(mut self, wait: std::time::Duration) -> Self {
        self.resize_wait = wait;
        self
    }

    /// Marks an upload token used; `false` when it already was.
    pub(crate) fn consume_token(&self, token: &str, expires: i64) -> bool {
        let now = self.now();
        self.completions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .consume(token, expires, now)
    }

    /// Claims `token` for one completion; `None` when it was already used. The claim is
    /// released on drop until [`TokenClaim::commit`].
    pub(crate) fn claim_token(&self, token: &str, expires: i64) -> Option<TokenClaim<'_>> {
        self.consume_token(token, expires).then(|| TokenClaim {
            runtime: self,
            token: token.to_owned(),
            live: std::sync::atomic::AtomicBool::new(true),
        })
    }

    /// Frees a token whose completion created nothing.
    pub(crate) fn release_token(&self, token: &str) {
        self.completions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .release(token);
    }

    /// Replaces the clock (unix seconds). Tests only.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    /// `(year, month, day)` in UTC of `secs`.
    pub fn ymd(&self, secs: i64) -> (i32, u8, u8) {
        let ts = Timestamp::from_second(secs).unwrap_or(Timestamp::UNIX_EPOCH);
        let dt = TimeZone::UTC.to_datetime(ts);
        (
            i32::from(dt.year()),
            dt.month().unsigned_abs(),
            dt.day().unsigned_abs(),
        )
    }
}

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

/// The three built-in tables (PHP `config('attachments.tables')`), registered when the
/// feature and `SP_ATTACHMENTS_ENABLED` are on. A host table of the same name wins.
///
/// Deviations from PHP, for safety: `disk` and `path` are hidden (a client never sees where a
/// file lives, and cannot filter on it), `created_by` records the uploader (it drives the
/// file ACL), and a trigger keeps `disk`, `path`, `size`, `mime_type` and `created_by` out
/// of CRUD updates, so a row cannot be repointed at another tenant's file.
///
/// Folders and links are read only over the generic CRUD routes (Ruling): their writes carry
/// rules (parent cycles and tenant, restrict-delete, link permission on the target record and
/// read access to the attachment) that live in the RPC functions, and a link is a read
/// grant, so the generic routes must not be a way around them.
pub fn attachment_tables(tenant_column: Option<&str>) -> [TableSchema; 3] {
    attachment_tables_with(tenant_column, false)
}

/// [`attachment_tables`] with `soft_deletes` (SPAPI-170, `SP_ATTACHMENTS_SOFT_DELETES`): the
/// attachment and folder tables then expect a host-owned `deleted_at` column, hide trashed rows
/// from every read, and soft-delete over CRUD. Links carry no trash columns; a link to a
/// trashed attachment is hidden because the attachment is. Off is the unchanged behaviour.
pub fn attachment_tables_with(tenant_column: Option<&str>, soft_deletes: bool) -> [TableSchema; 3] {
    let base = |name: &str, pms: &[&str]| {
        let mut table = TableSchema::new(name)
            // Never an agent tool, even with SP_MCP_MODE=all (secrets, grants, audit).
            .mcp(false)
            .pms_names(pms.iter().copied())
            .disable_cache(true)
            .never_cached()
            .auth_read(true)
            .auth_write(true)
            .can_upsert(false);
        if let Some(tenant) = tenant_column {
            table = table
                .tenant(tenant)
                .column(ColumnDef::new(tenant, ColumnType::String).nullable(true));
        }
        table
    };
    let stamps = |table: TableSchema| {
        table
            .column(ColumnDef::new("created_at", ColumnType::DateTime))
            .column(ColumnDef::new("updated_at", ColumnType::DateTime))
    };
    let attachments = stamps(
        base(SP_ATTACHMENTS, &[SP_ATTACHMENTS, "attachment"])
            .mcp_attachment_tools(true)
            .id_type(IdType::Uuid)
            .can_create(false)
            .can_update(true)
            .can_delete(true)
            .owner_column("created_by")
            .hidden(["disk", "path"])
            .column(ColumnDef::new("id", ColumnType::Uuid).nullable(false))
            .column(ColumnDef::new("folder_id", ColumnType::String))
            .column(ColumnDef::new("title", ColumnType::String))
            .column(ColumnDef::new("caption", ColumnType::String))
            .column(
                ColumnDef::new("disk", ColumnType::String)
                    .nullable(false)
                    .hidden(true),
            )
            .column(
                ColumnDef::new("path", ColumnType::String)
                    .nullable(false)
                    .hidden(true),
            )
            .column(ColumnDef::new("filename", ColumnType::String).nullable(false))
            .column(ColumnDef::new("mime_type", ColumnType::String).nullable(false))
            .column(ColumnDef::new("size", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("visibility", ColumnType::String).nullable(false))
            .column(ColumnDef::new("temp_timeout", ColumnType::DateTime))
            .column(ColumnDef::new("created_by", ColumnType::String)),
    )
    .soft_deletes(soft_deletes);
    let folders = stamps(
        base(SP_ATTACHMENT_FOLDERS, &["attachment"])
            .id_type(IdType::Uuid)
            .can_create(false)
            .can_update(false)
            .can_delete(false)
            .column(ColumnDef::new("id", ColumnType::Uuid).nullable(false))
            .column(ColumnDef::new("name", ColumnType::String).nullable(false))
            .column(ColumnDef::new("parent_id", ColumnType::String))
            .column(ColumnDef::new("scope", ColumnType::String).nullable(false))
            .column(ColumnDef::new("visibility", ColumnType::String).nullable(false))
            .column(ColumnDef::new("owner_type", ColumnType::String))
            .column(ColumnDef::new("owner_id", ColumnType::String))
            .column(ColumnDef::new("metadata", ColumnType::Json)),
    )
    .soft_deletes(soft_deletes);
    let links = stamps(
        base(SP_ATTACHMENT_LINKS, &["attachment"])
            .can_create(false)
            .can_update(false)
            .can_delete(false)
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("attachment_id", ColumnType::String).nullable(false))
            .column(ColumnDef::new("record_id", ColumnType::String).nullable(false))
            .column(ColumnDef::new("record_type", ColumnType::String).nullable(false))
            .column(ColumnDef::new("collection_name", ColumnType::String)),
    );
    [attachments, folders, links]
}

/// PHP `AttachmentTrigger`: removes the stored file after an attachment row is deleted, and
/// keeps storage coordinates out of updates.
pub struct AttachmentTrigger {
    storage: Arc<dyn AttachmentStorage>,
    /// Bounds of a CRUD `temp_timeout` change (the runtime's clock and maximum).
    runtime: Option<AttachmentRuntime>,
}

impl AttachmentTrigger {
    pub fn new(storage: Arc<dyn AttachmentStorage>) -> Self {
        Self {
            storage,
            runtime: None,
        }
    }

    /// Also refuses a `temp_timeout` set over CRUD beyond `max_temp_timeout_minutes` from now.
    pub fn with_runtime(mut self, runtime: AttachmentRuntime) -> Self {
        self.runtime = Some(runtime);
        self
    }
}

impl RecordTrigger for AttachmentTrigger {
    fn before_update<'a>(
        &'a self,
        _table: &'a str,
        _id: &'a Value,
        data: &'a mut serde_json::Map<String, Value>,
    ) -> TriggerFuture<'a> {
        Box::pin(async move {
            for key in ["disk", "path", "size", "mime_type", "created_by"] {
                data.remove(key);
            }
            // The upload functions cap a temporary timeout at `max_temp_timeout_minutes`;
            // a CRUD PATCH must not be a way to keep a temporary file past that bound.
            // (Making a row permanent through `visibility` stays allowed, as in PHP.)
            if let (Some(runtime), Some(value)) = (&self.runtime, data.get("temp_timeout")) {
                let refuse = |message: &str| {
                    Err(crate::error::SpApiError::new(
                        422,
                        crate::error::HttpErrorCode::InvalidRequest,
                        message.to_owned(),
                    ))
                };
                // Without a timeout a temporary row lives `temp_lifetime` minutes from its
                // creation, and forever when that is 0: clearing must not make a row immortal.
                let cleared =
                    value.is_null() || value.as_str().is_some_and(|v| v.trim().is_empty());
                if cleared && runtime.settings.temp_lifetime_minutes == 0 {
                    return refuse("A temporary attachment needs a timeout");
                }
                let Some(raw) = value.as_str().filter(|_| !cleared) else {
                    return Ok(());
                };
                // A value that cannot be read is never "expired": refuse it.
                let Some(at) = crate::query::datetime::parse_instant(raw) else {
                    return refuse("The temp_timeout is not a valid date");
                };
                let limit = runtime.now().saturating_add(
                    i64::try_from(runtime.settings.max_temp_timeout_minutes)
                        .unwrap_or(i64::MAX / 120)
                        .saturating_mul(60),
                );
                if at.as_second() > limit {
                    return Err(crate::error::SpApiError::new(
                        422,
                        crate::error::HttpErrorCode::InvalidRequest,
                        "Temporary timeout exceeds maximum allowed minutes",
                    ));
                }
            }
            Ok(())
        })
    }

    fn after_delete<'a>(
        &'a self,
        _table: &'a str,
        record: &'a Value,
        force: bool,
    ) -> TriggerFuture<'a> {
        Box::pin(async move {
            // A trashed row keeps its file so it can be restored; the purge removes it.
            if !force {
                return Ok(());
            }
            if let (Some(disk), Some(path)) = (
                record.get("disk").and_then(Value::as_str),
                record.get("path").and_then(Value::as_str),
            ) && handlers::is_safe_relative_path(path)
            {
                // A file that cannot be removed must not fail the delete.
                let _ = self.storage.delete(disk, path).await;
            }
            Ok(())
        })
    }
}

/// Registers the `sp_attachments` functions (PHP `config('attachments.tables.sp_attachments.functions')`).
///
/// Pattern functions that could shadow each other are registered most specific first
/// (`folders/{id}` and `record/...` before `{id}/view`).
pub fn register_rpc(rpc: &mut RpcRegistry, runtime: &Arc<AttachmentRuntime>) {
    use laravel::axum::http::Method;

    // Request bodies: the file plus a generous allowance for the other multipart fields.
    let upload_body_limit = usize::try_from(runtime.settings.max_upload_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(1024 * 1024);
    let json_limit = 1024 * 1024;

    macro_rules! json_fn {
        ($name:expr, $methods:expr, $handler:path, $limit:expr) => {{
            let rt = runtime.clone();
            rpc.register_table(
                SP_ATTACHMENTS,
                $name,
                RpcFunction::new(move |ctx| {
                    let rt = rt.clone();
                    async move { $handler(&rt, ctx).await }
                })
                .methods($methods)
                .max_body_bytes($limit)
                .body_limit_error_field(
                    if matches!($name, "upload" | "complete-upload") {
                        "file"
                    } else {
                        "body"
                    },
                ),
            );
        }};
    }

    json_fn!(
        "upload",
        [Method::POST],
        handlers::upload,
        upload_body_limit
    );
    json_fn!(
        "clone-temp",
        [Method::POST],
        handlers::clone_temp,
        json_limit
    );
    json_fn!(
        "create-upload-url",
        [Method::POST],
        handlers::create_upload_url,
        json_limit
    );
    json_fn!(
        "complete-upload",
        [Method::POST],
        handlers::complete_upload,
        upload_body_limit
    );
    json_fn!(
        "create-multipart-upload",
        [Method::POST],
        handlers::create_multipart_upload,
        json_limit
    );
    json_fn!(
        "sign-multipart-part",
        [Method::POST],
        handlers::sign_multipart_part,
        json_limit
    );
    json_fn!(
        "complete-multipart-upload",
        [Method::POST],
        handlers::complete_multipart_upload,
        json_limit
    );
    json_fn!(
        "abort-multipart-upload",
        [Method::POST],
        handlers::abort_multipart_upload,
        json_limit
    );
    json_fn!(
        "folders/{id}",
        [Method::PUT, Method::PATCH, Method::DELETE],
        handlers::folder_item,
        json_limit
    );
    json_fn!(
        "record/{table}/{record_id}/{attachment_id}",
        [Method::DELETE],
        handlers::unlink_from_record,
        json_limit
    );
    json_fn!(
        "record/{table}/{record_id}",
        [Method::GET, Method::POST],
        handlers::record,
        json_limit
    );

    {
        let rt = runtime.clone();
        rpc.register_table(
            SP_ATTACHMENTS,
            "folders",
            RpcFunction::new_reply(move |ctx| {
                let rt = rt.clone();
                async move { handlers::folders(&rt, ctx).await }
            })
            .methods([Method::GET, Method::POST])
            .max_body_bytes(json_limit),
        );
    }
    for (name, inline) in [("{id}/download", false), ("{id}/view", true)] {
        let rt = runtime.clone();
        rpc.register_table(
            SP_ATTACHMENTS,
            name,
            RpcFunction::new_raw(move |ctx| {
                let rt = rt.clone();
                async move { handlers::serve(&rt, ctx, inline).await }
            })
            .methods([Method::GET]),
        );
    }
    {
        let rt = runtime.clone();
        rpc.register_table(
            SP_ATTACHMENTS,
            "{id}/preview",
            RpcFunction::new_raw(move |ctx| {
                let rt = rt.clone();
                async move { handlers::preview(&rt, ctx).await }
            })
            .methods([Method::GET])
            .public(true)
            .tenant_query_param("tenant"),
        );
    }
}
