//! Pure security helpers: signed tokens, file name / extension / MIME policy, content
//! sniffing and the headers a served file carries.
//!
//! Nothing here touches storage or the database, so every rule is unit-testable.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Extensions never accepted (PHP `attachments.blocked_extensions` default).
pub const DEFAULT_BLOCKED_EXTENSIONS: [&str; 32] = [
    "php", "php2", "php3", "php4", "php5", "php6", "php7", "php8", "phps", "phtml", "phtm", "phar",
    "pht", "inc", "shtml", "shtm", "hta", "vbs", "ps1", "jar", "war", "sh", "bash", "exe", "bat",
    "cmd", "cgi", "pl", "py", "jsp", "asp", "aspx",
];

/// Declared or detected MIME types never accepted (PHP list, plus native executables).
const BLOCKED_MIMES: [&str; 17] = [
    "application/x-php",
    "text/x-php",
    "application/x-httpd-php",
    "application/x-httpd-php-source",
    "application/x-sh",
    "text/x-shellscript",
    "application/x-executable",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-bat",
    "application/x-csh",
    "application/x-elf",
    "application/x-sharedlib",
    "application/x-mach-binary",
    "application/vnd.microsoft.portable-executable",
    "application/x-msi",
    "application/java-archive",
];

/// MIME types a `view` may send inline. Everything else (HTML, SVG, XML, scripts, PDF, ...)
/// is sent as a download, so an uploaded document can never run in the API's origin.
const INLINE_SAFE: [&str; 5] = [
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/bmp",
];

/// Why an upload was refused. Messages never carry a path or the file's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadReject {
    /// Blocked or not allow-listed extension, blocked MIME type or executable content.
    TypeNotAllowed,
    /// The declared type is an image but the bytes are not that image.
    ContentMismatch,
}

impl UploadReject {
    pub fn message(&self) -> &'static str {
        match self {
            Self::TypeNotAllowed => "File type not allowed for upload",
            Self::ContentMismatch => "File content does not match its declared type",
        }
    }
}

// ---------------------------------------------------------------------------
// Signed tokens
// ---------------------------------------------------------------------------

/// `HMAC-SHA256(secret, purpose || len-prefixed parts)`, hex encoded. Each part is length
/// prefixed so `("a|b", "c")` and `("a", "b|c")` never collide.
pub fn sign(secret: &[u8], purpose: &str, parts: &[&str]) -> String {
    // HMAC accepts a key of any length, so the fallback is unreachable; it keeps the request
    // path free of `expect`.
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret)
        .unwrap_or_else(|_| <HmacSha256 as KeyInit>::new(&Default::default()));
    mac.update(purpose.as_bytes());
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part.as_bytes());
    }
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time comparison of a presented token with the expected one.
pub fn tokens_equal(expected: &str, presented: &str) -> bool {
    expected.as_bytes().ct_eq(presented.as_bytes()).into()
}

/// Everything an upload token is bound to. Changing any field invalidates the token, so a
/// token cannot be replayed for another tenant, user, key, disk, upload or size limit.
#[derive(Debug, Clone)]
pub struct UploadTokenClaims<'a> {
    pub key: &'a str,
    pub disk: &'a str,
    pub tenant: &'a str,
    pub user: &'a str,
    /// Multipart upload id; empty for a single-request direct upload.
    pub upload_id: &'a str,
    pub max_bytes: u64,
    pub expires: i64,
}

pub fn issue_upload_token(secret: &[u8], claims: &UploadTokenClaims<'_>) -> String {
    sign(
        secret,
        "sp-upload-v2",
        &[
            claims.key,
            claims.disk,
            claims.tenant,
            claims.user,
            claims.upload_id,
            &claims.max_bytes.to_string(),
            &claims.expires.to_string(),
        ],
    )
}

/// `false` for an expired claim or a token that does not match, compared in constant time.
pub fn verify_upload_token(
    secret: &[u8],
    claims: &UploadTokenClaims<'_>,
    token: &str,
    now: i64,
) -> bool {
    if claims.expires < now {
        return false;
    }
    tokens_equal(&issue_upload_token(secret, claims), token)
}

/// Signature of a preview URL: bound to the attachment, tenant, expiry and the transform
/// parameters (`params`, a canonical `w=..&h=..&fit=..&format=..&size_name=..` string; empty
/// for a plain preview), so a holder of a link cannot drive the public route with parameters
/// the issuer never signed.
pub fn preview_signature(
    secret: &[u8],
    id: &str,
    tenant: &str,
    expires: i64,
    params: &str,
) -> String {
    sign(
        secret,
        "sp-preview-v3",
        &[id, tenant, &expires.to_string(), params],
    )
}

pub fn verify_preview(
    secret: &[u8],
    id: &str,
    tenant: &str,
    expires: i64,
    params: &str,
    signature: &str,
    now: i64,
) -> bool {
    if expires < now {
        return false;
    }
    tokens_equal(
        &preview_signature(secret, id, tenant, expires, params),
        signature,
    )
}

// ---------------------------------------------------------------------------
// Names and extensions
// ---------------------------------------------------------------------------

/// The display name stored in `filename`: the last path component with control characters
/// (NUL included) and leading dots removed, at most 255 characters; `file` when nothing is
/// left. It is only ever shown or sent in `Content-Disposition`, never used as a storage key.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '<' | '>' | '|' | ':' | '*' | '?'))
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.').trim();
    let limited: String = trimmed.chars().take(255).collect();
    if limited.is_empty() {
        "file".to_owned()
    } else {
        limited
    }
}

/// The lowercase extension of `name` when it is 1..=16 ASCII letters/digits, else `None`.
pub fn safe_extension(name: &str) -> Option<String> {
    let name = sanitize_filename(name);
    let (_, ext) = name.rsplit_once('.')?;
    let ext = ext.to_ascii_lowercase();
    (!ext.is_empty() && ext.len() <= 16 && ext.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then_some(ext)
}

/// Every dot-separated part after the first of `name`, lowercased: `a.php.jpg` yields
/// `php`, `jpg`, so a double extension cannot smuggle a blocked one past the check.
fn extension_parts(name: &str) -> Vec<String> {
    let name = sanitize_filename(name);
    name.split('.')
        .skip(1)
        .map(str::to_ascii_lowercase)
        .collect()
}

// ---------------------------------------------------------------------------
// MIME policy and sniffing
// ---------------------------------------------------------------------------

/// `type/subtype` in lowercase without parameters; `None` for anything that is not a
/// well-formed media type.
pub fn normalize_mime(raw: &str) -> Option<String> {
    let essence = raw.split(';').next()?.trim().to_ascii_lowercase();
    let (kind, subtype) = essence.split_once('/')?;
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_'))
    };
    (ok(kind) && ok(subtype)).then_some(essence)
}

/// Whether `mime` (already normalised) is on the never-accepted list.
pub fn is_blocked_mime(mime: &str) -> bool {
    BLOCKED_MIMES.contains(&mime)
}

/// Types a browser would execute or render as a document when a storage origin serves the
/// object with this `Content-Type`; never set as the type of a presigned upload.
pub fn is_active_mime(mime: &str) -> bool {
    matches!(
        mime,
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/xml"
            | "application/xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "application/ecmascript"
    )
}

fn same_image(a: &str, b: &str) -> bool {
    let canon = |m: &str| if m == "image/jpg" { "image/jpeg" } else { m }.to_owned();
    canon(a) == canon(b)
}

/// The type of `head` from its magic bytes (first bytes of the file).
pub fn sniff_mime(head: &[u8]) -> Option<String> {
    let head = &head[..head.len().min(8192)];
    if let Some(kind) = infer::get(head) {
        return Some(kind.mime_type().to_owned());
    }
    let text = String::from_utf8_lossy(&head[..head.len().min(1024)]).to_ascii_lowercase();
    let text = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    if text.starts_with("#!") || text.starts_with("<?php") || text.contains("<?php") {
        return Some("application/x-sh".to_owned());
    }
    if text.starts_with("<!doctype html")
        || text.starts_with("<html")
        || text.starts_with("<script")
        || text.starts_with("<iframe")
    {
        return Some("text/html".to_owned());
    }
    if text.starts_with("<svg") || (text.starts_with("<?xml") && text.contains("<svg")) {
        return Some("image/svg+xml".to_owned());
    }
    if text.starts_with("<?xml") {
        return Some("application/xml".to_owned());
    }
    None
}

/// Applies the upload policy and returns the MIME type to store.
///
/// The bytes are authoritative: a sniffed type wins over the declared one, and a declared
/// raster image whose bytes are something else is refused. Extensions are checked on every
/// part of the name against the block list (and the allow-list when configured).
pub fn classify_upload(
    filename: &str,
    declared: Option<&str>,
    head: &[u8],
    blocked_extensions: &[String],
    allowed_extensions: &[String],
) -> Result<String, UploadReject> {
    let parts = extension_parts(filename);
    if parts
        .iter()
        .any(|part| blocked_extensions.iter().any(|b| b == part))
    {
        return Err(UploadReject::TypeNotAllowed);
    }
    if !allowed_extensions.is_empty() {
        let ext = safe_extension(filename).unwrap_or_default();
        if !allowed_extensions.contains(&ext) {
            return Err(UploadReject::TypeNotAllowed);
        }
    }
    let declared = declared.and_then(normalize_mime);
    let sniffed = sniff_mime(head);
    for mime in declared.iter().chain(sniffed.iter()) {
        if BLOCKED_MIMES.contains(&mime.as_str()) {
            return Err(UploadReject::TypeNotAllowed);
        }
    }
    match (sniffed, declared) {
        (Some(sniffed), Some(declared)) => {
            let raster = |m: &str| m.starts_with("image/") && m != "image/svg+xml";
            if raster(&declared) && !same_image(&sniffed, &declared) {
                return Err(UploadReject::ContentMismatch);
            }
            Ok(sniffed)
        }
        (Some(sniffed), None) => Ok(sniffed),
        (None, Some(declared)) => {
            if declared.starts_with("image/") && declared != "image/svg+xml" {
                return Err(UploadReject::ContentMismatch);
            }
            Ok(declared)
        }
        (None, None) => Ok("application/octet-stream".to_owned()),
    }
}

/// Whether `mime` may be sent with `Content-Disposition: inline`.
pub fn is_inline_safe(mime: &str) -> bool {
    INLINE_SAFE.contains(&mime)
}

/// `Content-Disposition` for `filename`: `inline` only for an inline-safe type and when
/// asked, `attachment` otherwise. The name is sent as an ASCII fallback plus RFC 5987 UTF-8.
pub fn content_disposition(inline: bool, mime: &str, filename: &str) -> String {
    let disposition = if inline && is_inline_safe(mime) {
        "inline"
    } else {
        "attachment"
    };
    let name = sanitize_filename(filename);
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii() && c != '\\' && c != '%' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut encoded = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("{disposition}; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
}

/// The headers every served file carries: no sniffing, no script, no framing, no shared
/// caching. HTML and SVG can therefore never execute in the API's origin.
pub fn file_headers(
    inline: bool,
    mime: &str,
    filename: &str,
    length: usize,
) -> Vec<(String, String)> {
    let served_type = if is_inline_safe(mime) {
        mime.to_owned()
    } else {
        "application/octet-stream".to_owned()
    };
    vec![
        ("Content-Type".to_owned(), served_type),
        ("Content-Length".to_owned(), length.to_string()),
        (
            "Content-Disposition".to_owned(),
            content_disposition(inline, mime, filename),
        ),
        ("X-Content-Type-Options".to_owned(), "nosniff".to_owned()),
        (
            "Content-Security-Policy".to_owned(),
            "default-src 'none'; sandbox".to_owned(),
        ),
        ("Referrer-Policy".to_owned(), "no-referrer".to_owned()),
        ("Cache-Control".to_owned(), "private, no-store".to_owned()),
    ]
}

/// A short, stable, opaque segment for a tenant: never the raw id, so a tenant value can
/// not inject path syntax, yet two tenants never share a prefix.
pub fn tenant_segment(tenant: Option<&str>) -> String {
    match tenant {
        None | Some("") => "_".to_owned(),
        Some(tenant) => {
            let digest = Sha256::digest(tenant.as_bytes());
            format!("t-{}", &hex::encode(digest)[..16])
        }
    }
}
