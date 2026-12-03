//! Direct and multipart uploads: the driver contract (PHP `AttachmentMultipartDriver`) and
//! a deterministic fake.
//!
//! The S3 client (`aws-sdk-s3`) is not available to this build, so the real S3 driver is a
//! host-provided implementation of [`DirectUploadDriver`]
//! (`SpApiRegistry::attachment_direct_driver`). Without one, `create-multipart-upload`
//! answers `422` "Multipart upload is not supported for this disk" (as PHP does for a disk
//! that is not S3) and `create-upload-url` falls back to the server-side form flow.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use laravel::axum::body::Bytes;

use super::storage::{AttachmentStorage, InMemoryStorage};

pub type DriverFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, DriverError>> + Send + 'a>>;

/// A failed storage-provider call. The message is shown to the client, so it must not
/// contain URLs, bucket names, keys or provider error bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct DriverError(pub String);

/// A presigned request. `Debug` never prints the URL (it carries a credential).
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub url: String,
    pub headers: BTreeMap<String, String>,
}

impl fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequest")
            .field("url", &"<redacted>")
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// What the object store says about a completed object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedObject {
    pub content_type: String,
    pub content_length: u64,
}

/// One uploaded part, as the client reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartEtag {
    pub part_number: u32,
    pub etag: String,
}

/// The object store behind direct and multipart uploads (an S3 / R2 client in production).
///
/// What an implementation must guarantee, because the module cannot check it:
/// - `presign_put`: bind `Content-Type` (when given) and, where the store supports it, a
///   content-length range of at most the upload limit, and keep `expires_at` short. Even so
///   the module never trusts the object in place: `complete-upload` reads it, checks it and
///   copies it to a fresh server key before it records anything (a presigned URL stays
///   writable until it expires, so the original key can be overwritten afterwards).
/// - `content_type` arguments are already normalised `type/subtype` values that are not on
///   the blocked list; an implementation must still never copy a client string into a header
///   without escaping it.
/// - Presigned URLs, credentials, bucket names and keys never appear in a [`DriverError`],
///   a log line or a `Debug` output.
/// - `complete_multipart` must close the upload id (no part can be added or replaced
///   afterwards) and report the final content length and type.
/// - Abandoned uploads are not tracked by the module (no row exists before completion): set
///   a bucket lifecycle rule that aborts incomplete multipart uploads and expires unreferenced
///   objects under the attachments prefix.
pub trait DirectUploadDriver: Send + Sync {
    /// Whether `disk` supports direct and multipart uploads.
    fn supports(&self, disk: &str) -> bool;
    /// A presigned single-request `PUT`.
    fn presign_put<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        content_type: Option<&'a str>,
        expires_at: i64,
    ) -> DriverFuture<'a, SignedRequest>;
    /// Starts a multipart upload and returns its id.
    fn create_multipart<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        content_type: Option<&'a str>,
    ) -> DriverFuture<'a, String>;
    fn presign_part<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        upload_id: &'a str,
        part_number: u32,
        expires_at: i64,
    ) -> DriverFuture<'a, SignedRequest>;
    fn complete_multipart<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        upload_id: &'a str,
        parts: &'a [PartEtag],
    ) -> DriverFuture<'a, CompletedObject>;
    fn abort_multipart<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        upload_id: &'a str,
    ) -> DriverFuture<'a, ()>;
}

#[derive(Debug, Default)]
struct FakeUpload {
    key: String,
    disk: String,
    content_type: Option<String>,
    parts: BTreeMap<u32, Bytes>,
}

/// An in-memory object store that behaves like S3 for the module's purposes: parts are
/// "uploaded" with [`Self::upload_part`] (what the browser does against the presigned URL),
/// and `complete_multipart` assembles them into the shared [`InMemoryStorage`].
#[derive(Clone)]
pub struct FakeDirectDriver {
    storage: InMemoryStorage,
    uploads: Arc<Mutex<BTreeMap<String, FakeUpload>>>,
    counter: Arc<Mutex<u64>>,
    supported_disks: Arc<Vec<String>>,
}

impl fmt::Debug for FakeDirectDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FakeDirectDriver")
    }
}

impl FakeDirectDriver {
    /// A driver for `supported_disks` writing completed objects to `storage`.
    pub fn new(storage: InMemoryStorage, supported_disks: &[&str]) -> Self {
        Self {
            storage,
            uploads: Arc::default(),
            counter: Arc::default(),
            supported_disks: Arc::new(supported_disks.iter().map(|d| (*d).to_owned()).collect()),
        }
    }

    pub fn open_uploads(&self) -> usize {
        self.uploads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// The browser's `PUT` of one part; returns its etag.
    pub fn upload_part(&self, upload_id: &str, part_number: u32, data: impl Into<Bytes>) -> String {
        let data = data.into();
        let etag = format!("\"etag-{part_number}-{}\"", data.len());
        if let Some(upload) = self
            .uploads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(upload_id)
        {
            upload.parts.insert(part_number, data);
        }
        etag
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, FakeUpload>> {
        self.uploads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl DirectUploadDriver for FakeDirectDriver {
    fn supports(&self, disk: &str) -> bool {
        self.supported_disks.iter().any(|d| d == disk)
    }

    fn presign_put<'a>(
        &'a self,
        _disk: &'a str,
        key: &'a str,
        content_type: Option<&'a str>,
        expires_at: i64,
    ) -> DriverFuture<'a, SignedRequest> {
        Box::pin(async move {
            let mut headers = BTreeMap::new();
            if let Some(ct) = content_type {
                headers.insert("Content-Type".to_owned(), ct.to_owned());
            }
            Ok(SignedRequest {
                url: format!("https://objects.invalid/{key}?expires={expires_at}&sig=fake"),
                headers,
            })
        })
    }

    fn create_multipart<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        content_type: Option<&'a str>,
    ) -> DriverFuture<'a, String> {
        Box::pin(async move {
            let id = {
                let mut counter = self
                    .counter
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *counter += 1;
                format!("upload-{counter}")
            };
            self.lock().insert(
                id.clone(),
                FakeUpload {
                    key: key.to_owned(),
                    disk: disk.to_owned(),
                    content_type: content_type.map(str::to_owned),
                    parts: BTreeMap::new(),
                },
            );
            Ok(id)
        })
    }

    fn presign_part<'a>(
        &'a self,
        _disk: &'a str,
        key: &'a str,
        upload_id: &'a str,
        part_number: u32,
        expires_at: i64,
    ) -> DriverFuture<'a, SignedRequest> {
        Box::pin(async move {
            if !self.lock().contains_key(upload_id) {
                return Err(DriverError("The multipart upload was not found".to_owned()));
            }
            Ok(SignedRequest {
                url: format!(
                    "https://objects.invalid/{key}?uploadId={upload_id}&partNumber={part_number}&expires={expires_at}"
                ),
                headers: BTreeMap::new(),
            })
        })
    }

    fn complete_multipart<'a>(
        &'a self,
        _disk: &'a str,
        key: &'a str,
        upload_id: &'a str,
        parts: &'a [PartEtag],
    ) -> DriverFuture<'a, CompletedObject> {
        Box::pin(async move {
            let upload = {
                let mut uploads = self.lock();
                match uploads.get(upload_id) {
                    Some(u) if u.key == key => {}
                    _ => return Err(DriverError("The multipart upload was not found".to_owned())),
                }
                uploads.remove(upload_id).unwrap_or_default()
            };
            let mut body = Vec::new();
            for part in parts {
                let data = upload
                    .parts
                    .get(&part.part_number)
                    .ok_or_else(|| DriverError("A part was not uploaded".to_owned()))?;
                body.extend_from_slice(data);
            }
            let content_type = upload
                .content_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            let length = body.len() as u64;
            self.storage
                .put(
                    &upload.disk,
                    &upload.key,
                    Bytes::from(body),
                    Some(&content_type),
                )
                .await
                .map_err(|_| DriverError("The upload could not be completed".to_owned()))?;
            Ok(CompletedObject {
                content_type,
                content_length: length,
            })
        })
    }

    fn abort_multipart<'a>(
        &'a self,
        _disk: &'a str,
        _key: &'a str,
        upload_id: &'a str,
    ) -> DriverFuture<'a, ()> {
        Box::pin(async move {
            self.lock().remove(upload_id);
            Ok(())
        })
    }
}
