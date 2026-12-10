//! Where attachment bytes live.
//!
//! [`AttachmentStorage`] is the small contract the module needs. [`LaravelDiskStorage`]
//! implements it over `laravel::storage` disks (local, S3, ...); [`InMemoryStorage`] backs
//! tests. Errors carry no path, key or disk root, so nothing here can leak a filesystem
//! layout to a client.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use laravel::axum::body::Bytes;

use super::security::tenant_segment;

pub type StorageFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StorageError>> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageError {
    #[error("The file was not found")]
    NotFound,
    #[error("The object is larger than allowed")]
    TooLarge,
    /// Any other failure; the message is generic on purpose.
    #[error("Storage operation failed")]
    Failed,
}

/// Size and declared type of a stored object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
    pub content_type: Option<String>,
}

pub trait AttachmentStorage: Send + Sync {
    fn put<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        data: Bytes,
        content_type: Option<&'a str>,
    ) -> StorageFuture<'a, ()>;
    /// Reads at most `max_bytes`; a larger object is [`StorageError::TooLarge`].
    fn get<'a>(&'a self, disk: &'a str, key: &'a str, max_bytes: u64) -> StorageFuture<'a, Bytes>;
    /// The first `n` bytes of the object (less when it is shorter); used to sniff the type
    /// of an object too large to read whole.
    fn read_prefix<'a>(&'a self, disk: &'a str, key: &'a str, n: usize)
    -> StorageFuture<'a, Bytes>;
    /// `None` when the object does not exist.
    fn head<'a>(&'a self, disk: &'a str, key: &'a str) -> StorageFuture<'a, Option<ObjectMeta>>;
    /// Whether [`get_range`](Self::get_range) reads from `start` without reading the bytes
    /// before it (a seek or a ranged GET). Default `false`: the module then only asks such a
    /// store for ranges that end within `max_serve_mb`, so one request never costs more than
    /// serving a whole file of that size; a range deeper into a larger object is `413`.
    /// Override together with `get_range`.
    fn supports_seek(&self) -> bool {
        false
    }
    /// The bytes `start..start + len` of the object (fewer when it is shorter), without
    /// holding more than `len` bytes. The default reads a prefix of `start + len` bytes, so
    /// it is only correct for a store that does not [`support seeking`](Self::supports_seek);
    /// the module never asks such a store for more than `max_serve_mb` in total.
    fn get_range<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        start: u64,
        len: u64,
    ) -> StorageFuture<'a, Bytes> {
        Box::pin(async move {
            let end =
                usize::try_from(start.saturating_add(len)).map_err(|_| StorageError::TooLarge)?;
            let prefix = self.read_prefix(disk, key, end).await?;
            let start = usize::try_from(start).map_err(|_| StorageError::TooLarge)?;
            Ok(prefix.slice(start.min(prefix.len())..))
        })
    }
    /// Deleting a missing object succeeds.
    fn delete<'a>(&'a self, disk: &'a str, key: &'a str) -> StorageFuture<'a, ()>;
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Builds `{prefix}/{public|private}/{tenant segment}/{YYYY}/{MM}/{DD}/{uuid}[.ext]`.
///
/// Nothing the client sent is part of the key except a validated extension, and the tenant
/// appears only as an opaque digest segment.
pub fn generate_key(
    prefix: &str,
    public: bool,
    tenant: Option<&str>,
    (year, month, day): (i32, u8, u8),
    extension: Option<&str>,
) -> String {
    let mut name = uuid::Uuid::new_v4().to_string();
    if let Some(ext) = extension.filter(|e| valid_extension(e)) {
        name.push('.');
        name.push_str(ext);
    }
    format!(
        "{}/{}/{}/{year:04}/{month:02}/{day:02}/{name}",
        prefix.trim_matches('/'),
        if public { "public" } else { "private" },
        tenant_segment(tenant),
    )
}

fn valid_extension(ext: &str) -> bool {
    !ext.is_empty() && ext.len() <= 16 && ext.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Whether `key` matches the generated key layout (any tenant segment).
pub fn is_valid_key_layout(prefix: &str, key: &str) -> bool {
    let prefix = prefix.trim_matches('/');
    let Some(rest) = key.strip_prefix(prefix) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('/') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let [vis, tenant_seg, y, m, d, file] = parts.as_slice() else {
        return false;
    };
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    if !matches!(*vis, "public" | "private")
        || tenant_seg.is_empty()
        || !tenant_seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || !digits(y, 4)
        || !digits(m, 2)
        || !digits(d, 2)
    {
        return false;
    }
    let (stem, ext) = match file.split_once('.') {
        Some((stem, ext)) => (stem, Some(ext)),
        None => (*file, None),
    };
    uuid::Uuid::parse_str(stem).is_ok() && stem.len() == 36 && ext.is_none_or(valid_extension)
}

/// Whether `key` is exactly what [`generate_key`] produces for this tenant and prefix: no
/// `..`, no NUL, no separators beyond the fixed layout, no other tenant's segment.
pub fn is_valid_key(prefix: &str, tenant: Option<&str>, key: &str) -> bool {
    let prefix = prefix.trim_matches('/');
    let Some(rest) = key.strip_prefix(prefix) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('/') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let [vis, tenant_seg, y, m, d, file] = parts.as_slice() else {
        return false;
    };
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    if !matches!(*vis, "public" | "private")
        || *tenant_seg != tenant_segment(tenant)
        || !digits(y, 4)
        || !digits(m, 2)
        || !digits(d, 2)
    {
        return false;
    }
    let (stem, ext) = match file.split_once('.') {
        Some((stem, ext)) => (stem, Some(ext)),
        None => (*file, None),
    };
    uuid::Uuid::parse_str(stem).is_ok() && stem.len() == 36 && ext.is_none_or(valid_extension)
}

// ---------------------------------------------------------------------------
// In-memory storage (tests)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct StoredObject {
    data: Bytes,
    content_type: Option<String>,
}

/// Storage in process memory, keyed by disk and key. Cloning shares the objects.
#[derive(Debug, Clone, Default)]
pub struct InMemoryStorage {
    objects: Arc<Mutex<BTreeMap<(String, String), StoredObject>>>,
}

impl InMemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), StoredObject>> {
        self.objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, disk: &str, key: &str) -> bool {
        self.lock().contains_key(&(disk.to_owned(), key.to_owned()))
    }

    /// Every `(disk, key)` stored.
    pub fn keys(&self) -> Vec<(String, String)> {
        self.lock().keys().cloned().collect()
    }

    /// Places an object directly (what a presigned PUT does in production).
    pub fn seed(&self, disk: &str, key: &str, data: impl Into<Bytes>, content_type: Option<&str>) {
        self.lock().insert(
            (disk.to_owned(), key.to_owned()),
            StoredObject {
                data: data.into(),
                content_type: content_type.map(str::to_owned),
            },
        );
    }

    pub fn bytes(&self, disk: &str, key: &str) -> Option<Bytes> {
        self.lock()
            .get(&(disk.to_owned(), key.to_owned()))
            .map(|o| o.data.clone())
    }
}

impl AttachmentStorage for InMemoryStorage {
    fn put<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        data: Bytes,
        content_type: Option<&'a str>,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            self.seed(disk, key, data, content_type);
            Ok(())
        })
    }

    fn get<'a>(&'a self, disk: &'a str, key: &'a str, max_bytes: u64) -> StorageFuture<'a, Bytes> {
        Box::pin(async move {
            let data = self.bytes(disk, key).ok_or(StorageError::NotFound)?;
            if data.len() as u64 > max_bytes {
                return Err(StorageError::TooLarge);
            }
            Ok(data)
        })
    }

    fn read_prefix<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        n: usize,
    ) -> StorageFuture<'a, Bytes> {
        Box::pin(async move {
            let data = self.bytes(disk, key).ok_or(StorageError::NotFound)?;
            Ok(data.slice(..data.len().min(n)))
        })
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
        Box::pin(async move {
            let data = self.bytes(disk, key).ok_or(StorageError::NotFound)?;
            let size = data.len() as u64;
            let from = usize::try_from(start.min(size)).unwrap_or(data.len());
            let to = usize::try_from(start.saturating_add(len).min(size)).unwrap_or(data.len());
            Ok(data.slice(from..to.max(from)))
        })
    }

    fn head<'a>(&'a self, disk: &'a str, key: &'a str) -> StorageFuture<'a, Option<ObjectMeta>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .get(&(disk.to_owned(), key.to_owned()))
                .map(|o| ObjectMeta {
                    size: o.data.len() as u64,
                    content_type: o.content_type.clone(),
                }))
        })
    }

    fn delete<'a>(&'a self, disk: &'a str, key: &'a str) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            self.lock().remove(&(disk.to_owned(), key.to_owned()));
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// laravel::storage
// ---------------------------------------------------------------------------

/// [`AttachmentStorage`] over the application's `laravel::storage` disks. A disk name is
/// resolved from `config.filesystems` on every call; local disks refuse absolute paths, `..`
/// and symlink escapes themselves.
#[derive(Debug, Clone, Copy, Default)]
pub struct LaravelDiskStorage;

impl AttachmentStorage for LaravelDiskStorage {
    fn put<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        data: Bytes,
        _content_type: Option<&'a str>,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let disk = laravel::storage::disk(disk).map_err(|_| StorageError::Failed)?;
            disk.put(key, data.to_vec())
                .await
                .map_err(|_| StorageError::Failed)
        })
    }

    fn get<'a>(&'a self, disk: &'a str, key: &'a str, max_bytes: u64) -> StorageFuture<'a, Bytes> {
        Box::pin(async move {
            let disk = laravel::storage::disk(disk).map_err(|_| StorageError::Failed)?;
            disk.get_with_limit(key, max_bytes).await.map_err(|e| {
                if e.is::<laravel::storage::NotFound>() {
                    StorageError::NotFound
                } else if e.is::<laravel::storage::TooLarge>() {
                    StorageError::TooLarge
                } else {
                    StorageError::Failed
                }
            })
        })
    }

    fn read_prefix<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        n: usize,
    ) -> StorageFuture<'a, Bytes> {
        Box::pin(async move {
            use futures_util::StreamExt as _;
            let disk = laravel::storage::disk(disk).map_err(|_| StorageError::Failed)?;
            let mut read = disk.read_stream(key).await.map_err(|e| {
                if e.is::<laravel::storage::NotFound>() {
                    StorageError::NotFound
                } else {
                    StorageError::Failed
                }
            })?;
            let mut out = Vec::with_capacity(n.min(65_536));
            while out.len() < n {
                match read.stream.next().await {
                    Some(Ok(chunk)) => out.extend_from_slice(&chunk),
                    Some(Err(_)) => return Err(StorageError::Failed),
                    None => break,
                }
            }
            out.truncate(n);
            Ok(Bytes::from(out))
        })
    }

    /// `laravel::storage` has no seek or ranged read, so `supports_seek` stays `false`: the
    /// module keeps `start + len` within `max_serve_mb` for this store.
    ///
    /// Streams the object, discarding the first `start` bytes chunk by chunk and keeping at
    /// most `len`: memory stays bounded by `len`, and the stream is dropped as soon as the
    /// range is complete.
    fn get_range<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        start: u64,
        len: u64,
    ) -> StorageFuture<'a, Bytes> {
        Box::pin(async move {
            use futures_util::StreamExt as _;
            let capacity = usize::try_from(len.min(1024 * 1024)).unwrap_or(0);
            let want = usize::try_from(len).map_err(|_| StorageError::Failed)?;
            let disk = laravel::storage::disk(disk).map_err(|_| StorageError::Failed)?;
            let mut read = disk.read_stream(key).await.map_err(|e| {
                if e.is::<laravel::storage::NotFound>() {
                    StorageError::NotFound
                } else {
                    StorageError::Failed
                }
            })?;
            let mut skip = start;
            let mut out = Vec::with_capacity(capacity);
            while out.len() < want {
                let Some(chunk) = read.stream.next().await else {
                    break;
                };
                let chunk = chunk.map_err(|_| StorageError::Failed)?;
                let chunk_len = chunk.len() as u64;
                if skip >= chunk_len {
                    skip -= chunk_len;
                    continue;
                }
                let from = usize::try_from(skip).unwrap_or(chunk.len());
                skip = 0;
                let take = (want - out.len()).min(chunk.len() - from);
                out.extend_from_slice(&chunk[from..from + take]);
            }
            Ok(Bytes::from(out))
        })
    }

    fn head<'a>(&'a self, disk: &'a str, key: &'a str) -> StorageFuture<'a, Option<ObjectMeta>> {
        Box::pin(async move {
            let disk = laravel::storage::disk(disk).map_err(|_| StorageError::Failed)?;
            match disk.metadata(key).await {
                Ok(meta) => Ok(Some(ObjectMeta {
                    size: meta.size,
                    content_type: meta.content_type,
                })),
                Err(e) if e.is::<laravel::storage::NotFound>() => Ok(None),
                Err(_) => Err(StorageError::Failed),
            }
        })
    }

    fn delete<'a>(&'a self, disk: &'a str, key: &'a str) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let disk = laravel::storage::disk(disk).map_err(|_| StorageError::Failed)?;
            match disk.delete(key).await {
                Ok(()) => Ok(()),
                Err(e) if e.is::<laravel::storage::NotFound>() => Ok(()),
                Err(_) => Err(StorageError::Failed),
            }
        })
    }
}
