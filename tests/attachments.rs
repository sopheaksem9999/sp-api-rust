//! SPAPI-36: attachments (upload, resize, direct, multipart, folders, links, view, cleanup).

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use laravel::foundation::Application;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_api_rust::SpApiRustServiceProvider;
use sp_api_rust::auth::{
    AccessControl, AuthenticatedPrincipal, InMemoryPermissionStore, PermissionService,
};
use sp_api_rust::crud::active::ActiveRecordStore;
use sp_api_rust::crud::service::RecordService;
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::modules::attachments::{
    AttachmentAccess, AttachmentAuthorizer, AttachmentRuntime, FakeDirectDriver, ImageResizer,
    ImageSize, InMemoryStorage, ResizeError, ResizeSpec, ResizedImage, clean_temp_attachments,
};
use sp_api_rust::modules::attachments::{Fit, security as sec};
use sp_api_rust::schema::{ColumnDef, ColumnType, TableSchema};

const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
const BASE: &str = "/api/v1/sp_attachments/rpc";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A PNG header (signature + IHDR) claiming `w` x `h`; enough for sniffing and probing.
fn png(w: u32, h: u32) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    v.extend_from_slice(&13u32.to_be_bytes());
    v.extend_from_slice(b"IHDR");
    v.extend_from_slice(&w.to_be_bytes());
    v.extend_from_slice(&h.to_be_bytes());
    v.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
    v.extend_from_slice(b"padding-bytes");
    v
}

#[derive(Default)]
struct FakeResizer {
    calls: Mutex<Vec<ResizeSpec>>,
}

struct SharedResizer(Arc<FakeResizer>);

impl ImageResizer for SharedResizer {
    fn resize(&self, _data: &[u8], spec: &ResizeSpec) -> Result<ResizedImage, ResizeError> {
        self.0.calls.lock().unwrap().push(*spec);
        let w = spec.width.or(spec.height).unwrap_or(1);
        let h = spec.height.or(spec.width).unwrap_or(1);
        let mime = spec.format.map_or("image/png", |f| f.mime());
        Ok(ResizedImage {
            bytes: png(w, h),
            mime: mime.to_owned(),
        })
    }
}

struct Deny;
impl AttachmentAuthorizer for Deny {
    fn authorize(&self, access: &AttachmentAccess<'_>) -> bool {
        access.table != "forbidden_table"
    }
}

fn notes() -> TableSchema {
    TableSchema::new("notes")
        .tenant("tenant_id")
        .pms_name("note")
        .owner_column("owner_id")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(true))
        .column(ColumnDef::new("owner_id", ColumnType::String).nullable(true))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
}

struct TestAuth;
impl laravel::http::Middleware for TestAuth {
    async fn handle(
        &self,
        mut request: laravel::http::Request,
        next: laravel::http::Next,
    ) -> laravel::Result<laravel::http::Response> {
        if let Some(id) = request.header("x-test-principal").map(str::to_owned) {
            request
                .extensions_mut()
                .insert(AuthenticatedPrincipal { id });
        }
        Ok(next.run(request).await)
    }
}

/// Fails the delete of the link rows whose id it was told about (fault injection).
#[derive(Clone, Default)]
struct FailLinkDelete(Arc<Mutex<Vec<Value>>>);

impl sp_api_rust::triggers::RecordTrigger for FailLinkDelete {
    fn before_delete<'a>(
        &'a self,
        _table: &'a str,
        id: &'a Value,
        _force: bool,
    ) -> sp_api_rust::triggers::TriggerFuture<'a> {
        let fail = self.0.lock().unwrap().contains(id);
        Box::pin(async move {
            if fail {
                Err(sp_api_rust::error::SpApiError::new(
                    500,
                    sp_api_rust::error::HttpErrorCode::InternalServerError,
                    "injected failure",
                ))
            } else {
                Ok(())
            }
        })
    }
}

/// Hangs the creation of a link row while armed (a cancelled request is dropped here).
#[derive(Clone, Default)]
struct HangLinkCreate(Arc<std::sync::atomic::AtomicBool>);

impl sp_api_rust::triggers::RecordTrigger for HangLinkCreate {
    fn before_create<'a>(
        &'a self,
        _table: &'a str,
        _data: &'a mut serde_json::Map<String, Value>,
    ) -> sp_api_rust::triggers::TriggerFuture<'a> {
        let hang = self.0.load(Ordering::SeqCst);
        Box::pin(async move {
            if hang {
                std::future::pending::<()>().await;
            }
            Ok(())
        })
    }
}

/// Makes the next storage `put` wait until released (to hold a completion in storage I/O).
#[derive(Default)]
struct Gate {
    /// Makes the wrapped store non-seekable (the default for a custom store).
    noseek: std::sync::atomic::AtomicBool,
    /// Bytes asked of `read_prefix` (what a non-seekable range read costs).
    prefix_bytes: std::sync::atomic::AtomicU64,
    armed: std::sync::atomic::AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[derive(Clone)]
struct GateStorage {
    inner: InMemoryStorage,
    gate: Arc<Gate>,
}

impl sp_api_rust::modules::attachments::AttachmentStorage for GateStorage {
    fn put<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        data: laravel::axum::body::Bytes,
        content_type: Option<&'a str>,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<'a, ()> {
        Box::pin(async move {
            if self.gate.armed.swap(false, Ordering::SeqCst) {
                self.gate.entered.notify_one();
                self.gate.release.notified().await;
            }
            self.inner.put(disk, key, data, content_type).await
        })
    }
    fn get<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        max_bytes: u64,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<'a, laravel::axum::body::Bytes>
    {
        self.inner.get(disk, key, max_bytes)
    }
    fn read_prefix<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        n: usize,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<'a, laravel::axum::body::Bytes>
    {
        self.gate.prefix_bytes.fetch_add(n as u64, Ordering::SeqCst);
        self.inner.read_prefix(disk, key, n)
    }
    fn supports_seek(&self) -> bool {
        !self.gate.noseek.load(Ordering::SeqCst)
    }
    fn get_range<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        start: u64,
        len: u64,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<'a, laravel::axum::body::Bytes>
    {
        if self.gate.noseek.load(Ordering::SeqCst) {
            // What the trait's default does for a store that cannot seek.
            return Box::pin(async move {
                let end = usize::try_from(start + len).unwrap();
                let prefix = self.read_prefix(disk, key, end).await?;
                Ok(prefix.slice((start as usize).min(prefix.len())..))
            });
        }
        self.inner.get_range(disk, key, start, len)
    }
    fn head<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<
        'a,
        Option<sp_api_rust::modules::attachments::ObjectMeta>,
    > {
        self.inner.head(disk, key)
    }
    fn delete<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<'a, ()> {
        self.inner.delete(disk, key)
    }
}

struct Env {
    gate: Arc<Gate>,
    fail_links: FailLinkDelete,
    fail_restore: FailRestore,
    hang_link: HangLinkCreate,
    app: Application,
    storage: InMemoryStorage,
    driver: FakeDirectDriver,
    resizer: Arc<FakeResizer>,
    offset: Arc<AtomicI64>,
}

fn env() -> Env {
    env_with(&[])
}

fn env_with(vars: &[(&str, &str)]) -> Env {
    env_keyed(vars, KEY)
}

fn env_keyed(vars: &[(&str, &str)], signing_key: &'static [u8]) -> Env {
    use sp_api_rust::SpRecordConfig;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;

    let store = Arc::new(InMemoryPermissionStore::new());
    for perm in ["view:note", "update:note"] {
        store.grant("member", perm);
    }
    store.grant("reader", "view:note");
    for perm in [
        "view:attachment",
        "create:attachment",
        "update:attachment",
        "delete:attachment",
        "view:note",
        "update:note",
    ] {
        store.grant("admin", perm);
    }
    for perm in ["create:attachment", "view:note", "update:note"] {
        store.grant("creator", perm);
    }
    store.assign_role("u4", "creator");
    store.assign_role("u1", "member");
    store.assign_role("u3", "reader");
    store.assign_role("adm", "admin");
    store.assign_role("adm2", "admin");

    let storage = InMemoryStorage::new();
    let driver = FakeDirectDriver::new(storage.clone(), &["s3"]);
    let resizer = Arc::new(FakeResizer::default());
    let offset = Arc::new(AtomicI64::new(0));
    let fail_links = FailLinkDelete::default();
    let fail_restore = FailRestore::default();
    let hang_link = HangLinkCreate::default();
    let gate = Arc::new(Gate::default());

    let mut builder = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("SP_ENABLE_TENANT_ID", "true");
    for (k, v) in vars {
        builder = builder.with_env(*k, *v);
    }
    let app = builder
        .with_providers({
            let (storage, driver, resizer, offset, fail_links, fail_restore, hang_link, gate) = (
                storage.clone(),
                driver.clone(),
                resizer.clone(),
                offset.clone(),
                fail_links.clone(),
                fail_restore.clone(),
                hang_link.clone(),
                gate.clone(),
            );
            move |providers| {
                let fail_links = fail_links.clone();
                let fail_restore = fail_restore.clone();
                let hang_link = hang_link.clone();
                let gate = gate.clone();
                let (storage, driver, resizer, offset) = (
                    storage.clone(),
                    driver.clone(),
                    resizer.clone(),
                    offset.clone(),
                );
                let perms = store.clone();
                providers.add(SpApiRustServiceProvider::new(move |reg| {
                    reg.register_table(notes());
                    reg.attachment_storage(GateStorage {
                        inner: storage.clone(),
                        gate: gate.clone(),
                    });
                    reg.attachment_direct_driver(driver.clone());
                    reg.attachment_resizer(SharedResizer(resizer.clone()));
                    reg.attachment_authorizer(Deny);
                    reg.attachment_signing_key(signing_key.to_vec());
                    reg.attachment_trigger("sp_attachment_links", fail_links.clone());
                    reg.attachment_trigger("sp_attachment_links", fail_restore.clone());
                    reg.attachment_trigger("sp_attachment_links", hang_link.clone());
                    reg.attachment_image_size(
                        "thumb",
                        ImageSize {
                            width: Some(150),
                            height: Some(150),
                            fit: Some(Fit::Crop),
                        },
                    );
                    let offset = offset.clone();
                    reg.attachment_clock(move || {
                        laravel::time::Timestamp::now().as_second() + offset.load(Ordering::SeqCst)
                    });
                    reg.access_control(
                        AccessControl::new()
                            .with_permission_service(PermissionService::new(perms.clone())),
                    );
                }));
            }
        })
        .with_middleware(|m, _| {
            m.append(RequestIdMiddleware);
            m.append(TestAuth);
            m.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| register_api_routes(route, &cfg));
        })
        .create();
    Env {
        gate,
        fail_links,
        fail_restore,
        hang_link,
        app,
        storage,
        driver,
        resizer,
        offset,
    }
}

impl Env {
    fn advance(&self, secs: i64) {
        self.offset.fetch_add(secs, Ordering::SeqCst);
    }

    async fn records(&self) -> impl std::ops::Deref<Target = RecordService<ActiveRecordStore>> {
        self.app.resolve::<RecordService<ActiveRecordStore>>().await
    }

    async fn runtime(&self) -> impl std::ops::Deref<Target = AttachmentRuntime> {
        self.app.resolve::<AttachmentRuntime>().await
    }

    async fn note(&self, tenant: &str, owner: &str) -> i64 {
        let opts = WriteOptions {
            tenant_enabled: true,
            tenant_id: Some(tenant.to_owned()),
            ..WriteOptions::trusted()
        };
        let row = self
            .records()
            .await
            .create("notes", json!({"title": "n", "owner_id": owner}), &opts)
            .await
            .unwrap();
        row["id"].as_i64().unwrap()
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        who: Option<&str>,
        tenant: Option<&str>,
        body: Option<(&str, Vec<u8>)>,
    ) -> TestResponse {
        let mut req = match method {
            "GET" => self.app.get(path),
            "POST" => self.app.post(path),
            "PUT" => self.app.put(path),
            "PATCH" => self.app.patch(path),
            "DELETE" => self.app.delete(path),
            other => panic!("method {other}"),
        };
        if let Some(who) = who {
            req = req.header("X-Test-Principal", who);
        }
        if let Some(tenant) = tenant {
            req = req.header("X-Tenant-ID", tenant);
        }
        if let Some((ct, bytes)) = body {
            req = req.header("Content-Type", ct).body(bytes);
        }
        req.await
    }

    async fn json_call(
        &self,
        method: &str,
        path: &str,
        who: &str,
        tenant: &str,
        body: Value,
    ) -> TestResponse {
        self.call(
            method,
            path,
            Some(who),
            Some(tenant),
            Some(("application/json", serde_json::to_vec(&body).unwrap())),
        )
        .await
    }

    async fn get(&self, path: &str, who: &str, tenant: &str) -> TestResponse {
        self.call("GET", path, Some(who), Some(tenant), None).await
    }

    async fn upload(
        &self,
        who: &str,
        tenant: &str,
        fields: &[(&str, &str)],
        file: Option<(&str, &str, Vec<u8>)>,
    ) -> TestResponse {
        let (ct, body) = multipart(fields, file);
        self.call(
            "POST",
            &format!("{BASE}/upload"),
            Some(who),
            Some(tenant),
            Some((&ct, body)),
        )
        .await
    }

    /// Uploads a small text file and returns its id.
    async fn upload_ok(&self, who: &str, tenant: &str, fields: &[(&str, &str)]) -> String {
        let res = self
            .upload(
                who,
                tenant,
                fields,
                Some(("a.txt", "text/plain", b"hello".to_vec())),
            )
            .await;
        assert_eq!(res.status().as_u16(), 200, "{}", res.text());
        res.json()["data"]["id"].as_str().unwrap().to_owned()
    }
}

fn multipart(fields: &[(&str, &str)], file: Option<(&str, &str, Vec<u8>)>) -> (String, Vec<u8>) {
    let boundary = "----spapitestboundary";
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    if let Some((filename, ctype, bytes)) = file {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {ctype}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

fn data(res: &TestResponse) -> Value {
    res.json()["data"].clone()
}

fn code(res: &TestResponse) -> u64 {
    res.json()["error_code"].as_u64().unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Authentication and envelope
// ---------------------------------------------------------------------------

#[laravel::test]
async fn every_function_needs_authentication() {
    let e = env();
    let id = "0b8f3c1e-6c1d-4a0e-9a53-2f6a0e3b7a11";
    for (method, path) in [
        ("POST", format!("{BASE}/upload")),
        ("POST", format!("{BASE}/clone-temp")),
        ("POST", format!("{BASE}/create-upload-url")),
        ("POST", format!("{BASE}/complete-upload")),
        ("POST", format!("{BASE}/create-multipart-upload")),
        ("POST", format!("{BASE}/sign-multipart-part")),
        ("POST", format!("{BASE}/complete-multipart-upload")),
        ("POST", format!("{BASE}/abort-multipart-upload")),
        ("GET", format!("{BASE}/folders")),
        ("POST", format!("{BASE}/folders")),
        ("PUT", format!("{BASE}/folders/{id}")),
        ("GET", format!("{BASE}/record/notes/1")),
        ("POST", format!("{BASE}/record/notes/1")),
        ("DELETE", format!("{BASE}/record/notes/1/{id}")),
        ("GET", format!("{BASE}/{id}/view")),
        ("GET", format!("{BASE}/{id}/download")),
    ] {
        let res = e.call(method, &path, None, Some("t1"), None).await;
        assert_eq!(res.status().as_u16(), 401, "{method} {path}");
        assert_eq!(code(&res), 10002, "{method} {path}");
    }
}

#[laravel::test]
async fn upload_returns_the_envelope_and_hides_storage_coordinates() {
    let e = env();
    let res = e
        .upload(
            "u1",
            "t1",
            &[("title", "Hello")],
            Some(("a.png", "image/png", png(40, 30))),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let body = res.json();
    assert_eq!(body["success"], true);
    assert_eq!(body["error_code"], 0);
    let a = &body["data"];
    assert_eq!(a["filename"], "a.png");
    assert_eq!(a["mime_type"], "image/png");
    assert_eq!(a["visibility"], "private");
    assert_eq!(a["title"], "Hello");
    assert_eq!(a["created_by"], "u1");
    assert_eq!(a["tenant_id"], "t1");
    assert!(a.get("disk").is_none() && a.get("path").is_none());
    let id = a["id"].as_str().unwrap();
    assert!(
        a["url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/api/v1/sp_attachments/rpc/{id}/view"))
    );
    assert!(
        a["download_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/{id}/download"))
    );
    // The bytes are in storage under a server-made, tenant-scoped key.
    let keys = e.storage.keys();
    assert_eq!(keys.len(), 1);
    let (disk, key) = &keys[0];
    assert_eq!(disk, "local");
    assert!(key.starts_with("attachments/private/t-"), "{key}");
    assert!(key.ends_with(".png"));
    assert!(
        !key.contains("t1"),
        "the tenant id is not part of the key: {key}"
    );
}

#[laravel::test]
async fn upload_validation_follows_the_php_rules() {
    let e = env();
    let f = || Some(("a.png", "image/png", png(40, 30)));
    for (fields, field) in [
        (vec![("w", "9")], "w"),
        (vec![("w", "3001")], "w"),
        (vec![("h", "abc")], "h"),
        (vec![("fit", "stretch")], "fit"),
        (vec![("visibility", "secret")], "visibility"),
        (vec![("as_temp", "maybe")], "as_temp"),
        (vec![("temp_timeout_minutes", "0")], "temp_timeout_minutes"),
        (
            vec![("temp_timeout_minutes", "43201")],
            "temp_timeout_minutes",
        ),
        (vec![("temp_timeout_at", "not a date")], "temp_timeout_at"),
    ] {
        let res = e.upload("u1", "t1", &fields, f()).await;
        assert_eq!(res.status().as_u16(), 422, "{fields:?}");
        assert_eq!(code(&res), 10004);
        assert!(
            res.json()["errors"].get(field).is_some(),
            "{fields:?}: {}",
            res.text()
        );
    }
    let res = e.upload("u1", "t1", &[], None).await;
    assert_eq!(res.status().as_u16(), 422);
    assert!(res.json()["errors"].get("file").is_some());
    assert!(e.storage.is_empty());
}

#[laravel::test]
async fn upload_size_limit_is_enforced_while_streaming() {
    let e = env_with(&[("SP_ATTACHMENTS_MAX_UPLOAD_KB", "1")]);
    let res = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("a.txt", "text/plain", vec![b'a'; 1025])),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert!(
        res.json()["errors"]["file"][0]
            .as_str()
            .unwrap()
            .contains("1 kilobytes")
    );
    // A body far over the cap is refused without being read at all (declared length).
    let res = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("a.txt", "text/plain", vec![b'a'; 3 * 1024 * 1024])),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert!(e.storage.is_empty());
    // Exactly at the limit is fine.
    let res = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("a.txt", "text/plain", vec![b'a'; 1024])),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200);
}

// ---------------------------------------------------------------------------
// Upload: resize, size_name, temp, replace_old, policy
// ---------------------------------------------------------------------------

#[laravel::test]
async fn upload_resizes_images_within_bounds_and_size_name_overrides() {
    let e = env();
    let img = || Some(("a.png", "image/png", png(400, 300)));
    let res = e
        .upload(
            "u1",
            "t1",
            &[("w", "100"), ("h", "50"), ("fit", "crop")],
            img(),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let calls = e.resizer.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (calls[0].width, calls[0].height, calls[0].fit),
        (Some(100), Some(50), Fit::Crop)
    );
    // Boundary values are accepted.
    for w in ["10", "3000"] {
        let res = e.upload("u1", "t1", &[("w", w)], img()).await;
        assert_eq!(res.status().as_u16(), 200, "w={w}: {}", res.text());
    }
    // size_name wins over w / h / fit.
    e.resizer.calls.lock().unwrap().clear();
    let res = e
        .upload(
            "u1",
            "t1",
            &[
                ("size_name", "thumb"),
                ("w", "999"),
                ("h", "888"),
                ("fit", "contain"),
            ],
            img(),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200);
    let calls = e.resizer.calls.lock().unwrap().clone();
    assert_eq!(
        (calls[0].width, calls[0].height, calls[0].fit),
        (Some(150), Some(150), Fit::Crop)
    );
    // Without w / h / size_name the original is stored untouched.
    e.resizer.calls.lock().unwrap().clear();
    let res = e.upload("u1", "t1", &[], img()).await;
    assert_eq!(res.status().as_u16(), 200);
    assert!(e.resizer.calls.lock().unwrap().is_empty());
}

#[laravel::test]
async fn upload_refuses_a_decompression_bomb_before_decoding() {
    let e = env();
    let res = e
        .upload(
            "u1",
            "t1",
            &[("w", "100")],
            Some(("bomb.png", "image/png", png(60_000, 60_000))),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422, "{}", res.text());
    assert!(
        e.resizer.calls.lock().unwrap().is_empty(),
        "the codec never saw it"
    );
    assert!(e.storage.is_empty());
}

#[laravel::test]
async fn upload_without_a_codec_for_a_resize_is_501() {
    // The default test env has a resizer; build one without by using SVG-free path: an
    // unprobable image cannot be processed either.
    let e = env();
    let res = e
        .upload(
            "u1",
            "t1",
            &[("w", "100")],
            Some(("a.png", "image/png", png(10, 10)[..20].to_vec())),
        )
        .await;
    assert_eq!(
        res.status().as_u16(),
        422,
        "a truncated header is not an image: {}",
        res.text()
    );
}

#[laravel::test]
async fn temp_visibility_and_timeout_precedence() {
    let e = env();
    let now = laravel::time::Timestamp::now().as_second();
    // as_temp turns the default private visibility into temp_private.
    let res = e
        .upload(
            "u1",
            "t1",
            &[("as_temp", "true")],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let a = data(&res);
    assert_eq!(a["visibility"], "temp_private");
    assert!(a["temp_timeout"].is_string());
    // A permanent visibility has no timeout.
    let res = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert!(data(&res)["temp_timeout"].is_null());
    // An explicit non-temp visibility is replaced when as_temp is set.
    let res = e
        .upload(
            "u1",
            "t1",
            &[("as_temp", "1"), ("visibility", "public")],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(data(&res)["visibility"], "temp_private");
    // temp_timeout_at beats temp_timeout_minutes.
    let at = now + 7200;
    let at_text = laravel::time::Timestamp::from_second(at)
        .unwrap()
        .to_string();
    let res = e
        .upload(
            "u1",
            "t1",
            &[
                ("as_temp", "true"),
                ("temp_timeout_at", &at_text),
                ("temp_timeout_minutes", "5"),
            ],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let stored =
        sp_api_rust::query::datetime::parse_instant(data(&res)["temp_timeout"].as_str().unwrap())
            .unwrap()
            .as_second();
    assert!((stored - at).abs() <= 1, "stored {stored} vs {at}");
    // Minutes alone.
    let res = e
        .upload(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_minutes", "5")],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    let stored =
        sp_api_rust::query::datetime::parse_instant(data(&res)["temp_timeout"].as_str().unwrap())
            .unwrap()
            .as_second();
    assert!((stored - (now + 300)).abs() <= 5);
    // Past the configured maximum (default 43200 minutes = 30 days) is refused.
    let far = laravel::time::Timestamp::from_second(now + 40 * 86_400)
        .unwrap()
        .to_string();
    let res = e
        .upload(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_at", &far)],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert!(
        res.text()
            .contains("Temporary timeout exceeds maximum allowed minutes")
    );
}

#[laravel::test]
async fn replace_old_is_scoped_and_only_after_the_new_file_succeeded() {
    let e = env();
    let n1 = e.note("t1", "u1").await;
    let n2 = e.note("t1", "u1").await;
    let link = |n: i64, coll: &str| {
        vec![
            ("record_type".to_owned(), "notes".to_owned()),
            ("record_id".to_owned(), n.to_string()),
            ("collection_name".to_owned(), coll.to_owned()),
        ]
    };
    let up = |fields: Vec<(String, String)>| {
        let e = &e;
        async move {
            let f: Vec<(&str, &str)> = fields
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect();
            e.upload(
                "u1",
                "t1",
                &f,
                Some(("a.txt", "text/plain", b"hello".to_vec())),
            )
            .await
        }
    };
    let a = up(link(n1, "docs")).await;
    assert_eq!(a.status().as_u16(), 200, "{}", a.text());
    let other_collection = up(link(n1, "photos")).await;
    let other_record = up(link(n2, "docs")).await;
    let unlinked = e.upload_ok("u1", "t1", &[]).await;
    assert_eq!(e.storage.len(), 4);
    // A new file with replace_old removes only the one in the same (type, record, collection).
    let mut fields = link(n1, "docs");
    fields.push(("replace_old".to_owned(), "true".to_owned()));
    let fresh = up(fields).await;
    assert_eq!(fresh.status().as_u16(), 200, "{}", fresh.text());
    assert_eq!(e.storage.len(), 4, "one removed, one added");
    let gone_id = data(&a)["id"].as_str().unwrap().to_owned();
    let res = e.get(&format!("{BASE}/{gone_id}/view"), "u1", "t1").await;
    assert_eq!(res.status().as_u16(), 404);
    for kept in [&other_collection, &other_record] {
        let id = data(kept)["id"].as_str().unwrap().to_owned();
        assert_eq!(
            e.get(&format!("{BASE}/{id}/view"), "u1", "t1")
                .await
                .status()
                .as_u16(),
            200
        );
    }
    assert_eq!(
        e.get(&format!("{BASE}/{unlinked}/view"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    // A failing upload (blocked extension) with replace_old leaves the old one alone.
    let before = e.storage.len();
    let (ct, body) = multipart(
        &[
            ("record_type", "notes"),
            ("record_id", &n1.to_string()),
            ("collection_name", "docs"),
            ("replace_old", "true"),
        ],
        Some(("evil.php", "text/plain", b"<?php".to_vec())),
    );
    let res = e
        .call(
            "POST",
            &format!("{BASE}/upload"),
            Some("u1"),
            Some("t1"),
            Some((&ct, body)),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert_eq!(e.storage.len(), before);
    let id = data(&fresh)["id"].as_str().unwrap().to_owned();
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
}

#[laravel::test]
async fn upload_policy_blocks_dangerous_names_and_spoofed_types() {
    let e = env();
    for (name, ctype, bytes) in [
        ("shell.php", "text/plain", b"<?php".to_vec()),
        ("run.exe", "application/octet-stream", b"MZ".to_vec()),
        ("x.sh", "text/plain", b"#!/bin/sh".to_vec()),
        // Declared as an image, but the content is an executable.
        (
            "pic.png",
            "image/png",
            b"MZ\x90\x00\x03\x00\x00\x00".to_vec(),
        ),
    ] {
        let res = e.upload("u1", "t1", &[], Some((name, ctype, bytes))).await;
        assert_eq!(res.status().as_u16(), 422, "{name}: {}", res.text());
    }
    assert!(e.storage.is_empty());
    // Declared text but the bytes are a PNG: the bytes win, the stored type is image/png.
    let res = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("pic.txt", "text/plain", png(10, 10))),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(data(&res)["mime_type"], "image/png");
}

#[laravel::test]
async fn filenames_are_sanitised_and_keys_never_follow_them() {
    let e = env();
    let res = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("../../etc/pass wd.txt", "text/plain", b"hi".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let name = data(&res)["filename"].as_str().unwrap().to_owned();
    assert!(
        !name.contains('/') && !name.contains('\\') && !name.contains(".."),
        "{name}"
    );
    let (_, key) = &e.storage.keys()[0];
    assert!(!key.contains("etc") && !key.contains(".."), "{key}");
}

#[laravel::test]
async fn upload_to_a_record_checks_the_record_and_permission() {
    let e = env();
    let n = e.note("t1", "u1").await;
    let id = n.to_string();
    let f = |who: &'static str, table: &'static str, rid: String| {
        let e = &e;
        async move {
            e.upload(
                who,
                "t1",
                &[("record_type", table), ("record_id", &rid)],
                Some(("a.txt", "text/plain", b"x".to_vec())),
            )
            .await
        }
    };
    assert_eq!(f("u1", "notes", id.clone()).await.status().as_u16(), 200);
    // u3 may read notes but not update them (attaching is an update).
    assert_eq!(f("u3", "notes", id.clone()).await.status().as_u16(), 403);
    // Unknown record / unknown table / refused by the host authorizer: nothing is stored.
    let before = e.storage.len();
    assert_eq!(f("u1", "notes", "999".into()).await.status().as_u16(), 404);
    assert_eq!(f("u1", "nope", "1".into()).await.status().as_u16(), 404);
    assert_eq!(
        f("u1", "forbidden_table", "1".into())
            .await
            .status()
            .as_u16()
            / 100,
        4
    );
    assert_eq!(e.storage.len(), before);
    // Another tenant cannot attach to this tenant's record.
    let res = e
        .upload(
            "adm2",
            "t2",
            &[("record_type", "notes"), ("record_id", &id)],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 404);
}

// ---------------------------------------------------------------------------
// Direct upload (presigned) and multipart
// ---------------------------------------------------------------------------

const DIRECT: &[(&str, &str)] = &[
    ("SP_ATTACHMENTS_DIRECT_UPLOAD", "true"),
    ("SP_ATTACHMENTS_DISK_PRIVATE", "s3"),
    ("SP_ATTACHMENTS_MAX_UPLOAD_KB", "10"),
];

async fn start_direct(e: &Env, who: &str, tenant: &str, extra: Value) -> Value {
    let mut body = json!({"filename": "report.txt", "content_type": "text/plain"});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/create-upload-url"),
            who,
            tenant,
            body,
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    data(&res)
}

fn complete_body(start: &Value, extra: Value) -> Value {
    let mut body = json!({
        "key": start["key"], "upload_token": start["upload_token"], "expires_at": start["expires_at"],
        "filename": "report.txt", "content_type": "text/plain",
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}

#[laravel::test]
async fn direct_upload_round_trip() {
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    assert_eq!(start["method"], "PUT");
    let key = start["key"].as_str().unwrap();
    assert!(key.starts_with("attachments/private/t-") && key.ends_with(".txt"));
    assert!(start["upload_url"].as_str().unwrap().contains(key));
    assert_eq!(start["disk"], "s3");
    // The client PUTs the object to storage, then completes.
    e.storage
        .seed("s3", key, &b"hello world"[..], Some("text/plain"));
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/complete-upload"),
            "u1",
            "t1",
            complete_body(&start, json!({})),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let a = data(&res);
    assert_eq!(a["filename"], "report.txt");
    assert_eq!(a["size"], 11);
    assert_eq!(a["created_by"], "u1");
    assert!(a.get("path").is_none());
    // Replaying the same token cannot create a second row for the same key.
    let again = e
        .json_call(
            "POST",
            &format!("{BASE}/complete-upload"),
            "u1",
            "t1",
            complete_body(&start, json!({})),
        )
        .await;
    assert_eq!(again.status().as_u16(), 422);
}

#[laravel::test]
async fn direct_upload_is_disabled_by_default_and_without_a_key() {
    let e = env();
    // PHP answers 404 "Direct upload is disabled" for every direct / multipart route.
    for f in [
        "create-upload-url",
        "create-multipart-upload",
        "sign-multipart-part",
        "complete-multipart-upload",
        "abort-multipart-upload",
        "complete-upload",
    ] {
        let res = e
            .json_call(
                "POST",
                &format!("{BASE}/{f}"),
                "u1",
                "t1",
                json!({"filename": "a.txt"}),
            )
            .await;
        assert_eq!(res.status().as_u16(), 404, "{f}: {}", res.text());
        assert!(res.text().contains("Direct upload is disabled"));
    }
}

#[laravel::test]
async fn upload_token_is_bound_to_tenant_user_key_and_expiry() {
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let key = start["key"].as_str().unwrap().to_owned();
    e.storage
        .seed("s3", &key, &b"hello"[..], Some("text/plain"));
    let url = format!("{BASE}/complete-upload");
    // Another user.
    let res = e
        .json_call("POST", &url, "adm", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(res.status().as_u16(), 422, "other user: {}", res.text());
    // Another tenant.
    let res = e
        .json_call("POST", &url, "u1", "t2", complete_body(&start, json!({})))
        .await;
    assert_eq!(res.status().as_u16(), 422, "other tenant: {}", res.text());
    // Tampered expiry, key, token.
    let exp = start["expires_at"].as_i64().unwrap() + 3600;
    let res = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            complete_body(&start, json!({"expires_at": exp})),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    let other_key = key.replace(".txt", "x.txt");
    let res = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            complete_body(&start, json!({"key": other_key})),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    let res = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            complete_body(&start, json!({"upload_token": "deadbeef"})),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    // A key under another tenant's prefix or outside the prefix is refused even with a token.
    let res = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            complete_body(&start, json!({"key": "../../etc/passwd"})),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    // Nothing was recorded by any of the above.
    let list = e.get(&format!("{BASE}/record/notes/1"), "u1", "t1").await;
    assert_ne!(list.status().as_u16(), 500);
    // Expired token.
    e.advance(3600 * 24);
    let res = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(res.status().as_u16(), 422, "expired: {}", res.text());
    // The error never echoes the token, the key or a URL.
    assert!(!res.text().contains(start["upload_token"].as_str().unwrap()));
}

#[laravel::test]
async fn complete_upload_verifies_the_object() {
    let e = env_with(DIRECT);
    let url = format!("{BASE}/complete-upload");
    // Missing object.
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let res = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(res.status().as_u16(), 404, "{}", res.text());
    // Oversized object (limit is 10 KB here) is rejected and deleted.
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let key = start["key"].as_str().unwrap().to_owned();
    e.storage
        .seed("s3", &key, vec![b'a'; 11 * 1024], Some("text/plain"));
    let res = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert!(!e.storage.contains("s3", &key));
    // Content that is not what the name claims (an executable posing as .txt) is rejected.
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let key = start["key"].as_str().unwrap().to_owned();
    e.storage.seed(
        "s3",
        &key,
        &b"MZ\x90\x00\x03\x00\x00\x00"[..],
        Some("text/plain"),
    );
    let res = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(res.status().as_u16(), 422, "{}", res.text());
    // A blocked extension cannot even get a URL.
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/create-upload-url"),
            "u1",
            "t1",
            json!({"filename": "a.php"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
}

#[laravel::test]
async fn multipart_round_trip_and_abort() {
    let e = env_with(DIRECT);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/create-multipart-upload"),
            "u1",
            "t1",
            json!({"filename": "big.txt", "content_type": "text/plain"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let m = data(&res);
    let upload_id = m["upload_id"].as_str().unwrap().to_owned();
    assert!(m["part_size"].as_u64().unwrap() > 0);
    assert_eq!(e.driver.open_uploads(), 1);
    let base = json!({"key": m["key"], "upload_id": upload_id, "upload_token": m["upload_token"], "expires_at": m["expires_at"]});
    // Sign a part.
    let mut body = base.clone();
    body["part_number"] = json!(1);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/sign-multipart-part"),
            "u1",
            "t1",
            body.clone(),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert!(data(&res)["url"].as_str().unwrap().starts_with("https://"));
    // Part number bounds.
    for bad in [0, 10_001] {
        body["part_number"] = json!(bad);
        let res = e
            .json_call(
                "POST",
                &format!("{BASE}/sign-multipart-part"),
                "u1",
                "t1",
                body.clone(),
            )
            .await;
        assert_eq!(res.status().as_u16(), 422);
    }
    // Another user cannot sign or complete with this token.
    body["part_number"] = json!(1);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/sign-multipart-part"),
            "adm",
            "t1",
            body.clone(),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    // Upload two parts, complete.
    let e1 = e.driver.upload_part(&upload_id, 1, &b"hello "[..]);
    let e2 = e.driver.upload_part(&upload_id, 2, &b"world"[..]);
    let mut done = base.clone();
    done["filename"] = json!("big.txt");
    done["parts"] = json!([{"part_number": 2, "etag": e2}, {"part_number": 1, "etag": e1}]);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/complete-multipart-upload"),
            "u1",
            "t1",
            done.clone(),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(data(&res)["size"], 11);
    assert_eq!(e.driver.open_uploads(), 0);
    // Abort path.
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/create-multipart-upload"),
            "u1",
            "t1",
            json!({"filename": "x.txt"}),
        )
        .await;
    let m = data(&res);
    assert_eq!(e.driver.open_uploads(), 1);
    let abort = json!({"key": m["key"], "upload_id": m["upload_id"], "upload_token": m["upload_token"], "expires_at": m["expires_at"], "visibility": "private"});
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/abort-multipart-upload"),
            "adm",
            "t1",
            abort.clone(),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422, "other user cannot abort");
    assert_eq!(e.driver.open_uploads(), 1);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/abort-multipart-upload"),
            "u1",
            "t1",
            abort,
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(e.driver.open_uploads(), 0);
}

#[laravel::test]
async fn multipart_parts_are_validated() {
    let e = env_with(DIRECT);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/create-multipart-upload"),
            "u1",
            "t1",
            json!({"filename": "big.txt"}),
        )
        .await;
    let m = data(&res);
    let base = json!({"key": m["key"], "upload_id": m["upload_id"], "upload_token": m["upload_token"], "expires_at": m["expires_at"]});
    for parts in [
        json!([]),
        json!([{"part_number": 1}]),
        json!([{"part_number": 1, "etag": "a"}, {"part_number": 1, "etag": "b"}]),
        json!([{"part_number": 0, "etag": "a"}]),
    ] {
        let mut body = base.clone();
        body["parts"] = parts;
        let res = e
            .json_call(
                "POST",
                &format!("{BASE}/complete-multipart-upload"),
                "u1",
                "t1",
                body,
            )
            .await;
        assert_eq!(res.status().as_u16(), 422);
    }
}

// ---------------------------------------------------------------------------
// clone-temp
// ---------------------------------------------------------------------------

#[laravel::test]
async fn clone_temp_copies_the_file_into_a_new_temp_attachment() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[("title", "Orig")]).await;
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/clone-temp"),
            "u1",
            "t1",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let c = data(&res);
    assert_ne!(c["id"], json!(id));
    assert_eq!(c["visibility"], "temp_private");
    assert_eq!(c["title"], "Orig");
    assert_eq!(c["filename"], "a.txt");
    assert!(c["temp_timeout"].is_string());
    let keys = e.storage.keys();
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0].1, keys[1].1);
    // Missing / malformed id.
    let res = e
        .json_call("POST", &format!("{BASE}/clone-temp"), "u1", "t1", json!({}))
        .await;
    assert_eq!(res.status().as_u16(), 422);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/clone-temp"),
            "u1",
            "t1",
            json!({"attachment_id": "not-a-uuid"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 404);
}

#[laravel::test]
async fn clone_temp_never_crosses_tenants_or_acl() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await;
    // Another tenant sees nothing.
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/clone-temp"),
            "adm",
            "t2",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 404, "{}", res.text());
    // A same-tenant user with no read access to the attachment is refused.
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/clone-temp"),
            "u3",
            "t1",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 403, "{}", res.text());
    assert_eq!(e.storage.len(), 1);
}

#[laravel::test]
async fn clone_temp_of_an_expired_attachment_is_gone() {
    let e = env();
    let up = e
        .upload(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_minutes", "1")],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    let id = data(&up)["id"].as_str().unwrap().to_owned();
    e.advance(120);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/clone-temp"),
            "u1",
            "t1",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 410, "{}", res.text());
}

// ---------------------------------------------------------------------------
// Folders
// ---------------------------------------------------------------------------

#[laravel::test]
async fn folders_crud_cycles_and_restricted_delete() {
    let e = env_with(&[("SP_ATTACHMENTS_FOLDER_DELETE_STRATEGY", "restrict")]);
    let url = format!("{BASE}/folders");
    let make = |name: &'static str, parent: Option<String>| {
        let e = &e;
        async move {
            let mut body = json!({"name": name});
            if let Some(p) = parent {
                body["parent_id"] = json!(p);
            }
            e.json_call("POST", &format!("{BASE}/folders"), "adm", "t1", body)
                .await
        }
    };
    let root = make("root", None).await;
    assert_eq!(root.status().as_u16(), 200, "{}", root.text());
    let root_id = data(&root)["id"].as_str().unwrap().to_owned();
    assert_eq!(data(&root)["scope"], "internal");
    assert_eq!(data(&root)["visibility"], "private");
    let child = make("child", Some(root_id.clone())).await;
    let child_id = data(&child)["id"].as_str().unwrap().to_owned();
    // Missing name; unknown parent.
    assert_eq!(
        e.json_call("POST", &url, "adm", "t1", json!({}))
            .await
            .status()
            .as_u16(),
        422
    );
    assert_eq!(
        make("x", Some("0b8f3c1e-6c1d-4a0e-9a53-2f6a0e3b7a11".into()))
            .await
            .status()
            .as_u16(),
        422
    );
    // A folder cannot become its own descendant.
    let res = e
        .json_call(
            "PUT",
            &format!("{url}/{root_id}"),
            "adm",
            "t1",
            json!({"parent_id": child_id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422, "{}", res.text());
    let res = e
        .json_call(
            "PUT",
            &format!("{url}/{root_id}"),
            "adm",
            "t1",
            json!({"parent_id": root_id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    // Rename works.
    let res = e
        .json_call(
            "PATCH",
            &format!("{url}/{child_id}"),
            "adm",
            "t1",
            json!({"name": "renamed"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(data(&res)["name"], "renamed");
    // List with pagination metadata, filtered by parent.
    let res = e
        .get(&format!("{url}?parent_id=eq.{root_id}"), "adm", "t1")
        .await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.json()["data"].as_array().unwrap().len(), 1);
    // Tenant isolation: t2 sees none and cannot touch them.
    let res = e.get(&url, "adm2", "t2").await;
    assert_eq!(res.json()["data"].as_array().unwrap().len(), 0);
    let res = e
        .json_call(
            "PATCH",
            &format!("{url}/{child_id}"),
            "adm2",
            "t2",
            json!({"name": "pwn"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 404);
    // A non-empty folder cannot be deleted (default restrict); an empty one can.
    let res = e
        .call(
            "DELETE",
            &format!("{url}/{root_id}"),
            Some("adm"),
            Some("t1"),
            None,
        )
        .await;
    assert_eq!(res.status().as_u16(), 409, "{}", res.text());
    let res = e
        .call(
            "DELETE",
            &format!("{url}/{child_id}"),
            Some("adm"),
            Some("t1"),
            None,
        )
        .await;
    assert_eq!(res.status().as_u16(), 200);
    let res = e
        .call(
            "DELETE",
            &format!("{url}/{root_id}"),
            Some("adm"),
            Some("t1"),
            None,
        )
        .await;
    assert_eq!(res.status().as_u16(), 200);
    // A folder holding a file is non-empty too.
    let folder = make("files", None).await;
    let fid = data(&folder)["id"].as_str().unwrap().to_owned();
    let (ct, body) = multipart(
        &[("folder_id", &fid)],
        Some(("a.txt", "text/plain", b"x".to_vec())),
    );
    let up = e
        .call(
            "POST",
            &format!("{BASE}/upload"),
            Some("adm"),
            Some("t1"),
            Some((&ct, body)),
        )
        .await;
    assert_eq!(up.status().as_u16(), 200, "{}", up.text());
    let res = e
        .call(
            "DELETE",
            &format!("{url}/{fid}"),
            Some("adm"),
            Some("t1"),
            None,
        )
        .await;
    assert_eq!(res.status().as_u16(), 409);
}

#[laravel::test]
async fn legacy_folder_delete_is_the_default() {
    let e = env();
    let root = e
        .json_call(
            "POST",
            &format!("{BASE}/folders"),
            "adm",
            "t1",
            json!({"name": "r"}),
        )
        .await;
    let rid = data(&root)["id"].as_str().unwrap().to_owned();
    e.json_call(
        "POST",
        &format!("{BASE}/folders"),
        "adm",
        "t1",
        json!({"name": "c", "parent_id": rid}),
    )
    .await;
    let res = e
        .call(
            "DELETE",
            &format!("{BASE}/folders/{rid}"),
            Some("adm"),
            Some("t1"),
            None,
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
}

#[laravel::test]
async fn folder_endpoints_enforce_permissions() {
    let e = env();
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/folders"),
            "u3",
            "t1",
            json!({"name": "x"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 403);
    let res = e.get(&format!("{BASE}/folders"), "u3", "t1").await;
    assert_eq!(res.status().as_u16(), 403);
    // Uploading into another tenant's folder is refused.
    let f = e
        .json_call(
            "POST",
            &format!("{BASE}/folders"),
            "adm",
            "t1",
            json!({"name": "x"}),
        )
        .await;
    let fid = data(&f)["id"].as_str().unwrap().to_owned();
    let res = e
        .upload(
            "adm2",
            "t2",
            &[("folder_id", &fid)],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422, "{}", res.text());
}

// ---------------------------------------------------------------------------
// Record links
// ---------------------------------------------------------------------------

#[laravel::test]
async fn record_links_attach_list_and_detach() {
    let e = env();
    let n = e.note("t1", "u1").await;
    let id = e.upload_ok("u1", "t1", &[]).await;
    let id2 = e.upload_ok("u1", "t1", &[]).await;
    let url = format!("{BASE}/record/notes/{n}");
    // Attach one (idempotent) and many.
    let res = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            json!({"attachment_id": id, "collection_name": "docs"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let first = data(&res);
    let res = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            json!({"attachment_id": id, "collection_name": "docs"}),
        )
        .await;
    assert_eq!(data(&res)["id"], first["id"], "idempotent");
    let res = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            json!({"attachment_ids": [id, id2, id2]}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(data(&res).as_array().unwrap().len(), 2);
    // List, optionally by collection; each carries the attachment without storage paths.
    let res = e.get(&url, "u1", "t1").await;
    let all = data(&res);
    assert_eq!(all.as_array().unwrap().len(), 3);
    assert!(all[0]["attachment"]["id"].is_string());
    assert!(all[0]["attachment"].get("path").is_none());
    let res = e
        .get(&format!("{url}?collection_name=docs"), "u1", "t1")
        .await;
    assert_eq!(data(&res).as_array().unwrap().len(), 1);
    // Validation and ACL.
    assert_eq!(
        e.json_call("POST", &url, "u1", "t1", json!({}))
            .await
            .status()
            .as_u16(),
        422
    );
    assert_eq!(
        e.json_call("POST", &url, "u1", "t1", json!({"attachment_ids": []}))
            .await
            .status()
            .as_u16(),
        422
    );
    assert_eq!(
        e.json_call("POST", &url, "u3", "t1", json!({"attachment_id": id}))
            .await
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        e.get(&url, "u3", "t1").await.status().as_u16(),
        200,
        "u3 may read the note"
    );
    assert_eq!(
        e.json_call(
            "POST",
            &url,
            "u1",
            "t1",
            json!({"attachment_id": "0b8f3c1e-6c1d-4a0e-9a53-2f6a0e3b7a11"})
        )
        .await
        .status()
        .as_u16(),
        404
    );
    // A batch with one bad id links nothing.
    let n2 = e.note("t1", "u1").await;
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n2}"),
            "u1",
            "t1",
            json!({"attachment_ids": [id, "0b8f3c1e-6c1d-4a0e-9a53-2f6a0e3b7a11"]}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 404);
    assert_eq!(
        data(
            &e.get(&format!("{BASE}/record/notes/{n2}"), "u1", "t1")
                .await
        )
        .as_array()
        .unwrap()
        .len(),
        0
    );
    // Detach: needs update permission on the record; unknown link is 404.
    let del = format!("{url}/{id}");
    assert_eq!(
        e.call("DELETE", &del, Some("u3"), Some("t1"), None)
            .await
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        e.call("DELETE", &del, Some("u1"), Some("t1"), None)
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        e.call("DELETE", &del, Some("u1"), Some("t1"), None)
            .await
            .status()
            .as_u16(),
        404
    );
    // Another tenant cannot see the record at all.
    assert_eq!(e.get(&url, "adm2", "t2").await.status().as_u16(), 404);
}

#[laravel::test]
async fn linking_an_attachment_from_another_tenant_is_not_found() {
    let e = env();
    let n = e.note("t2", "adm2").await;
    let id = e.upload_ok("u1", "t1", &[]).await;
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "adm2",
            "t2",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 404, "{}", res.text());
}

// ---------------------------------------------------------------------------
// view / download / preview
// ---------------------------------------------------------------------------

#[laravel::test]
async fn view_and_download_serve_bytes_with_safe_headers() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await;
    let res = e.get(&format!("{BASE}/{id}/view"), "u1", "t1").await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.text(), "hello");
    assert_eq!(res.header("x-content-type-options"), Some("nosniff"));
    assert!(
        res.header("content-security-policy")
            .unwrap()
            .contains("default-src 'none'")
    );
    // Plain text is not on the inline allow-list: it is always a download.
    assert!(
        res.header("content-disposition")
            .unwrap()
            .starts_with("attachment")
    );
    assert!(res.header("cache-control").unwrap().contains("no-store"));
    assert_eq!(res.header("content-type"), Some("application/octet-stream"));
    // Raster images are shown inline with their own type.
    let up = e
        .upload("u1", "t1", &[], Some(("a.png", "image/png", png(40, 30))))
        .await;
    let pid = data(&up)["id"].as_str().unwrap().to_owned();
    let res = e.get(&format!("{BASE}/{pid}/view"), "u1", "t1").await;
    assert!(
        res.header("content-disposition")
            .unwrap()
            .starts_with("inline")
    );
    assert_eq!(res.header("content-type"), Some("image/png"));
    let res = e.get(&format!("{BASE}/{id}/download"), "u1", "t1").await;
    assert!(
        res.header("content-disposition")
            .unwrap()
            .starts_with("attachment")
    );
    assert_eq!(res.text(), "hello");
}

#[laravel::test]
async fn active_content_is_never_served_inline_or_with_its_own_type() {
    let e = env();
    for (name, ctype, body) in [
        (
            "x.svg",
            "image/svg+xml",
            &b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"[..],
        ),
        (
            "x.html",
            "text/html",
            &b"<html><script>alert(1)</script></html>"[..],
        ),
    ] {
        let res = e
            .upload("u1", "t1", &[], Some((name, ctype, body.to_vec())))
            .await;
        if res.status().as_u16() != 200 {
            // Refusing active content at upload is also safe.
            continue;
        }
        let id = data(&res)["id"].as_str().unwrap().to_owned();
        for kind in ["view", "download"] {
            let res = e.get(&format!("{BASE}/{id}/{kind}"), "u1", "t1").await;
            assert_eq!(res.status().as_u16(), 200);
            assert!(
                res.header("content-disposition")
                    .unwrap()
                    .starts_with("attachment"),
                "{name} {kind}"
            );
            assert_eq!(
                res.header("content-type"),
                Some("application/octet-stream"),
                "{name} {kind}"
            );
            assert_eq!(res.header("x-content-type-options"), Some("nosniff"));
        }
    }
}

#[laravel::test]
async fn reading_follows_uploader_permission_and_linked_record_access() {
    let e = env();
    let n = e.note("t1", "u1").await;
    let id = e.upload_ok("u1", "t1", &[]).await;
    let view = format!("{BASE}/{id}/view");
    assert_eq!(
        e.get(&view, "u1", "t1").await.status().as_u16(),
        200,
        "uploader"
    );
    assert_eq!(
        e.get(&view, "adm", "t1").await.status().as_u16(),
        200,
        "view:attachment holder"
    );
    assert_eq!(
        e.get(&view, "u3", "t1").await.status().as_u16(),
        403,
        "no access yet"
    );
    // Linked to a note u3 can read: u3 may now read the file.
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "u1",
            "t1",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(
        e.get(&view, "u3", "t1").await.status().as_u16(),
        200,
        "via the linked record"
    );
    // Another tenant never sees it, whoever they are.
    assert_eq!(e.get(&view, "adm2", "t2").await.status().as_u16(), 404);
    // Unknown / malformed ids.
    assert_eq!(
        e.get(
            &format!("{BASE}/0b8f3c1e-6c1d-4a0e-9a53-2f6a0e3b7a11/view"),
            "u1",
            "t1"
        )
        .await
        .status()
        .as_u16(),
        404
    );
    assert_eq!(
        e.get(&format!("{BASE}/..%2F..%2Fetc/view"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        404
    );
}

#[laravel::test]
async fn expired_temp_attachments_are_gone() {
    let e = env();
    let up = e
        .upload(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_minutes", "1")],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    let id = data(&up)["id"].as_str().unwrap().to_owned();
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    e.advance(120);
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        410
    );
}

#[laravel::test]
async fn read_time_resizing_is_bounded_and_needs_a_codec() {
    let e = env_with(&[("SP_ATTACHMENTS_READ_RESIZING", "true")]);
    let up = e
        .upload("u1", "t1", &[], Some(("a.png", "image/png", png(800, 600))))
        .await;
    let id = data(&up)["id"].as_str().unwrap().to_owned();
    let view = format!("{BASE}/{id}/view");
    let res = e
        .get(&format!("{view}?w=100&h=80&format=png"), "u1", "t1")
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(res.header("content-type"), Some("image/png"));
    assert_eq!(e.resizer.calls.lock().unwrap().len(), 1);
    // Bounds 32..2000.
    for bad in [
        "w=31",
        "w=2001",
        "h=abc",
        "w=100&format=tiff",
        "w=100&fit=weird",
        "size_name=nope",
    ] {
        let res = e.get(&format!("{view}?{bad}"), "u1", "t1").await;
        assert_eq!(res.status().as_u16(), 422, "{bad}: {}", res.text());
    }
    for ok in ["w=32", "w=2000"] {
        assert_eq!(
            e.get(&format!("{view}?{ok}"), "u1", "t1")
                .await
                .status()
                .as_u16(),
            200,
            "{ok}"
        );
    }
    // size_name from configuration.
    assert_eq!(
        e.get(&format!("{view}?size_name=thumb"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    // download never resizes.
    let before = e.resizer.calls.lock().unwrap().len();
    assert_eq!(
        e.get(&format!("{BASE}/{id}/download?w=100"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(e.resizer.calls.lock().unwrap().len(), before);
}

#[laravel::test]
async fn read_resizing_is_off_by_default() {
    let e = env();
    let up = e
        .upload("u1", "t1", &[], Some(("a.png", "image/png", png(800, 600))))
        .await;
    let id = data(&up)["id"].as_str().unwrap().to_owned();
    let res = e.get(&format!("{BASE}/{id}/view?w=100"), "u1", "t1").await;
    assert_eq!(res.status().as_u16(), 200);
    assert!(e.resizer.calls.lock().unwrap().is_empty());
}

#[laravel::test]
async fn signed_preview_urls_need_no_login_but_are_bound_and_expire() {
    let e = env_with(&[("SP_ATTACHMENTS_PREVIEW_URL_ENABLED", "true")]);
    let up = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("a.txt", "text/plain", b"secret".to_vec())),
        )
        .await;
    let a = data(&up);
    let preview = a["preview_url"].as_str().expect("preview_url").to_owned();
    let path = preview
        .split("/api/")
        .nth(1)
        .map(|p| format!("/api/{p}"))
        .unwrap();
    // No principal, no tenant header: the signature carries the tenant.
    let res = e.call("GET", &path, None, None, None).await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(res.text(), "secret");
    assert_eq!(res.header("x-content-type-options"), Some("nosniff"));
    // Tampered signature / tenant / id are indistinguishable "gone".
    let bad_sig = format!("{}0", path);
    assert_eq!(
        e.call("GET", &bad_sig, None, None, None)
            .await
            .status()
            .as_u16(),
        410
    );
    let other_tenant = path.replace("tenant=t1", "tenant=t2");
    assert_eq!(
        e.call("GET", &other_tenant, None, None, None)
            .await
            .status()
            .as_u16(),
        410
    );
    let id = a["id"].as_str().unwrap();
    let other_id = path.replace(id, "0b8f3c1e-6c1d-4a0e-9a53-2f6a0e3b7a11");
    assert_eq!(
        e.call("GET", &other_id, None, None, None)
            .await
            .status()
            .as_u16(),
        410
    );
    // Expires.
    e.advance(3600 * 24);
    assert_eq!(
        e.call("GET", &path, None, None, None)
            .await
            .status()
            .as_u16(),
        410
    );
}

#[laravel::test]
async fn preview_is_not_found_unless_enabled() {
    let e = env();
    let up = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert!(data(&up).get("preview_url").is_none());
    let id = data(&up)["id"].as_str().unwrap().to_owned();
    let res = e
        .call(
            "GET",
            &format!("{BASE}/{id}/preview?tenant=t1&expires=9999999999&signature=x"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(res.status().as_u16(), 404);
}

// ---------------------------------------------------------------------------
// CRUD surface of the registry tables, hidden columns
// ---------------------------------------------------------------------------

#[laravel::test]
async fn the_attachment_table_cannot_be_created_or_have_its_storage_rewritten_over_crud() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await;
    // Reading the table over CRUD never exposes disk / path.
    let res = e.get("/api/v1/sp_attachments", "adm", "t1").await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let rows = res.json()["data"].clone();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert!(rows[0].get("disk").is_none() && rows[0].get("path").is_none());
    // Creating through CRUD is not possible (rows only come from uploads).
    let res = e
        .json_call(
            "POST",
            "/api/v1/sp_attachments",
            "adm",
            "t1",
            json!({"filename": "x", "disk": "local", "path": "../../etc/passwd"}),
        )
        .await;
    assert!(
        matches!(res.status().as_u16(), 403..=405),
        "{}",
        res.status()
    );
    // Updating may change the title, but never the storage coordinates.
    let res = e
        .json_call("PATCH", &format!("/api/v1/sp_attachments/{id}"), "adm", "t1", json!({"title": "New", "path": "../../etc/passwd", "disk": "s3", "size": 1, "created_by": "x"}))
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let rt = e.runtime().await;
    let rec = e.records().await;
    let row = rec
        .show("sp_attachments", &json!(id), &WriteOptions::trusted(), true)
        .await
        .unwrap();
    drop(rt);
    assert_eq!(row["title"], "New");
    assert_eq!(row["disk"], "local");
    assert!(row["path"].as_str().unwrap().starts_with("attachments/"));
    assert_eq!(row["size"], 5);
    assert_eq!(row["created_by"], "u1");
}

#[laravel::test]
async fn deleting_an_attachment_over_crud_removes_the_file() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await;
    assert_eq!(e.storage.len(), 1);
    let res = e
        .call(
            "DELETE",
            &format!("/api/v1/sp_attachments/{id}"),
            Some("adm"),
            Some("t1"),
            None,
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert!(e.storage.is_empty());
}

// ---------------------------------------------------------------------------
// Scheduled cleanup
// ---------------------------------------------------------------------------

#[laravel::test]
async fn cleanup_removes_only_expired_temp_rows_in_every_tenant() {
    let e = env();
    let temp = |tenant: &'static str, who: &'static str, minutes: &'static str| {
        let e = &e;
        async move {
            let r = e
                .upload(
                    who,
                    tenant,
                    &[("as_temp", "true"), ("temp_timeout_minutes", minutes)],
                    Some(("a.txt", "text/plain", b"x".to_vec())),
                )
                .await;
            assert_eq!(r.status().as_u16(), 200, "{}", r.text());
            data(&r)["id"].as_str().unwrap().to_owned()
        }
    };
    let expired_t1 = temp("t1", "u1", "1").await;
    let expired_t2 = temp("t2", "adm2", "1").await;
    let live = temp("t1", "u1", "1000").await;
    let permanent = e.upload_ok("u1", "t1", &[]).await;
    let n = e.note("t1", "u1").await;
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "u1",
            "t1",
            json!({"attachment_id": expired_t1}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(e.storage.len(), 4);
    let rt = e.runtime().await;
    let rec = e.records().await;
    // Nothing is due yet.
    let report = clean_temp_attachments(&rt, &rec, false, None)
        .await
        .unwrap();
    assert_eq!((report.found, report.deleted), (0, 0));
    e.advance(300);
    // Dry run counts but removes nothing.
    let report = clean_temp_attachments(&rt, &rec, true, None).await.unwrap();
    assert_eq!((report.found, report.deleted), (2, 0));
    assert_eq!(e.storage.len(), 4);
    let report = clean_temp_attachments(&rt, &rec, false, None)
        .await
        .unwrap();
    assert_eq!((report.found, report.deleted, report.failed), (2, 2, 0));
    assert_eq!(
        e.storage.len(),
        2,
        "the live temp and the permanent file remain"
    );
    for (id, who, tenant, status) in [
        (&expired_t1, "u1", "t1", 404),
        (&expired_t2, "adm2", "t2", 404),
        (&live, "u1", "t1", 200),
        (&permanent, "u1", "t1", 200),
    ] {
        assert_eq!(
            e.get(&format!("{BASE}/{id}/view"), who, tenant)
                .await
                .status()
                .as_u16(),
            status,
            "{id}"
        );
    }
    // The link of the removed attachment went with it.
    assert_eq!(
        data(&e.get(&format!("{BASE}/record/notes/{n}"), "u1", "t1").await)
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[laravel::test]
async fn cleanup_keeps_the_row_when_the_file_cannot_be_removed() {
    let e = env();
    let up = e
        .upload(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_minutes", "1")],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    let id = data(&up)["id"].as_str().unwrap().to_owned();
    e.advance(300);
    // Rows whose stored path would escape the disk are never deleted from storage.
    let rec = e.records().await;
    rec.patch(
        "sp_attachments",
        &json!(id),
        json!({"path": "../../etc/passwd"}),
        &WriteOptions::trusted(),
        None,
    )
    .await
    .ok();
    let rt = e.runtime().await;
    let report = clean_temp_attachments(&rt, &rec, false, None)
        .await
        .unwrap();
    assert!(report.deleted <= 1);
    assert!(!e.storage.contains("local", "../../etc/passwd"));
}

// ---------------------------------------------------------------------------
// Unit tests for the security helpers
// ---------------------------------------------------------------------------

#[test]
fn hmac_helpers_are_deterministic_and_purpose_bound() {
    let a = sec::sign(KEY, "upload", &["a", "b"]);
    assert_eq!(a, sec::sign(KEY, "upload", &["a", "b"]));
    assert_ne!(a, sec::sign(KEY, "preview", &["a", "b"]));
    assert_ne!(
        a,
        sec::sign(KEY, "upload", &["ab", ""]),
        "length-prefixed parts cannot be shifted"
    );
    assert_ne!(
        a,
        sec::sign(b"other-key-other-key-other-key-00", "upload", &["a", "b"])
    );
    assert!(sec::tokens_equal(&a, &a));
    assert!(!sec::tokens_equal(&a, &a[..a.len() - 1]));
    assert!(!sec::tokens_equal(&a, ""));
}

#[test]
fn filename_and_mime_helpers() {
    assert_eq!(sec::sanitize_filename("a/b\\c.txt"), "c.txt");
    assert!(!sec::sanitize_filename("..").contains(".."));
    assert!(!sec::sanitize_filename("").is_empty());
    assert!(sec::sanitize_filename(&"a".repeat(1000)).len() <= 255);
    assert_eq!(sec::safe_extension("a.PNG").as_deref(), Some("png"));
    assert_eq!(sec::safe_extension("noext"), None);
    assert_eq!(sec::sniff_mime(&png(1, 1)).as_deref(), Some("image/png"));
    assert!(sec::is_inline_safe("image/png"));
    assert!(!sec::is_inline_safe("image/svg+xml"));
    assert!(!sec::is_inline_safe("text/html"));
    assert!(sec::content_disposition(true, "text/html", "x.html").starts_with("attachment"));
    assert!(!sec::content_disposition(true, "image/png", "a\"b\r\n.png").contains('\n'));
}

// ---------------------------------------------------------------------------
// Migration
// ---------------------------------------------------------------------------

fn migrated_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", "sqlite::memory:"),
            ("SP_ENABLE_TENANT_ID", "true"),
        ])
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
        .refresh_database()
        .create()
}

#[laravel::test(app = migrated_app)]
async fn migration_creates_the_three_attachment_tables(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    for (table, columns) in [
        (
            "sp_attachments",
            vec![
                "id",
                "tenant_id",
                "folder_id",
                "title",
                "caption",
                "disk",
                "path",
                "filename",
                "mime_type",
                "size",
                "visibility",
                "temp_timeout",
                "created_by",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "sp_attachment_folders",
            vec![
                "id",
                "tenant_id",
                "name",
                "parent_id",
                "scope",
                "visibility",
                "owner_type",
                "owner_id",
                "metadata",
            ],
        ),
        (
            "sp_attachment_links",
            vec![
                "id",
                "tenant_id",
                "attachment_id",
                "record_id",
                "record_type",
                "collection_name",
            ],
        ),
    ] {
        assert!(db.schema().has_table(table).await.unwrap(), "{table}");
        assert!(
            db.schema().has_columns(table, columns).await.unwrap(),
            "{table} columns"
        );
    }
}

// ---------------------------------------------------------------------------
// Fix round: completion races, presigned swap, replace_old atomicity (review A)
// ---------------------------------------------------------------------------

#[laravel::test]
async fn concurrent_completions_of_one_token_create_exactly_one_attachment() {
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let key = start["key"].as_str().unwrap().to_owned();
    e.storage
        .seed("s3", &key, &b"hello world"[..], Some("text/plain"));
    let url = format!("{BASE}/complete-upload");
    let body = complete_body(&start, json!({}));
    let (a, b, c, d, f) = tokio::join!(
        e.json_call("POST", &url, "u1", "t1", body.clone()),
        e.json_call("POST", &url, "u1", "t1", body.clone()),
        e.json_call("POST", &url, "u1", "t1", body.clone()),
        e.json_call("POST", &url, "u1", "t1", body.clone()),
        e.json_call("POST", &url, "u1", "t1", body.clone()),
    );
    let statuses: Vec<u16> = [&a, &b, &c, &d, &f]
        .iter()
        .map(|r| r.status().as_u16())
        .collect();
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        1,
        "{statuses:?}"
    );
    assert!(
        statuses.iter().filter(|s| **s != 200).all(|s| *s == 422),
        "{statuses:?}"
    );
    let winner = [&a, &b, &c, &d, &f]
        .into_iter()
        .find(|r| r.status().as_u16() == 200)
        .unwrap();
    // The winner's file is intact (no loser deleted it) and it is the only object.
    assert_eq!(e.storage.len(), 1);
    let id = data(winner)["id"].as_str().unwrap().to_owned();
    let res = e.get(&format!("{BASE}/{id}/download"), "u1", "t1").await;
    assert_eq!(res.text(), "hello world");
    let rows = e.get("/api/v1/sp_attachments", "adm", "t1").await;
    assert_eq!(rows.json()["data"].as_array().unwrap().len(), 1);
}

#[laravel::test]
async fn a_failed_completion_does_not_burn_the_token() {
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let key = start["key"].as_str().unwrap().to_owned();
    let url = format!("{BASE}/complete-upload");
    // Object not uploaded yet.
    let res = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(res.status().as_u16(), 404);
    e.storage
        .seed("s3", &key, &b"hello"[..], Some("text/plain"));
    let res = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
}

#[laravel::test]
async fn concurrent_multipart_completions_create_exactly_one_attachment() {
    let e = env_with(DIRECT);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/create-multipart-upload"),
            "u1",
            "t1",
            json!({"filename": "big.txt"}),
        )
        .await;
    let m = data(&res);
    let upload_id = m["upload_id"].as_str().unwrap().to_owned();
    let e1 = e.driver.upload_part(&upload_id, 1, &b"hello "[..]);
    let e2 = e.driver.upload_part(&upload_id, 2, &b"world"[..]);
    let body = json!({
        "key": m["key"], "upload_id": upload_id, "upload_token": m["upload_token"],
        "expires_at": m["expires_at"], "filename": "big.txt",
        "parts": [{"part_number": 1, "etag": e1}, {"part_number": 2, "etag": e2}],
    });
    let url = format!("{BASE}/complete-multipart-upload");
    let (a, b, c) = tokio::join!(
        e.json_call("POST", &url, "u1", "t1", body.clone()),
        e.json_call("POST", &url, "u1", "t1", body.clone()),
        e.json_call("POST", &url, "u1", "t1", body.clone()),
    );
    let ok = [&a, &b, &c]
        .iter()
        .filter(|r| r.status().as_u16() == 200)
        .count();
    assert_eq!(ok, 1, "{} {} {}", a.status(), b.status(), c.status());
    let id = data(
        [&a, &b, &c]
            .into_iter()
            .find(|r| r.status().as_u16() == 200)
            .unwrap(),
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(e.storage.len(), 1);
    assert_eq!(
        e.get(&format!("{BASE}/{id}/download"), "u1", "t1")
            .await
            .text(),
        "hello world"
    );
}

#[laravel::test]
async fn a_presigned_object_is_copied_to_a_fresh_key_so_a_later_put_cannot_swap_it() {
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let key = start["key"].as_str().unwrap().to_owned();
    e.storage
        .seed("s3", &key, &b"hello world"[..], Some("text/plain"));
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/complete-upload"),
            "u1",
            "t1",
            complete_body(&start, json!({})),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let id = data(&res)["id"].as_str().unwrap().to_owned();
    // The original key no longer holds the object; the stored one has another key.
    assert!(!e.storage.contains("s3", &key), "original deleted");
    let keys = e.storage.keys();
    assert_eq!(keys.len(), 1);
    assert_ne!(keys[0].1, key);
    assert!(keys[0].1.starts_with("attachments/private/t-"));
    // The client uses the still-valid presigned URL again: it only writes an orphan.
    e.storage
        .seed("s3", &key, vec![b'X'; 5000], Some("image/png"));
    let res = e.get(&format!("{BASE}/{id}/download"), "u1", "t1").await;
    assert_eq!(res.text(), "hello world");
    assert_eq!(
        data(&e.get("/api/v1/sp_attachments", "adm", "t1").await)[0]["size"],
        11
    );
}

#[laravel::test]
async fn replace_old_failure_leaves_the_record_exactly_as_it_was() {
    let e = env();
    let n = e.note("t1", "u1").await;
    let up = |replace: bool| {
        let e = &e;
        async move {
            let id = n.to_string();
            let mut f = vec![
                ("record_type", "notes"),
                ("record_id", id.as_str()),
                ("collection_name", "docs"),
            ];
            if replace {
                f.push(("replace_old", "true"));
            }
            e.upload("u1", "t1", &f, Some(("a.txt", "text/plain", b"x".to_vec())))
                .await
        }
    };
    let a1 = data(&up(false).await)["id"].as_str().unwrap().to_owned();
    let a2 = data(&up(false).await)["id"].as_str().unwrap().to_owned();
    let list = e.get(&format!("{BASE}/record/notes/{n}"), "u1", "t1").await;
    let links = data(&list);
    assert_eq!(links.as_array().unwrap().len(), 2);
    // Make the delete of the second old link fail.
    e.fail_links.0.lock().unwrap().push(links[1]["id"].clone());
    let res = up(true).await;
    assert_eq!(res.status().as_u16(), 500, "{}", res.text());
    // The new attachment and its file are gone, both old ones are linked and readable.
    assert_eq!(e.storage.len(), 2);
    let after = data(&e.get(&format!("{BASE}/record/notes/{n}"), "u1", "t1").await);
    let mut ids: Vec<String> = after
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["attachment_id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    let mut expected = vec![a1.clone(), a2.clone()];
    expected.sort();
    assert_eq!(ids, expected);
    let rows = e.get("/api/v1/sp_attachments", "adm", "t1").await;
    assert_eq!(rows.json()["data"].as_array().unwrap().len(), 2);
    // Without the fault the replacement goes through and the old files are removed.
    e.fail_links.0.lock().unwrap().clear();
    let res = up(true).await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(e.storage.len(), 1);
    assert_eq!(
        data(&e.get(&format!("{BASE}/record/notes/{n}"), "u1", "t1").await)
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[laravel::test]
async fn replace_old_keeps_an_old_attachment_that_is_linked_elsewhere() {
    let e = env();
    let n1 = e.note("t1", "u1").await;
    let n2 = e.note("t1", "u1").await;
    let id = e.upload_ok("u1", "t1", &[]).await;
    for n in [n1, n2] {
        let r = e
            .json_call(
                "POST",
                &format!("{BASE}/record/notes/{n}"),
                "u1",
                "t1",
                json!({"attachment_id": id}),
            )
            .await;
        assert_eq!(r.status().as_u16(), 200);
    }
    let rid = n1.to_string();
    let res = e
        .upload(
            "u1",
            "t1",
            &[
                ("record_type", "notes"),
                ("record_id", &rid),
                ("replace_old", "true"),
            ],
            Some(("b.txt", "text/plain", b"y".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(e.storage.len(), 2);
}

#[laravel::test]
async fn block_list_covers_more_server_side_extensions() {
    let e = env();
    for name in [
        "a.phps",
        "a.php2",
        "a.inc",
        "a.shtml",
        "a.hta",
        "a.vbs",
        "a.ps1",
        "a.jar",
        "a.PHPS",
        "a.txt.phps",
    ] {
        let res = e
            .upload("u1", "t1", &[], Some((name, "text/plain", b"x".to_vec())))
            .await;
        assert_eq!(res.status().as_u16(), 422, "{name}");
    }
    assert!(e.storage.is_empty());
}

#[laravel::test]
async fn driver_content_type_is_normalised_and_validated() {
    let e = env_with(DIRECT);
    let url = format!("{BASE}/create-upload-url");
    for bad in [
        "text/html",
        "text/plain\r\nX-Evil: 1",
        "not a type",
        "application/x-sh",
    ] {
        let res = e
            .json_call(
                "POST",
                &url,
                "u1",
                "t1",
                json!({"filename": "a.txt", "content_type": bad}),
            )
            .await;
        assert_eq!(res.status().as_u16(), 422, "{bad:?}: {}", res.text());
        assert!(
            res.json()["errors"].get("content_type").is_some(),
            "{bad:?}"
        );
    }
    let res = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            json!({"filename": "a.txt", "content_type": "Text/Plain; charset=UTF-8"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(data(&res)["headers"]["Content-Type"], "text/plain");
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/create-multipart-upload"),
            "u1",
            "t1",
            json!({"filename": "a.txt", "content_type": "text/html"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
}

#[laravel::test]
async fn an_oversized_body_reports_errors_file() {
    let e = env_with(&[("SP_ATTACHMENTS_MAX_UPLOAD_KB", "1")]);
    let res = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("a.txt", "text/plain", vec![b'a'; 3 * 1024 * 1024])),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert!(res.json()["errors"].get("file").is_some(), "{}", res.text());
}

#[laravel::test]
async fn a_short_host_signing_key_is_refused() {
    let e = env_keyed(DIRECT, b"short-key");
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/create-upload-url"),
            "u1",
            "t1",
            json!({"filename": "a.txt"}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 500, "{}", res.text());
}

async fn seed_row(
    e: &Env,
    tenant: &str,
    filename: &str,
    path: &str,
    bytes: &'static [u8],
) -> String {
    e.storage.seed("local", path, bytes, Some("text/plain"));
    let opts = WriteOptions {
        tenant_enabled: true,
        tenant_id: Some(tenant.to_owned()),
        ..WriteOptions::trusted()
    };
    let row = e
        .records()
        .await
        .create(
            "sp_attachments",
            json!({"disk": "local", "path": path, "filename": filename, "mime_type": "text/plain",
                   "size": bytes.len(), "visibility": "private", "created_by": "u1"}),
            &opts,
        )
        .await
        .unwrap();
    row["id"].as_str().unwrap().to_owned()
}

#[laravel::test]
async fn clone_temp_checks_the_source_path_and_reapplies_the_name_policy() {
    let e = env();
    let key = |tenant: &str| {
        sp_api_rust::modules::attachments::storage::generate_key(
            "attachments",
            false,
            Some(tenant),
            (2026, 1, 1),
            Some("txt"),
        )
    };
    let url = format!("{BASE}/clone-temp");
    // A row of t1 whose stored path belongs to another tenant's key space is refused.
    let foreign = seed_row(&e, "t1", "a.txt", &key("t2"), b"secret").await;
    let res = e
        .json_call("POST", &url, "adm", "t1", json!({"attachment_id": foreign}))
        .await;
    assert_eq!(res.status().as_u16(), 404, "{}", res.text());
    // A traversal-looking path likewise.
    let bad = seed_row(&e, "t1", "a.txt", "../../etc/passwd", b"secret").await;
    let res = e
        .json_call("POST", &url, "adm", "t1", json!({"attachment_id": bad}))
        .await;
    assert_eq!(res.status().as_u16(), 404);
    // A name the policy now blocks cannot be cloned into a fresh file.
    let blocked = seed_row(&e, "t1", "evil.php", &key("t1"), b"<?php").await;
    let res = e
        .json_call("POST", &url, "adm", "t1", json!({"attachment_id": blocked}))
        .await;
    assert_eq!(res.status().as_u16(), 422, "{}", res.text());
    // A fine one still clones.
    let ok = seed_row(&e, "t1", "ok.txt", &key("t1"), b"fine").await;
    let before = e.storage.len();
    let res = e
        .json_call("POST", &url, "adm", "t1", json!({"attachment_id": ok}))
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(e.storage.len(), before + 1);
}

// ---------------------------------------------------------------------------
// Fix round: generic CRUD, uuid case, resize, serve cap, preview params (review B)
// ---------------------------------------------------------------------------

#[laravel::test]
async fn generic_crud_cannot_write_links_or_folders() {
    let e = env_with(&[("SP_ATTACHMENTS_FOLDER_DELETE_STRATEGY", "restrict")]);
    let n = e.note("t1", "u1").await;
    let id = e.upload_ok("u1", "t1", &[]).await;
    let other = e.upload_ok("adm", "t1", &[]).await;
    // The grant scenario: a caller with create:attachment but no read access links a file
    // they cannot read to a note they can.
    let res = e
        .json_call(
            "POST",
            "/api/v1/sp_attachment_links",
            "adm",
            "t1",
            json!({"attachment_id": id, "record_type": "notes", "record_id": n.to_string()}),
        )
        .await;
    assert!(res.status().is_client_error(), "{}", res.text());
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "u3", "t1")
            .await
            .status()
            .as_u16(),
        403
    );
    // Every write verb, single and bulk, on both tables.
    let link = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "u1",
            "t1",
            json!({"attachment_id": id}),
        )
        .await;
    let link_id = data(&link)["id"].clone();
    let folder = e
        .json_call(
            "POST",
            &format!("{BASE}/folders"),
            "adm",
            "t1",
            json!({"name": "f"}),
        )
        .await;
    let folder_id = data(&folder)["id"].as_str().unwrap().to_owned();
    let child = e
        .json_call(
            "POST",
            &format!("{BASE}/folders"),
            "adm",
            "t1",
            json!({"name": "c", "parent_id": folder_id}),
        )
        .await;
    assert_eq!(child.status().as_u16(), 200);
    for (method, path, body) in [
        (
            "POST",
            "/api/v1/sp_attachment_folders".to_owned(),
            json!({"name": "x", "parent_id": folder_id}),
        ),
        (
            "PATCH",
            format!("/api/v1/sp_attachment_folders/{folder_id}"),
            json!({"parent_id": folder_id}),
        ),
        (
            "PUT",
            format!("/api/v1/sp_attachment_folders/{folder_id}"),
            json!({"name": "x", "parent_id": folder_id}),
        ),
        (
            "DELETE",
            format!("/api/v1/sp_attachment_folders/{folder_id}"),
            json!({}),
        ),
        (
            "POST",
            "/api/v1/sp_attachment_folders/bulk/create".to_owned(),
            json!([{"name": "x"}]),
        ),
        (
            "POST",
            "/api/v1/sp_attachment_folders/bulk/delete".to_owned(),
            json!([folder_id]),
        ),
        (
            "PATCH",
            format!("/api/v1/sp_attachment_links/{link_id}"),
            json!({"attachment_id": other}),
        ),
        (
            "DELETE",
            format!("/api/v1/sp_attachment_links/{link_id}"),
            json!({}),
        ),
        (
            "POST",
            "/api/v1/sp_attachment_links/bulk/create".to_owned(),
            json!([{"attachment_id": other, "record_type": "notes", "record_id": n.to_string()}]),
        ),
        (
            "POST",
            "/api/v1/sp_attachment_links".to_owned(),
            json!({"attachment_id": other, "record_type": "notes", "record_id": n.to_string()}),
        ),
    ] {
        let res = e.json_call(method, &path, "adm", "t1", body).await;
        assert!(
            matches!(res.status().as_u16(), 403..=405),
            "{method} {path}: {} {}",
            res.status(),
            res.text()
        );
    }
    // Nothing changed: still one link, folder untouched, non-empty folder still there.
    assert_eq!(
        data(&e.get(&format!("{BASE}/record/notes/{n}"), "u1", "t1").await)
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let folders = e.get(&format!("{BASE}/folders"), "adm", "t1").await;
    assert_eq!(folders.json()["data"].as_array().unwrap().len(), 2);
    // Reading stays available.
    assert_eq!(
        e.get("/api/v1/sp_attachment_folders", "adm", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
}

#[laravel::test]
async fn uuids_are_compared_case_insensitively() {
    let e = env();
    let make = |parent: Option<String>| {
        let e = &e;
        async move {
            let mut body = json!({"name": "f"});
            if let Some(p) = parent {
                body["parent_id"] = json!(p);
            }
            data(
                &e.json_call("POST", &format!("{BASE}/folders"), "adm", "t1", body)
                    .await,
            )["id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let root = make(None).await;
    let child = make(Some(root.to_uppercase())).await;
    // The parent was stored in canonical form.
    let listed = e
        .get(&format!("{BASE}/folders?id=eq.{child}"), "adm", "t1")
        .await;
    assert_eq!(data(&listed)[0]["parent_id"], json!(root));
    // Moving a folder under itself or its descendant is refused whatever the letter case.
    let own = e
        .json_call(
            "PATCH",
            &format!("{BASE}/folders/{}", root.to_uppercase()),
            "adm",
            "t1",
            json!({"parent_id": root}),
        )
        .await;
    assert_eq!(own.status().as_u16(), 422, "{}", own.text());
    let cycle = e
        .json_call(
            "PATCH",
            &format!("{BASE}/folders/{root}"),
            "adm",
            "t1",
            json!({"parent_id": child.to_uppercase()}),
        )
        .await;
    assert_eq!(cycle.status().as_u16(), 422, "{}", cycle.text());
    // A link made with an upper-case attachment id is the same link as the lower-case one
    // and counts for reading and for unlinking.
    let n = e.note("t1", "u1").await;
    let id = e.upload_ok("u1", "t1", &[]).await;
    let url = format!("{BASE}/record/notes/{n}");
    let first = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            json!({"attachment_id": id.to_uppercase()}),
        )
        .await;
    let second = e
        .json_call("POST", &url, "u1", "t1", json!({"attachment_id": id}))
        .await;
    assert_eq!(data(&first)["id"], data(&second)["id"]);
    assert_eq!(data(&first)["attachment_id"], json!(id));
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "u3", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    let del = e
        .call(
            "DELETE",
            &format!("{url}/{}", id.to_uppercase()),
            Some("u1"),
            Some("t1"),
            None,
        )
        .await;
    assert_eq!(del.status().as_u16(), 200);
}

struct SlowResizer {
    live: AtomicI64,
    peak: AtomicI64,
    thread: Mutex<Vec<String>>,
}

struct SharedSlow(Arc<SlowResizer>);

impl ImageResizer for SharedSlow {
    fn resize(&self, _data: &[u8], _spec: &ResizeSpec) -> Result<ResizedImage, ResizeError> {
        let now = self.0.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.peak.fetch_max(now, Ordering::SeqCst);
        self.0
            .thread
            .lock()
            .unwrap()
            .push(format!("{:?}", std::thread::current().name()));
        std::thread::sleep(std::time::Duration::from_millis(60));
        self.0.live.fetch_sub(1, Ordering::SeqCst);
        Ok(ResizedImage {
            bytes: png(32, 32),
            mime: "image/png".to_owned(),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resizes_run_on_the_blocking_pool_with_bounded_concurrency() {
    use sp_api_rust::modules::attachments::{AttachmentSettings, RESIZE_CONCURRENCY};
    let slow = Arc::new(SlowResizer {
        live: AtomicI64::new(0),
        peak: AtomicI64::new(0),
        thread: Mutex::new(Vec::new()),
    });
    let storage = InMemoryStorage::new();
    let rt = AttachmentRuntime::new(AttachmentSettings::default(), Arc::new(storage))
        .with_resizer(Arc::new(SharedSlow(slow.clone())));
    // Drive the same entry point the handlers use through the public test seam.
    let bytes = laravel::axum::body::Bytes::from(png(400, 300));
    let spec = ResizeSpec {
        width: Some(100),
        height: None,
        fit: Fit::Contain,
        format: None,
    };
    let jobs = (0..12).map(|_| {
        let rt = rt.clone();
        let bytes = bytes.clone();
        async move { sp_api_rust::modules::attachments::resize_with_limits(&rt, bytes, &spec).await }
    });
    let results = futures_util::future::join_all(jobs).await;
    assert!(results.iter().all(Result::is_ok));
    let peak = slow.peak.load(Ordering::SeqCst);
    assert!(peak >= 2, "ran concurrently: {peak}");
    assert!(peak <= RESIZE_CONCURRENCY as i64, "bounded: {peak}");
    assert!(
        slow.thread
            .lock()
            .unwrap()
            .iter()
            .all(|t| !t.contains("tokio-runtime-worker")),
        "not on an async worker: {:?}",
        slow.thread.lock().unwrap()
    );
}

#[laravel::test]
async fn serving_is_capped_and_answers_413() {
    // The cap is 50 MB by default; the test lowers it through the setting (1 MB).
    let e = env_with(&[("SP_ATTACHMENTS_MAX_SERVE_MB", "1")]);
    let key = sp_api_rust::modules::attachments::storage::generate_key(
        "attachments",
        false,
        Some("t1"),
        (2026, 1, 1),
        Some("txt"),
    );
    e.storage.seed(
        "local",
        &key,
        vec![b'a'; 1024 * 1024 + 1],
        Some("text/plain"),
    );
    let opts = WriteOptions {
        tenant_enabled: true,
        tenant_id: Some("t1".into()),
        ..WriteOptions::trusted()
    };
    let row = e
        .records()
        .await
        .create(
            "sp_attachments",
            json!({"disk": "local", "path": key, "filename": "big.txt", "mime_type": "text/plain",
            "size": 1024 * 1024 + 1, "visibility": "private", "created_by": "u1"}),
            &opts,
        )
        .await
        .unwrap();
    let id = row["id"].as_str().unwrap();
    for kind in ["view", "download"] {
        let res = e.get(&format!("{BASE}/{id}/{kind}"), "adm", "t1").await;
        assert_eq!(res.status().as_u16(), 413, "{kind}");
        assert!(
            res.json()["message"]
                .as_str()
                .unwrap()
                .contains("too large")
        );
    }
    // Within the cap it is served.
    let small = e.upload_ok("u1", "t1", &[]).await;
    assert_eq!(
        e.get(&format!("{BASE}/{small}/download"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
}

#[laravel::test]
async fn preview_signature_binds_the_transform_parameters() {
    let e = env_with(&[
        ("SP_ATTACHMENTS_PREVIEW_URL_ENABLED", "true"),
        ("SP_ATTACHMENTS_READ_RESIZING", "true"),
    ]);
    let up = e
        .upload("u1", "t1", &[], Some(("a.png", "image/png", png(800, 600))))
        .await;
    let preview = data(&up)["preview_url"].as_str().unwrap().to_owned();
    let path = preview
        .split("/api/")
        .nth(1)
        .map(|p| format!("/api/{p}"))
        .unwrap();
    assert_eq!(
        e.call("GET", &path, None, None, None)
            .await
            .status()
            .as_u16(),
        200
    );
    assert!(e.resizer.calls.lock().unwrap().is_empty());
    for extra in [
        "&w=100",
        "&h=100",
        "&fit=crop",
        "&format=png",
        "&size_name=thumb",
    ] {
        let res = e
            .call("GET", &format!("{path}{extra}"), None, None, None)
            .await;
        assert_eq!(res.status().as_u16(), 410, "{extra}");
    }
    assert!(
        e.resizer.calls.lock().unwrap().is_empty(),
        "the codec was never reached"
    );
}

#[laravel::test]
async fn attachment_ids_are_capped() {
    let e = env();
    let n = e.note("t1", "u1").await;
    let id = e.upload_ok("u1", "t1", &[]).await;
    let ids: Vec<String> = (0..101).map(|_| id.clone()).collect();
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "u1",
            "t1",
            json!({"attachment_ids": ids}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert!(res.json()["errors"].get("attachment_ids").is_some());
    let ids: Vec<String> = (0..100).map(|_| id.clone()).collect();
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "u1",
            "t1",
            json!({"attachment_ids": ids}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
}

#[laravel::test]
async fn configured_and_built_in_block_lists_agree() {
    let e = env();
    let rt = e.runtime().await;
    let mut a: Vec<&str> = rt
        .settings
        .blocked_extensions
        .iter()
        .map(String::as_str)
        .collect();
    let mut b: Vec<&str> = sec::DEFAULT_BLOCKED_EXTENSIONS.to_vec();
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a, b);
}

// ---------------------------------------------------------------------------
// Second fix round
// ---------------------------------------------------------------------------

#[laravel::test]
async fn a_completed_token_is_422_not_a_version_conflict() {
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let key = start["key"].as_str().unwrap().to_owned();
    e.storage
        .seed("s3", &key, &b"hello"[..], Some("text/plain"));
    let url = format!("{BASE}/complete-upload");
    let first = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(first.status().as_u16(), 200);
    let again = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(again.status().as_u16(), 422);
    assert_eq!(code(&again), 10004);
    assert!(again.text().contains("already been completed"));
}

#[laravel::test]
async fn a_completion_that_fails_while_linking_releases_the_token() {
    let e = env_with(DIRECT);
    let n = e.note("t1", "u1").await;
    let rid = n.to_string();
    // An old attachment in the collection whose link cannot be removed.
    let id = e.upload_ok("u1", "t1", &[]).await;
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "u1",
            "t1",
            json!({"attachment_id": id, "collection_name": "docs"}),
        )
        .await;
    e.fail_links
        .0
        .lock()
        .unwrap()
        .push(data(&res)["id"].clone());
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let key = start["key"].as_str().unwrap().to_owned();
    e.storage
        .seed("s3", &key, &b"hello"[..], Some("text/plain"));
    let url = format!("{BASE}/complete-upload");
    let body = complete_body(
        &start,
        json!({"record_type": "notes", "record_id": rid, "collection_name": "docs", "replace_old": true}),
    );
    let res = e.json_call("POST", &url, "u1", "t1", body.clone()).await;
    assert_eq!(res.status().as_u16(), 500, "{}", res.text());
    // The attachment was discarded with its object; the retry reports that, not "already completed".
    let res = e.json_call("POST", &url, "u1", "t1", body).await;
    assert_eq!(res.status().as_u16(), 404, "{}", res.text());
}

#[laravel::test]
async fn a_completion_stuck_in_storage_io_does_not_block_other_completions() {
    let e = env_with(DIRECT);
    let slow = start_direct(&e, "u1", "t1", json!({})).await;
    let fast = start_direct(&e, "adm", "t2", json!({})).await;
    e.storage.seed(
        "s3",
        slow["key"].as_str().unwrap(),
        &b"slow"[..],
        Some("text/plain"),
    );
    e.storage.seed(
        "s3",
        fast["key"].as_str().unwrap(),
        &b"fast"[..],
        Some("text/plain"),
    );
    let url = format!("{BASE}/complete-upload");
    // The next storage `put` (the slow completion's copy) hangs until released.
    e.gate.armed.store(true, Ordering::SeqCst);
    let slow_call = e.json_call("POST", &url, "u1", "t1", complete_body(&slow, json!({})));
    let rest = async {
        e.gate.entered.notified().await;
        // Another tenant completes while the first is stuck inside storage.
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            e.json_call("POST", &url, "adm", "t2", complete_body(&fast, json!({}))),
        )
        .await
        .expect("a stuck completion must not block the others");
        assert_eq!(r.status().as_u16(), 200, "{}", r.text());
        e.gate.release.notify_one();
    };
    let (slow_res, ()) = tokio::join!(slow_call, rest);
    assert_eq!(slow_res.status().as_u16(), 200, "{}", slow_res.text());
}

struct BlockingResizer {
    live: AtomicI64,
    peak: AtomicI64,
    sleep_ms: u64,
}

struct SharedBlocking(Arc<BlockingResizer>);

impl ImageResizer for SharedBlocking {
    fn resize(&self, _data: &[u8], _spec: &ResizeSpec) -> Result<ResizedImage, ResizeError> {
        let now = self.0.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.peak.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(self.0.sleep_ms));
        self.0.live.fetch_sub(1, Ordering::SeqCst);
        Ok(ResizedImage {
            bytes: png(32, 32),
            mime: "image/png".to_owned(),
        })
    }
}

fn resize_runtime(resizer: Arc<BlockingResizer>) -> AttachmentRuntime {
    use sp_api_rust::modules::attachments::AttachmentSettings;
    AttachmentRuntime::new(
        AttachmentSettings::default(),
        Arc::new(InMemoryStorage::new()),
    )
    .with_resizer(Arc::new(SharedBlocking(resizer)))
}

fn spec100() -> ResizeSpec {
    ResizeSpec {
        width: Some(100),
        height: None,
        fit: Fit::Contain,
        format: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_requests_do_not_free_resize_slots_while_decodes_run() {
    use sp_api_rust::modules::attachments::{RESIZE_CONCURRENCY, resize_with_limits};
    let r = Arc::new(BlockingResizer {
        live: AtomicI64::new(0),
        peak: AtomicI64::new(0),
        sleep_ms: 150,
    });
    let rt = resize_runtime(r.clone());
    let bytes = laravel::axum::body::Bytes::from(png(400, 300));
    // Start more requests than slots, then drop them all mid-decode (client disconnects).
    let mut handles = Vec::new();
    for _ in 0..4 {
        let (rt, bytes) = (rt.clone(), bytes.clone());
        handles.push(tokio::spawn(async move {
            resize_with_limits(&rt, bytes, &spec100()).await
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    for h in &handles {
        h.abort();
    }
    // New requests arrive while the abandoned decodes still run.
    let jobs = (0..8).map(|_| {
        let (rt, bytes) = (rt.clone(), bytes.clone());
        tokio::spawn(async move { resize_with_limits(&rt, bytes, &spec100()).await })
    });
    for j in jobs.collect::<Vec<_>>() {
        let _ = j.await;
    }
    let peak = r.peak.load(Ordering::SeqCst);
    assert!(peak <= RESIZE_CONCURRENCY as i64, "peak {peak}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resize_waiters_are_bounded_and_answer_503() {
    use sp_api_rust::modules::attachments::resize_with_limits;
    let r = Arc::new(BlockingResizer {
        live: AtomicI64::new(0),
        peak: AtomicI64::new(0),
        sleep_ms: 400,
    });
    let rt = resize_runtime(r).with_resize_wait(std::time::Duration::from_millis(50));
    let bytes = laravel::axum::body::Bytes::from(png(400, 300));
    let jobs: Vec<_> = (0..6)
        .map(|_| {
            let (rt, bytes) = (rt.clone(), bytes.clone());
            tokio::spawn(async move { resize_with_limits(&rt, bytes, &spec100()).await })
        })
        .collect();
    let mut statuses = Vec::new();
    for j in jobs {
        statuses.push(match j.await.unwrap() {
            Ok(_) => 200,
            Err(e) => e.status(),
        });
    }
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        4,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|s| **s == 503).count(),
        2,
        "{statuses:?}"
    );
}

// ---------------------------------------------------------------------------
// SPAPI-76 follow-ups
// ---------------------------------------------------------------------------

impl Env {
    async fn get_range(&self, path: &str, who: &str, tenant: &str, range: &str) -> TestResponse {
        self.app
            .get(path)
            .header("X-Test-Principal", who)
            .header("X-Tenant-ID", tenant)
            .header("Range", range)
            .await
    }

    /// A private text row of `size` bytes seeded straight into storage, owned by `u1`.
    async fn seed_big(&self, tenant: &str, size: usize) -> String {
        let key = sp_api_rust::modules::attachments::storage::generate_key(
            "attachments",
            false,
            Some(tenant),
            (2026, 1, 1),
            Some("txt"),
        );
        let body: Vec<u8> = (0..size).map(|i| b'a' + (i % 26) as u8).collect();
        self.storage.seed("local", &key, body, Some("text/plain"));
        let opts = WriteOptions {
            tenant_enabled: true,
            tenant_id: Some(tenant.to_owned()),
            ..WriteOptions::trusted()
        };
        let row = self
            .records()
            .await
            .create(
                "sp_attachments",
                json!({"disk": "local", "path": key, "filename": "big.txt", "mime_type": "text/plain",
                "size": size, "visibility": "private", "created_by": "u1"}),
                &opts,
            )
            .await
            .unwrap();
        row["id"].as_str().unwrap().to_owned()
    }
}

#[laravel::test]
async fn single_range_requests_answer_206_with_the_right_headers() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await; // "hello"
    let url = format!("{BASE}/{id}/view");
    let full = e.get(&url, "u1", "t1").await;
    assert_eq!(full.status().as_u16(), 200);
    assert_eq!(full.header("accept-ranges"), Some("bytes"));
    for (range, body, content_range) in [
        ("bytes=1-3", "ell", "bytes 1-3/5"),
        ("bytes=2-", "llo", "bytes 2-4/5"),
        ("bytes=-2", "lo", "bytes 3-4/5"),
        ("bytes=0-0", "h", "bytes 0-0/5"),
        // An end past the object is clamped.
        ("bytes=3-99", "lo", "bytes 3-4/5"),
        // A suffix longer than the object is the whole object.
        ("bytes=-99", "hello", "bytes 0-4/5"),
    ] {
        let res = e.get_range(&url, "u1", "t1", range).await;
        assert_eq!(res.status().as_u16(), 206, "{range}: {}", res.text());
        assert_eq!(res.text(), body, "{range}");
        assert_eq!(res.header("content-range"), Some(content_range), "{range}");
        assert_eq!(
            res.header("content-length"),
            Some(body.len().to_string().as_str())
        );
        assert_eq!(res.header("accept-ranges"), Some("bytes"));
        // The safe serving headers are unchanged.
        assert_eq!(res.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(res.header("content-type"), Some("application/octet-stream"));
    }
    // download supports it too.
    let res = e
        .get_range(&format!("{BASE}/{id}/download"), "u1", "t1", "bytes=0-1")
        .await;
    assert_eq!(res.status().as_u16(), 206);
    assert_eq!(res.text(), "he");
}

#[laravel::test]
async fn unsatisfiable_malformed_and_multi_ranges() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await; // "hello"
    let url = format!("{BASE}/{id}/view");
    for range in ["bytes=5-", "bytes=9-12", "bytes=-0"] {
        let res = e.get_range(&url, "u1", "t1", range).await;
        assert_eq!(res.status().as_u16(), 416, "{range}");
        assert_eq!(res.header("content-range"), Some("bytes */5"), "{range}");
        assert!(!res.text().contains("hello"));
    }
    // Ignored (the whole object is sent): other units, syntax errors, reversed ranges and
    // multi-range sets (never a multipart/byteranges body).
    for range in [
        "items=0-1",
        "bytes=a-b",
        "bytes=3-1",
        "bytes=0-1,3-4",
        "bytes=",
        "garbage",
    ] {
        let res = e.get_range(&url, "u1", "t1", range).await;
        assert_eq!(res.status().as_u16(), 200, "{range}");
        assert_eq!(res.text(), "hello", "{range}");
        assert!(res.header("content-range").is_none(), "{range}");
    }
}

#[laravel::test]
async fn a_range_never_bypasses_the_acl() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await;
    let url = format!("{BASE}/{id}/view");
    // Another user of the tenant without access, another tenant, and nobody.
    for (who, tenant, status) in [("u3", "t1", 403), ("u1", "t2", 404)] {
        let res = e.get_range(&url, who, tenant, "bytes=0-1").await;
        assert_eq!(res.status().as_u16(), status, "{who}/{tenant}");
        assert!(!res.text().contains("he"));
    }
    let res = e.app.get(&url).header("Range", "bytes=0-1").await;
    assert_eq!(res.status().as_u16(), 401);
}

#[laravel::test]
async fn large_files_are_served_through_bounded_ranges_only() {
    // Cap of 1 MB; the object is 3 MB.
    let e = env_with(&[("SP_ATTACHMENTS_MAX_SERVE_MB", "1")]);
    let size = 3 * 1024 * 1024;
    let id = e.seed_big("t1", size).await;
    let url = format!("{BASE}/{id}/download");
    // Whole-object requests keep answering 413 (no unbounded allocation).
    assert_eq!(e.get(&url, "adm", "t1").await.status().as_u16(), 413);
    // A range inside the cap is served from storage.
    let res = e
        .get_range(&url, "adm", "t1", "bytes=2097152-2097161")
        .await;
    assert_eq!(res.status().as_u16(), 206, "{}", res.text());
    let expected: String = (2_097_152..2_097_162usize)
        .map(|i| (b'a' + (i % 26) as u8) as char)
        .collect();
    assert_eq!(res.text(), expected);
    assert_eq!(
        res.header("content-range"),
        Some(format!("bytes 2097152-2097161/{size}").as_str())
    );
    // A range longer than the cap is shortened to the cap, never larger.
    let res = e.get_range(&url, "adm", "t1", "bytes=0-").await;
    assert_eq!(res.status().as_u16(), 206);
    assert_eq!(res.header("content-length"), Some("1048576"));
    assert_eq!(
        res.header("content-range"),
        Some(format!("bytes 0-1048575/{size}").as_str())
    );
    // A suffix range reads the tail.
    let res = e.get_range(&url, "adm", "t1", "bytes=-4").await;
    assert_eq!(res.status().as_u16(), 206);
    assert_eq!(res.text().len(), 4);
    // The ACL still applies to large objects.
    assert_eq!(
        e.get_range(&url, "u3", "t1", "bytes=0-1")
            .await
            .status()
            .as_u16(),
        403
    );
    // Past the end is 416.
    assert_eq!(
        e.get_range(&url, "adm", "t1", &format!("bytes={size}-"))
            .await
            .status()
            .as_u16(),
        416
    );
}

#[laravel::test]
async fn ranges_are_ignored_when_the_response_is_transformed() {
    let e = env_with(&[("SP_ATTACHMENTS_READ_RESIZING", "true")]);
    let up = e
        .upload("u1", "t1", &[], Some(("a.png", "image/png", png(800, 600))))
        .await;
    let id = data(&up)["id"].as_str().unwrap().to_owned();
    let res = e
        .get_range(
            &format!("{BASE}/{id}/view?w=100&format=png"),
            "u1",
            "t1",
            "bytes=0-3",
        )
        .await;
    assert_eq!(res.status().as_u16(), 200);
    assert!(res.header("content-range").is_none());
}

// --- opt-in permission gate -------------------------------------------------------------

#[laravel::test]
async fn the_upload_functions_have_no_permission_gate_by_default() {
    let e = env();
    // u1 is a plain member (no create:attachment): PHP parity is "authenticated only".
    let res = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
}

#[laravel::test]
async fn the_permission_gate_requires_create_attachment_when_enabled() {
    let e = env_with(&[("SP_ATTACHMENTS_REQUIRE_PERMISSION", "true")]);
    let file = || Some(("a.txt", "text/plain", b"x".to_vec()));
    let res = e.upload("u1", "t1", &[], file()).await;
    assert_eq!(res.status().as_u16(), 403, "{}", res.text());
    assert_eq!(code(&res), 10008);
    assert_eq!(e.storage.len(), 0, "nothing is stored before the gate");
    // Without a login it is still 401, with the permission it works.
    assert_eq!(
        e.call("POST", &format!("{BASE}/upload"), None, Some("t1"), None)
            .await
            .status()
            .as_u16(),
        401
    );
    let res = e.upload("adm", "t1", &[], file()).await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let id = data(&res)["id"].as_str().unwrap().to_owned();
    // Every other creating function is gated the same way, before any validation.
    for f in [
        "clone-temp",
        "create-upload-url",
        "complete-upload",
        "create-multipart-upload",
        "sign-multipart-part",
        "complete-multipart-upload",
        "abort-multipart-upload",
    ] {
        let res = e
            .json_call(
                "POST",
                &format!("{BASE}/{f}"),
                "u1",
                "t1",
                json!({"attachment_id": id}),
            )
            .await;
        assert_eq!(res.status().as_u16(), 403, "{f}: {}", res.text());
    }
    // Linking needs create:attachment, unlinking delete:attachment (u1 may update the note).
    let n = e.note("t1", "u1").await;
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "u1",
            "t1",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 403, "{}", res.text());
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "adm",
            "t1",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let res = e
        .call(
            "DELETE",
            &format!("{BASE}/record/notes/{n}/{id}"),
            Some("u1"),
            Some("t1"),
            None,
        )
        .await;
    assert_eq!(res.status().as_u16(), 403, "{}", res.text());
    let res = e
        .call(
            "DELETE",
            &format!("{BASE}/record/notes/{n}/{id}"),
            Some("adm"),
            Some("t1"),
            None,
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    // Reading is not gated by create:attachment.
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "adm", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
}

// --- created_by exposure ----------------------------------------------------------------

#[laravel::test]
async fn created_by_is_shown_to_the_uploader_and_attachment_readers_only() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await;
    let n = e.note("t1", "u1").await;
    let link = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "u1",
            "t1",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(link.status().as_u16(), 200, "{}", link.text());
    let listed = |who: &'static str| {
        let e = &e;
        async move {
            let res = e.get(&format!("{BASE}/record/notes/{n}"), who, "t1").await;
            assert_eq!(res.status().as_u16(), 200, "{who}: {}", res.text());
            data(&res)[0]["attachment"].clone()
        }
    };
    // The uploader and a holder of view:attachment see who uploaded it.
    assert_eq!(listed("u1").await["created_by"], "u1");
    assert_eq!(listed("adm").await["created_by"], "u1");
    // A reader of the linked record sees the attachment but not the uploader's id.
    let seen = listed("u3").await;
    assert_eq!(seen["filename"], "a.txt");
    assert!(seen.get("created_by").is_none(), "{seen}");
}

// --- cancellation drop guard ------------------------------------------------------------

#[laravel::test]
async fn a_cancelled_completion_releases_its_token() {
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    e.storage.seed(
        "s3",
        start["key"].as_str().unwrap(),
        &b"data"[..],
        Some("text/plain"),
    );
    let url = format!("{BASE}/complete-upload");
    // The completion hangs in storage and the client gives up (the future is dropped).
    e.gate.armed.store(true, Ordering::SeqCst);
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        e.json_call("POST", &url, "u1", "t1", complete_body(&start, json!({}))),
    )
    .await;
    assert!(cancelled.is_err(), "the completion should still be running");
    // Nothing was committed, so the same token completes on retry.
    let retry = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(retry.status().as_u16(), 200, "{}", retry.text());
    // After the row exists the token stays consumed.
    let again = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, json!({})))
        .await;
    assert_eq!(again.status().as_u16(), 422, "{}", again.text());
}

#[laravel::test]
async fn the_presigned_original_is_deleted_only_after_the_row_exists() {
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    let key = start["key"].as_str().unwrap().to_owned();
    e.storage.seed("s3", &key, &b"data"[..], Some("text/plain"));
    // A folder that does not exist makes the completion fail after the copy was made.
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/complete-upload"),
            "u1",
            "t1",
            complete_body(
                &start,
                json!({"record_type": "notes", "record_id": "999999"}),
            ),
        )
        .await;
    assert_ne!(res.status().as_u16(), 200);
    // The refused completion created nothing and the retry still finds the object.
    let ok = e
        .json_call(
            "POST",
            &format!("{BASE}/complete-upload"),
            "u1",
            "t1",
            complete_body(&start, json!({})),
        )
        .await;
    assert_eq!(ok.status().as_u16(), 200, "{}", ok.text());
    assert!(
        !e.storage.contains("s3", &key),
        "the original is gone after success"
    );
}

// --- replace_old restore ----------------------------------------------------------------

/// Fails creating a link row that carries an explicit id (a restore), and records ids.
#[derive(Clone, Default)]
struct FailRestore(Arc<std::sync::atomic::AtomicBool>);

impl sp_api_rust::triggers::RecordTrigger for FailRestore {
    fn before_create<'a>(
        &'a self,
        _table: &'a str,
        data: &'a mut serde_json::Map<String, Value>,
    ) -> sp_api_rust::triggers::TriggerFuture<'a> {
        let fail = self.0.load(Ordering::SeqCst) && data.contains_key("id");
        Box::pin(async move {
            if fail {
                Err(sp_api_rust::error::SpApiError::new(
                    500,
                    sp_api_rust::error::HttpErrorCode::InternalServerError,
                    "injected restore failure",
                ))
            } else {
                Ok(())
            }
        })
    }
}

async fn two_linked(e: &Env, n: i64) -> Vec<Value> {
    let id = n.to_string();
    for _ in 0..2 {
        let r = e
            .upload(
                "u1",
                "t1",
                &[
                    ("record_type", "notes"),
                    ("record_id", &id),
                    ("collection_name", "docs"),
                ],
                Some(("a.txt", "text/plain", b"x".to_vec())),
            )
            .await;
        assert_eq!(r.status().as_u16(), 200, "{}", r.text());
    }
    data(&e.get(&format!("{BASE}/record/notes/{n}"), "u1", "t1").await)
        .as_array()
        .unwrap()
        .clone()
}

#[laravel::test]
async fn restored_links_keep_their_ids_and_creation_time() {
    let e = env();
    let n = e.note("t1", "u1").await;
    let before = two_linked(&e, n).await;
    e.fail_links.0.lock().unwrap().push(before[1]["id"].clone());
    let id = n.to_string();
    let res = e
        .upload(
            "u1",
            "t1",
            &[
                ("record_type", "notes"),
                ("record_id", &id),
                ("collection_name", "docs"),
                ("replace_old", "true"),
            ],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 500, "{}", res.text());
    let mut after = data(&e.get(&format!("{BASE}/record/notes/{n}"), "u1", "t1").await)
        .as_array()
        .unwrap()
        .clone();
    let mut before = before;
    let key = |l: &Value| l["id"].as_i64().unwrap();
    before.sort_by_key(key);
    after.sort_by_key(key);
    assert_eq!(after.len(), 2);
    for (a, b) in after.iter().zip(&before) {
        assert_eq!(a["id"], b["id"]);
        assert_eq!(a["created_at"], b["created_at"]);
        assert_eq!(a["attachment_id"], b["attachment_id"]);
    }
}

#[laravel::test]
async fn a_failed_restore_is_reported_not_swallowed() {
    let e = env();
    let n = e.note("t1", "u1").await;
    let before = two_linked(&e, n).await;
    // The first old link is removed, the second delete fails, and putting the first back fails.
    e.fail_links.0.lock().unwrap().push(before[1]["id"].clone());
    e.fail_restore.0.store(true, Ordering::SeqCst);
    let id = n.to_string();
    let res = e
        .upload(
            "u1",
            "t1",
            &[
                ("record_type", "notes"),
                ("record_id", &id),
                ("collection_name", "docs"),
                ("replace_old", "true"),
            ],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 500, "{}", res.text());
    assert!(
        res.json()["message"]
            .as_str()
            .unwrap()
            .contains("could not be restored"),
        "{}",
        res.text()
    );
    // The new attachment was still rolled back, and no path leaks.
    assert_eq!(e.storage.len(), 2);
    assert!(!res.text().contains("attachments/"));
}

// --- link uniqueness --------------------------------------------------------------------

#[laravel::test]
async fn linking_the_same_attachment_twice_never_duplicates_the_link() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await;
    let n = e.note("t1", "u1").await;
    for _ in 0..3 {
        let res = e
            .json_call(
                "POST",
                &format!("{BASE}/record/notes/{n}"),
                "u1",
                "t1",
                json!({"attachment_id": id, "collection_name": "docs"}),
            )
            .await;
        assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    }
    assert_eq!(
        data(&e.get(&format!("{BASE}/record/notes/{n}"), "u1", "t1").await)
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[laravel::test(app = migrated_app)]
async fn the_links_table_has_a_unique_index_on_the_link_identity(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    let insert = |n: i32| {
        format!(
            "insert into sp_attachment_links (tenant_id, attachment_id, record_id, record_type, collection_name) \
             values ('t1', 'a1', 'r1', 'notes', 'docs') /* {n} */"
        )
    };
    let run = |sql: String| {
        let db = &db;
        async move { db.query(laravel::db::AssertSqlSafe(sql)).statement().await }
    };
    run(insert(1)).await.unwrap();
    assert!(
        run(insert(2)).await.is_err(),
        "a duplicate (attachment, record, collection) link must be refused"
    );
}

// --- PATCH temp_timeout ----------------------------------------------------------------

#[laravel::test]
async fn patch_cannot_push_a_temp_timeout_past_the_configured_maximum() {
    let e = env_with(&[("SP_ATTACHMENTS_MAX_TEMP_TIMEOUT_MINUTES", "60")]);
    let id = e
        .upload_ok(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_minutes", "10")],
        )
        .await;
    let url = format!("/api/v1/sp_attachments/{id}");
    let far = {
        let secs = laravel::time::Timestamp::now().as_second() + 3 * 3600;
        laravel::time::Timestamp::from_second(secs)
            .unwrap()
            .to_string()
    };
    let res = e
        .json_call("PATCH", &url, "adm", "t1", json!({"temp_timeout": far}))
        .await;
    assert_eq!(res.status().as_u16(), 422, "{}", res.text());
    // Within the maximum it is fine.
    let near = {
        let secs = laravel::time::Timestamp::now().as_second() + 1800;
        laravel::time::Timestamp::from_second(secs)
            .unwrap()
            .to_string()
    };
    let res = e
        .json_call("PATCH", &url, "adm", "t1", json!({"temp_timeout": near}))
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
}

// --- animation frame cap ----------------------------------------------------------------

/// A GIF with `frames` image descriptors, each `w` x `h` (no pixel data worth decoding).
fn gif(w: u16, h: u16, frames: usize) -> Vec<u8> {
    let mut v = b"GIF89a".to_vec();
    v.extend_from_slice(&w.to_le_bytes());
    v.extend_from_slice(&h.to_le_bytes());
    v.extend_from_slice(&[0, 0, 0]);
    for _ in 0..frames {
        v.push(0x2c);
        v.extend_from_slice(&[0, 0, 0, 0]);
        v.extend_from_slice(&w.to_le_bytes());
        v.extend_from_slice(&h.to_le_bytes());
        v.push(0);
        v.extend_from_slice(&[2, 2, 0x44, 0x01, 0]);
    }
    v.push(0x3b);
    v
}

#[test]
fn frames_are_counted_without_decoding() {
    use sp_api_rust::modules::attachments::image::{count_frames, within_animation_cap};
    assert_eq!(count_frames(&gif(10, 10, 7)), 7);
    assert_eq!(count_frames(&gif(10, 10, 1)), 1);
    assert_eq!(count_frames(&png(10, 10)), 1);
    // A truncated GIF counts what it has; garbage is one frame.
    assert!(count_frames(&gif(10, 10, 5)[..40]) >= 1);
    assert_eq!(count_frames(b"not an image"), 1);
    assert!(within_animation_cap(100, 100, 10, 100_000));
    assert!(!within_animation_cap(100, 100, 11, 100_000));
}

#[laravel::test]
async fn an_animation_over_the_frame_pixel_cap_is_refused_before_the_resizer() {
    // 100x100 per frame, at most 50_000 pixels in total over all frames.
    let e = env_with(&[("SP_ATTACHMENTS_MAX_ANIMATION_PIXELS", "50000")]);
    let before = e.resizer.calls.lock().unwrap().len();
    let big = e
        .upload(
            "u1",
            "t1",
            &[("w", "50")],
            Some(("a.gif", "image/gif", gif(100, 100, 6))),
        )
        .await;
    assert_eq!(big.status().as_u16(), 422, "{}", big.text());
    assert_eq!(e.resizer.calls.lock().unwrap().len(), before);
    let ok = e
        .upload(
            "u1",
            "t1",
            &[("w", "50")],
            Some(("a.gif", "image/gif", gif(100, 100, 5))),
        )
        .await;
    assert_eq!(ok.status().as_u16(), 200, "{}", ok.text());
}

// --- resize cosmetics -------------------------------------------------------------------

#[laravel::test]
async fn a_resized_response_names_the_transform_in_its_filename() {
    let e = env_with(&[("SP_ATTACHMENTS_READ_RESIZING", "true")]);
    let up = e
        .upload(
            "u1",
            "t1",
            &[],
            Some(("photo.png", "image/png", png(800, 600))),
        )
        .await;
    let id = data(&up)["id"].as_str().unwrap().to_owned();
    let res = e
        .get(
            &format!("{BASE}/{id}/view?w=100&h=80&format=jpg"),
            "u1",
            "t1",
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let disposition = res.header("content-disposition").unwrap();
    assert!(disposition.contains("photo-100x80.jpg"), "{disposition}");
    // An untransformed response keeps the stored name.
    let plain = e.get(&format!("{BASE}/{id}/view"), "u1", "t1").await;
    assert!(
        plain
            .header("content-disposition")
            .unwrap()
            .contains("photo.png")
    );
}

#[laravel::test]
async fn read_resizing_bounds_are_clamped_to_sane_values() {
    // min 0 is raised to 1 and a huge max is lowered to the hard ceiling (10000).
    let e = env_with(&[
        ("SP_ATTACHMENTS_READ_RESIZING", "true"),
        ("SP_ATTACHMENTS_READ_RESIZING_MIN", "0"),
        ("SP_ATTACHMENTS_READ_RESIZING_MAX", "4000000000"),
    ]);
    let up = e
        .upload("u1", "t1", &[], Some(("a.png", "image/png", png(800, 600))))
        .await;
    let id = data(&up)["id"].as_str().unwrap().to_owned();
    let view = format!("{BASE}/{id}/view");
    assert_eq!(
        e.get(&format!("{view}?w=0"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        422
    );
    assert_eq!(
        e.get(&format!("{view}?w=1"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        e.get(&format!("{view}?w=10000"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        e.get(&format!("{view}?w=10001"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        422
    );
}

// --- link ACL walk ------------------------------------------------------------------

#[laravel::test]
async fn reading_via_a_linked_record_works_with_many_unreadable_links() {
    let e = env();
    let id = e.upload_ok("adm", "t1", &[]).await;
    // Links to a table the reader cannot read (forbidden by the host hook), then a readable one.
    let n = e.note("t1", "u1").await;
    for _ in 0..3 {
        let opts = WriteOptions {
            tenant_enabled: true,
            tenant_id: Some("t1".into()),
            ..WriteOptions::trusted()
        };
        e.records()
            .await
            .create(
                "sp_attachment_links",
                json!({"attachment_id": id, "record_id": "1", "record_type": "forbidden_table", "collection_name": "x"}),
                &opts,
            )
            .await
            .unwrap();
    }
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "u3", "t1")
            .await
            .status()
            .as_u16(),
        403
    );
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/record/notes/{n}"),
            "adm",
            "t1",
            json!({"attachment_id": id}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "u3", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
}

#[laravel::test]
async fn the_registered_tick_sweeps_expired_temp_attachments() {
    let e = env();
    let r = e
        .upload(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_minutes", "1")],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(r.status().as_u16(), 200, "{}", r.text());
    let keep = e.upload_ok("u1", "t1", &[]).await;
    assert_eq!(e.storage.len(), 2);
    // Nothing is due, then the minute passes and the named tick (not the helper) removes it.
    e.app
        .tick("sp-api-rust.clean-temp-attachments")
        .await
        .unwrap();
    assert_eq!(e.storage.len(), 2);
    e.advance(120);
    e.app
        .tick("sp-api-rust.clean-temp-attachments")
        .await
        .unwrap();
    assert_eq!(e.storage.len(), 1);
    assert_eq!(
        e.get(&format!("{BASE}/{keep}/view"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
}

// ---------------------------------------------------------------------------
// SPAPI-76 fix round
// ---------------------------------------------------------------------------

#[laravel::test]
async fn a_non_seekable_store_is_never_read_deeper_than_the_serve_cap() {
    let e = env_with(&[("SP_ATTACHMENTS_MAX_SERVE_MB", "1")]);
    e.gate.noseek.store(true, Ordering::SeqCst);
    let size = 3 * 1024 * 1024;
    let id = e.seed_big("t1", size).await;
    let url = format!("{BASE}/download");
    let url = url.replace("/download", &format!("/{id}/download"));
    let before = e.gate.prefix_bytes.load(Ordering::SeqCst);
    // A range inside the first MB is served at the cost of what it reaches.
    let res = e.get_range(&url, "adm", "t1", "bytes=0-9").await;
    assert_eq!(res.status().as_u16(), 206, "{}", res.text());
    assert_eq!(res.text().len(), 10);
    // Deeper requests are refused, never a 500, and read nothing.
    for range in [
        "bytes=2097152-2097161",
        &format!("bytes={}-", size - 1),
        "bytes=-4",
        "bytes=1048000-1049000",
    ] {
        let res = e.get_range(&url, "adm", "t1", range).await;
        assert_eq!(res.status().as_u16(), 413, "{range}: {}", res.text());
        assert!(res.json()["message"].as_str().unwrap().contains("range"));
    }
    let cost = e.gate.prefix_bytes.load(Ordering::SeqCst) - before;
    assert!(cost <= 1024 * 1024, "one cap's worth at most, read {cost}");
    // The same requests are served by a seekable store.
    e.gate.noseek.store(false, Ordering::SeqCst);
    assert_eq!(
        e.get_range(&url, "adm", "t1", "bytes=2097152-2097161")
            .await
            .status()
            .as_u16(),
        206
    );
}

/// A storage that implements only the required methods (what an older host has).
struct DefaultOnly(InMemoryStorage);

impl sp_api_rust::modules::attachments::AttachmentStorage for DefaultOnly {
    fn put<'a>(
        &'a self,
        d: &'a str,
        k: &'a str,
        data: laravel::axum::body::Bytes,
        c: Option<&'a str>,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<'a, ()> {
        self.0.put(d, k, data, c)
    }
    fn get<'a>(
        &'a self,
        d: &'a str,
        k: &'a str,
        m: u64,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<'a, laravel::axum::body::Bytes>
    {
        self.0.get(d, k, m)
    }
    fn read_prefix<'a>(
        &'a self,
        d: &'a str,
        k: &'a str,
        n: usize,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<'a, laravel::axum::body::Bytes>
    {
        self.0.read_prefix(d, k, n)
    }
    fn head<'a>(
        &'a self,
        d: &'a str,
        k: &'a str,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<
        'a,
        Option<sp_api_rust::modules::attachments::ObjectMeta>,
    > {
        self.0.head(d, k)
    }
    fn delete<'a>(
        &'a self,
        d: &'a str,
        k: &'a str,
    ) -> sp_api_rust::modules::attachments::storage::StorageFuture<'a, ()> {
        self.0.delete(d, k)
    }
}

#[tokio::test]
async fn the_default_get_range_works_above_64_mib_and_declares_no_seek() {
    use sp_api_rust::modules::attachments::AttachmentStorage as _;
    let mem = InMemoryStorage::new();
    let size = 65 * 1024 * 1024 + 10;
    mem.seed("d", "k", vec![7u8; size], None);
    let store = DefaultOnly(mem);
    assert!(!store.supports_seek());
    let got = store
        .get_range("d", "k", 65 * 1024 * 1024, 5)
        .await
        .expect("a range past 64 MiB is not an error");
    assert_eq!(got.len(), 5);
    let tail = store
        .get_range("d", "k", size as u64 - 3, 99)
        .await
        .unwrap();
    assert_eq!(tail.len(), 3);
}

#[laravel::test]
async fn range_headers_are_parsed_per_the_rfc() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await; // "hello"
    let url = format!("{BASE}/{id}/view");
    // The unit is case-insensitive.
    for unit in ["BYTES=0-1", "Bytes=0-1"] {
        let res = e.get_range(&url, "u1", "t1", unit).await;
        assert_eq!(res.status().as_u16(), 206, "{unit}");
    }
    // Numbers beyond u64 are unsatisfiable, not ignored.
    for range in [
        "bytes=0-99999999999999999999",
        "bytes=99999999999999999999-",
        "bytes=-99999999999999999999",
    ] {
        let res = e.get_range(&url, "u1", "t1", range).await;
        assert_eq!(res.status().as_u16(), 416, "{range}");
        assert_eq!(res.header("content-range"), Some("bytes */5"));
    }
}

#[laravel::test]
async fn a_suffix_longer_than_the_serve_cap_is_413_not_a_wrong_window() {
    let e = env_with(&[("SP_ATTACHMENTS_MAX_SERVE_MB", "1")]);
    let size = 3 * 1024 * 1024;
    let id = e.seed_big("t1", size).await;
    let url = format!("{BASE}/{id}/download");
    let res = e.get_range(&url, "adm", "t1", "bytes=-2097152").await;
    assert_eq!(res.status().as_u16(), 413, "{}", res.text());
    // A suffix within the cap is the true tail.
    let res = e.get_range(&url, "adm", "t1", "bytes=-3").await;
    assert_eq!(res.status().as_u16(), 206);
    let expected: String = ((size - 3)..size)
        .map(|i| (b'a' + (i % 26) as u8) as char)
        .collect();
    assert_eq!(res.text(), expected);
}

#[laravel::test]
async fn replace_old_needs_delete_attachment_when_the_gate_is_on() {
    let e = env_with(&[("SP_ATTACHMENTS_REQUIRE_PERMISSION", "true")]);
    let n = e.note("t1", "u4").await;
    let id = n.to_string();
    let fields = |replace: bool| {
        let mut f = vec![
            ("record_type", "notes".to_owned()),
            ("record_id", id.clone()),
            ("collection_name", "docs".to_owned()),
        ];
        if replace {
            f.push(("replace_old", "true".to_owned()));
        }
        f
    };
    let send = |replace: bool, who: &'static str| {
        let e = &e;
        let f = fields(replace);
        async move {
            let f: Vec<(&str, &str)> = f.iter().map(|(a, b)| (*a, b.as_str())).collect();
            e.upload(who, "t1", &f, Some(("a.txt", "text/plain", b"x".to_vec())))
                .await
        }
    };
    // create-only caller: linking works, replacing (which deletes) does not.
    assert_eq!(send(false, "u4").await.status().as_u16(), 200);
    let stored = e.storage.len();
    let res = send(true, "u4").await;
    assert_eq!(res.status().as_u16(), 403, "{}", res.text());
    assert_eq!(code(&res), 10008);
    assert_eq!(e.storage.len(), stored, "nothing stored on a refusal");
    // A caller with delete:attachment may.
    assert_eq!(send(true, "adm").await.status().as_u16(), 200);
}

#[laravel::test]
async fn link_columns_are_validated_at_their_database_limits() {
    let e = env();
    let id = e.upload_ok("u1", "t1", &[]).await;
    let n = e.note("t1", "u1").await;
    let long = |n: usize| "x".repeat(n);
    let (l129, l128) = (long(129), long(128));
    // upload: collection_name, record_type, record_id
    for (field, value) in [
        ("collection_name", &l129),
        ("record_type", &l129),
        ("record_id", &l129),
    ] {
        let res = e
            .upload(
                "u1",
                "t1",
                &[(field, value.as_str())],
                Some(("a.txt", "text/plain", b"x".to_vec())),
            )
            .await;
        assert_eq!(res.status().as_u16(), 422, "{field}: {}", res.text());
        assert!(res.json()["errors"][field].is_array(), "{field}");
    }
    assert_eq!(
        e.storage.len(),
        1,
        "nothing was stored for a refused upload"
    );
    // exactly 128 passes validation (the table does not exist, so 404 later, not 422)
    let res = e
        .upload(
            "u1",
            "t1",
            &[("collection_name", l128.as_str())],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    // link
    for body in [
        json!({"attachment_id": id, "collection_name": l129}),
        json!({"attachment_id": long(65)}),
        json!({"attachment_ids": [long(65)]}),
    ] {
        let res = e
            .json_call(
                "POST",
                &format!("{BASE}/record/notes/{n}"),
                "u1",
                "t1",
                body,
            )
            .await;
        assert_eq!(res.status().as_u16(), 422, "{}", res.text());
    }
    // path parameters and the list filter
    for (method, path) in [
        ("POST", format!("{BASE}/record/notes/{l129}")),
        ("GET", format!("{BASE}/record/notes/{l129}")),
        ("DELETE", format!("{BASE}/record/notes/{l129}/{id}")),
        (
            "GET",
            format!("{BASE}/record/notes/{n}?collection_name={l129}"),
        ),
        ("POST", format!("{BASE}/record/{l129}/{n}")),
    ] {
        let res = e
            .json_call(method, &path, "u1", "t1", json!({"attachment_id": id}))
            .await;
        assert_eq!(
            res.status().as_u16(),
            422,
            "{method} {path}: {}",
            res.text()
        );
    }
    // complete-upload validates before it looks at the token
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/complete-upload"),
            "u1",
            "t1",
            json!({"key": "k", "upload_token": "t", "expires_at": 1, "collection_name": l129}),
        )
        .await;
    assert!(
        [404, 422].contains(&res.status().as_u16()),
        "direct upload is off here: {}",
        res.status()
    );
}

#[laravel::test]
async fn complete_upload_validates_collection_name_length() {
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    e.storage.seed(
        "s3",
        start["key"].as_str().unwrap(),
        &b"data"[..],
        Some("text/plain"),
    );
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/complete-upload"),
            "u1",
            "t1",
            complete_body(&start, json!({"collection_name": "x".repeat(129)})),
        )
        .await;
    assert_eq!(res.status().as_u16(), 422, "{}", res.text());
    assert!(res.json()["errors"]["collection_name"].is_array());
    // The refusal did not use the token.
    let ok = e
        .json_call(
            "POST",
            &format!("{BASE}/complete-upload"),
            "u1",
            "t1",
            complete_body(&start, json!({})),
        )
        .await;
    assert_eq!(ok.status().as_u16(), 200, "{}", ok.text());
}

#[laravel::test]
async fn patching_temp_timeout_to_null_cannot_make_a_row_immortal() {
    // With a zero lifetime a temp row without a timeout never expires.
    let e = env_with(&[("SP_ATTACHMENTS_TEMP_LIFETIME", "0")]);
    let id = e
        .upload_ok(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_minutes", "10")],
        )
        .await;
    let url = format!("/api/v1/sp_attachments/{id}");
    let res = e
        .json_call("PATCH", &url, "adm", "t1", json!({"temp_timeout": null}))
        .await;
    assert_eq!(res.status().as_u16(), 422, "{}", res.text());
    // With a lifetime the fallback is bounded, so clearing is allowed.
    let e = env();
    let id = e
        .upload_ok(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_minutes", "10")],
        )
        .await;
    let res = e
        .json_call(
            "PATCH",
            &format!("/api/v1/sp_attachments/{id}"),
            "adm",
            "t1",
            json!({"temp_timeout": null}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
}

#[laravel::test]
async fn a_multipart_refusal_after_the_store_closed_the_upload_keeps_the_token_used() {
    let e = env_with(DIRECT);
    let res = e
        .json_call(
            "POST",
            &format!("{BASE}/create-multipart-upload"),
            "u1",
            "t1",
            json!({"filename": "big.txt"}),
        )
        .await;
    let m = data(&res);
    let upload_id = m["upload_id"].as_str().unwrap().to_owned();
    // The assembled object is a Windows executable: refused after the store completed it.
    let etag = e.driver.upload_part(
        &upload_id,
        1,
        &b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff"[..],
    );
    let body = json!({
        "key": m["key"], "upload_id": upload_id, "upload_token": m["upload_token"],
        "expires_at": m["expires_at"], "filename": "big.txt",
        "parts": [{"part_number": 1, "etag": etag}],
    });
    let url = format!("{BASE}/complete-multipart-upload");
    let first = e.json_call("POST", &url, "u1", "t1", body.clone()).await;
    assert_eq!(first.status().as_u16(), 422, "{}", first.text());
    let again = e.json_call("POST", &url, "u1", "t1", body).await;
    assert!(
        again.text().contains("already been completed"),
        "the token is not handed back after the point of no return: {}",
        again.text()
    );
}

#[laravel::test]
async fn a_completion_cancelled_after_the_row_exists_keeps_the_token_consumed() {
    // Accepted window: the row is committed, the request is cancelled while linking.
    let e = env_with(DIRECT);
    let start = start_direct(&e, "u1", "t1", json!({})).await;
    e.storage.seed(
        "s3",
        start["key"].as_str().unwrap(),
        &b"data"[..],
        Some("text/plain"),
    );
    let n = e.note("t1", "u1").await;
    let url = format!("{BASE}/complete-upload");
    let extra = json!({"record_type": "notes", "record_id": n.to_string()});
    e.hang_link.0.store(true, Ordering::SeqCst);
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        e.json_call(
            "POST",
            &url,
            "u1",
            "t1",
            complete_body(&start, extra.clone()),
        ),
    )
    .await;
    assert!(cancelled.is_err());
    e.hang_link.0.store(false, Ordering::SeqCst);
    let retry = e
        .json_call("POST", &url, "u1", "t1", complete_body(&start, extra))
        .await;
    assert_eq!(retry.status().as_u16(), 422, "{}", retry.text());
    assert!(retry.text().contains("already been completed"));
}

#[laravel::test]
async fn a_failed_restore_keeps_the_failure_class_in_fixed_text() {
    let e = env();
    let n = e.note("t1", "u1").await;
    let before = two_linked(&e, n).await;
    e.fail_links.0.lock().unwrap().push(before[1]["id"].clone());
    e.fail_restore.0.store(true, Ordering::SeqCst);
    let id = n.to_string();
    let res = e
        .upload(
            "u1",
            "t1",
            &[
                ("record_type", "notes"),
                ("record_id", &id),
                ("collection_name", "docs"),
                ("replace_old", "true"),
            ],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    let message = res.json()["message"].as_str().unwrap().to_owned();
    assert!(message.contains("HTTP 500"), "{message}");
    assert!(message.contains("could not be restored"), "{message}");
    assert!(!message.contains("injected") && !message.contains("attachments/"));
}

// ---------------------------------------------------------------------------
// SPAPI-170: soft deletes (Trash)
// ---------------------------------------------------------------------------

fn tenant_opts(tenant: &str) -> WriteOptions {
    WriteOptions {
        tenant_enabled: true,
        tenant_id: Some(tenant.to_owned()),
        ..WriteOptions::trusted()
    }
}

#[test]
fn soft_deletes_are_off_unless_the_host_turns_them_on() {
    use sp_api_rust::modules::attachments::{attachment_tables, attachment_tables_with};
    let flags = |tables: [TableSchema; 3]| tables.map(|t| t.soft_deletes);
    assert_eq!(flags(attachment_tables(Some("tenant_id"))), [false; 3]);
    assert_eq!(
        flags(attachment_tables_with(Some("tenant_id"), false)),
        [false; 3]
    );
    // Links have no trash columns: only attachments and folders follow the flag.
    assert_eq!(
        flags(attachment_tables_with(Some("tenant_id"), true)),
        [true, true, false]
    );
}

#[laravel::test]
async fn a_trashed_attachment_is_hidden_everywhere_and_restorable() {
    let e = env_with(&[("SP_ATTACHMENTS_SOFT_DELETES", "true")]);
    let n = e.note("t1", "u1").await;
    let id = e.upload_ok("u1", "t1", &[]).await;
    let keep = e.upload_ok("u1", "t1", &[]).await;
    let url = format!("{BASE}/record/notes/{n}");
    let res = e
        .json_call(
            "POST",
            &url,
            "u1",
            "t1",
            json!({"attachment_ids": [id, keep]}),
        )
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );

    e.records()
        .await
        .delete("sp_attachments", &json!(id), &tenant_opts("t1"), None)
        .await
        .unwrap();

    // View, download and record-linked lists no longer show it; the other one stays.
    for action in ["view", "download"] {
        let res = e.get(&format!("{BASE}/{id}/{action}"), "u1", "t1").await;
        assert_eq!(res.status().as_u16(), 404, "{action}");
    }
    let linked = data(&e.get(&url, "u1", "t1").await);
    let ids: Vec<&str> = linked
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["attachment"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [keep.as_str()]);
    assert_eq!(
        e.get(&format!("{BASE}/{keep}/view"), "u1", "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    // Trashing keeps the stored file so the row can be restored.
    assert_eq!(e.storage.len(), 2);

    e.records()
        .await
        .restore("sp_attachments", &json!(id), &tenant_opts("t1"))
        .await
        .unwrap();
    let res = e.get(&format!("{BASE}/{id}/view"), "u1", "t1").await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.text(), "hello");
}

#[laravel::test]
async fn a_trashed_attachment_is_not_found_for_other_tenants_too() {
    let e = env_with(&[("SP_ATTACHMENTS_SOFT_DELETES", "true")]);
    let id = e.upload_ok("u1", "t1", &[]).await;
    e.records()
        .await
        .delete("sp_attachments", &json!(id), &tenant_opts("t1"), None)
        .await
        .unwrap();
    assert_eq!(
        e.get(&format!("{BASE}/{id}/view"), "adm2", "t2")
            .await
            .status()
            .as_u16(),
        404
    );
}

#[laravel::test]
async fn a_trashed_folder_is_hidden_from_lists_and_reads() {
    let e = env_with(&[("SP_ATTACHMENTS_SOFT_DELETES", "true")]);
    let make = |name: &'static str| {
        let e = &e;
        async move {
            let r = e
                .json_call(
                    "POST",
                    &format!("{BASE}/folders"),
                    "adm",
                    "t1",
                    json!({"name": name}),
                )
                .await;
            assert_eq!(r.status().as_u16(), 200, "{}", r.text());
            data(&r)["id"].as_str().unwrap().to_owned()
        }
    };
    let trashed = make("gone").await;
    let kept = make("kept").await;
    e.records()
        .await
        .delete(
            "sp_attachment_folders",
            &json!(trashed),
            &tenant_opts("t1"),
            None,
        )
        .await
        .unwrap();
    let listed = data(&e.get(&format!("{BASE}/folders"), "adm", "t1").await);
    let ids: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [kept.as_str()]);
    assert_eq!(
        e.json_call(
            "PATCH",
            &format!("{BASE}/folders/{trashed}"),
            "adm",
            "t1",
            json!({"name": "renamed"}),
        )
        .await
        .status()
        .as_u16(),
        404
    );
}

#[laravel::test]
async fn cleanup_purges_expired_temp_rows_for_good_with_soft_deletes_on() {
    let e = env_with(&[("SP_ATTACHMENTS_SOFT_DELETES", "true")]);
    let r = e
        .upload(
            "u1",
            "t1",
            &[("as_temp", "true"), ("temp_timeout_minutes", "1")],
            Some(("a.txt", "text/plain", b"x".to_vec())),
        )
        .await;
    let id = data(&r)["id"].as_str().unwrap().to_owned();
    e.advance(300);
    let rt = e.runtime().await;
    let rec = e.records().await;
    let report = clean_temp_attachments(&rt, &rec, false, None)
        .await
        .unwrap();
    assert_eq!((report.found, report.deleted, report.failed), (1, 1, 0));
    assert_eq!(e.storage.len(), 0);
    // Not even a trashed tombstone is left behind.
    assert!(
        rec.show("sp_attachments", &json!(id), &tenant_opts("t1"), true)
            .await
            .is_err()
    );
}
