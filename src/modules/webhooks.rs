//! `webhooks` module (SPAPI-34, feature `webhooks`): outgoing webhooks.
//!
//! Port of sp-laravel-api `WebhookTrigger`, `DispatchWebhookJob`, `UrlSecurityValidator`
//! (see [`crate::security`]), the `sp_webhook_*` migration and table config
//! (`config/sp-webhooks.php`). PHP is the contract owner (and the JS client's
//! `verifyWebhook` / `parseWebhook` its consumer); deviations are listed in
//! `docs/rust/api-rust/modules-and-cli.md` (webhooks section).
//!
//! # Write path
//!
//! [`WebhookTrigger`] hangs off the post-commit event path of
//! [`crate::crud::service::RecordService`] exactly like the audit listener: detached,
//! contained, counted ([`WebhookTrigger::failure_count`]), never able to fail or delay a
//! write. For every committed create / update / delete it
//!
//! 1. builds the payload: the row without hidden columns, `password` / `remember_token`,
//!    `deleted_at` and relation data;
//! 2. finds the subscriptions of the event's own tenant for `table` / `*` and `event` / `*`
//!    whose endpoint (same tenant) is active;
//! 3. logs a `pending` row in `sp_webhook_deliveries` and queues a [`DispatchWebhookJob`]
//!    (through a [`WebhookQueue`]: the application's `laravel::queue`, or an in-memory fake).
//!
//! The job carries NO url or secret: [`WebhookDeliveryService::attempt`] re-reads the
//! endpoint when it runs, so a secret never enters a jobs table and a rotated, disabled or
//! re-pointed endpoint takes effect immediately.
//!
//! # Delivery
//!
//! `POST` of the JSON body with `X-Webhook-Event: {table}.{action}`, `X-Webhook-Signature`
//! (lowercase hex HMAC-SHA256 of the exact body, no prefix, no timestamp: what the JS
//! `verifyWebhook` checks), `Content-Type: application/json` and a `User-Agent`. 10 s
//! timeout, any non-2xx or transport error is retried after 60 s then 300 s (3 attempts,
//! [`BACKOFF_SECONDS`]). The URL is re-validated by the SSRF guard right before each send,
//! the host is resolved once, every address checked, and the sender connects to exactly
//! those addresses; redirects are never followed.
//!
//! # Management tables
//!
//! [`webhook_tables`]: authentication required, `*:webhook` permissions, tenant scoped.
//! `secret` is a hidden (write-only) column. Deliveries are read only. [`WebhookWriteGuard`]
//! validates endpoint URLs on every write and stops a subscription from covering tables the
//! caller cannot read.

#![allow(clippy::result_large_err)]

use std::collections::BTreeSet;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use laravel::container::Inject;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::Sha256;

use crate::auth::{AccessControl, Action, AuthenticatedPrincipal, BoxFuture, forbidden};
use crate::config::SpWebhooksConfig;
use crate::crud::sanitize;
use crate::crud::service::{InMemoryRecordStore, ListOptions, RecordService, RecordStore};
use crate::crud::validation::{WriteAction, WriteOptions};
use crate::error::{HttpErrorCode, SpApiError};
use crate::schema::{ColumnDef, ColumnType, IdType, TableRegistry, TableSchema};
use crate::security::{UrlSecurityValidator, ValidatedTarget};
use crate::triggers::RecordEvent;

pub const SP_WEBHOOK_ENDPOINTS: &str = "sp_webhook_endpoints";
pub const SP_WEBHOOK_SUBSCRIPTIONS: &str = "sp_webhook_subscriptions";
pub const SP_WEBHOOK_DELIVERIES: &str = "sp_webhook_deliveries";

/// PHP `$tries`.
pub const MAX_ATTEMPTS: u32 = 3;
/// PHP `$backoff` (1, 5 and 10 minutes; the last is never used because the third failure
/// ends the job, as in PHP).
pub const BACKOFF_SECONDS: [u64; 3] = [60, 300, 600];
/// Longest a queue may take to accept one job; the write has long returned.
const DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Events a subscription may name (PHP triggers: create, update, delete).
const EVENTS: [&str; 3] = ["created", "updated", "deleted"];
/// Attributes that never leave the server (PHP strips the audit exclusion list).
const ALWAYS_EXCLUDED: [&str; 2] = ["password", "remember_token"];
const USER_AGENT: &str = concat!("sp-api-rust-webhooks/", env!("CARGO_PKG_VERSION"));
const REDACTED: &str = "[redacted]";

pub(crate) fn is_webhook_table(name: &str) -> bool {
    matches!(
        name,
        SP_WEBHOOK_ENDPOINTS | SP_WEBHOOK_SUBSCRIPTIONS | SP_WEBHOOK_DELIVERIES
    )
}

/// The delay before attempt `attempt + 1` after attempt `attempt` (1-based) failed, or
/// `None` when the job has used its [`MAX_ATTEMPTS`].
pub fn backoff_delay(attempt: u32) -> Option<Duration> {
    if attempt == 0 || attempt >= MAX_ATTEMPTS {
        return None;
    }
    BACKOFF_SECONDS
        .get(attempt as usize - 1)
        .map(|s| Duration::from_secs(*s))
}

// ---------------------------------------------------------------------------
// Signature
// ---------------------------------------------------------------------------

/// `hash_hmac('sha256', body, secret)`: lowercase hex, no prefix.
pub fn sign_payload(secret: &str, body: &[u8]) -> String {
    hex::encode(mac(secret, body).finalize().into_bytes())
}

/// Constant-time check of a hex `signature` against `body` and `secret`.
pub fn verify_signature(secret: &str, body: &[u8], signature: &str) -> bool {
    hex::decode(signature).is_ok_and(|expected| mac(secret, body).verify_slice(&expected).is_ok())
}

fn mac(secret: &str, body: &[u8]) -> Hmac<Sha256> {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .unwrap_or_else(|_| <Hmac<Sha256> as KeyInit>::new(&Default::default()));
    mac.update(body);
    mac
}

// ---------------------------------------------------------------------------
// Settings and tables
// ---------------------------------------------------------------------------

/// The webhook options the trigger, service and guard read (PHP `config('webhooks.*')`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookSettings {
    pub enabled: bool,
    pub queue_connection: Option<String>,
    pub queue_name: Option<String>,
    /// `0` means no limit.
    pub max_payload_bytes: usize,
    pub allow_private_ips: bool,
    pub timeout: Duration,
    pub response_body_max_bytes: usize,
    /// `0` means no limit.
    pub max_endpoints_per_event: usize,
    pub max_concurrency: usize,
    /// Batches in flight or waiting, all tenants together.
    pub max_pending_global: usize,
    /// Batches one tenant may have in flight or waiting; `0` means no per-tenant limit.
    pub max_pending_per_tenant: usize,
    /// Batches one tenant may process at once (at least 1).
    pub max_concurrency_per_tenant: usize,
    /// `0` means no limit.
    pub max_endpoints_per_tenant: usize,
    /// `0` means no limit.
    pub max_subscriptions_per_tenant: usize,
    pub retention_days: u32,
    /// Empty means every port.
    pub allowed_ports: Vec<u16>,
}

impl Default for WebhookSettings {
    fn default() -> Self {
        Self::from_config(&SpWebhooksConfig::default())
    }
}

impl WebhookSettings {
    pub fn from_config(config: &SpWebhooksConfig) -> Self {
        Self {
            enabled: config.enabled,
            queue_connection: config.queue_connection.clone(),
            queue_name: config.queue_name.clone(),
            max_payload_bytes: usize::try_from(config.max_payload_bytes).unwrap_or(usize::MAX),
            allow_private_ips: config.allow_private_ips,
            timeout: Duration::from_secs(config.timeout_seconds.max(1)),
            response_body_max_bytes: usize::try_from(config.response_body_max_bytes)
                .unwrap_or(usize::MAX),
            max_endpoints_per_event: usize::try_from(config.max_endpoints_per_event)
                .unwrap_or(usize::MAX),
            max_concurrency: usize::try_from(config.max_concurrency).unwrap_or(8).max(1),
            max_pending_global: usize::try_from(config.max_pending_global)
                .unwrap_or(1000)
                .max(1),
            max_pending_per_tenant: usize::try_from(config.max_pending_per_tenant)
                .unwrap_or(usize::MAX),
            max_concurrency_per_tenant: usize::try_from(config.max_concurrency_per_tenant)
                .unwrap_or(2)
                .max(1),
            max_endpoints_per_tenant: usize::try_from(config.max_endpoints_per_tenant)
                .unwrap_or(usize::MAX),
            max_subscriptions_per_tenant: usize::try_from(config.max_subscriptions_per_tenant)
                .unwrap_or(usize::MAX),
            retention_days: config.retention_days,
            allowed_ports: parse_ports(config.allowed_ports.as_deref()),
        }
    }
}

/// `"80, 443"` -> `[80, 443]`. Empty text means no restriction; text with no valid port in
/// it fails closed (`[0]` matches no destination) instead of silently allowing every port.
fn parse_ports(text: Option<&str>) -> Vec<u16> {
    let text = text.unwrap_or_default().trim();
    if text.is_empty() {
        return Vec::new();
    }
    let ports: Vec<u16> = text
        .split(',')
        .filter_map(|p| p.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .collect();
    if ports.is_empty() { vec![0] } else { ports }
}

/// The validator the settings describe (SSRF guard with the configured port policy).
pub fn validator_for(settings: &WebhookSettings) -> UrlSecurityValidator {
    UrlSecurityValidator::new(settings.allow_private_ips)
        .with_allowed_ports(&settings.allowed_ports)
}

/// The three built-in tables (PHP `config/sp-webhooks.php` `tables`). Ids are always UUIDs.
/// `tenant_column` is `Some` when tenancy is on.
pub fn webhook_tables(tenant_column: Option<&str>) -> [TableSchema; 3] {
    let base = |name: &str| {
        let mut table = TableSchema::new(name)
            // Never an agent tool, even with SP_MCP_MODE=all (secrets, grants, audit).
            .mcp(false)
            .id_type(IdType::Uuid)
            .pms_name("webhook")
            .disable_cache(true)
            .never_cached()
            .auth_read(true)
            .auth_write(true)
            .can_read(true)
            .can_upsert(false)
            .column(ColumnDef::new("id", ColumnType::Uuid).nullable(false));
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
    let endpoints = stamps(
        base(SP_WEBHOOK_ENDPOINTS)
            .can_create(true)
            .can_update(true)
            .can_delete(true)
            .hidden(["secret"])
            .column(ColumnDef::new("name", ColumnType::String).nullable(false))
            .column(ColumnDef::new("url", ColumnType::String).nullable(false))
            .column(
                ColumnDef::new("secret", ColumnType::String)
                    .nullable(false)
                    .hidden(true),
            )
            // Nullable here (no column defaults in the schema); the guard defaults it to true.
            .column(ColumnDef::new("is_active", ColumnType::Boolean)),
    );
    let subscriptions = stamps(
        base(SP_WEBHOOK_SUBSCRIPTIONS)
            .can_create(true)
            .can_update(true)
            .can_delete(true)
            .column(ColumnDef::new("endpoint_id", ColumnType::String).nullable(false))
            .column(ColumnDef::new("table_name", ColumnType::String).nullable(false))
            .column(ColumnDef::new("event", ColumnType::String).nullable(false)),
    );
    let deliveries = stamps(
        base(SP_WEBHOOK_DELIVERIES)
            .can_create(false)
            .can_update(false)
            .can_delete(false)
            .column(ColumnDef::new("endpoint_id", ColumnType::String).nullable(false))
            .column(ColumnDef::new("event", ColumnType::String).nullable(false))
            .column(ColumnDef::new("payload", ColumnType::Json).nullable(false))
            .column(ColumnDef::new("response_status", ColumnType::Integer))
            .column(ColumnDef::new("response_body", ColumnType::Text))
            .column(ColumnDef::new("status", ColumnType::String).nullable(false)),
    );
    [endpoints, subscriptions, deliveries]
}

// ---------------------------------------------------------------------------
// Job and queue
// ---------------------------------------------------------------------------

/// One delivery to make (PHP `DispatchWebhookJob`). Already sanitized; carries no url and no
/// secret (they are read from the endpoint when the job runs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, laravel::queue::Queueable)]
pub struct DispatchWebhookJob {
    pub delivery_id: String,
    pub endpoint_id: String,
    /// `{table}.{action}`.
    pub event: String,
    pub payload: Value,
    pub tenant_id: Option<String>,
}

#[laravel::queue::job(
    name = "sp-api-rust.dispatch-webhook",
    tries = 3,
    backoff = [60.seconds(), 300.seconds(), 600.seconds()],
    timeout = 60.seconds()
)]
impl DispatchWebhookJob {
    async fn handle(
        self,
        service: Inject<WebhookDeliveryService<InMemoryRecordStore>>,
        attempt: &laravel::queue::Attempt,
    ) -> laravel::Result<()> {
        match service.attempt(&self, attempt.number()).await {
            AttemptOutcome::Retry(_) => Err(laravel::abort_with(
                502,
                "sp-api-rust: webhook delivery failed, retrying",
            )),
            AttemptOutcome::Delivered | AttemptOutcome::Rejected | AttemptOutcome::GaveUp => Ok(()),
        }
    }
}

/// Where [`WebhookTrigger`] sends its [`DispatchWebhookJob`]s.
pub trait WebhookQueue: Send + Sync {
    fn dispatch(&self, job: DispatchWebhookJob) -> BoxFuture<'_, Result<(), SpApiError>>;
}

/// [`WebhookQueue`] over the application's `laravel::queue` (needs an application context).
#[derive(Debug, Clone, Default)]
pub struct LaravelWebhookQueue {
    pub connection: Option<String>,
    pub queue: Option<String>,
}

impl WebhookQueue for LaravelWebhookQueue {
    fn dispatch(&self, job: DispatchWebhookJob) -> BoxFuture<'_, Result<(), SpApiError>> {
        Box::pin(async move {
            let mut pending = job.dispatch();
            if let Some(connection) = &self.connection {
                pending = pending.on_connection(connection.clone());
            }
            if let Some(queue) = &self.queue {
                pending = pending.on_queue(queue.clone());
            }
            pending.await.map(|_| ()).map_err(|_| {
                SpApiError::new(
                    500,
                    HttpErrorCode::InternalServerError,
                    "webhook queue dispatch failed",
                )
            })
        })
    }
}

/// In-memory [`WebhookQueue`] for tests: records jobs; `fail_dispatch`, `panic_on_dispatch`
/// and `delay_dispatch` simulate a broken or slow queue.
#[derive(Debug, Clone, Default)]
pub struct InMemoryWebhookQueue {
    state: Arc<QueueState>,
}

#[derive(Debug, Default)]
struct QueueState {
    jobs: Mutex<Vec<DispatchWebhookJob>>,
    fail: std::sync::atomic::AtomicBool,
    panic: std::sync::atomic::AtomicBool,
    delay_ms: std::sync::atomic::AtomicU64,
}

impl InMemoryWebhookQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn jobs(&self) -> Vec<DispatchWebhookJob> {
        self.state
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn take_jobs(&self) -> Vec<DispatchWebhookJob> {
        std::mem::take(
            &mut *self
                .state
                .jobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    pub fn fail_dispatch(&self, fail: bool) {
        self.state.fail.store(fail, Ordering::SeqCst);
    }

    pub fn panic_on_dispatch(&self, panic: bool) {
        self.state.panic.store(panic, Ordering::SeqCst);
    }

    pub fn delay_dispatch(&self, delay: Duration) {
        self.state.delay_ms.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }
}

impl WebhookQueue for InMemoryWebhookQueue {
    fn dispatch(&self, job: DispatchWebhookJob) -> BoxFuture<'_, Result<(), SpApiError>> {
        Box::pin(async move {
            let delay = self.state.delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            assert!(
                !self.state.panic.load(Ordering::SeqCst),
                "webhook queue panicked"
            );
            if self.state.fail.load(Ordering::SeqCst) {
                return Err(SpApiError::new(
                    500,
                    HttpErrorCode::InternalServerError,
                    "webhook queue unavailable",
                ));
            }
            self.state
                .jobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(job);
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// HTTP sender
// ---------------------------------------------------------------------------

/// One request to a receiver. `target` is already validated: connect to its addresses only.
#[derive(Debug, Clone)]
pub struct WebhookRequest {
    pub target: ValidatedTarget,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
    /// Read at most this many response bytes.
    pub max_response_bytes: usize,
}

impl WebhookRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookResponse {
    pub status: u16,
    /// At most `max_response_bytes`, lossily decoded.
    pub body: String,
}

/// Why nothing came back. Deliberately carries no library message (it may hold the URL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    Timeout,
    Connect,
    Other,
}

impl SendError {
    fn log_text(self) -> &'static str {
        match self {
            Self::Timeout => "Receiver timed out",
            Self::Connect => "Could not connect to the receiver",
            Self::Other => "Webhook request failed",
        }
    }
}

/// Sends a [`WebhookRequest`] (injectable so tests never touch the network). Implementations
/// must connect only to `request.target.addrs` and must not follow redirects.
pub trait WebhookSender: Send + Sync {
    fn send(&self, request: WebhookRequest) -> BoxFuture<'_, Result<WebhookResponse, SendError>>;
}

/// The real sender: `laravel::http::client` (reqwest) with redirects off, proxies off (a proxy
/// would resolve the name itself) and the host pinned to the validated addresses. Needs an
/// application context (the worker has one).
#[derive(Debug, Clone, Copy, Default)]
pub struct ReqwestWebhookSender;

impl WebhookSender for ReqwestWebhookSender {
    fn send(&self, request: WebhookRequest) -> BoxFuture<'_, Result<WebhookResponse, SendError>> {
        Box::pin(async move {
            use laravel::http::client::reqwest::redirect::Policy;
            use laravel::http::client::{Client, reqwest};

            // The URL host must be exactly the validated name (or address): anything else
            // (a trailing dot, another case-folded form) would miss the pin.
            let consistent = match request.target.url.host() {
                Some(url::Host::Domain(name)) => name == request.target.host,
                Some(url::Host::Ipv4(ip)) => request.target.addrs.iter().all(|a| a.ip() == ip),
                Some(url::Host::Ipv6(ip)) => request.target.addrs.iter().all(|a| a.ip() == ip),
                None => false,
            };
            if !consistent || request.target.addrs.is_empty() {
                return Err(SendError::Other);
            }
            let resolver = Arc::new(PinnedResolver {
                host: request.target.host.clone(),
                addrs: request.target.addrs.clone(),
            });
            let mut pending = Client::new()
                .post(request.target.url.as_str())
                .timeout(request.timeout)
                .configure_transport(move |transport: reqwest::ClientBuilder| {
                    transport
                        .redirect(Policy::none())
                        .no_proxy()
                        // A connection is only ever used for the pin it was opened for.
                        .pool_max_idle_per_host(0)
                        .dns_resolver(resolver.clone())
                });
            for (name, value) in &request.headers {
                // `body` sets Content-Type itself.
                if !name.eq_ignore_ascii_case("content-type") {
                    pending = pending.header(name, value);
                }
            }
            let content_type = request
                .header("content-type")
                .unwrap_or("application/json")
                .to_owned();
            let response = pending
                .body(request.body.clone(), content_type)
                .stream()
                .await
                .map_err(|error| {
                    if error.is_timeout() {
                        SendError::Timeout
                    } else if matches!(error, laravel::http::client::Error::Connection(_)) {
                        SendError::Connect
                    } else {
                        SendError::Other
                    }
                })?;
            let status = response.status().as_u16();
            let mut chunks = response.chunks();
            let mut body: Vec<u8> = Vec::new();
            while body.len() < request.max_response_bytes {
                match futures_util::StreamExt::next(&mut chunks).await {
                    Some(Ok(chunk)) => body.extend_from_slice(&chunk),
                    Some(Err(_)) | None => break,
                }
            }
            body.truncate(request.max_response_bytes);
            Ok(WebhookResponse {
                status,
                body: String::from_utf8_lossy(&body).into_owned(),
            })
        })
    }
}

/// Answers only the pinned host name, with the validated addresses; any other name (the
/// connect-time re-resolution a rebinding attacker needs) fails closed.
struct PinnedResolver {
    host: String,
    addrs: Vec<std::net::SocketAddr>,
}

impl laravel::http::client::reqwest::dns::Resolve for PinnedResolver {
    fn resolve(
        &self,
        name: laravel::http::client::reqwest::dns::Name,
    ) -> laravel::http::client::reqwest::dns::Resolving {
        let allowed = name.as_str().eq_ignore_ascii_case(&self.host);
        let addrs = self.addrs.clone();
        Box::pin(async move {
            if allowed {
                Ok(Box::new(addrs.into_iter()) as laravel::http::client::reqwest::dns::Addrs)
            } else {
                Err("host is not pinned".into())
            }
        })
    }
}

/// Scripted [`WebhookSender`] for tests: answers `200 ok` unless responses were queued.
#[derive(Debug, Clone, Default)]
pub struct FakeWebhookSender {
    state: Arc<FakeState>,
}

#[derive(Debug, Default)]
struct FakeState {
    script: Mutex<std::collections::VecDeque<Result<WebhookResponse, SendError>>>,
    sent: Mutex<Vec<WebhookRequest>>,
}

impl FakeWebhookSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_response(&self, status: u16, body: &str) {
        self.state
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(Ok(WebhookResponse {
                status,
                body: body.to_owned(),
            }));
    }

    pub fn push_error(&self, error: SendError) {
        self.state
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(Err(error));
    }

    pub fn requests(&self) -> Vec<WebhookRequest> {
        self.state
            .sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl WebhookSender for FakeWebhookSender {
    fn send(&self, request: WebhookRequest) -> BoxFuture<'_, Result<WebhookResponse, SendError>> {
        Box::pin(async move {
            self.state
                .sent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request);
            self.state
                .script
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
                .unwrap_or_else(|| {
                    Ok(WebhookResponse {
                        status: 200,
                        body: "ok".to_owned(),
                    })
                })
        })
    }
}

// ---------------------------------------------------------------------------
// Delivery log
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct DeliveryLog<S: RecordStore> {
    store: S,
    registry: TableRegistry,
}

impl<S: RecordStore> DeliveryLog<S> {
    fn schema(&self) -> Result<TableSchema, SpApiError> {
        self.registry.get(SP_WEBHOOK_DELIVERIES).cloned()
    }

    async fn insert(
        &self,
        endpoint_id: &str,
        event: &str,
        payload: &Value,
        tenant: Option<&str>,
        status: &str,
        response: Option<(i64, &str)>,
    ) -> Result<String, SpApiError> {
        let schema = self.schema()?;
        let mut row = Map::new();
        row.insert("endpoint_id".into(), json!(endpoint_id));
        row.insert("event".into(), json!(event));
        // PHP stores `json_encode($payload)`: a JSON string inside the json column.
        row.insert(
            "payload".into(),
            Value::String(serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_owned())),
        );
        row.insert("status".into(), json!(status));
        if let Some((code, body)) = response {
            row.insert("response_status".into(), json!(code));
            row.insert("response_body".into(), json!(body));
        }
        if let Some(column) = &schema.tenant_column {
            row.insert(column.clone(), json!(tenant));
        }
        let mut tx = self.store.begin_tx().await?;
        match self.store.insert(&mut tx, &schema, row).await {
            Ok(created) => {
                self.store.commit(tx).await?;
                Ok(created
                    .get(&schema.primary_key)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned())
            }
            Err(error) => {
                let _ = self.store.rollback(tx).await;
                Err(error)
            }
        }
    }

    async fn finish(
        &self,
        delivery_id: &str,
        status: &str,
        response_status: Option<i64>,
        response_body: &str,
    ) -> Result<(), SpApiError> {
        let schema = self.schema()?;
        let mut data = Map::new();
        data.insert("status".into(), json!(status));
        data.insert("response_status".into(), json!(response_status));
        data.insert("response_body".into(), json!(response_body));
        let id = json!(delivery_id);
        let mut tx = self.store.begin_tx().await?;
        match self.store.update(&mut tx, &schema, &id, data, None).await {
            Ok(_) => self.store.commit(tx).await,
            Err(error) => {
                let _ = self.store.rollback(tx).await;
                Err(error)
            }
        }
    }
}

fn truncate_utf8(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Polls a future, turning a panic into `Err(())`.
struct CatchUnwind<F>(std::pin::Pin<Box<F>>);

impl<F: std::future::Future> std::future::Future for CatchUnwind<F> {
    type Output = Result<F::Output, ()>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        match std::panic::catch_unwind(AssertUnwindSafe(|| this.0.as_mut().poll(cx))) {
            Ok(std::task::Poll::Ready(v)) => std::task::Poll::Ready(Ok(v)),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(_) => std::task::Poll::Ready(Err(())),
        }
    }
}

// ---------------------------------------------------------------------------
// Trigger (WebhookTrigger)
// ---------------------------------------------------------------------------

/// Receives the committed events of [`RecordService`] with the call's tenant.
pub trait WebhookObserver: Send + Sync {
    fn observe(&self, events: Vec<RecordEvent>, tenant: Option<String>) -> BoxFuture<'static, ()>;
}

struct TriggerInner<S: RecordStore> {
    registry: TableRegistry,
    settings: WebhookSettings,
    queue: Arc<dyn WebhookQueue>,
    log: DeliveryLog<S>,
    reader: RecordService<S>,
    failures: AtomicUsize,
    /// Events of batches refused at the door (global or per-tenant backlog full).
    dropped_events: AtomicUsize,
    /// Deliveries not made because the batch cap was hit.
    dropped_deliveries: AtomicUsize,
    /// Endpoints beyond `max_endpoints_per_event`, skipped for an event.
    endpoints_truncated: AtomicUsize,
    /// Lookups that stopped at the subscription-row cap.
    subscription_rows_truncated: AtomicUsize,
    /// `dropped` delivery rows written for the above (bounded per batch).
    drop_rows_logged: AtomicUsize,
    /// Fixed text of the last failure or drop (never an id, URL, tenant or payload).
    last_error: Mutex<Option<&'static str>>,
    /// Subscription lookups made (one per table / action / tenant group of a batch).
    lookups: AtomicUsize,
    /// Fan-out batches in flight or waiting, all tenants.
    pending: AtomicUsize,
    /// Global permits: at most `max_concurrency` batches run at once.
    permits: tokio::sync::Semaphore,
    /// Per-tenant gates (pending count + permits), removed when a tenant goes idle.
    tenants: Mutex<std::collections::HashMap<Option<String>, Arc<TenantGate>>>,
}

/// One tenant's share of the fan-out capacity: its own backlog counter and permits, so a
/// slow queue or a flood of one tenant fills ITS gate, not the shared one.
struct TenantGate {
    pending: AtomicUsize,
    permits: tokio::sync::Semaphore,
}

/// Counters of one [`WebhookTrigger`] (no payload data, no secrets, no tenant ids).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebhookStats {
    /// Events whose fan-out failed (lookup, panic, queue, delivery-log write).
    pub failures: usize,
    /// Events dropped because the global or the tenant's backlog was full.
    pub dropped_events: usize,
    /// Deliveries dropped because one batch hit [`MAX_DELIVERIES_PER_BATCH`].
    pub dropped_deliveries: usize,
    /// Endpoints skipped because an event had more than `max_endpoints_per_event`.
    pub endpoints_truncated: usize,
    /// Subscription lookups cut at the row cap.
    pub subscription_rows_truncated: usize,
    /// `dropped` rows written to `sp_webhook_deliveries` (bounded per batch).
    pub drop_rows_logged: usize,
    /// Fixed text of the last failure or drop.
    pub last_error: Option<String>,
}

const ERR_BACKLOG: &str = "Webhook backlog full: events dropped";
const ERR_BATCH_CAP: &str = "Webhook batch limit reached: deliveries dropped";
const ERR_ENDPOINT_CAP: &str = "Webhook endpoint limit per event reached: endpoints skipped";
const ERR_ROW_CAP: &str = "Webhook subscription row limit reached: subscriptions skipped";
const ERR_FAN_OUT: &str = "Webhook fan-out failed";
/// Response text of a `dropped` delivery row.
const DROPPED_TEXT: &str = "Delivery dropped: a webhook limit was reached";
/// `dropped` rows one batch may write (the counters stay exact beyond it).
const MAX_DROP_ROWS_PER_BATCH: usize = 100;

/// Batches (observer calls) that may wait for a permit, all tenants together; beyond it new
/// ones are dropped and counted instead of piling up tasks. Each tenant is further bound by
/// `max_pending_per_tenant`, so one tenant cannot use up this shared allowance.
/// Share of the shared backlog open to tenants that already have batches waiting.
const BACKLOG_SHARE_PERCENT: usize = 80;
/// Deliveries one batch may create (a bulk write of N rows x M endpoints).
const MAX_DELIVERIES_PER_BATCH: usize = 5000;
/// Subscription rows read per event (paged); beyond it the rest is dropped and counted.
const MAX_SUBSCRIPTION_ROWS: usize = 10_000;
const SUBSCRIPTION_PAGE: &str = "500";

/// What one batch (observer call) has used of its bounds.
#[derive(Default)]
struct BatchState {
    deliveries: usize,
    drop_rows: usize,
}

type GroupKey = (String, &'static str, Option<String>);
type GroupCache = std::collections::BTreeMap<GroupKey, Option<Vec<String>>>;

/// PHP `WebhookTrigger`: matches subscriptions and queues a [`DispatchWebhookJob`] per
/// matching endpoint for every committed create / update / delete.
pub struct WebhookTrigger<S: RecordStore = InMemoryRecordStore> {
    inner: Arc<TriggerInner<S>>,
}

impl<S: RecordStore> Clone for WebhookTrigger<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

fn tenant_of(row: &Value, schema: &TableSchema) -> Option<String> {
    let column = schema.tenant_column.as_deref()?;
    row.get(column).and_then(Value::as_str).map(str::to_owned)
}

impl<S: RecordStore + Clone + 'static> WebhookTrigger<S> {
    pub fn new(
        store: S,
        registry: TableRegistry,
        settings: WebhookSettings,
        queue: Arc<dyn WebhookQueue>,
    ) -> Self {
        let reader = RecordService::new(store.clone(), registry.clone());
        let permits = settings.max_concurrency.max(1);
        Self {
            inner: Arc::new(TriggerInner {
                log: DeliveryLog {
                    store,
                    registry: registry.clone(),
                },
                registry,
                settings,
                queue,
                reader,
                failures: AtomicUsize::new(0),
                dropped_events: AtomicUsize::new(0),
                dropped_deliveries: AtomicUsize::new(0),
                endpoints_truncated: AtomicUsize::new(0),
                subscription_rows_truncated: AtomicUsize::new(0),
                drop_rows_logged: AtomicUsize::new(0),
                last_error: Mutex::new(None),
                lookups: AtomicUsize::new(0),
                pending: AtomicUsize::new(0),
                permits: tokio::sync::Semaphore::new(permits),
                tenants: Mutex::new(std::collections::HashMap::new()),
            }),
        }
    }

    /// Events that could not be fanned out (a failure never reaches the write).
    pub fn failure_count(&self) -> usize {
        self.inner.failures.load(Ordering::SeqCst)
    }

    /// Everything skipped because a bound was hit, all kinds summed (see [`Self::stats`] for
    /// the split: events, deliveries, endpoints and subscription rows are different units).
    pub fn dropped_count(&self) -> usize {
        let s = self.stats();
        s.dropped_events
            + s.dropped_deliveries
            + s.endpoints_truncated
            + s.subscription_rows_truncated
    }

    /// All counters and the fixed text of the last failure or drop.
    pub fn stats(&self) -> WebhookStats {
        let i = &self.inner;
        WebhookStats {
            failures: i.failures.load(Ordering::SeqCst),
            dropped_events: i.dropped_events.load(Ordering::SeqCst),
            dropped_deliveries: i.dropped_deliveries.load(Ordering::SeqCst),
            endpoints_truncated: i.endpoints_truncated.load(Ordering::SeqCst),
            subscription_rows_truncated: i.subscription_rows_truncated.load(Ordering::SeqCst),
            drop_rows_logged: i.drop_rows_logged.load(Ordering::SeqCst),
            last_error: i
                .last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .map(str::to_owned),
        }
    }

    /// Tenant gates in use (a gate exists only while its tenant has batches waiting or running).
    pub fn active_tenant_gates(&self) -> usize {
        self.inner
            .tenants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Subscription lookups made so far.
    pub fn matching_lookups(&self) -> usize {
        self.inner.lookups.load(Ordering::SeqCst)
    }
}

impl<S: RecordStore + Clone + 'static> TriggerInner<S> {
    /// The row as it may leave the server.
    fn payload(&self, record: &Value, schema: &TableSchema) -> Value {
        let mut payload = sanitize::sanitize_record(record.clone(), schema, &self.registry);
        if let Some(object) = payload.as_object_mut() {
            for key in ALWAYS_EXCLUDED {
                object.remove(key);
            }
            // Relation data (nested writes) is never part of a webhook body.
            object.retain(|key, _| !schema.relations.contains_key(key.as_str()));
        }
        payload
    }

    /// Every row of `table` matching `params` for `tenant`, paged (a tenantless event reads
    /// only rows with no tenant). `None` when the read failed.
    async fn scan_all(
        &self,
        table: &str,
        params: &[(&str, &str)],
        tenant: Option<&str>,
    ) -> Option<Vec<Value>> {
        let schema = self.registry.get(table).ok()?;
        let opts = WriteOptions {
            tenant_enabled: tenant.is_some(),
            tenant_id: tenant.map(str::to_owned),
            ..WriteOptions::trusted()
        };
        let mut rows: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut query: Vec<(&str, &str)> = params.to_vec();
            query.push(("per_page", SUBSCRIPTION_PAGE));
            query.push(("total", "false"));
            if let (None, Some(column)) = (tenant, schema.tenant_column.as_deref()) {
                query.push((column, "is.null"));
            }
            if let Some(cursor) = &cursor {
                query.push(("cursor", cursor.as_str()));
            }
            let page = self
                .reader
                .list(table, &query, &opts, &ListOptions::default())
                .await
                .ok()?;
            rows.extend(page.rows);
            if rows.len() >= MAX_SUBSCRIPTION_ROWS {
                rows.truncate(MAX_SUBSCRIPTION_ROWS);
                self.subscription_rows_truncated
                    .fetch_add(1, Ordering::SeqCst);
                self.note(ERR_ROW_CAP);
                break;
            }
            match page.meta.next_cursor {
                Some(next) if !next.is_empty() && Some(&next) != cursor.as_ref() => {
                    cursor = Some(next);
                }
                _ => break,
            }
        }
        Some(rows)
    }

    fn note(&self, text: &'static str) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(text);
    }

    fn fail_event(&self) {
        self.failures.fetch_add(1, Ordering::SeqCst);
        self.note(ERR_FAN_OUT);
    }

    /// Records a delivery that was not made as a `dropped` row (no payload, fixed text),
    /// within the batch's row budget.
    async fn log_drop(
        &self,
        endpoint_id: &str,
        event: &str,
        tenant: Option<&str>,
        batch: &mut BatchState,
    ) {
        if batch.drop_rows >= MAX_DROP_ROWS_PER_BATCH {
            return;
        }
        batch.drop_rows += 1;
        if self
            .log
            .insert(
                endpoint_id,
                event,
                &json!({}),
                tenant,
                "dropped",
                Some((429, DROPPED_TEXT)),
            )
            .await
            .is_ok()
        {
            self.drop_rows_logged.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn handle_event(
        &self,
        event: &RecordEvent,
        ctx_tenant: Option<&str>,
        cache: &mut GroupCache,
        batch: &mut BatchState,
    ) {
        let (table, record, event_tenant, action) = match event {
            RecordEvent::RecordCreated {
                table,
                record,
                tenant_id,
                ..
            } => (table, record, tenant_id, "created"),
            RecordEvent::RecordUpdated {
                table,
                record,
                tenant_id,
                ..
            } => (table, record, tenant_id, "updated"),
            RecordEvent::RecordDeleted {
                table,
                record,
                tenant_id,
                ..
            }
            | RecordEvent::RecordForceDeleted {
                table,
                record,
                tenant_id,
                ..
            } => (table, record, tenant_id, "deleted"),
            // PHP has no afterRestore webhook.
            RecordEvent::RecordRestored { .. } | RecordEvent::RecordsUpserted { .. } => return,
        };
        if is_webhook_table(table) {
            return;
        }
        let Ok(schema) = self.registry.get(table) else {
            return;
        };
        let tenant = event_tenant
            .clone()
            .or_else(|| ctx_tenant.map(str::to_owned))
            .or_else(|| tenant_of(record, schema));
        let key: GroupKey = (table.clone(), action, tenant.clone());
        if !cache.contains_key(&key) {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            let found = self
                .matching_endpoints(table, action, tenant.as_deref())
                .await;
            cache.insert(key.clone(), found);
        }
        let Some(Some(endpoints)) = cache.get(&key) else {
            self.fail_event();
            return;
        };
        if endpoints.is_empty() {
            return;
        }
        let cap = self.settings.max_endpoints_per_event;
        let mut endpoints = endpoints.clone();
        let name = format!("{table}.{action}");
        if cap > 0 && endpoints.len() > cap {
            let skipped = endpoints.split_off(cap);
            self.endpoints_truncated
                .fetch_add(skipped.len(), Ordering::SeqCst);
            self.note(ERR_ENDPOINT_CAP);
            for endpoint_id in &skipped {
                self.log_drop(endpoint_id, &name, tenant.as_deref(), batch)
                    .await;
            }
        }
        let payload = self.payload(record, schema);
        let size = serde_json::to_vec(&payload).map_or(usize::MAX, |b| b.len());
        let max = self.settings.max_payload_bytes;
        for endpoint_id in endpoints {
            if batch.deliveries >= MAX_DELIVERIES_PER_BATCH {
                self.dropped_deliveries.fetch_add(1, Ordering::SeqCst);
                self.note(ERR_BATCH_CAP);
                self.log_drop(&endpoint_id, &name, tenant.as_deref(), batch)
                    .await;
                continue;
            }
            batch.deliveries += 1;
            if max > 0 && size > max {
                let logged = self
                    .log
                    .insert(
                        &endpoint_id,
                        &name,
                        &json!({}),
                        tenant.as_deref(),
                        "failed",
                        Some((413, "Payload too large")),
                    )
                    .await;
                if logged.is_err() {
                    self.fail_event();
                }
                continue;
            }
            self.queue_one(&endpoint_id, &name, &payload, tenant.as_deref())
                .await;
        }
    }

    async fn queue_one(
        &self,
        endpoint_id: &str,
        event: &str,
        payload: &Value,
        tenant: Option<&str>,
    ) {
        let Ok(delivery_id) = self
            .log
            .insert(endpoint_id, event, payload, tenant, "pending", None)
            .await
        else {
            self.fail_event();
            return;
        };
        let job = DispatchWebhookJob {
            delivery_id: delivery_id.clone(),
            endpoint_id: endpoint_id.to_owned(),
            event: event.to_owned(),
            payload: payload.clone(),
            tenant_id: tenant.map(str::to_owned),
        };
        let queue = self.queue.clone();
        let has_runtime = tokio::runtime::Handle::try_current().is_ok();
        let outcome = CatchUnwind(Box::pin(async move {
            if has_runtime {
                tokio::time::timeout(DISPATCH_TIMEOUT, queue.dispatch(job))
                    .await
                    .unwrap_or_else(|_| {
                        Err(SpApiError::new(
                            500,
                            HttpErrorCode::InternalServerError,
                            "webhook queue dispatch timed out",
                        ))
                    })
            } else {
                queue.dispatch(job).await
            }
        }))
        .await;
        if !matches!(outcome, Ok(Ok(()))) {
            self.fail_event();
            // Do not leave a `pending` row that will never be delivered.
            let _ = self
                .log
                .finish(
                    &delivery_id,
                    "failed",
                    Some(503),
                    "Webhook queue unavailable",
                )
                .await;
        }
    }

    /// Ids of the active endpoints of `tenant` subscribed to `table` / `action`. `None` when
    /// the lookup itself failed.
    async fn matching_endpoints(
        &self,
        table: &str,
        action: &str,
        tenant: Option<&str>,
    ) -> Option<Vec<String>> {
        let subs_schema = self.registry.get(SP_WEBHOOK_SUBSCRIPTIONS).ok()?;
        let table_filter = format!("in.({table},*)");
        let event_filter = format!("in.({action},*)");
        let subs = self
            .scan_all(
                SP_WEBHOOK_SUBSCRIPTIONS,
                &[
                    ("table_name", table_filter.as_str()),
                    ("event", event_filter.as_str()),
                ],
                tenant,
            )
            .await?;
        let mut ids: BTreeSet<String> = BTreeSet::new();
        for sub in &subs {
            // Defence in depth over the query: exact match and exact tenant (a row of no
            // tenant never matches a tenant's event and vice versa).
            let table_ok = matches!(sub["table_name"].as_str(), Some(t) if t == table || t == "*");
            let event_ok = matches!(sub["event"].as_str(), Some(e) if e == action || e == "*");
            if table_ok
                && event_ok
                && tenant_of(sub, subs_schema).as_deref() == tenant
                && let Some(id) = sub["endpoint_id"].as_str()
            {
                ids.insert(id.to_owned());
            }
        }
        let endpoints_schema = self.registry.get(SP_WEBHOOK_ENDPOINTS).ok()?;
        let mut active = Vec::new();
        for id in ids {
            let opts = WriteOptions {
                tenant_enabled: tenant.is_some(),
                tenant_id: tenant.map(str::to_owned),
                ..WriteOptions::trusted()
            };
            let Ok(row) = self
                .reader
                .show(SP_WEBHOOK_ENDPOINTS, &json!(id), &opts, false)
                .await
            else {
                continue;
            };
            if row["is_active"] == json!(true)
                && tenant_of(&row, endpoints_schema).as_deref() == tenant
            {
                active.push(id);
            }
        }
        Some(active)
    }
}

impl<S: RecordStore + Clone + 'static> TriggerInner<S> {
    /// Takes a place in the backlog of `tenant`: `None` when the shared or the tenant's
    /// allowance is full (the caller drops the batch).
    ///
    /// - Tenantless work (tenancy off, trusted writes) is one workload: only the global
    ///   limits apply, so the per-tenant defaults never throttle a single-tenant setup.
    /// - A tenant that already has batches waiting is admitted only while the shared backlog
    ///   is below [`BACKLOG_SHARE_PERCENT`] of its limit; the rest is reserved for tenants
    ///   with nothing waiting, so a few busy tenants cannot lock everyone else out.
    fn admit(self: &Arc<Self>, tenant: &Option<String>) -> Option<Admission<S>> {
        let global = self.settings.max_pending_global;
        if self.pending.fetch_add(1, Ordering::SeqCst) >= global {
            self.pending.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let tenantless = tenant.is_none();
        let per_tenant = if tenantless {
            0
        } else {
            self.settings.max_pending_per_tenant
        };
        // Incremented under the map lock so an idle gate is never removed under a new user.
        let mut map = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let gate = map
            .entry(tenant.clone())
            .or_insert_with(|| {
                let permits = if tenantless {
                    self.settings.max_concurrency
                } else {
                    self.settings.max_concurrency_per_tenant
                };
                Arc::new(TenantGate {
                    pending: AtomicUsize::new(0),
                    permits: tokio::sync::Semaphore::new(permits.max(1)),
                })
            })
            .clone();
        let waiting = gate.pending.load(Ordering::SeqCst);
        let over_tenant = per_tenant > 0 && waiting >= per_tenant;
        let over_share = !tenantless
            && waiting > 0
            && self.pending.load(Ordering::SeqCst) > global * BACKLOG_SHARE_PERCENT / 100;
        if over_tenant || over_share {
            if waiting == 0 {
                map.remove(tenant);
            }
            drop(map);
            self.pending.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        gate.pending.fetch_add(1, Ordering::SeqCst);
        drop(map);
        Some(Admission {
            inner: self.clone(),
            tenant: tenant.clone(),
            gate,
        })
    }
}

/// A place in the backlog; released on drop, so an aborted task cannot leak the counters.
struct Admission<S: RecordStore + Clone + 'static> {
    inner: Arc<TriggerInner<S>>,
    tenant: Option<String>,
    gate: Arc<TenantGate>,
}

impl<S: RecordStore + Clone + 'static> Drop for Admission<S> {
    fn drop(&mut self) {
        let mut map = self
            .inner
            .tenants
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.gate.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
            map.remove(&self.tenant);
        }
        drop(map);
        self.inner.pending.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<S: RecordStore + Clone + 'static> WebhookObserver for WebhookTrigger<S> {
    fn observe(&self, events: Vec<RecordEvent>, tenant: Option<String>) -> BoxFuture<'static, ()> {
        let inner = self.inner.clone();
        Box::pin(async move {
            if !inner.settings.enabled {
                return;
            }
            // Bounded backlog, shared AND per tenant: a flood of writes of one tenant fills
            // its own allowance, not everyone's.
            let Some(admission) = inner.admit(&tenant) else {
                inner
                    .dropped_events
                    .fetch_add(events.len(), Ordering::SeqCst);
                inner.note(ERR_BACKLOG);
                return;
            };
            // The tenant's own permit first, then a global one: batches waiting behind a
            // slow tenant hold no global permit, so other tenants keep flowing.
            let tenant_permit = admission.gate.permits.acquire().await;
            let permit = inner.permits.acquire().await;
            let mut cache = GroupCache::new();
            let mut batch = BatchState::default();
            for event in events {
                let worker = inner.clone();
                let ctx_tenant = tenant.clone();
                let outcome = CatchUnwind(Box::pin(async {
                    worker
                        .handle_event(&event, ctx_tenant.as_deref(), &mut cache, &mut batch)
                        .await;
                }))
                .await;
                if outcome.is_err() {
                    inner.fail_event();
                }
            }
            drop(permit);
            drop(tenant_permit);
            drop(admission);
        })
    }
}

// ---------------------------------------------------------------------------
// Delivery service (DispatchWebhookJob::handle)
// ---------------------------------------------------------------------------

/// What one delivery attempt came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// 2xx.
    Delivered,
    /// Failed; try again after the delay.
    Retry(Duration),
    /// Failed and out of attempts.
    GaveUp,
    /// Refused for good (SSRF guard, oversize payload, missing or inactive endpoint): never
    /// retried.
    Rejected,
}

/// Runs a [`DispatchWebhookJob`]: reads the endpoint, re-validates its URL, signs, sends and
/// logs. Never panics on bad input.
pub struct WebhookDeliveryService<S: RecordStore = InMemoryRecordStore> {
    store: S,
    registry: TableRegistry,
    settings: Arc<WebhookSettings>,
    validator: UrlSecurityValidator,
    sender: Arc<dyn WebhookSender>,
    log: DeliveryLog<S>,
}

impl<S: RecordStore + Clone> Clone for WebhookDeliveryService<S> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            registry: self.registry.clone(),
            settings: self.settings.clone(),
            validator: self.validator.clone(),
            sender: self.sender.clone(),
            log: self.log.clone(),
        }
    }
}

impl<S: RecordStore + Clone + 'static> WebhookDeliveryService<S> {
    pub fn new(
        store: S,
        registry: TableRegistry,
        settings: WebhookSettings,
        validator: UrlSecurityValidator,
        sender: Arc<dyn WebhookSender>,
    ) -> Self {
        Self {
            log: DeliveryLog {
                store: store.clone(),
                registry: registry.clone(),
            },
            store,
            registry,
            settings: Arc::new(settings),
            validator,
            sender,
        }
    }

    /// Logs a `pending` delivery and returns its id.
    pub async fn create_pending(
        &self,
        endpoint_id: &str,
        event: &str,
        payload: &Value,
        tenant: Option<&str>,
    ) -> Result<String, SpApiError> {
        self.log
            .insert(endpoint_id, event, payload, tenant, "pending", None)
            .await
    }

    /// `(url, secret)` of the active endpoint of the job's tenant.
    async fn load_endpoint(&self, job: &DispatchWebhookJob) -> Option<(String, String)> {
        let schema = self.registry.get(SP_WEBHOOK_ENDPOINTS).ok()?;
        let id = json!(job.endpoint_id);
        let mut tx = self.store.begin_tx().await.ok()?;
        let found = self
            .store
            .find_by_id(&mut tx, schema, &id, job.tenant_id.as_deref(), false)
            .await;
        let _ = self.store.rollback(tx).await;
        let row = found.ok()??;
        if row["is_active"] != json!(true)
            || tenant_of(&row, schema).as_deref() != job.tenant_id.as_deref()
        {
            return None;
        }
        let url = row["url"].as_str()?.to_owned();
        let secret = row["secret"].as_str().filter(|s| !s.is_empty())?.to_owned();
        Some((url, secret))
    }

    async fn fail(&self, job: &DispatchWebhookJob, code: i64, text: &str) {
        let _ = self
            .log
            .finish(&job.delivery_id, "failed", Some(code), text)
            .await;
    }

    /// One delivery attempt (`attempt` is 1-based). Updates the delivery row.
    pub async fn attempt(&self, job: &DispatchWebhookJob, attempt: u32) -> AttemptOutcome {
        let Some((url, secret)) = self.load_endpoint(job).await else {
            self.fail(job, 404, "Webhook endpoint is missing or inactive")
                .await;
            return AttemptOutcome::Rejected;
        };
        let Ok(body) = serde_json::to_vec(&job.payload) else {
            self.fail(job, 422, "Payload could not be encoded").await;
            return AttemptOutcome::Rejected;
        };
        let max = self.settings.max_payload_bytes;
        if max > 0 && body.len() > max {
            self.fail(job, 413, "Payload too large").await;
            return AttemptOutcome::Rejected;
        }
        let target = match self.validator.validate(&url).await {
            Ok(target) => target,
            Err(_) => {
                self.fail(
                    job,
                    400,
                    "Webhook URL failed security validation (SSRF protection)",
                )
                .await;
                return AttemptOutcome::Rejected;
            }
        };
        let headers = vec![
            ("X-Webhook-Event".to_owned(), job.event.clone()),
            (
                "X-Webhook-Signature".to_owned(),
                sign_payload(&secret, &body),
            ),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("User-Agent".to_owned(), USER_AGENT.to_owned()),
        ];
        let keep = self.settings.response_body_max_bytes;
        let request = WebhookRequest {
            target,
            headers,
            body,
            timeout: self.settings.timeout,
            // Room to redact a secret echoed at the cut before truncating.
            max_response_bytes: keep.saturating_add(secret.len()),
        };
        let sent = CatchUnwind(Box::pin(self.sender.send(request))).await;
        match sent {
            Ok(Ok(response)) => {
                let redacted = response.body.replace(&secret, REDACTED);
                let text = truncate_utf8(&redacted, keep);
                let ok = (200..300).contains(&response.status);
                let _ = self
                    .log
                    .finish(
                        &job.delivery_id,
                        if ok { "success" } else { "failed" },
                        Some(i64::from(response.status)),
                        text,
                    )
                    .await;
                if ok {
                    AttemptOutcome::Delivered
                } else {
                    Self::next(attempt)
                }
            }
            Ok(Err(error)) => {
                self.fail(job, 500, error.log_text()).await;
                Self::next(attempt)
            }
            Err(()) => {
                self.fail(job, 500, SendError::Other.log_text()).await;
                Self::next(attempt)
            }
        }
    }

    fn next(attempt: u32) -> AttemptOutcome {
        backoff_delay(attempt).map_or(AttemptOutcome::GaveUp, AttemptOutcome::Retry)
    }
}

// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

/// What [`purge_deliveries`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Rows older than the cutoff (dry run: counted, not removed).
    pub found: usize,
    pub deleted: usize,
    pub failed: usize,
}

/// Removes `sp_webhook_deliveries` rows created before `now - days` in every tenant, `batch_size`
/// at a time (same semantics as `clean_audit_logs`: a row is deleted under its own tenant,
/// failures are counted and left for the next run). PHP never prunes; this is the Rust
/// retention. Run it only against the store the application really uses: the console command
/// refuses the shipped in-memory store unless it is acknowledged.
pub async fn purge_deliveries<S: RecordStore + Clone + 'static>(
    records: &RecordService<S>,
    days: u32,
    batch_size: u32,
    dry_run: bool,
    now: laravel::time::Timestamp,
) -> Result<PurgeReport, SpApiError> {
    const MAX_BATCHES: usize = 100_000;
    let seconds = i64::from(days).saturating_mul(86_400);
    let cutoff = laravel::time::Timestamp::from_second(now.as_second().saturating_sub(seconds))
        .unwrap_or(now);
    let filter = format!("lt.{}", crate::query::datetime::format_instant(cutoff));
    let per_page = batch_size.to_string();
    let tenant_column = records
        .registry()
        .get(SP_WEBHOOK_DELIVERIES)?
        .tenant_column
        .clone();
    let global = WriteOptions::trusted();
    let mut report = PurgeReport::default();
    let mut cursor = String::new();
    for _ in 0..MAX_BATCHES {
        // Terminal rows only: a `pending` (or still retrying) row belongs to a live job that
        // will update it, however old it is.
        let mut params = vec![
            ("created_at", filter.as_str()),
            ("status", "in.(success,failed,dropped)"),
            ("per_page", per_page.as_str()),
            ("skip_total", "true"),
        ];
        // A dry run walks the pages; a real run re-reads the first page (the last is gone).
        if dry_run && !cursor.is_empty() {
            params.push(("cursor", cursor.as_str()));
        }
        let page = records
            .list(
                SP_WEBHOOK_DELIVERIES,
                &params,
                &global,
                &ListOptions::default(),
            )
            .await?;
        if page.rows.is_empty() {
            break;
        }
        if dry_run {
            report.found += page.rows.len();
            if page.x_cursor.is_empty() {
                break;
            }
            cursor = page.x_cursor.clone();
            continue;
        }
        let mut batch_deleted = 0;
        for row in &page.rows {
            let Some(id) = row.get("id") else { continue };
            let scoped = match tenant_column
                .as_deref()
                .and_then(|c| row.get(c).and_then(Value::as_str))
            {
                Some(tenant) => WriteOptions {
                    tenant_enabled: true,
                    tenant_id: Some(tenant.to_owned()),
                    ..WriteOptions::trusted()
                },
                None => WriteOptions::trusted(),
            };
            report.found += 1;
            match records
                .delete(SP_WEBHOOK_DELIVERIES, id, &scoped, None)
                .await
            {
                Ok(_) => {
                    report.deleted += 1;
                    batch_deleted += 1;
                }
                Err(_) => report.failed += 1,
            }
        }
        if batch_deleted == 0 {
            break;
        }
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// Write guard for the management tables
// ---------------------------------------------------------------------------

/// What a [`WebhookGuard`] sees of a write.
pub struct GuardContext<'a> {
    pub schema: &'a TableSchema,
    pub action: WriteAction,
    /// The validated payload; the guard may fill defaults.
    pub data: &'a mut Map<String, Value>,
    pub opts: &'a WriteOptions,
    /// The stored row of an update / patch of a webhook table (`None` otherwise).
    pub current: Option<&'a Value>,
    pub access: &'a AccessControl,
    pub registry: &'a TableRegistry,
}

/// Checked by [`RecordService`] after payload validation on every create / update / upsert.
pub trait WebhookGuard: Send + Sync {
    fn check<'a>(&'a self, ctx: GuardContext<'a>) -> BoxFuture<'a, Result<(), SpApiError>>;

    /// Per-tenant creation caps the service enforces inside the create's transaction.
    fn limits(&self) -> WebhookLimits {
        WebhookLimits::default()
    }
}

/// Per-tenant creation caps; `0` means no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WebhookLimits {
    pub max_endpoints_per_tenant: usize,
    pub max_subscriptions_per_tenant: usize,
}

/// The guard of the `sp_webhook_*` tables: endpoint URL / secret validation and the
/// subscription scope rule.
#[derive(Debug, Clone)]
pub struct WebhookWriteGuard {
    validator: UrlSecurityValidator,
    limits: WebhookLimits,
}

/// The `url` column is `varchar(255)` as in PHP; the SSRF validator accepts up to 2048 so a
/// URL stored by another writer is still judged, but the API refuses to store more than the
/// column holds.
pub const MAX_ENDPOINT_URL_LEN: usize = 255;

impl WebhookWriteGuard {
    pub fn new(validator: UrlSecurityValidator) -> Self {
        Self {
            validator,
            limits: WebhookLimits::default(),
        }
    }

    /// Enforces the per-tenant caps of `settings` at creation.
    #[must_use]
    pub fn with_settings(mut self, settings: &WebhookSettings) -> Self {
        self.limits = WebhookLimits {
            max_endpoints_per_tenant: settings.max_endpoints_per_tenant,
            max_subscriptions_per_tenant: settings.max_subscriptions_per_tenant,
        };
        self
    }
}

/// `403` / `10008` with a reason (fixed text, never a table or caller name).
fn forbidden_because(message: &str) -> SpApiError {
    SpApiError::new(403, HttpErrorCode::PermissionDenied, message)
}

/// Rewords the bare 403 of [`require_read_all`] so the caller learns what is needed.
fn explain_read_all(error: SpApiError) -> SpApiError {
    if error.status() == 403 {
        forbidden_because(READ_ALL_REQUIRED)
    } else {
        error
    }
}

const READ_ALL_REQUIRED: &str = "Changing a webhook endpoint url or an existing subscription requires read access to every table (a subscription or endpoint edit can redirect other feeds).";

/// Ids are generated by the server: a client-chosen id would let a new endpoint take over
/// the subscriptions a deleted one left behind (or collide with another tenant's row).
fn refuse_client_id(ctx: &GuardContext<'_>) -> Result<(), SpApiError> {
    if ctx.action == WriteAction::Create && ctx.data.contains_key(&ctx.schema.primary_key) {
        return Err(field_error(
            &ctx.schema.primary_key,
            "The id is generated by the server and cannot be set.",
        ));
    }
    Ok(())
}

fn field_error(field: &str, message: &str) -> SpApiError {
    let mut errors = std::collections::BTreeMap::new();
    errors.insert(field.to_owned(), vec![message.to_owned()]);
    SpApiError::validation("Validation failed", errors)
}

impl WebhookGuard for WebhookWriteGuard {
    fn limits(&self) -> WebhookLimits {
        self.limits
    }

    fn check<'a>(&'a self, ctx: GuardContext<'a>) -> BoxFuture<'a, Result<(), SpApiError>> {
        Box::pin(async move {
            match ctx.schema.name.as_str() {
                SP_WEBHOOK_ENDPOINTS => self.check_endpoint(ctx).await,
                SP_WEBHOOK_SUBSCRIPTIONS => Self::check_subscription(ctx).await,
                _ => Ok(()),
            }
        })
    }
}

impl WebhookWriteGuard {
    async fn check_endpoint(&self, ctx: GuardContext<'_>) -> Result<(), SpApiError> {
        if ctx.action == WriteAction::Upsert {
            return Err(crate::auth::resource_not_available());
        }
        refuse_client_id(&ctx)?;
        // Re-pointing an endpoint redirects every feed subscribed to it: only a caller who
        // could read every table may do that. (A full PUT always carries the url.)
        // An unchanged url (a PUT always carries it) re-points nothing.
        let url_changed = ctx
            .data
            .get("url")
            .is_some_and(|new| ctx.current.is_none_or(|row| row.get("url") != Some(new)));
        if matches!(ctx.action, WriteAction::Update | WriteAction::Patch)
            && url_changed
            && ctx.opts.enforce_access
        {
            require_read_all(&ctx).await.map_err(explain_read_all)?;
        }
        if let Some(url) = ctx.data.get("url") {
            let url = url
                .as_str()
                .ok_or_else(|| field_error("url", "The url must be a string."))?;
            // Characters, like PHP `max:255`; only when the url is being set or changed, so
            // an existing longer row can still have unrelated fields edited.
            if url_changed && url.chars().count() > MAX_ENDPOINT_URL_LEN {
                return Err(field_error(
                    "url",
                    "The url may not be greater than 255 characters.",
                ));
            }
            self.validator.check_static(url).map_err(|rejection| {
                field_error("url", &format!("The url is not allowed: {rejection}."))
            })?;
        }
        if let Some(secret) = ctx.data.get("secret")
            && secret.as_str().is_none_or(|s| s.trim().is_empty())
        {
            return Err(field_error("secret", "The secret must not be empty."));
        }
        if ctx.action == WriteAction::Create && ctx.data.get("is_active").is_none_or(Value::is_null)
        {
            ctx.data.insert("is_active".to_owned(), json!(true));
        }
        Ok(())
    }

    /// A subscription may only name an existing, readable table and a known event, and (for
    /// HTTP callers) only tables the caller can read in full: the permission pipeline for
    /// `read` passes and no own-records restriction applies. Otherwise a user holding only
    /// `create:webhook` could subscribe to rows they are not allowed to see.
    async fn check_subscription(ctx: GuardContext<'_>) -> Result<(), SpApiError> {
        if ctx.action == WriteAction::Upsert {
            return Err(crate::auth::resource_not_available());
        }
        refuse_client_id(&ctx)?;
        // Editing an existing subscription (event, table or endpoint) changes what some
        // endpoint receives and the guard cannot see the stored row: it needs read access
        // to every table, like `*`.
        if matches!(ctx.action, WriteAction::Update | WriteAction::Patch) && ctx.opts.enforce_access
        {
            require_read_all(&ctx).await.map_err(explain_read_all)?;
        }
        if let Some(event) = ctx.data.get("event")
            && !event
                .as_str()
                .is_some_and(|e| e == "*" || EVENTS.contains(&e))
        {
            return Err(field_error(
                "event",
                "The event must be one of created, updated, deleted or *.",
            ));
        }
        let Some(table) = ctx.data.get("table_name") else {
            return Ok(());
        };
        let Some(table) = table.as_str() else {
            return Err(field_error(
                "table_name",
                "The table_name must be a string.",
            ));
        };
        if table == "*" {
            if ctx.opts.enforce_access {
                require_read_all(&ctx).await?;
            }
            return Ok(());
        }
        let schema = ctx
            .registry
            .get(table)
            .ok()
            .filter(|s| s.can_read && !is_webhook_table(&s.name))
            .ok_or_else(|| field_error("table_name", "The table_name is not a webhook source."))?;
        if ctx.opts.enforce_access {
            require_read(&ctx, schema).await?;
        }
        Ok(())
    }
}

/// The caller may read `schema` in full: the `read` pipeline passes and no `viewOwn`
/// restriction applies.
async fn require_read(ctx: &GuardContext<'_>, schema: &TableSchema) -> Result<(), SpApiError> {
    let principal = ctx
        .opts
        .actor_id
        .as_ref()
        .map(|id| AuthenticatedPrincipal { id: id.clone() });
    let tenant = ctx.opts.tenant_id.as_deref();
    ctx.access
        .authorize_action(schema, Action::Read, principal.as_ref(), tenant)
        .await?;
    if ctx
        .access
        .own_records_scope(schema, principal.as_ref(), tenant)
        .await?
        .is_some()
    {
        return Err(forbidden());
    }
    Ok(())
}

/// [`require_read`] for every readable non-webhook table.
async fn require_read_all(ctx: &GuardContext<'_>) -> Result<(), SpApiError> {
    for schema in ctx.registry.tables() {
        if is_webhook_table(&schema.name) || !schema.can_read {
            continue;
        }
        require_read(ctx, schema).await?;
    }
    Ok(())
}

/// The `{table}.{action}` event names (and the `*` wildcard form is never a stored event) a
/// caller may see in `sp_webhook_deliveries`: those of tables they can read in full.
pub async fn readable_event_names(
    access: &AccessControl,
    registry: &TableRegistry,
    principal: Option<&AuthenticatedPrincipal>,
    tenant: Option<&str>,
) -> Result<BTreeSet<String>, SpApiError> {
    let mut events = BTreeSet::new();
    for schema in registry.tables() {
        if is_webhook_table(&schema.name) || !schema.can_read {
            continue;
        }
        let readable = access
            .authorize_action(schema, Action::Read, principal, tenant)
            .await
            .is_ok()
            && access
                .own_records_scope(schema, principal, tenant)
                .await?
                .is_none();
        if readable {
            for action in EVENTS {
                events.insert(format!("{}.{action}", schema.name));
            }
        }
    }
    Ok(events)
}

/// Strips the hidden columns (the endpoint secret) from the record of an event about an
/// `sp_webhook_*` table, so no event sink ever sees it. Other events pass unchanged.
pub fn redact_event(event: RecordEvent, registry: &TableRegistry) -> RecordEvent {
    let redact = |table: &str, record: Value| match registry.get(table) {
        Ok(schema) if is_webhook_table(table) => sanitize::sanitize_row(record, schema),
        _ => record,
    };
    match event {
        // Carries match-on keys of non-webhook-table columns only: nothing to redact.
        summary @ RecordEvent::RecordsUpserted { .. } => summary,
        RecordEvent::RecordCreated {
            table,
            id,
            record,
            tenant_id,
            nested,
        } => RecordEvent::RecordCreated {
            record: redact(&table, record),
            table,
            id,
            tenant_id,
            nested,
        },
        RecordEvent::RecordUpdated {
            table,
            id,
            record,
            tenant_id,
            previous,
        } => RecordEvent::RecordUpdated {
            record: redact(&table, record),
            table,
            id,
            tenant_id,
            previous,
        },
        RecordEvent::RecordDeleted {
            table,
            id,
            record,
            tenant_id,
        } => RecordEvent::RecordDeleted {
            record: redact(&table, record),
            table,
            id,
            tenant_id,
        },
        RecordEvent::RecordRestored {
            table,
            id,
            record,
            tenant_id,
        } => RecordEvent::RecordRestored {
            record: redact(&table, record),
            table,
            id,
            tenant_id,
        },
        RecordEvent::RecordForceDeleted {
            table,
            id,
            record,
            tenant_id,
        } => RecordEvent::RecordForceDeleted {
            record: redact(&table, record),
            table,
            id,
            tenant_id,
        },
    }
}
