//! Realtime `RecordMutated` broadcasting (PHP `Events\RecordMutated` plus
//! `RecordService::fireBroadcastEvent`).
//!
//! After every committed create / update / delete / restore (and bulk write) of a table that
//! broadcasts, one message goes to the tenant's private channel:
//!
//! * channel `private-tenant.{tenantId}` (`private-tenant.global` without a tenant),
//! * event `{table}.{action}` (`invoices.created`; clients listen to `.invoices.created`),
//! * payload `{ table, action, record, tenant_id, timestamp }`.
//!
//! The transport is the [`Broadcaster`] trait: the host supplies its Reverb / Pusher client,
//! or the built-in [`PusherBroadcaster`] publishes through the Pusher HTTP API (Reverb speaks
//! it). The observer runs detached from the write: a slow, failing or panicking broadcaster
//! never touches the HTTP response, and a flood of writes is bounded (see
//! [`MAX_PENDING_BATCHES`] and [`MAX_MESSAGES_PER_BATCH`]).
//!
//! Security rules this module enforces on top of PHP:
//!
//! * the record is stripped of hidden columns (and `deleted_at`), nested relations included;
//! * `deleted` / `restored` carry only `{ deleted: 1, id }` / `{ restored: 1, id }`, as PHP
//!   does, never the removed row;
//! * a tenant id that cannot be a safe channel suffix is never published (not even to the
//!   global channel), and `global` is reserved for "no tenant";
//! * [`authorize_tenant_channel`] answers a private-channel subscription only for the exact
//!   channel of the caller's own tenant.

use std::collections::VecDeque;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use serde_json::{Map, Value, json};
use sha2::Sha256;

use crate::auth::BoxFuture;
use crate::config::{SpRealtimeConfig, SpRecordConfig};
use crate::crud::sanitize::sanitize_record;
use crate::query::datetime::format_instant;
use crate::schema::TableRegistry;
use crate::triggers::RecordEvent;

/// Channel prefix of the per-tenant private channel.
pub const CHANNEL_PREFIX: &str = "private-tenant.";
/// Channel of events without a tenant.
pub const GLOBAL_CHANNEL: &str = "private-tenant.global";
/// Batches (observer calls) that may wait; beyond it new ones are dropped and counted.
pub const MAX_PENDING_BATCHES: usize = 1000;
/// Messages one batch may publish (a bulk write of N rows); the rest is dropped and counted.
pub const MAX_MESSAGES_PER_BATCH: usize = 5000;
/// Longest channel name Pusher accepts.
const MAX_CHANNEL_LEN: usize = 200;
const CONCURRENT_BATCHES: usize = 8;

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/// One message for the transport.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct BroadcastMessage {
    /// `private-tenant.{tenantId}`.
    pub channel: String,
    /// `{table}.{action}`.
    pub event: String,
    /// `{ table, action, record, tenant_id, timestamp }`.
    pub payload: Value,
}

/// A transport failure. Carries no detail on purpose (URLs and keys never reach a log line).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BroadcastError {
    #[error("the broadcast transport failed")]
    Transport,
    #[error("the broadcast transport timed out")]
    Timeout,
}

/// Publishes a [`BroadcastMessage`] to the realtime server (Reverb, Pusher, Soketi, ...).
pub trait Broadcaster: Send + Sync {
    fn broadcast(&self, message: BroadcastMessage) -> BoxFuture<'_, Result<(), BroadcastError>>;
}

#[derive(Default)]
struct RecordingState {
    sent: Mutex<Vec<BroadcastMessage>>,
    fail: Mutex<bool>,
    panic: Mutex<bool>,
    delay: Mutex<Duration>,
}

/// In-memory [`Broadcaster`] for tests: records every message; can be told to fail, panic or
/// stall.
#[derive(Clone, Default)]
pub struct RecordingBroadcaster {
    state: Arc<RecordingState>,
}

impl RecordingBroadcaster {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn messages(&self) -> Vec<BroadcastMessage> {
        self.state
            .sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn fail(&self, fail: bool) {
        *self
            .state
            .fail
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = fail;
    }

    pub fn panic_on_send(&self, panic: bool) {
        *self
            .state
            .panic
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = panic;
    }

    pub fn delay_send(&self, delay: Duration) {
        *self
            .state
            .delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = delay;
    }
}

impl Broadcaster for RecordingBroadcaster {
    fn broadcast(&self, message: BroadcastMessage) -> BoxFuture<'_, Result<(), BroadcastError>> {
        Box::pin(async move {
            let delay = *self
                .state
                .delay
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            assert!(
                !*self
                    .state
                    .panic
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
                "recording broadcaster told to panic"
            );
            if *self
                .state
                .fail
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
            {
                return Err(BroadcastError::Transport);
            }
            self.state
                .sent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(message);
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// Channel naming and authorization
// ---------------------------------------------------------------------------

/// PHP `empty($tenantId)`: null, `''`, `0` and `'0'` all mean "no tenant".
fn is_no_tenant(tenant: Option<&str>) -> bool {
    matches!(tenant.map(str::trim), None | Some("" | "0"))
}

fn is_channel_safe(tenant: &str) -> bool {
    !tenant.is_empty()
        && tenant.len() + CHANNEL_PREFIX.len() <= MAX_CHANNEL_LEN
        && tenant.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'=' | b'@' | b',' | b'.' | b';')
        })
}

/// The private channel of `tenant`: `private-tenant.{id}`, `private-tenant.global` when there is
/// no tenant (PHP `broadcastOn`).
///
/// `None` (publish nothing) for a tenant id that is not a safe channel suffix, or that is the
/// reserved word `global`: falling back to the global channel would show one tenant's records to
/// the audience of the no-tenant channel.
pub fn channel_name(tenant: Option<&str>) -> Option<String> {
    if is_no_tenant(tenant) {
        return Some(GLOBAL_CHANNEL.to_owned());
    }
    let tenant = tenant?;
    if tenant == "global" || !is_channel_safe(tenant) {
        return None;
    }
    Some(format!("{CHANNEL_PREFIX}{tenant}"))
}

/// `{table}.{action}` (PHP `broadcastAs`).
pub fn event_name(table: &str, action: &str) -> String {
    format!("{table}.{action}")
}

/// Whether the caller of `caller_tenant` may subscribe to `channel`: only the exact channel of
/// their own tenant (the no-tenant channel only for a caller without a tenant). The host calls
/// this from its `/broadcasting/auth` handler (PHP leaves it to `routes/channels.php`).
pub fn authorize_tenant_channel(channel: &str, caller_tenant: Option<&str>) -> bool {
    channel_name(caller_tenant).is_some_and(|own| own == channel)
}

fn is_socket_id(socket_id: &str) -> bool {
    let mut parts = socket_id.split('.');
    let digits = |p: Option<&str>| {
        p.is_some_and(|p| !p.is_empty() && p.len() <= 32 && p.bytes().all(|b| b.is_ascii_digit()))
    };
    digits(parts.next()) && digits(parts.next()) && parts.next().is_none()
}

fn hmac_hex(secret: &str, message: &str) -> String {
    // HMAC accepts keys of any length: `new_from_slice` cannot fail here.
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return String::new();
    };
    mac.update(message.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// The `/broadcasting/auth` answer (`{ "auth": "{key}:{signature}" }`) for a private channel
/// subscription, or `None` (answer 403) when the caller may not subscribe: the channel is not
/// the caller's own tenant channel or the socket id is malformed.
pub fn authorize_subscription(
    app_key: &str,
    app_secret: &str,
    socket_id: &str,
    channel: &str,
    caller_tenant: Option<&str>,
) -> Option<Value> {
    if !is_socket_id(socket_id) || !authorize_tenant_channel(channel, caller_tenant) {
        return None;
    }
    let signature = hmac_hex(app_secret, &format!("{socket_id}:{channel}"));
    Some(json!({ "auth": format!("{app_key}:{signature}") }))
}

// ---------------------------------------------------------------------------
// Pusher / Reverb HTTP publisher
// ---------------------------------------------------------------------------

/// A signed Pusher `POST /apps/{id}/events` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PusherRequest {
    /// Full URL including the signed query string.
    pub url: String,
    pub body: String,
}

/// Publishes through the Pusher HTTP API, which Reverb implements.
#[derive(Clone)]
pub struct PusherBroadcaster {
    app_id: String,
    app_key: String,
    app_secret: String,
    base: String,
    timeout: Duration,
}

impl PusherBroadcaster {
    /// `None` unless the app id, key and secret are all set and the scheme is `http` / `https`.
    pub fn from_config(config: &SpRealtimeConfig) -> Option<Self> {
        let non_empty = |v: &Option<String>| v.clone().filter(|v| !v.trim().is_empty());
        let scheme = config.scheme.trim().to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https") || config.host.trim().is_empty() {
            return None;
        }
        Some(Self {
            app_id: non_empty(&config.app_id)?,
            app_key: non_empty(&config.app_key)?,
            app_secret: non_empty(&config.app_secret)?,
            base: format!("{scheme}://{}:{}", config.host.trim(), config.port),
            timeout: Duration::from_secs(config.timeout_seconds.max(1)),
        })
    }

    /// The signed request for `message` at `timestamp` (Unix seconds).
    pub fn build_request(&self, message: &BroadcastMessage, timestamp: i64) -> PusherRequest {
        let data = serde_json::to_string(&message.payload).unwrap_or_else(|_| "{}".to_owned());
        let body = json!({
            "name": message.event,
            "channels": [message.channel],
            "data": data,
        })
        .to_string();
        let body_md5 = hex::encode(Md5::digest(body.as_bytes()));
        let path = format!("/apps/{}/events", self.app_id);
        // Parameters in alphabetical order, as the signature requires.
        let query = format!(
            "auth_key={}&auth_timestamp={timestamp}&auth_version=1.0&body_md5={body_md5}",
            self.app_key
        );
        let signature = hmac_hex(&self.app_secret, &format!("POST\n{path}\n{query}"));
        PusherRequest {
            url: format!("{}{path}?{query}&auth_signature={signature}", self.base),
            body,
        }
    }
}

impl std::fmt::Debug for PusherBroadcaster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PusherBroadcaster")
    }
}

impl Broadcaster for PusherBroadcaster {
    fn broadcast(&self, message: BroadcastMessage) -> BoxFuture<'_, Result<(), BroadcastError>> {
        Box::pin(async move {
            use laravel::http::client::Client;
            let request = self.build_request(&message, laravel::time::Timestamp::now().as_second());
            let response = Client::new()
                .post(request.url.as_str())
                .timeout(self.timeout)
                .body(request.body, "application/json")
                .stream()
                .await
                .map_err(|error| {
                    if error.is_timeout() {
                        BroadcastError::Timeout
                    } else {
                        BroadcastError::Transport
                    }
                })?;
            if response.status().is_success() {
                Ok(())
            } else {
                Err(BroadcastError::Transport)
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Observer
// ---------------------------------------------------------------------------

/// Receives the committed events of [`crate::crud::service::RecordService`] with the call's
/// tenant.
pub trait RealtimeObserver: Send + Sync {
    fn observe(&self, events: Vec<RecordEvent>, tenant: Option<String>) -> BoxFuture<'static, ()>;
}

/// What the broadcast does (PHP `record.broadcast_events` / `record.broadcast_tables`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RealtimeSettings {
    pub enabled: bool,
    /// Tables that broadcast; empty = all.
    pub tables: Vec<String>,
}

impl RealtimeSettings {
    pub fn from_config(record: &SpRecordConfig, realtime: &SpRealtimeConfig) -> Self {
        Self {
            enabled: record.broadcast_events,
            tables: realtime.tables.clone(),
        }
    }
}

struct Inner {
    registry: TableRegistry,
    settings: RealtimeSettings,
    broadcaster: Arc<dyn Broadcaster>,
    sent: AtomicUsize,
    failures: AtomicUsize,
    dropped: AtomicUsize,
    pending: AtomicUsize,
    permits: tokio::sync::Semaphore,
    timeout: Duration,
}

/// Broadcasts `RecordMutated` for committed writes (PHP `fireBroadcastEvent`). Failures are
/// contained and counted.
#[derive(Clone)]
pub struct RecordMutatedBroadcaster {
    inner: Arc<Inner>,
}

impl RecordMutatedBroadcaster {
    pub fn new(
        registry: TableRegistry,
        settings: RealtimeSettings,
        broadcaster: Arc<dyn Broadcaster>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                registry,
                settings,
                broadcaster,
                sent: AtomicUsize::new(0),
                failures: AtomicUsize::new(0),
                dropped: AtomicUsize::new(0),
                pending: AtomicUsize::new(0),
                permits: tokio::sync::Semaphore::new(CONCURRENT_BATCHES),
                timeout: Duration::from_secs(5),
            }),
        }
    }

    /// Messages published.
    pub fn sent_count(&self) -> usize {
        self.inner.sent.load(Ordering::SeqCst)
    }

    /// Messages the transport failed, timed out or panicked on.
    pub fn failure_count(&self) -> usize {
        self.inner.failures.load(Ordering::SeqCst)
    }

    /// Events not published because a bound was hit, the table had no schema or the tenant id
    /// was not a safe channel suffix.
    pub fn dropped_count(&self) -> usize {
        self.inner.dropped.load(Ordering::SeqCst)
    }
}

impl Inner {
    fn table_allowed(&self, table: &str) -> bool {
        let Ok(schema) = self.registry.get(table) else {
            return false;
        };
        !schema.disable_broadcast
            && (self.settings.tables.is_empty() || self.settings.tables.iter().any(|t| t == table))
    }

    /// The message of `event`, or `None` to skip it (nested child, table opted out) or, with
    /// `dropped` set, to drop it.
    fn message(
        &self,
        event: &RecordEvent,
        tenant: Option<&str>,
    ) -> Option<Result<BroadcastMessage, ()>> {
        let (action, table, id, record, tenant_id) = match event {
            RecordEvent::RecordCreated { nested: true, .. } => return None,
            RecordEvent::RecordCreated {
                table,
                id,
                record,
                tenant_id,
                ..
            } => ("created", table, id, Some(record), tenant_id),
            RecordEvent::RecordUpdated {
                table,
                id,
                record,
                tenant_id,
                ..
            } => ("updated", table, id, Some(record), tenant_id),
            RecordEvent::RecordDeleted {
                table,
                id,
                tenant_id,
                ..
            }
            | RecordEvent::RecordForceDeleted {
                table,
                id,
                tenant_id,
                ..
            } => ("deleted", table, id, None, tenant_id),
            RecordEvent::RecordRestored {
                table,
                id,
                tenant_id,
                ..
            } => ("restored", table, id, None, tenant_id),
        };
        if !self.table_allowed(table) {
            // An unknown table is dropped (nothing proves what is hidden); an opted-out or
            // unlisted one is simply skipped.
            return self.registry.get(table).is_err().then_some(Err(()));
        }
        let schema = self.registry.get(table).ok()?;
        let tenant_id = tenant_id.as_deref().or(tenant);
        let Some(channel) = channel_name(tenant_id) else {
            return Some(Err(()));
        };
        let mut record = match (action, record) {
            (_, Some(record)) => match sanitize_record(record.clone(), schema, &self.registry) {
                Value::Object(map) => map,
                _ => Map::new(),
            },
            ("deleted", None) => Map::from_iter([("deleted".to_owned(), json!(1))]),
            (_, None) => Map::from_iter([("restored".to_owned(), json!(1))]),
        };
        if !record.contains_key("id") && !id.is_null() {
            record.insert("id".to_owned(), id.clone());
        }
        let tenant_value = if is_no_tenant(tenant_id) {
            Value::Null
        } else {
            json!(tenant_id)
        };
        Some(Ok(BroadcastMessage {
            event: event_name(table, action),
            channel,
            payload: json!({
                "table": table,
                "action": action,
                "record": Value::Object(record),
                "tenant_id": tenant_value,
                "timestamp": format_instant(laravel::time::Timestamp::now()),
            }),
        }))
    }

    async fn publish(&self, message: BroadcastMessage) {
        let outcome = CatchUnwind(Box::pin(async {
            tokio::time::timeout(self.timeout, self.broadcaster.broadcast(message)).await
        }))
        .await;
        match outcome {
            Ok(Ok(Ok(()))) => {
                self.sent.fetch_add(1, Ordering::SeqCst);
            }
            _ => {
                self.failures.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

impl RealtimeObserver for RecordMutatedBroadcaster {
    fn observe(&self, events: Vec<RecordEvent>, tenant: Option<String>) -> BoxFuture<'static, ()> {
        let inner = self.inner.clone();
        Box::pin(async move {
            if !inner.settings.enabled {
                return;
            }
            // Bounded backlog: a flood of writes cannot pile up unbounded tasks.
            if inner.pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING_BATCHES {
                inner.pending.fetch_sub(1, Ordering::SeqCst);
                inner.dropped.fetch_add(events.len(), Ordering::SeqCst);
                return;
            }
            let permit = inner.permits.acquire().await;
            // Messages are built one at a time: a bulk write never holds N payload copies.
            let mut published = 0usize;
            let mut queue: VecDeque<RecordEvent> = events.into();
            while let Some(event) = queue.pop_front() {
                let built = std::panic::catch_unwind(AssertUnwindSafe(|| {
                    inner.message(&event, tenant.as_deref())
                }));
                let message = match built {
                    Ok(Some(Ok(message))) => message,
                    Ok(None) => continue,
                    Ok(Some(Err(()))) | Err(_) => {
                        inner.dropped.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                };
                if published >= MAX_MESSAGES_PER_BATCH {
                    inner.dropped.fetch_add(1 + queue.len(), Ordering::SeqCst);
                    break;
                }
                published += 1;
                inner.publish(message).await;
            }
            drop(permit);
            inner.pending.fetch_sub(1, Ordering::SeqCst);
        })
    }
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
