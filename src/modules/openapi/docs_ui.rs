//! The Scalar `/api-docs` page and its login helper (PHP `routes/web.php` +
//! `resources/views/scalar.blade.php`).
//!
//! Routes (mounted at the root, outside `api_prefix`, like PHP's web routes):
//!
//! - `GET /api-docs`: the page. Static HTML; the only dynamic values are a JSON settings block
//!   (escaped by [`json_for_html`], so `</script>` in a config value cannot break out), a
//!   per-request CSP nonce and the HTML-escaped title. The spec is loaded by URL, never
//!   embedded.
//! - `GET /api-docs/openapi.json`: the document (`401` / `10002` without an authenticated
//!   caller when `docs_private`).
//! - `POST /api-docs/auth/login`: signs in against the configured login endpoint and returns the
//!   token. It is **not** a proxy: it only ever calls the configured login URL (or an
//!   endpoint on the same origin), through [`UrlSecurityValidator`] (static checks, one
//!   resolution whose every address must be public, addresses pinned, no redirects), with a
//!   timeout, a response size cap and a per-client rate limit. Upstream bodies are parsed for
//!   the token and never echoed.
//! - `POST /api-docs/auth/logout`: stateless acknowledgement (PHP clears its session).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use url::Url;

use crate::auth::BoxFuture;
use crate::config::{SpApiDocsConfig, SpRecordConfig};
use crate::security::{HostResolver, UrlSecurityValidator, ValidatedTarget};

const PAGE_TEMPLATE: &str = include_str!("../../../resources/views/scalar.html");
const MAX_USERNAME_LEN: usize = 1024;
const MAX_PASSWORD_LEN: usize = 4096;
const MAX_TOKEN_LEN: usize = 8192;
const MAX_LOGIN_RESPONSE_BYTES: usize = 64 * 1024;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_CLIENTS: usize = 10_000;

/// Settings of the docs UI.
#[derive(Debug, Clone)]
pub struct DocsSettings {
    pub app_name: String,
    /// `APP_URL`: where a relative login endpoint resolves to.
    pub app_url: String,
    pub is_private: bool,
    pub login_api: String,
    pub access_token_key: String,
    pub email: Option<String>,
    pub allow_private_ips: bool,
    /// Explicit opt-in that keeps `allow_private_ips` effective in a production-like
    /// environment (see [`Self::for_environment`]).
    pub allow_private_ips_in_production: bool,
    pub login_timeout: Duration,
    pub login_rate_limit_per_minute: u32,
    pub scalar_url: String,
    pub scalar_integrity: String,
}

impl Default for DocsSettings {
    fn default() -> Self {
        Self::from_config(
            &SpApiDocsConfig::default(),
            "API",
            "http://localhost",
            false,
        )
    }
}

impl DocsSettings {
    pub fn from_config(
        docs: &SpApiDocsConfig,
        app_name: &str,
        app_url: &str,
        is_private: bool,
    ) -> Self {
        Self {
            app_name: app_name.to_owned(),
            app_url: app_url.trim_end_matches('/').to_owned(),
            is_private,
            login_api: docs.login_api.trim().to_owned(),
            access_token_key: docs.access_token_key.clone(),
            email: docs
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(str::to_owned),
            allow_private_ips: docs.allow_private_ips,
            allow_private_ips_in_production: docs.allow_private_ips_in_production,
            login_timeout: Duration::from_secs(docs.login_timeout_seconds.max(1)),
            login_rate_limit_per_minute: docs.login_rate_limit_per_minute,
            scalar_url: docs.scalar_url.clone(),
            scalar_integrity: docs.scalar_integrity.clone(),
        }
    }

    /// `allow_private_ips` is a development switch: outside `local` and `testing` it is ignored
    /// (the SSRF guard stays on) unless `allow_private_ips_in_production` says so explicitly.
    #[must_use]
    pub fn for_environment(mut self, development: bool) -> Self {
        if !development && !self.allow_private_ips_in_production {
            self.allow_private_ips = false;
        }
        self
    }

    pub fn from_configs(
        record: &SpRecordConfig,
        docs: &SpApiDocsConfig,
        app_name: &str,
        app_url: &str,
    ) -> Self {
        Self::from_config(docs, app_name, app_url, record.docs_private)
    }
}

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

/// Serializes `value` as JSON that is safe inside an HTML `<script>` element: `<`, `>` and `&`
/// become `\u00XX` escapes (so `</script>` and `<!--` cannot appear), as do U+2028 / U+2029.
pub fn json_for_html(value: &Value) -> String {
    let raw = serde_json::to_string(value).unwrap_or_else(|_| "null".to_owned());
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Single-pass `{{NAME}}` substitution: a value is never scanned again, so a config value that
/// itself contains `{{NONCE}}` (or any other token) is emitted literally.
pub fn render_template(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let name = &after[..end];
        if let Some((_, value)) = values.iter().find(|(n, _)| *n == name) {
            out.push_str(value);
        } else {
            out.push_str(&rest[start..start + 2 + end + 2]);
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Escapes text for an HTML element or attribute value.
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A rendered page and the headers that go with it.
#[derive(Debug, Clone)]
pub struct RenderedPage {
    pub html: String,
    pub nonce: String,
    pub csp: String,
}

/// Why the login helper refused or failed (`status` and a fixed, non-reflective message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginFailure {
    pub status: u16,
    pub message: &'static str,
    pub retry_after_seconds: Option<u64>,
}

impl LoginFailure {
    const fn new(status: u16, message: &'static str) -> Self {
        Self {
            status,
            message,
            retry_after_seconds: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Sender
// ---------------------------------------------------------------------------

/// One request to the login endpoint. `target` is validated: connect to its addresses only.
#[derive(Debug, Clone)]
pub struct LoginRequest {
    pub target: ValidatedTarget,
    pub body: Vec<u8>,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginSendError {
    Timeout,
    Connect,
    Other,
}

/// Calls the login endpoint (injectable so tests never touch the network). Implementations
/// connect only to `request.target.addrs` and never follow redirects.
pub trait DocsLoginSender: Send + Sync {
    fn send(&self, request: LoginRequest) -> BoxFuture<'_, Result<LoginResponse, LoginSendError>>;
}

/// The real sender: `laravel::http::client` with redirects and proxies off and the host pinned
/// to the validated addresses.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReqwestLoginSender;

impl DocsLoginSender for ReqwestLoginSender {
    fn send(&self, request: LoginRequest) -> BoxFuture<'_, Result<LoginResponse, LoginSendError>> {
        Box::pin(async move {
            use laravel::http::client::reqwest::redirect::Policy;
            use laravel::http::client::{Client, reqwest};

            let consistent = match request.target.url.host() {
                Some(url::Host::Domain(name)) => name == request.target.host,
                Some(url::Host::Ipv4(ip)) => request.target.addrs.iter().all(|a| a.ip() == ip),
                Some(url::Host::Ipv6(ip)) => request.target.addrs.iter().all(|a| a.ip() == ip),
                None => false,
            };
            if !consistent || request.target.addrs.is_empty() {
                return Err(LoginSendError::Other);
            }
            let resolver = Arc::new(PinnedResolver {
                host: request.target.host.clone(),
                addrs: request.target.addrs.clone(),
            });
            let response = Client::new()
                .post(request.target.url.as_str())
                .timeout(request.timeout)
                .header("Accept", "application/json")
                .configure_transport(move |transport: reqwest::ClientBuilder| {
                    transport
                        .redirect(Policy::none())
                        .no_proxy()
                        .pool_max_idle_per_host(0)
                        .dns_resolver(resolver.clone())
                })
                .body(request.body.clone(), "application/json")
                .stream()
                .await
                .map_err(|error| {
                    if error.is_timeout() {
                        LoginSendError::Timeout
                    } else if matches!(error, laravel::http::client::Error::Connection(_)) {
                        LoginSendError::Connect
                    } else {
                        LoginSendError::Other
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
            Ok(LoginResponse { status, body })
        })
    }
}

/// Answers only the pinned host name with the validated addresses; any other name fails closed.
struct PinnedResolver {
    host: String,
    addrs: Vec<SocketAddr>,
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

/// Scripted [`DocsLoginSender`] for tests: answers `200 {}` unless responses were queued.
#[derive(Debug, Clone, Default)]
pub struct FakeLoginSender {
    state: Arc<FakeState>,
}

#[derive(Debug, Default)]
struct FakeState {
    script: Mutex<std::collections::VecDeque<Result<LoginResponse, LoginSendError>>>,
    sent: Mutex<Vec<LoginRequest>>,
}

impl FakeLoginSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_response(&self, status: u16, body: &str) {
        self.state
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(Ok(LoginResponse {
                status,
                body: body.as_bytes().to_vec(),
            }));
    }

    pub fn push_error(&self, error: LoginSendError) {
        self.state
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(Err(error));
    }

    pub fn requests(&self) -> Vec<LoginRequest> {
        self.state
            .sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl DocsLoginSender for FakeLoginSender {
    fn send(&self, request: LoginRequest) -> BoxFuture<'_, Result<LoginResponse, LoginSendError>> {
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
                    Ok(LoginResponse {
                        status: 200,
                        body: b"{}".to_vec(),
                    })
                })
        })
    }
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

/// The docs page and login helper.
#[derive(Clone)]
pub struct DocsService {
    settings: DocsSettings,
    validator: UrlSecurityValidator,
    sender: Arc<dyn DocsLoginSender>,
    limiter: Arc<Mutex<RateLimiter>>,
}

impl std::fmt::Debug for DocsService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocsService")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct RateLimiter {
    window_start: Option<Instant>,
    /// `key -> (attempts this window, sequence of the last attempt)`.
    counts: HashMap<String, (u32, u64)>,
    seq: u64,
}

/// Key of callers whose address is unknown. They share one bucket, with
/// [`UNKNOWN_CLIENT_LIMIT_FACTOR`] times the per-client limit (it stands for many clients), and
/// the bucket resets with every window, so it is a throttle, never a lock-out.
pub const UNKNOWN_CLIENT_KEY: &str = "unknown";
const UNKNOWN_CLIENT_LIMIT_FACTOR: u32 = 10;

/// The rate-limit key of a client address: an IPv6 address counts as its `/64` (one subscriber
/// owns a whole `/64`, so sweeping it must not mint fresh keys); no address is
/// [`UNKNOWN_CLIENT_KEY`].
pub fn client_rate_key(ip: Option<&str>) -> String {
    let parsed = ip
        .map(str::trim)
        .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
        .map(|addr| addr.to_canonical());
    match parsed {
        Some(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Some(addr) => addr.to_string(),
        // No address, or text that is not one: the shared bucket (never a raw key, so
        // garbage cannot grow the table).
        None => UNKNOWN_CLIENT_KEY.to_owned(),
    }
}

impl DocsService {
    pub fn new(settings: DocsSettings) -> Self {
        let validator = UrlSecurityValidator::new(settings.allow_private_ips);
        Self {
            settings,
            validator,
            sender: Arc::new(ReqwestLoginSender),
            limiter: Arc::new(Mutex::new(RateLimiter::default())),
        }
    }

    #[must_use]
    pub fn with_sender(mut self, sender: Arc<dyn DocsLoginSender>) -> Self {
        self.sender = sender;
        self
    }

    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.validator = self.validator.with_resolver(resolver);
        self
    }

    pub fn settings(&self) -> &DocsSettings {
        &self.settings
    }

    /// `GET /api-docs`. `nonce` must be unguessable and unique per response.
    pub fn render_page(&self, nonce: &str) -> RenderedPage {
        let s = &self.settings;
        let settings = json_for_html(&json!({
            "isPrivate": s.is_private,
            "accessTokenKey": s.access_token_key,
            "specUrl": "/api-docs/openapi.json",
            "loginUrl": "/api-docs/auth/login",
            "logoutUrl": "/api-docs/auth/logout",
        }));
        let integrity = if s.scalar_integrity.is_empty() {
            String::new()
        } else {
            format!(" integrity=\"{}\"", escape_html(&s.scalar_integrity))
        };
        let title = escape_html(&format!("{} - API Docs", s.app_name));
        let script_src = escape_html(&s.scalar_url);
        let nonce_html = escape_html(nonce);
        let html = render_template(
            PAGE_TEMPLATE,
            &[
                ("SETTINGS", settings.as_str()),
                ("SCRIPT_INTEGRITY", integrity.as_str()),
                ("SCRIPT_SRC", script_src.as_str()),
                ("TITLE", title.as_str()),
                ("NONCE", nonce_html.as_str()),
            ],
        );
        let csp = format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; \
img-src 'self' data:; font-src 'self' data:; connect-src 'self'; worker-src blob:; \
frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        );
        RenderedPage {
            html,
            nonce: nonce.to_owned(),
            csp,
        }
    }

    /// `POST /api-docs/auth/login`. `client_key` identifies the caller for the rate limit.
    pub async fn login(&self, input: &Value, client_key: &str) -> Result<Value, LoginFailure> {
        self.check_rate(client_key)?;
        let s = &self.settings;
        if s.login_api.is_empty() {
            return Err(LoginFailure::new(422, "Login endpoint is required"));
        }
        let text = |key: &str| input.get(key).and_then(Value::as_str).unwrap_or("");
        let mut username = text("username");
        if username.is_empty() {
            username = text("email");
        }
        let password = text("password");
        if username.len() > MAX_USERNAME_LEN || password.len() > MAX_PASSWORD_LEN {
            return Err(LoginFailure::new(422, "Invalid credentials payload"));
        }
        let mut username = username.to_owned();
        if let Some(required) = &s.email {
            if !required.eq_ignore_ascii_case(&username) {
                return Err(LoginFailure::new(401, "Unauthorized"));
            }
            username.clone_from(required);
        }

        let endpoint = self.resolve_endpoint(input.get("endpoint").and_then(Value::as_str))?;
        let target = self
            .validator
            .validate(&endpoint)
            .await
            .map_err(|_| LoginFailure::new(422, "Login endpoint is not allowed"))?;
        let body = serde_json::to_vec(&json!({
            "email": username,
            "username": username,
            "password": password,
        }))
        .map_err(|_| LoginFailure::new(500, "Login failed"))?;
        let response = self
            .sender
            .send(LoginRequest {
                target,
                body,
                timeout: s.login_timeout,
                max_response_bytes: MAX_LOGIN_RESPONSE_BYTES,
            })
            .await
            .map_err(|_| LoginFailure::new(502, "Login endpoint unavailable"))?;

        let payload: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        let token = find_token(&payload, &s.access_token_key);
        if !(200..300).contains(&response.status) || token.is_none() {
            return Err(match response.status {
                429 => LoginFailure::new(429, "Too many login attempts"),
                500..=599 => LoginFailure::new(502, "Login endpoint unavailable"),
                _ => LoginFailure::new(401, "Login failed"),
            });
        }
        let token = token.unwrap_or_default();
        Ok(json!({ "access_token": token, "token_type": "Bearer" }))
    }

    fn check_rate(&self, client_key: &str) -> Result<(), LoginFailure> {
        let base_limit = self.settings.login_rate_limit_per_minute;
        if base_limit == 0 {
            return Ok(());
        }
        let limit = if client_key == UNKNOWN_CLIENT_KEY {
            base_limit.saturating_mul(UNKNOWN_CLIENT_LIMIT_FACTOR)
        } else {
            base_limit
        };
        let mut limiter = self.limiter.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let expired = limiter
            .window_start
            .is_none_or(|start| now.duration_since(start) >= RATE_WINDOW);
        if expired {
            limiter.window_start = Some(now);
            limiter.counts.clear();
        }
        let retry = limiter.window_start.map_or(60, |start| {
            RATE_WINDOW
                .saturating_sub(now.duration_since(start))
                .as_secs()
                .max(1)
        });
        if !limiter.counts.contains_key(client_key) && limiter.counts.len() >= MAX_TRACKED_CLIENTS {
            // Full table: evict the least recently seen tenth, so an unseen client is always
            // served (refusing it would let anyone presenting 10k distinct keys lock everybody
            // else out). Eviction can forget an idle client's counter; the limiter protects
            // the upstream login from one client, and a flooder that mints keys has no use
            // for a victim's counter.
            let mut by_age: Vec<(u64, String)> = limiter
                .counts
                .iter()
                .map(|(k, (_, seq))| (*seq, k.clone()))
                .collect();
            let evict = MAX_TRACKED_CLIENTS / 10;
            // O(n): only the `evict` oldest are partitioned to the front.
            by_age.select_nth_unstable_by_key(evict - 1, |(seq, _)| *seq);
            for (_, key) in by_age.into_iter().take(evict) {
                limiter.counts.remove(&key);
            }
        }
        limiter.seq += 1;
        let seq = limiter.seq;
        let entry = limiter
            .counts
            .entry(client_key.to_owned())
            .or_insert((0, 0));
        entry.0 += 1;
        entry.1 = seq;
        if entry.0 > limit {
            let mut failure = LoginFailure::new(429, "Too many login attempts");
            failure.retry_after_seconds = Some(retry);
            return Err(failure);
        }
        Ok(())
    }

    /// The URL to call: the configured `login_api`, or a client-chosen endpoint that stays on
    /// an allowed origin (PHP: same host as `APP_URL`; here also the configured login URL's
    /// origin, with scheme and port pinned too).
    fn resolve_endpoint(&self, client: Option<&str>) -> Result<String, LoginFailure> {
        let s = &self.settings;
        let denied = LoginFailure::new(422, "Custom login endpoint is not allowed");
        let configured_denied = LoginFailure::new(422, "Login endpoint is not configured");
        let app = Url::parse(&s.app_url).ok().filter(|u| u.host().is_some());
        let configured_absolute = is_absolute(&s.login_api);
        let mut origins: Vec<Origin> = Vec::new();
        if let Some(app) = &app {
            origins.push(Origin::of(app));
        }
        if configured_absolute {
            let url = Url::parse(&s.login_api).map_err(|_| configured_denied.clone())?;
            origins.push(Origin::of(&url));
        }
        let client = client.map(str::trim).filter(|c| !c.is_empty());
        let endpoint = client.unwrap_or(&s.login_api);
        let trusted_config = client.is_none();

        if is_absolute(endpoint) {
            let url = Url::parse(endpoint).map_err(|_| denied.clone())?;
            if !trusted_config && !origins.contains(&Origin::of(&url)) {
                return Err(denied);
            }
            return Ok(url.to_string());
        }
        // Relative: resolved against APP_URL only (never the request's Host header).
        let app = app.ok_or(configured_denied)?;
        if endpoint.contains(['\\', '\r', '\n', '\0']) || endpoint.contains("://") {
            return Err(denied);
        }
        let base = app.as_str().trim_end_matches('/');
        let joined = format!("{base}/{}", endpoint.trim_start_matches('/'));
        let url = Url::parse(&joined).map_err(|_| denied.clone())?;
        if Origin::of(&url) != Origin::of(&app) {
            return Err(denied);
        }
        Ok(url.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    scheme: String,
    host: String,
    port: Option<u16>,
}

impl Origin {
    fn of(url: &Url) -> Self {
        Self {
            scheme: url.scheme().to_owned(),
            host: url.host_str().unwrap_or("").to_ascii_lowercase(),
            port: url.port_or_known_default(),
        }
    }
}

fn is_absolute(endpoint: &str) -> bool {
    let lower = endpoint.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// PHP's breadth-first token search (guarded to 200 nodes), with a length cap.
fn find_token(payload: &Value, key: &str) -> Option<String> {
    let valid = |v: &Value| {
        v.as_str()
            .filter(|t| {
                !t.is_empty() && t.len() <= MAX_TOKEN_LEN && !t.chars().any(char::is_control)
            })
            .map(str::to_owned)
    };
    let mut queue = std::collections::VecDeque::from([payload]);
    let mut guard = 0;
    while let Some(current) = queue.pop_front() {
        guard += 1;
        if guard > 200 {
            break;
        }
        match current {
            Value::Object(map) => {
                if let Some(token) = map.get(key).and_then(valid) {
                    return Some(token);
                }
                queue.extend(map.values());
            }
            Value::Array(items) => queue.extend(items.iter()),
            _ => {}
        }
    }
    None
}
