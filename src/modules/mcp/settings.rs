//! MCP runtime settings, exposure and the rate limiter.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::SpMcpConfig;
use crate::schema::TableSchema;

use super::tool::McpPrincipal;

/// The schema token must be at least this many bytes, or the endpoint refuses everyone.
pub const MIN_SCHEMA_TOKEN_LEN: usize = 16;

/// ... and contain at least this many distinct bytes, which turns away `aaaa...` and
/// `abab...` (length alone is not entropy).
pub const MIN_SCHEMA_TOKEN_DISTINCT: usize = 8;

fn token_is_strong_enough(token: &str) -> bool {
    if token.len() < MIN_SCHEMA_TOKEN_LEN {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0;
    for byte in token.bytes() {
        if !seen[usize::from(byte)] {
            seen[usize::from(byte)] = true;
            distinct += 1;
        }
    }
    distinct >= MIN_SCHEMA_TOKEN_DISTINCT
}

/// Which tables agents see (PHP `record.mcp.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExposureMode {
    /// Every table unless it sets `mcp(false)`.
    All,
    /// Only tables that set `mcp(true)` (the default here).
    #[default]
    Allowlist,
}

impl ExposureMode {
    /// `all` is the only word that widens exposure; anything else is `allowlist`.
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("all") {
            Self::All
        } else {
            Self::Allowlist
        }
    }

    /// PHP `McpExposure::allows`: whether agents may call `action` on `schema`.
    pub fn allows(self, schema: &TableSchema, action: &str) -> bool {
        if schema.mcp == Some(false) {
            return false;
        }
        if schema.mcp.is_none() && self == Self::Allowlist {
            return false;
        }
        schema
            .mcp_actions
            .as_ref()
            .is_none_or(|actions| actions.iter().any(|a| a == action))
    }

    /// PHP `McpExposure::visible`: whether any action of the table is exposed.
    pub fn visible(self, schema: &TableSchema) -> bool {
        ["list", "read", "create", "update", "delete"]
            .iter()
            .any(|action| self.allows(schema, action))
    }
}

/// Settings for MCP attachment tools (`SP_MCP_ATTACHMENTS*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentMcpSettings {
    pub enabled: bool,
    pub max_inline_read_bytes: usize,
    pub max_inline_upload_bytes: usize,
    pub read_scope: String,
    pub write_scope: String,
}

impl Default for AttachmentMcpSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_inline_read_bytes: 262_144,
            max_inline_upload_bytes: 1_048_576,
            read_scope: "attachment:read".to_owned(),
            write_scope: "attachment:write".to_owned(),
        }
    }
}

impl AttachmentMcpSettings {
    pub fn from_config(config: &SpMcpConfig) -> Self {
        Self {
            enabled: config.attachments_enabled,
            max_inline_read_bytes: usize::try_from(config.attachments_max_inline_read_bytes)
                .unwrap_or(usize::MAX),
            max_inline_upload_bytes: usize::try_from(config.attachments_max_inline_upload_bytes)
                .unwrap_or(usize::MAX),
            read_scope: config.attachments_read_scope.trim().to_owned(),
            write_scope: config.attachments_write_scope.trim().to_owned(),
        }
    }

    pub fn validate(
        &self,
        module_max_upload_bytes: u64,
        attachments_enabled: bool,
    ) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if !attachments_enabled {
            return Err(
                "SP_MCP_ATTACHMENTS is true, but the attachments module is disabled.".to_owned(),
            );
        }
        if self.max_inline_read_bytes < 1024
            || (self.max_inline_read_bytes as u64) > module_max_upload_bytes
        {
            return Err(format!(
                "SP_MCP_ATTACHMENTS_MAX_INLINE_READ_BYTES ({}) must be between 1024 and {module_max_upload_bytes}.",
                self.max_inline_read_bytes
            ));
        }
        if self.max_inline_upload_bytes < 1024
            || (self.max_inline_upload_bytes as u64) > module_max_upload_bytes
        {
            return Err(format!(
                "SP_MCP_ATTACHMENTS_MAX_INLINE_UPLOAD_BYTES ({}) must be between 1024 and {module_max_upload_bytes}.",
                self.max_inline_upload_bytes
            ));
        }
        if self.read_scope.is_empty() || self.write_scope.is_empty() {
            return Err(
                "SP_MCP_ATTACHMENTS_READ_SCOPE and SP_MCP_ATTACHMENTS_WRITE_SCOPE must not be empty."
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// The settings every MCP transport shares.
#[derive(Clone)]
pub struct McpSettings {
    pub schema_enabled: bool,
    pub data_enabled: bool,
    pub read_only: bool,
    pub mode: ExposureMode,
    pub scope_read: String,
    pub scope_write: String,
    pub rate_limit_per_minute: u32,
    pub max_body_bytes: usize,
    pub max_batch: usize,
    pub max_result_bytes: usize,
    pub tool_timeout: Duration,
    pub max_per_page: u32,
    /// How long a request (a batch) may keep starting new messages.
    pub request_deadline: Duration,
    /// Failed schema-token attempts a minute before a lockout; `0` is off.
    pub schema_failure_limit: u32,
    /// The record API's RPC prefix: a table named like a reserved route group is not an
    /// MCP table (REST answers 404 for it).
    pub rpc_prefix: String,
    /// Browser origins allowed to call the HTTP endpoints; empty = same host or loopback.
    pub allowed_origins: Vec<String>,
    schema_token: Option<String>,
    pub attachments: AttachmentMcpSettings,
    pub read_plan: super::ReadPlanSettings,
    pub oauth_resource: Option<String>,
    pub oauth_authorization_servers: Vec<String>,
    pub oauth_scopes_supported: Vec<String>,
    pub oauth_resource_metadata_url: Option<String>,
}

impl std::fmt::Debug for McpSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpSettings")
            .field("schema_enabled", &self.schema_enabled)
            .field("data_enabled", &self.data_enabled)
            .field("read_only", &self.read_only)
            .field("mode", &self.mode)
            .field("schema_token", &self.schema_token.as_ref().map(|_| "[set]"))
            .finish_non_exhaustive()
    }
}

impl Default for McpSettings {
    /// Fail closed: both endpoints off, read only, allowlist, no schema token.
    fn default() -> Self {
        Self {
            schema_enabled: false,
            data_enabled: false,
            read_only: true,
            mode: ExposureMode::Allowlist,
            scope_read: "mcp:read".to_owned(),
            scope_write: "mcp:write".to_owned(),
            rate_limit_per_minute: 0,
            max_body_bytes: 1_048_576,
            max_batch: 20,
            max_result_bytes: 1_048_576,
            tool_timeout: Duration::from_secs(30),
            max_per_page: 100,
            request_deadline: Duration::from_secs(60),
            schema_failure_limit: 10,
            rpc_prefix: "rpc".to_owned(),
            allowed_origins: Vec::new(),
            schema_token: None,
            attachments: AttachmentMcpSettings::default(),
            read_plan: super::ReadPlanSettings::default(),
            oauth_resource: None,
            oauth_authorization_servers: Vec::new(),
            oauth_scopes_supported: Vec::new(),
            oauth_resource_metadata_url: None,
        }
    }
}

impl McpSettings {
    pub fn from_config(config: &SpMcpConfig) -> Self {
        Self {
            schema_enabled: config.schema_enabled,
            data_enabled: config.data_enabled,
            read_only: config.read_only,
            mode: ExposureMode::parse(&config.mode),
            scope_read: config.scope_read.clone(),
            scope_write: config.scope_write.clone(),
            rate_limit_per_minute: config.rate_limit_per_minute,
            max_body_bytes: usize::try_from(config.max_body_bytes).unwrap_or(1_048_576),
            max_batch: (config.max_batch as usize).max(1),
            max_result_bytes: usize::try_from(config.max_result_bytes).unwrap_or(1_048_576),
            tool_timeout: Duration::from_secs(config.tool_timeout_seconds.max(1)),
            max_per_page: config.max_per_page.max(1),
            request_deadline: Duration::from_secs(config.request_deadline_seconds.max(1)),
            schema_failure_limit: config.schema_failure_limit,
            rpc_prefix: "rpc".to_owned(),
            allowed_origins: config
                .allowed_origins
                .iter()
                .map(|o| o.trim().trim_end_matches('/').to_ascii_lowercase())
                .filter(|o| !o.is_empty())
                .collect(),
            schema_token: config.schema_token.clone(),
            attachments: AttachmentMcpSettings::from_config(config),
            read_plan: super::ReadPlanSettings::from_config(config),
            oauth_resource: clean_opt(config.oauth_resource.as_deref()),
            oauth_authorization_servers: clean_list(&config.oauth_authorization_servers),
            oauth_scopes_supported: clean_list(&config.oauth_scopes_supported),
            oauth_resource_metadata_url: clean_opt(config.oauth_resource_metadata_url.as_deref()),
        }
    }

    pub fn can_read_attachment(&self, principal: &McpPrincipal) -> bool {
        principal
            .scopes
            .iter()
            .any(|s| s == &self.attachments.read_scope || s == &self.attachments.write_scope)
    }

    pub fn can_write_attachment(&self, principal: &McpPrincipal) -> bool {
        principal
            .scopes
            .iter()
            .any(|s| s == &self.attachments.write_scope)
    }

    /// Sets the schema token (tests, hosts that read it from a secret store).
    pub fn with_schema_token(mut self, token: impl Into<String>) -> Self {
        self.schema_token = Some(token.into());
        self
    }

    /// Whether a configured token can be matched at all: set and at least
    /// [`MIN_SCHEMA_TOKEN_LEN`] bytes.
    pub fn schema_token_usable(&self) -> bool {
        self.schema_token
            .as_deref()
            .is_some_and(token_is_strong_enough)
    }

    /// Constant-time check of the bearer token against the configured one. Fails closed
    /// when no usable token is configured or no bearer was sent. Both sides are hashed
    /// first, so neither the content nor the length is observable through timing.
    pub fn verify_schema_token(&self, bearer: Option<&str>) -> bool {
        let (Some(expected), Some(given)) = (self.schema_token.as_deref(), bearer) else {
            return false;
        };
        if !token_is_strong_enough(expected) || given.is_empty() {
            return false;
        }
        let a = Sha256::digest(expected.as_bytes());
        let b = Sha256::digest(given.as_bytes());
        bool::from(a.ct_eq(&b))
    }

    /// DNS-rebinding / cross-site guard for the HTTP transport. `origin` is the `Origin`
    /// header (`None`: not a browser request, allowed), `host` the `Host` header. Fails
    /// closed: an origin that does not parse (`null`, a path, no http(s) scheme) is refused.
    ///
    /// With [`Self::allowed_origins`] set, only those exact origins pass. Without it the
    /// origin must be loopback or have the same host as the request (which stops a page on
    /// another site; behind rebinding the `Host` is attacker chosen too, so a public
    /// deployment should list its origins).
    pub fn origin_allowed(&self, origin: Option<&str>, host: Option<&str>) -> bool {
        let Some(origin) = origin else {
            return true;
        };
        let Some(parsed) = parse_origin(origin) else {
            return false;
        };
        if !self.allowed_origins.is_empty() {
            let canonical = parsed.canonical();
            return self
                .allowed_origins
                .iter()
                .filter_map(|allowed| parse_origin(allowed))
                .any(|allowed| allowed.canonical() == canonical);
        }
        if is_loopback_host(&parsed.host) {
            return true;
        }
        host.map(|h| strip_port(&h.trim().to_ascii_lowercase()))
            .is_some_and(|h| !h.is_empty() && h == parsed.host)
    }

    /// Whether the key's scopes allow reading (the read or the write scope).
    pub fn can_read(&self, principal: &McpPrincipal) -> bool {
        principal.scopes.iter().any(|s| s == &self.scope_read) || self.can_write(principal)
    }

    pub fn can_write(&self, principal: &McpPrincipal) -> bool {
        principal.scopes.iter().any(|s| s == &self.scope_write)
    }

    /// Whether RFC 9728 OAuth 2.1 discovery / challenges are configured.
    pub fn oauth_enabled(&self) -> bool {
        self.oauth_resource.is_some()
            || !self.oauth_authorization_servers.is_empty()
            || self.oauth_resource_metadata_url.is_some()
    }

    /// Effective RFC 9728 Protected Resource Metadata URL: explicit
    /// `oauth_resource_metadata_url` if set, otherwise derived from `oauth_resource` as
    /// `<origin>/.well-known/oauth-protected-resource<mcp_path>`.
    pub fn effective_oauth_resource_metadata_url(&self) -> Option<String> {
        if let Some(url) = &self.oauth_resource_metadata_url {
            return Some(url.clone());
        }
        let resource = self.oauth_resource.as_deref()?;
        derive_metadata_url(resource)
    }

    /// Space-separated default scopes advertised in `WWW-Authenticate` 401 challenges.
    pub fn oauth_default_scopes(&self) -> String {
        if !self.oauth_scopes_supported.is_empty() {
            self.oauth_scopes_supported.join(" ")
        } else {
            self.scope_read.clone()
        }
    }
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn clean_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn derive_metadata_url(resource: &str) -> Option<String> {
    let (scheme, rest) = resource.split_once("://")?;
    if scheme.is_empty() || rest.is_empty() {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return None;
    }
    let path = path.trim_end_matches('/');
    Some(format!(
        "{scheme}://{authority}/.well-known/oauth-protected-resource{path}"
    ))
}

/// A fixed-window limiter per key (PHP `ThrottleMcpPrincipal`, in process). Memory is
/// bounded: at most [`Self::MAX_TRACKED_KEYS`] keys are held. When the map is full the
/// expired keys are evicted first; a new key is refused only while every tracked key is still
/// inside its window, and then only until the oldest window ends (never longer, never
/// evicting someone's live counter or growing without bound). The state remembers the start
/// of the oldest window, so a full map is scanned only when at least one key has expired
/// (or the oldest is not known yet), not on every refused call.
#[derive(Debug, Default)]
pub struct McpRateLimiter {
    state: Mutex<LimiterState>,
}

#[derive(Debug, Default)]
struct LimiterState {
    windows: HashMap<String, (Instant, u32)>,
    /// A lower bound of the oldest window start; `None` until a sweep has measured it.
    oldest: Option<Instant>,
    sweeps: usize,
}

const WINDOW: Duration = Duration::from_secs(60);

impl McpRateLimiter {
    pub const MAX_TRACKED_KEYS: usize = 10_000;

    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LimiterState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Keys currently tracked.
    pub fn tracked(&self) -> usize {
        self.lock().windows.len()
    }

    /// Full sweeps made so far (a test and diagnostics hook).
    pub fn sweeps(&self) -> usize {
        self.lock().sweeps
    }

    /// Counts `n` messages for `key`; `Err(seconds)` when the minute's budget is spent.
    /// `per_minute == 0` is off.
    pub fn hit(&self, key: &str, n: u32, per_minute: u32) -> Result<(), u64> {
        self.hit_at(key, n, per_minute, Instant::now())
    }

    /// [`Self::hit`] at an explicit instant (a test hook; time must not go backwards).
    #[doc(hidden)]
    pub fn hit_at(&self, key: &str, n: u32, per_minute: u32, now: Instant) -> Result<(), u64> {
        if per_minute == 0 {
            return Ok(());
        }
        let mut state = self.lock();
        if !state.windows.contains_key(key) && state.windows.len() >= Self::MAX_TRACKED_KEYS {
            let may_have_expired = state
                .oldest
                .is_none_or(|at| now.saturating_duration_since(at) >= WINDOW);
            if may_have_expired {
                state
                    .windows
                    .retain(|_, (start, _)| now.saturating_duration_since(*start) < WINDOW);
                state.oldest = state.windows.values().map(|(start, _)| *start).min();
                state.sweeps += 1;
            }
            if state.windows.len() >= Self::MAX_TRACKED_KEYS {
                let left = state
                    .oldest
                    .map(|at| {
                        WINDOW
                            .saturating_sub(now.saturating_duration_since(at))
                            .as_secs()
                    })
                    .unwrap_or(1);
                return Err(left.max(1));
            }
        }
        let slot = state.windows.entry(key.to_owned()).or_insert((now, 0));
        if now.saturating_duration_since(slot.0) >= WINDOW {
            *slot = (now, 0);
        }
        if slot.1.saturating_add(n) > per_minute {
            let left = WINDOW
                .saturating_sub(now.saturating_duration_since(slot.0))
                .as_secs();
            return Err(left.max(1));
        }
        slot.1 += n;
        Ok(())
    }
}

/// Failed schema-token attempts, counted across every source (the schema endpoint has no
/// principal, and a client address is not trustworthy behind a proxy). After `limit`
/// failures in a window the endpoint answers 429 for the rest of it, whoever asks: a
/// guesser is slowed to `limit` guesses a minute, at the price of the endpoint (metadata
/// only) being unavailable to its legitimate users while someone is guessing.
#[derive(Debug, Default)]
pub struct FailureThrottle {
    state: Mutex<(Option<Instant>, u32)>,
}

impl FailureThrottle {
    fn lock(&self) -> std::sync::MutexGuard<'_, (Option<Instant>, u32)> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// `Err(seconds)` while locked out.
    pub fn check(&self, limit: u32) -> Result<(), u64> {
        if limit == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut state = self.lock();
        match state.0 {
            Some(start) if now.duration_since(start) < WINDOW => {
                if state.1 >= limit {
                    Err(WINDOW
                        .saturating_sub(now.duration_since(start))
                        .as_secs()
                        .max(1))
                } else {
                    Ok(())
                }
            }
            _ => {
                *state = (None, 0);
                Ok(())
            }
        }
    }

    pub fn record_failure(&self) {
        let now = Instant::now();
        let mut state = self.lock();
        match state.0 {
            Some(start) if now.duration_since(start) < WINDOW => {
                state.1 = state.1.saturating_add(1);
            }
            _ => *state = (Some(now), 1),
        }
    }
}

/// A parsed `http(s)://host[:port]` origin.
struct Origin {
    scheme: &'static str,
    host: String,
    port: Option<u16>,
}

impl Origin {
    /// `scheme://host[:port]` with the scheme's default port dropped.
    fn canonical(&self) -> String {
        let default = if self.scheme == "https" { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port.filter(|p| *p != default) {
            Some(port) => format!("{}://{host}:{port}", self.scheme),
            None => format!("{}://{host}", self.scheme),
        }
    }
}

/// Parses an origin; `None` (refuse) for anything malformed: another scheme, a path, user
/// info, an unclosed IPv6 bracket, an empty or non-numeric port.
fn parse_origin(origin: &str) -> Option<Origin> {
    let origin = origin.trim().to_ascii_lowercase();
    let (scheme, rest) = origin.split_once("://")?;
    let scheme = match scheme {
        "http" => "http",
        "https" => "https",
        _ => return None,
    };
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ', '\\']) {
        return None;
    }
    let (host, port) = if let Some(inner) = rest.strip_prefix('[') {
        let (host, after) = inner.split_once(']')?;
        (
            host,
            after.strip_prefix(':').or(after.is_empty().then_some(""))?,
        )
    } else {
        match rest.split_once(':') {
            Some((host, port)) => (host, port),
            None => (rest, ""),
        }
    };
    if host.is_empty() || (!rest.starts_with('[') && host.contains(':')) {
        return None;
    }
    let port = if port.is_empty() {
        // `host:` (a separator with nothing after it) is malformed.
        if rest.ends_with(':') {
            return None;
        }
        None
    } else if port.bytes().all(|b| b.is_ascii_digit()) {
        Some(port.parse::<u16>().ok()?)
    } else {
        return None;
    };
    Some(Origin {
        scheme,
        host: host.to_owned(),
        port,
    })
}

/// `host` without a `:port`; an IPv6 literal keeps its brackets removed.
fn strip_port(authority: &str) -> String {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default().to_owned();
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host.to_owned(),
        _ => authority.to_owned(),
    }
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::AttachmentMcpSettings;

    const MODULE_MAX: u64 = 10_240 * 1024;

    fn enabled() -> AttachmentMcpSettings {
        AttachmentMcpSettings {
            enabled: true,
            ..AttachmentMcpSettings::default()
        }
    }

    #[test]
    fn disabled_settings_are_never_checked() {
        let settings = AttachmentMcpSettings {
            enabled: false,
            max_inline_read_bytes: 0,
            max_inline_upload_bytes: 0,
            read_scope: String::new(),
            write_scope: String::new(),
        };
        assert_eq!(settings.validate(0, false), Ok(()));
    }

    #[test]
    fn defaults_pass_when_enabled_with_the_module_on() {
        assert_eq!(enabled().validate(MODULE_MAX, true), Ok(()));
    }

    #[test]
    fn enabled_without_the_attachments_module_fails() {
        assert_eq!(
            enabled().validate(MODULE_MAX, false),
            Err("SP_MCP_ATTACHMENTS is true, but the attachments module is disabled.".to_owned())
        );
    }

    #[test]
    fn inline_read_cap_must_be_between_1024_and_the_module_max() {
        for bad in [0, 1023, (MODULE_MAX + 1) as usize] {
            let settings = AttachmentMcpSettings {
                max_inline_read_bytes: bad,
                ..enabled()
            };
            let err = settings.validate(MODULE_MAX, true).unwrap_err();
            assert!(
                err.starts_with("SP_MCP_ATTACHMENTS_MAX_INLINE_READ_BYTES"),
                "{err}"
            );
        }
        for good in [1024, MODULE_MAX as usize] {
            let settings = AttachmentMcpSettings {
                max_inline_read_bytes: good,
                ..enabled()
            };
            assert_eq!(settings.validate(MODULE_MAX, true), Ok(()));
        }
    }

    #[test]
    fn inline_upload_cap_must_be_between_1024_and_the_module_max() {
        for bad in [0, 1023, (MODULE_MAX + 1) as usize] {
            let settings = AttachmentMcpSettings {
                max_inline_upload_bytes: bad,
                ..enabled()
            };
            let err = settings.validate(MODULE_MAX, true).unwrap_err();
            assert!(
                err.starts_with("SP_MCP_ATTACHMENTS_MAX_INLINE_UPLOAD_BYTES"),
                "{err}"
            );
        }
        for good in [1024, MODULE_MAX as usize] {
            let settings = AttachmentMcpSettings {
                max_inline_upload_bytes: good,
                ..enabled()
            };
            assert_eq!(settings.validate(MODULE_MAX, true), Ok(()));
        }
    }

    #[test]
    fn empty_scopes_fail() {
        for (read, write) in [("", "attachment:write"), ("attachment:read", "")] {
            let settings = AttachmentMcpSettings {
                read_scope: read.to_owned(),
                write_scope: write.to_owned(),
                ..enabled()
            };
            assert_eq!(
                settings.validate(MODULE_MAX, true),
                Err("SP_MCP_ATTACHMENTS_READ_SCOPE and SP_MCP_ATTACHMENTS_WRITE_SCOPE must not be empty.".to_owned())
            );
        }
    }

    #[test]
    fn whitespace_only_scopes_are_trimmed_to_empty_and_fail() {
        let config = crate::config::SpMcpConfig {
            attachments_enabled: true,
            attachments_read_scope: "   ".to_owned(),
            ..Default::default()
        };
        let settings = AttachmentMcpSettings::from_config(&config);
        assert!(settings.validate(MODULE_MAX, true).is_err());
    }
}
