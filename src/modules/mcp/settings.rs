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
    schema_token: Option<String>,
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
            schema_token: None,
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
            schema_token: config.schema_token.clone(),
        }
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

    /// Whether the key's scopes allow reading (the read or the write scope).
    pub fn can_read(&self, principal: &McpPrincipal) -> bool {
        principal.scopes.iter().any(|s| s == &self.scope_read) || self.can_write(principal)
    }

    pub fn can_write(&self, principal: &McpPrincipal) -> bool {
        principal.scopes.iter().any(|s| s == &self.scope_write)
    }
}

/// A fixed-window limiter per key (PHP `ThrottleMcpPrincipal`, in process). Memory is
/// bounded: at most [`Self::MAX_TRACKED_KEYS`] keys are held. When the map is full the
/// expired keys are swept (at most once per window, so a flood cannot make every call a
/// full scan); if it is still full, a key that is not tracked yet is refused until the
/// window turns, rather than evicting someone's counter or growing without bound.
#[derive(Debug, Default)]
pub struct McpRateLimiter {
    state: Mutex<LimiterState>,
}

#[derive(Debug, Default)]
struct LimiterState {
    windows: HashMap<String, (Instant, u32)>,
    last_sweep: Option<Instant>,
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
        if per_minute == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut state = self.lock();
        if !state.windows.contains_key(key) && state.windows.len() >= Self::MAX_TRACKED_KEYS {
            let due = state
                .last_sweep
                .is_none_or(|at| now.duration_since(at) >= WINDOW);
            if due {
                state
                    .windows
                    .retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
                state.last_sweep = Some(now);
                state.sweeps += 1;
            }
            if state.windows.len() >= Self::MAX_TRACKED_KEYS {
                let left = state
                    .last_sweep
                    .map(|at| WINDOW.saturating_sub(now.duration_since(at)).as_secs())
                    .unwrap_or(1);
                return Err(left.max(1));
            }
        }
        let slot = state.windows.entry(key.to_owned()).or_insert((now, 0));
        if now.duration_since(slot.0) >= WINDOW {
            *slot = (now, 0);
        }
        if slot.1.saturating_add(n) > per_minute {
            let left = WINDOW.saturating_sub(now.duration_since(slot.0)).as_secs();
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
