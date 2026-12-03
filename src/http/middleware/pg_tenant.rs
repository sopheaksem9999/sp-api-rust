//! PostgreSQL tenant context for row-level security (PHP `SetPostgresTenantContext`,
//! middleware alias `pgsql.tenant`).
//!
//! Per request, for the `pgsql` driver only, the tenant from the tenant header becomes the
//! connection setting `app.tenant_id` that the `tenant_isolation` policies read (see
//! [`crate::auth::rls`]). Modes (PHP `record.pgsql_tenant_context.mode`,
//! `SP_PGSQL_TENANT_CONTEXT_MODE`; default `transaction_local`, PHP defaults to `session`):
//!
//! - `transaction_local` (default): `SET LOCAL` semantics (`set_config(.., true)`), once per
//!   request and tenant. Pool-safe: the setting ends with the transaction;
//! - `session`: set for the session, on every pass of the middleware;
//! - `session_once`: the same, but once per request and tenant;
//! - `off`: nothing.
//!
//! Every mode is one `SELECT set_config($1, $2, is_local)` statement, so the tenant is always
//! a bind (a `SET` statement cannot take one). No tenant binds `NULL`, which resets the
//! setting (PHP `SET SESSION app.tenant_id = NULL` / `set_config(.., NULL, true)`).
//!
//! # Store contract (pooled connections)
//!
//! The middleware does not run anything: a pooled connection taken here is not the one the
//! request's queries use. It places the [`PgTenantContext`] in the request extensions, and
//! the SQL record store must:
//!
//! 1. run [`PgTenantContext::transaction_statement`] (always `is_local = true`) as the first
//!    statement **inside** the transaction the request's queries run in. Outside an explicit
//!    transaction a `set_config(.., true)` lasts only for its own implicit one-statement
//!    transaction, the policy then sees no tenant and shows every row (fails open), so a
//!    store must never run it on a bare connection;
//! 2. for the session modes ([`PgTenantContextMode::is_pool_safe`] is `false`) also run
//!    [`PgTenantContext::reset_statement`] before the connection goes back to the pool;
//!    otherwise the tenant outlives the request and leaks into whatever uses that connection
//!    next (jobs, console commands, routes outside this middleware). The session modes exist
//!    for PHP parity on hosts that pin one connection per worker; pooled hosts should keep
//!    `transaction_local`.

use std::collections::{BTreeMap, BTreeSet};

use laravel::http::{Middleware, Next, Request, Response};

use crate::auth::rls::TENANT_SETTING;
use crate::config::{SpPgsqlConfig, SpRecordConfig};
use crate::query::catalog::DbDialect;
use crate::query::compiler::{BindValue, CompiledWhere};

/// How the tenant setting is applied (PHP `pgsqlTenantContextMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, PartialOrd, Ord)]
pub enum PgTenantContextMode {
    Session,
    SessionOnce,
    /// The default: the only mode that cannot leak a tenant through a pooled connection.
    #[default]
    TransactionLocal,
    Off,
}

impl PgTenantContextMode {
    /// Parses a configured mode; anything unknown is the pool-safe default
    /// `transaction_local` (PHP falls back to `session`).
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "session" => Self::Session,
            "session_once" => Self::SessionOnce,
            "off" => Self::Off,
            _ => Self::TransactionLocal,
        }
    }

    /// Whether nothing this mode sets outlives the request transaction. `false` for the
    /// session modes: on a pooled connection the store must run
    /// [`PgTenantContext::reset_statement`] before releasing it.
    pub const fn is_pool_safe(self) -> bool {
        matches!(self, Self::TransactionLocal | Self::Off)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::SessionOnce => "session_once",
            Self::TransactionLocal => "transaction_local",
            Self::Off => "off",
        }
    }

    /// Whether a repeated pass for the same tenant is skipped (PHP `shouldSkipDuplicate`).
    const fn dedupes(self) -> bool {
        matches!(self, Self::SessionOnce | Self::TransactionLocal)
    }
}

/// The statement applying `tenant` in `mode`, or `None` when the mode is `off`.
/// A blank tenant is no tenant.
pub fn tenant_context_statement(
    mode: PgTenantContextMode,
    tenant: Option<&str>,
) -> Option<CompiledWhere> {
    let is_local = match mode {
        PgTenantContextMode::Off => return None,
        PgTenantContextMode::TransactionLocal => true,
        PgTenantContextMode::Session | PgTenantContextMode::SessionOnce => false,
    };
    let value = tenant
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map_or(BindValue::Null, |t| BindValue::String(t.to_owned()));
    Some(CompiledWhere {
        sql: format!("SELECT set_config($1, $2, {is_local})"),
        binds: vec![BindValue::String(TENANT_SETTING.to_owned()), value],
    })
}

/// The tenant context of one request, for the SQL store to apply (see the module's store
/// contract).
#[derive(Debug, Clone, PartialEq)]
pub struct PgTenantContext {
    pub mode: PgTenantContextMode,
    pub tenant_id: Option<String>,
    /// The mode's own statement (PHP parity; session modes use `is_local = false`).
    pub statement: CompiledWhere,
}

impl PgTenantContext {
    /// The statement a store runs first inside the request transaction, whatever the mode:
    /// `set_config('app.tenant_id', tenant, true)`, which ends with the transaction. Even for
    /// a hand-built context in mode `off` (the middleware never yields one): a store must
    /// never query without a tenant setting.
    pub fn transaction_statement(&self) -> CompiledWhere {
        tenant_context_statement(
            PgTenantContextMode::TransactionLocal,
            self.tenant_id.as_deref(),
        )
        .unwrap_or_else(|| self.statement.clone())
    }

    /// For the session modes: the statement clearing the setting, to run before a pooled
    /// connection is released. `None` when nothing outlives the transaction.
    pub fn reset_statement(&self) -> Option<CompiledWhere> {
        if self.mode.is_pool_safe() {
            return None;
        }
        tenant_context_statement(PgTenantContextMode::Session, None)
    }
}

/// Per-request bookkeeping (PHP request attributes `record_pgsql_tenant_context_applied` /
/// `record_pgsql_tenant_context_stats`): the contexts already applied and counters
/// `set`, `skipped_off`, `skipped_driver`, `skipped_duplicate`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgTenantContextState {
    pub applied: BTreeSet<String>,
    pub stats: BTreeMap<String, u64>,
}

impl PgTenantContextState {
    fn bump(&mut self, key: &str) {
        *self.stats.entry(key.to_owned()).or_default() += 1;
    }
}

/// What one pass of the middleware decided.
#[derive(Debug, Clone, PartialEq)]
pub enum PgTenantContextOutcome {
    SkippedOff,
    SkippedDriver,
    SkippedDuplicate,
    Set(PgTenantContext),
}

/// One pass of the middleware, without the request (PHP `handle`): skip when `off` or not
/// Postgres, skip a duplicate in the deduping modes, otherwise build the context and record
/// it in `state`.
pub fn prepare_tenant_context(
    mode: PgTenantContextMode,
    dialect: DbDialect,
    tenant: Option<&str>,
    state: &mut PgTenantContextState,
) -> PgTenantContextOutcome {
    if mode == PgTenantContextMode::Off {
        state.bump("skipped_off");
        return PgTenantContextOutcome::SkippedOff;
    }
    if dialect != DbDialect::Postgres {
        state.bump("skipped_driver");
        return PgTenantContextOutcome::SkippedDriver;
    }
    let tenant = tenant.map(str::trim).filter(|t| !t.is_empty());
    let key = format!("{}:default:{}", mode.as_str(), tenant.unwrap_or_default());
    if mode.dedupes() && state.applied.contains(&key) {
        state.bump("skipped_duplicate");
        return PgTenantContextOutcome::SkippedDuplicate;
    }
    let Some(statement) = tenant_context_statement(mode, tenant) else {
        state.bump("skipped_off");
        return PgTenantContextOutcome::SkippedOff;
    };
    state.applied.insert(key);
    state.bump("set");
    PgTenantContextOutcome::Set(PgTenantContext {
        mode,
        tenant_id: tenant.map(str::to_owned),
        statement,
    })
}

/// Places the request's [`PgTenantContext`] (and [`PgTenantContextState`]) in the request
/// extensions. Append it after the auth / tenant middleware, like PHP's `pgsql.tenant`.
#[derive(Debug, Clone)]
pub struct PgTenantContextMiddleware {
    mode: PgTenantContextMode,
    dialect: DbDialect,
    tenant_header: String,
}

impl PgTenantContextMiddleware {
    pub fn new(
        mode: PgTenantContextMode,
        dialect: DbDialect,
        tenant_header: impl Into<String>,
    ) -> Self {
        Self {
            mode,
            dialect,
            tenant_header: tenant_header.into(),
        }
    }

    /// The configured mode (`SP_PGSQL_TENANT_CONTEXT_MODE`) and tenant header, for the
    /// host's connection `dialect`.
    pub fn from_config(record: &SpRecordConfig, pgsql: &SpPgsqlConfig, dialect: DbDialect) -> Self {
        Self::new(
            PgTenantContextMode::parse(&pgsql.tenant_context_mode),
            dialect,
            record.tenant_header.clone(),
        )
    }

    pub fn mode(&self) -> PgTenantContextMode {
        self.mode
    }
}

impl Middleware for PgTenantContextMiddleware {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let tenant = request.header(&self.tenant_header).map(str::to_owned);
        let mut state = request
            .extension::<PgTenantContextState>()
            .cloned()
            .unwrap_or_default();
        let outcome =
            prepare_tenant_context(self.mode, self.dialect, tenant.as_deref(), &mut state);
        if let PgTenantContextOutcome::Set(context) = outcome {
            request.extensions_mut().insert(context);
        }
        request.extensions_mut().insert(state);
        Ok(next.run(request).await)
    }
}
