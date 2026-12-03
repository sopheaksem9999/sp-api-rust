//! PostgreSQL tenant context for row-level security (PHP `SetPostgresTenantContext`,
//! middleware alias `pgsql.tenant`).
//!
//! Per request, for the `pgsql` driver only, the tenant from the tenant header becomes the
//! connection setting `app.tenant_id` that the `tenant_isolation` policies read (see
//! [`crate::auth::rls`]). Modes (PHP `record.pgsql_tenant_context.mode`,
//! `SP_PGSQL_TENANT_CONTEXT_MODE`, default `session`):
//!
//! - `session`: set for the session, on every pass of the middleware;
//! - `session_once`: the same, but once per request and tenant;
//! - `transaction_local`: `SET LOCAL` semantics (`set_config(.., true)`), once per request
//!   and tenant;
//! - `off`: nothing.
//!
//! Every mode is one `SELECT set_config($1, $2, is_local)` statement, so the tenant is always
//! a bind (a `SET` statement cannot take one). No tenant binds `NULL`, which resets the
//! setting (PHP `SET SESSION app.tenant_id = NULL` / `set_config(.., NULL, true)`).
//!
//! The middleware does not run the statement itself: a pooled connection taken here is not
//! the one the request's queries use, and a session setting left on a pooled connection
//! would leak into the next request. It places the [`PgTenantContext`] in the request
//! extensions, and the SQL record store runs [`PgTenantContext::statement`] first on the
//! connection (or transaction) it opens for the request.

use std::collections::{BTreeMap, BTreeSet};

use laravel::http::{Middleware, Next, Request, Response};

use crate::auth::rls::TENANT_SETTING;
use crate::config::{SpPgsqlConfig, SpRecordConfig};
use crate::query::catalog::DbDialect;
use crate::query::compiler::{BindValue, CompiledWhere};

/// How the tenant setting is applied (PHP `pgsqlTenantContextMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, PartialOrd, Ord)]
pub enum PgTenantContextMode {
    #[default]
    Session,
    SessionOnce,
    TransactionLocal,
    Off,
}

impl PgTenantContextMode {
    /// Parses a configured mode; anything unknown is `session`, as in PHP.
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "session_once" => Self::SessionOnce,
            "transaction_local" => Self::TransactionLocal,
            "off" => Self::Off,
            _ => Self::Session,
        }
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

/// The tenant context of one request, for the SQL store to apply on its connection.
#[derive(Debug, Clone, PartialEq)]
pub struct PgTenantContext {
    pub mode: PgTenantContextMode,
    pub tenant_id: Option<String>,
    pub statement: CompiledWhere,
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
