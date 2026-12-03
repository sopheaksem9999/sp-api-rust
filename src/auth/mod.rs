//! Authorization: the 5-step `authorize_action` pipeline, the cached
//! [`PermissionService`] (roles and permissions), and the built-in `sp_permissions` /
//! `sp_roles` tables ([`builtin`]).
//!
//! Ported from PHP `PermissionUtils::actionDecision` / `userHasAnyPermission` and
//! `HasControllerHelpers::authorizeAction`. For a table and an [`Action`]:
//!
//! 1. **table auth flags**: with `auth_read` (reads) or `auth_write` (writes) off, the action
//!    is public and allowed for anyone;
//! 2. **user resolution**: no [`AuthenticatedPrincipal`] => `401` / `10002` "Unauthenticated";
//! 3. **permission map**: the table's `permissions[action]` override, else
//!    `{verb}{separator}{pms_name}` for each `pms_name` (`read` => `view:invoice`). A table
//!    without `pms_name` needs no permission: authentication is enough. A super admin
//!    ([`AccessControl::with_super_admin`]) is allowed here;
//! 4. **custom [`Authorizer`]** (PHP `record.authorization`): when set, it alone decides
//!    whether the caller holds any of those permissions;
//! 5. **otherwise** the [`PermissionService`] (direct and role permissions) grants it, or the
//!    table's [`Policy`] hook does. Nothing granting => `403` / `10008` "Forbidden" (in PHP an
//!    ability nobody defines denies).
//!
//! The HTTP handlers run the pipeline after resolving the table (unknown => `404`) and its
//! endpoint switch (`can_create` etc. off => `404` "Resource not available"), before the
//! tenant context, as PHP does. Direct [`crate::crud::service::RecordService`] calls are
//! trusted (PHP `NestedWriteAuthorizer::trusted`): only the host's
//! [`crate::crud::nested::WriteAuthorizer`] callback applies to them.
//!
//! The policy hook is a trait rather than laravel-rust's `#[laravel::auth::policy]`: that
//! macro is built around an `Authenticatable` user model, and this crate only knows the
//! caller as an opaque principal id.

#![allow(clippy::result_large_err)]

pub mod builtin;
pub mod own_records;
pub mod rls;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use laravel::str::Str;
use serde_json::Value;

use crate::error::{HttpErrorCode, SpApiError};
use crate::schema::{TableRegistry, TableSchema};

pub use own_records::{OwnRecordsConfig, OwnRecordsScope, OwnRecordsScopes};
pub use rls::PgRlsInspector;

/// Authenticated principal placed in request extensions by an auth layer.
/// Client-supplied headers (e.g. `X-Actor-Id`) are never trusted for identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub id: String,
}

/// Boxed future returned by [`PermissionStore`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Role key => permission names.
pub type RolePermissionMap = BTreeMap<String, BTreeSet<String>>;

/// PHP `config('record.permission_separator')` default.
pub const DEFAULT_PERMISSION_SEPARATOR: &str = ":";

/// PHP `config('permissions.cache_ttl')` default (seconds).
pub const DEFAULT_PERMISSION_CACHE_TTL: Duration = Duration::from_secs(3600);

/// A table action the pipeline authorizes.
///
/// Non-exhaustive: new actions (such as `ViewOwn`) are added without a breaking release, so
/// a host's `match` needs a wildcard arm.
///
/// ```
/// use sp_api_rust::auth::Action;
/// fn is_write(action: Action) -> bool {
///     match action {
///         Action::Read | Action::ViewOwn => false,
///         _ => true,
///     }
/// }
/// assert!(is_write(Action::Create));
/// ```
///
/// Without the wildcard arm it does not compile:
///
/// ```compile_fail
/// use sp_api_rust::auth::Action;
/// fn label(action: Action) -> &'static str {
///     match action {
///         Action::Read => "read",
///         Action::Create => "create",
///         Action::Update => "update",
///         Action::Delete => "delete",
///         Action::Restore => "restore",
///         Action::ForceDelete => "force_delete",
///         Action::ViewOwn => "view_own",
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Action {
    Read,
    Create,
    Update,
    Delete,
    Restore,
    ForceDelete,
    /// Running an RPC function that names `pms_name` permissions.
    Execute,
    /// The own-records question (`viewOwn:{pms_name}`), PHP `OwnRecordsScope::VIEW_OWN_ACTION`:
    /// distinct from `read` so an [`Authorizer`] cannot mistake it for the read check.
    ViewOwn,
}

impl Action {
    /// The action name used by per-table `permissions` overrides.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Restore => "restore",
            Self::ForceDelete => "force_delete",
            Self::Execute => "execute",
            Self::ViewOwn => "view_own",
        }
    }

    /// The permission verb (`read` => `view`), PHP `PermissionUtils::mapPermissions`.
    pub const fn verb(self) -> &'static str {
        match self {
            Self::Read => "view",
            other => other.as_str(),
        }
    }

    /// Whether `auth_read` (rather than `auth_write`) governs the action.
    pub const fn is_read(self) -> bool {
        matches!(self, Self::Read)
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of the pipeline (PHP `PermissionUtils::DECISION_*`).
///
/// Non-exhaustive: a host's `match` needs a wildcard arm.
///
/// ```
/// use sp_api_rust::auth::Decision;
/// fn allowed(decision: Decision) -> bool {
///     match decision {
///         Decision::Allowed => true,
///         _ => false,
///     }
/// }
/// assert!(allowed(Decision::Allowed));
/// ```
///
/// Without the wildcard arm it does not compile:
///
/// ```compile_fail
/// use sp_api_rust::auth::Decision;
/// fn allowed(decision: Decision) -> bool {
///     match decision {
///         Decision::Allowed => true,
///         Decision::Unauthenticated | Decision::Forbidden => false,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    Allowed,
    Unauthenticated,
    Forbidden,
}

impl Decision {
    /// `Allowed` => `Ok`, `Unauthenticated` => `401` / `10002`, `Forbidden` => `403` / `10008`.
    pub fn into_result(self) -> Result<(), SpApiError> {
        match self {
            Self::Allowed => Ok(()),
            Self::Unauthenticated => Err(unauthenticated()),
            Self::Forbidden => Err(forbidden()),
        }
    }
}

/// `401` / `10002` "Unauthenticated" (PHP `authorizeAction`).
pub fn unauthenticated() -> SpApiError {
    SpApiError::new(401, HttpErrorCode::InvalidAccess, "Unauthenticated")
}

/// `403` / `10008` "Forbidden" (PHP `authorizeAction`).
pub fn forbidden() -> SpApiError {
    SpApiError::new(403, HttpErrorCode::PermissionDenied, "Forbidden")
}

/// `404` / `10009` "Resource not available": a disabled endpoint (`can_create = false`, ...).
pub fn resource_not_available() -> SpApiError {
    SpApiError::new(
        404,
        HttpErrorCode::ResourceNotFound,
        "Resource not available",
    )
}

/// Custom authorization handler (PHP `config('record.authorization')`): asked, for each
/// permission the action maps to, whether `principal` holds it. When one is configured it
/// replaces the [`PermissionService`] and policy hooks entirely (step 4).
pub trait Authorizer: Send + Sync {
    fn authorize(
        &self,
        principal: &AuthenticatedPrincipal,
        permission: &str,
        table: &str,
        action: Action,
    ) -> bool;
}

impl<F> Authorizer for F
where
    F: Fn(&AuthenticatedPrincipal, &str, &str, Action) -> bool + Send + Sync,
{
    fn authorize(
        &self,
        principal: &AuthenticatedPrincipal,
        permission: &str,
        table: &str,
        action: Action,
    ) -> bool {
        self(principal, permission, table, action)
    }
}

/// Per-table policy hook (step 5, the PHP Gate abilities / policies): consulted for a
/// permission the [`PermissionService`] does not grant.
///
/// It is asked about every [`Action`], not only the CRUD ones, so match on `action`:
///
/// - [`Action::Execute`]: running an RPC function that names `pms_name` permissions;
/// - [`Action::ViewOwn`]: whether the caller holds `viewOwn:{pms_name}`. Answering `true`
///   **restricts** the caller to the rows it owns (own-records scoping only ever narrows
///   access), it never widens it. A blanket `|..| true` policy therefore confines every
///   caller of the table to its own rows; answer `false` for `ViewOwn` unless that is meant.
pub trait Policy: Send + Sync {
    fn allows(
        &self,
        principal: &AuthenticatedPrincipal,
        permission: &str,
        table: &str,
        action: Action,
    ) -> bool;
}

impl<F> Policy for F
where
    F: Fn(&AuthenticatedPrincipal, &str, &str, Action) -> bool + Send + Sync,
{
    fn allows(
        &self,
        principal: &AuthenticatedPrincipal,
        permission: &str,
        table: &str,
        action: Action,
    ) -> bool {
        self(principal, permission, table, action)
    }
}

/// Super-admin bypass (PHP `permissions.super_admin_callback`).
pub type SuperAdminCallback = Arc<dyn Fn(&AuthenticatedPrincipal) -> bool + Send + Sync>;

// ---------------------------------------------------------------------------
// Permission storage and service
// ---------------------------------------------------------------------------

/// Backing store of roles and permissions (`sp_roles`, `sp_permissions` and their pivots).
///
/// `tenant` is the caller's tenant; stores honouring PHP `permissions.tenant_scoped` filter
/// assignments by it, others ignore it.
pub trait PermissionStore: Send + Sync {
    /// Every role with the permissions granted to it (`sp_role_permissions`).
    fn role_permissions(&self) -> BoxFuture<'_, Result<RolePermissionMap, SpApiError>>;

    /// Role keys assigned to `principal_id` (`sp_model_has_roles`).
    fn principal_roles<'a>(
        &'a self,
        principal_id: &'a str,
        tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>>;

    /// Permissions given to `principal_id` directly (`sp_model_permissions`).
    fn principal_permissions<'a>(
        &'a self,
        principal_id: &'a str,
        tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>>;

    /// Change counter, bumped on every role, permission or assignment change. The
    /// [`PermissionService`] cache drops everything when it moves (PHP
    /// `forgetAllCachedPermissions` on role / permission / assignment changes).
    ///
    /// Required, so a store cannot silently serve stale cached permissions: a store that
    /// cannot track changes returns a constant and must have [`PermissionService::flush`]
    /// called on every change instead.
    ///
    /// Writes made through this crate's own CRUD routes to the built-in `sp_roles`,
    /// `sp_permissions` and pivot tables (`sp_role_permissions`, `sp_model_has_roles`,
    /// `sp_model_permissions`) flush the [`AccessControl`]'s service after the commit (PHP
    /// `Role::saved` / `deleted`), so a store backed by those rows sees role edits at once
    /// even with a constant `version`. Changes made outside the CRUD routes (SQL, another
    /// service) still need `version` to move or an explicit `flush`.
    ///
    /// ```
    /// use sp_api_rust::auth::{BoxFuture, PermissionStore, RolePermissionMap};
    /// use sp_api_rust::error::SpApiError;
    ///
    /// struct Fixed;
    /// impl PermissionStore for Fixed {
    ///     fn role_permissions(&self) -> BoxFuture<'_, Result<RolePermissionMap, SpApiError>> {
    ///         Box::pin(async { Ok(RolePermissionMap::new()) })
    ///     }
    ///     fn principal_roles<'a>(
    ///         &'a self,
    ///         _id: &'a str,
    ///         _tenant: Option<&'a str>,
    ///     ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
    ///         Box::pin(async { Ok(Vec::new()) })
    ///     }
    ///     fn principal_permissions<'a>(
    ///         &'a self,
    ///         _id: &'a str,
    ///         _tenant: Option<&'a str>,
    ///     ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
    ///         Box::pin(async { Ok(Vec::new()) })
    ///     }
    ///     // Never changes: a constant is fine.
    ///     fn version(&self) -> u64 {
    ///         0
    ///     }
    /// }
    /// ```
    ///
    /// Leaving `version` out does not compile:
    ///
    /// ```compile_fail
    /// use sp_api_rust::auth::{BoxFuture, PermissionStore, RolePermissionMap};
    /// use sp_api_rust::error::SpApiError;
    ///
    /// struct NoVersion;
    /// impl PermissionStore for NoVersion {
    ///     fn role_permissions(&self) -> BoxFuture<'_, Result<RolePermissionMap, SpApiError>> {
    ///         Box::pin(async { Ok(RolePermissionMap::new()) })
    ///     }
    ///     fn principal_roles<'a>(
    ///         &'a self,
    ///         _id: &'a str,
    ///         _tenant: Option<&'a str>,
    ///     ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
    ///         Box::pin(async { Ok(Vec::new()) })
    ///     }
    ///     fn principal_permissions<'a>(
    ///         &'a self,
    ///         _id: &'a str,
    ///         _tenant: Option<&'a str>,
    ///     ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
    ///         Box::pin(async { Ok(Vec::new()) })
    ///     }
    ///     // `version` missing: does not compile.
    /// }
    /// ```
    fn version(&self) -> u64;
}

#[derive(Debug, Default)]
struct InMemoryPermissionState {
    roles: RolePermissionMap,
    principal_roles: BTreeMap<String, BTreeSet<String>>,
    principal_permissions: BTreeMap<String, BTreeSet<String>>,
}

/// In-memory [`PermissionStore`] for tests and hosts without a database. Assignments are
/// global (not tenant-scoped).
#[derive(Debug, Default)]
pub struct InMemoryPermissionStore {
    state: RwLock<InMemoryPermissionState>,
    version: AtomicU64,
}

impl InMemoryPermissionStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Write access; every mutation bumps [`PermissionStore::version`].
    fn write(&self) -> std::sync::RwLockWriteGuard<'_, InMemoryPermissionState> {
        let guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        self.version.fetch_add(1, Ordering::SeqCst);
        guard
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, InMemoryPermissionState> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Grants `permission` to `role` (creating the role).
    pub fn grant(&self, role: impl Into<String>, permission: impl Into<String>) -> &Self {
        self.write()
            .roles
            .entry(role.into())
            .or_default()
            .insert(permission.into());
        self
    }

    /// Revokes `permission` from `role`.
    pub fn revoke(&self, role: &str, permission: &str) -> &Self {
        if let Some(perms) = self.write().roles.get_mut(role) {
            perms.remove(permission);
        }
        self
    }

    /// Assigns `role` to `principal_id`.
    pub fn assign_role(&self, principal_id: impl Into<String>, role: impl Into<String>) -> &Self {
        self.write()
            .principal_roles
            .entry(principal_id.into())
            .or_default()
            .insert(role.into());
        self
    }

    /// Gives `permission` to `principal_id` directly.
    pub fn give_permission(
        &self,
        principal_id: impl Into<String>,
        permission: impl Into<String>,
    ) -> &Self {
        self.write()
            .principal_permissions
            .entry(principal_id.into())
            .or_default()
            .insert(permission.into());
        self
    }
}

impl PermissionStore for InMemoryPermissionStore {
    fn role_permissions(&self) -> BoxFuture<'_, Result<RolePermissionMap, SpApiError>> {
        let roles = self.read().roles.clone();
        Box::pin(async move { Ok(roles) })
    }

    fn principal_roles<'a>(
        &'a self,
        principal_id: &'a str,
        _tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
        let roles = self
            .read()
            .principal_roles
            .get(principal_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        Box::pin(async move { Ok(roles) })
    }

    fn principal_permissions<'a>(
        &'a self,
        principal_id: &'a str,
        _tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
        let perms = self
            .read()
            .principal_permissions
            .get(principal_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        Box::pin(async move { Ok(perms) })
    }

    fn version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
    }
}

impl<T: PermissionStore + ?Sized> PermissionStore for Arc<T> {
    fn role_permissions(&self) -> BoxFuture<'_, Result<RolePermissionMap, SpApiError>> {
        (**self).role_permissions()
    }

    fn principal_roles<'a>(
        &'a self,
        principal_id: &'a str,
        tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
        (**self).principal_roles(principal_id, tenant)
    }

    fn principal_permissions<'a>(
        &'a self,
        principal_id: &'a str,
        tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
        (**self).principal_permissions(principal_id, tenant)
    }

    fn version(&self) -> u64 {
        (**self).version()
    }
}

/// Bound on cached principals; expired entries are pruned when it is reached.
const MAX_CACHED_PRINCIPALS: usize = 10_000;

type PrincipalKey = (String, Option<String>);

#[derive(Default)]
struct PermissionCache {
    /// Store version the entries were loaded at.
    version: u64,
    /// Bumped by [`PermissionService::flush`]: a load that began before a flush must not
    /// cache its (possibly pre-change) result, whatever the store's `version()` says.
    generation: u64,
    roles: Option<(Instant, Arc<RolePermissionMap>)>,
    principals: HashMap<PrincipalKey, (Instant, Arc<BTreeSet<String>>)>,
}

/// Resolves and caches what a principal may do (PHP `PermissionService` +
/// `PermissionRegistrar`): its direct permissions plus those of its roles.
///
/// The role => permission map and each principal's resolved set are cached for the TTL
/// (default one hour, PHP `permissions.cache_ttl`). Both are dropped when the store's
/// [`PermissionStore::version`] changes, or on [`Self::flush`].
#[derive(Clone)]
pub struct PermissionService {
    store: Arc<dyn PermissionStore>,
    cache: Arc<Mutex<PermissionCache>>,
    ttl: Duration,
}

impl fmt::Debug for PermissionService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionService")
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl PermissionService {
    pub fn new(store: impl PermissionStore + 'static) -> Self {
        Self {
            store: Arc::new(store),
            cache: Arc::default(),
            ttl: DEFAULT_PERMISSION_CACHE_TTL,
        }
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, PermissionCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cache, emptied first if the store changed since it was filled.
    fn current_cache(&self, version: u64) -> std::sync::MutexGuard<'_, PermissionCache> {
        let mut cache = self.cache();
        if cache.version != version {
            cache.version = version;
            cache.roles = None;
            cache.principals.clear();
        }
        cache
    }

    fn fresh(&self, at: Instant) -> bool {
        at.elapsed() < self.ttl
    }

    /// Drops every cached role map and principal permission set, and discards the result of
    /// any load already in flight (it may hold the pre-change data).
    ///
    /// Process-local: another instance of the host keeps its own cache. A multi-instance
    /// deployment needs a store whose [`PermissionStore::version`] tracks the shared
    /// database (so every instance notices), or a TTL short enough to tolerate the lag.
    pub fn flush(&self) {
        let mut cache = self.cache();
        cache.generation = cache.generation.wrapping_add(1);
        cache.roles = None;
        cache.principals.clear();
    }

    /// The cached role => permissions map.
    pub async fn role_permission_map(&self) -> Result<Arc<RolePermissionMap>, SpApiError> {
        let version = self.store.version();
        let generation = {
            let cache = self.current_cache(version);
            if let Some((at, map)) = &cache.roles
                && self.fresh(*at)
            {
                return Ok(Arc::clone(map));
            }
            cache.generation
        };
        let map = Arc::new(self.store.role_permissions().await?);
        // Cache only what is still current: a change or flush during the load must not be
        // hidden.
        if self.store.version() == version {
            let mut cache = self.current_cache(version);
            if cache.generation == generation {
                cache.roles = Some((Instant::now(), Arc::clone(&map)));
            }
        }
        Ok(map)
    }

    /// Every permission `principal_id` holds: direct ones plus those of its roles.
    pub async fn permissions_for(
        &self,
        principal_id: &str,
        tenant: Option<&str>,
    ) -> Result<Arc<BTreeSet<String>>, SpApiError> {
        let key = (principal_id.to_owned(), tenant.map(str::to_owned));
        let version = self.store.version();
        let generation = {
            let cache = self.current_cache(version);
            if let Some((at, set)) = cache.principals.get(&key)
                && self.fresh(*at)
            {
                return Ok(Arc::clone(set));
            }
            cache.generation
        };

        let roles = self.role_permission_map().await?;
        let mut perms: BTreeSet<String> = self
            .store
            .principal_permissions(principal_id, tenant)
            .await?
            .into_iter()
            .collect();
        for role in self.store.principal_roles(principal_id, tenant).await? {
            if let Some(granted) = roles.get(&role) {
                perms.extend(granted.iter().cloned());
            }
        }
        let perms = Arc::new(perms);

        if self.store.version() != version {
            return Ok(perms);
        }
        let mut cache = self.current_cache(version);
        if cache.generation != generation {
            return Ok(perms);
        }
        if cache.principals.len() >= MAX_CACHED_PRINCIPALS {
            let ttl = self.ttl;
            cache.principals.retain(|_, (at, _)| at.elapsed() < ttl);
            if cache.principals.len() >= MAX_CACHED_PRINCIPALS {
                cache.principals.clear();
            }
        }
        cache
            .principals
            .insert(key, (Instant::now(), Arc::clone(&perms)));
        Ok(perms)
    }

    /// Whether `principal_id` holds any of `permissions`.
    pub async fn has_any(
        &self,
        principal_id: &str,
        tenant: Option<&str>,
        permissions: &[String],
    ) -> Result<bool, SpApiError> {
        if permissions.is_empty() {
            return Ok(false);
        }
        let held = self.permissions_for(principal_id, tenant).await?;
        Ok(permissions.iter().any(|p| held.contains(p)))
    }
}

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------

/// The authorization pipeline and its configuration: grant sources (permission service,
/// custom authorizer, policies), super-admin bypass and permission separator.
///
/// The default has no grant source: tables without `pms_name` need only authentication,
/// tables with one are forbidden to everyone but super admins.
#[derive(Clone)]
pub struct AccessControl {
    permissions: Option<PermissionService>,
    authorizer: Option<Arc<dyn Authorizer>>,
    super_admin: Option<SuperAdminCallback>,
    policies: BTreeMap<String, Arc<dyn Policy>>,
    separator: String,
    own_records: OwnRecordsConfig,
}

impl Default for AccessControl {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for AccessControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessControl")
            .field("permissions", &self.permissions)
            .field("authorizer", &self.authorizer.is_some())
            .field("super_admin", &self.super_admin.is_some())
            .field("policies", &self.policies.keys().collect::<Vec<_>>())
            .field("separator", &self.separator)
            .field("own_records", &self.own_records)
            .finish()
    }
}

impl AccessControl {
    pub fn new() -> Self {
        Self {
            permissions: None,
            authorizer: None,
            super_admin: None,
            policies: BTreeMap::new(),
            separator: DEFAULT_PERMISSION_SEPARATOR.to_owned(),
            own_records: OwnRecordsConfig::default(),
        }
    }

    /// Grants permissions from roles and direct assignments (the built-in module).
    pub fn with_permission_service(mut self, service: PermissionService) -> Self {
        self.permissions = Some(service);
        self
    }

    /// Replaces the permission service and policies with a custom handler (step 4).
    pub fn with_authorizer(mut self, authorizer: impl Authorizer + 'static) -> Self {
        self.authorizer = Some(Arc::new(authorizer));
        self
    }

    /// Callers for whom `callback` is `true` may do everything.
    pub fn with_super_admin(
        mut self,
        callback: impl Fn(&AuthenticatedPrincipal) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.super_admin = Some(Arc::new(callback));
        self
    }

    /// Policy hook consulted for `table` when the permission service does not grant.
    pub fn with_policy(mut self, table: impl Into<String>, policy: impl Policy + 'static) -> Self {
        self.policies.insert(table.into(), Arc::new(policy));
        self
    }

    /// Permission separator (PHP `record.permission_separator`, default `:`).
    pub fn with_separator(mut self, separator: impl Into<String>) -> Self {
        self.separator = separator.into();
        self
    }

    /// Own-records settings (PHP `record.own_records_permission_prefix` /
    /// `record.own_records_owner_columns`). Default: `viewOwn`, `created_by_id`, `created_by`.
    pub fn with_own_records(mut self, config: OwnRecordsConfig) -> Self {
        self.own_records = config;
        self
    }

    pub fn own_records_config(&self) -> &OwnRecordsConfig {
        &self.own_records
    }

    pub fn permission_service(&self) -> Option<&PermissionService> {
        self.permissions.as_ref()
    }

    pub fn separator(&self) -> &str {
        &self.separator
    }

    /// Step 1: whether `action` on `schema` needs no authenticated caller.
    pub fn is_public(schema: &TableSchema, action: Action) -> bool {
        if action.is_read() {
            !schema.auth_read
        } else {
            !schema.auth_write
        }
    }

    /// Step 3: the permissions any one of which grants `action`, or `None` when the table
    /// asks for none (no override for the action and no `pms_name`).
    pub fn permissions_for_action(
        schema: &TableSchema,
        action: Action,
        separator: &str,
    ) -> Option<Vec<String>> {
        if let Some(perms) = schema.permissions.get(action.as_str()) {
            return Some(perms.clone());
        }
        let resources: Vec<&str> = schema
            .pms_name
            .iter()
            .map(|r| r.trim())
            .filter(|r| !r.is_empty())
            .collect();
        if resources.is_empty() {
            if schema.pms_name.is_empty() {
                return None;
            }
            // Every entry is blank: like PHP `normalizeResources`, fall back to the table
            // name (singular snake case) instead of asking for nothing.
            let fallback = schema.name.as_str().singular().snake();
            return Some(vec![format!("{}{separator}{fallback}", action.verb())]);
        }
        let mut perms: Vec<String> = Vec::with_capacity(resources.len());
        for resource in resources {
            let perm = format!("{}{separator}{resource}", action.verb());
            if !perms.contains(&perm) {
                perms.push(perm);
            }
        }
        Some(perms)
    }

    pub fn is_super_admin(&self, principal: &AuthenticatedPrincipal) -> bool {
        self.super_admin.as_ref().is_some_and(|cb| cb(principal))
    }

    /// Steps 4 and 5: whether `principal` holds any of `permissions` (PHP
    /// `PermissionUtils::userHasAnyPermission`). Used by tables and by RPC `pms_name`.
    pub async fn principal_has_any(
        &self,
        principal: &AuthenticatedPrincipal,
        permissions: &[String],
        table: &str,
        action: Action,
        tenant: Option<&str>,
    ) -> Result<bool, SpApiError> {
        if permissions.is_empty() {
            return Ok(false);
        }
        if let Some(authorizer) = &self.authorizer {
            return Ok(permissions
                .iter()
                .any(|perm| authorizer.authorize(principal, perm, table, action)));
        }
        if let Some(service) = &self.permissions
            && service.has_any(&principal.id, tenant, permissions).await?
        {
            return Ok(true);
        }
        Ok(self.policies.get(table).is_some_and(|policy| {
            permissions
                .iter()
                .any(|perm| policy.allows(principal, perm, table, action))
        }))
    }

    /// The own-records restriction of `principal` on `schema` (PHP
    /// `OwnRecordsScope::ownerColumn`), or `None` when none applies: no principal, a super
    /// admin, no `pms_name`, an empty prefix, no declared owner column, or the caller does
    /// not hold `viewOwn:{pms_name}`.
    ///
    /// `viewOwn` only ever narrows access, so every grant source may restrict (PHP ORs
    /// `Gate` into the configured mode): the custom [`Authorizer`] (asked with
    /// [`Action::ViewOwn`]), the [`PermissionService`] and the table's [`Policy`]. A store
    /// error is returned rather than treated as "not restricted".
    pub async fn own_records_scope(
        &self,
        schema: &TableSchema,
        principal: Option<&AuthenticatedPrincipal>,
        tenant: Option<&str>,
    ) -> Result<Option<OwnRecordsScope>, SpApiError> {
        let Some(principal) = principal else {
            return Ok(None);
        };
        let permissions = own_records::view_own_permissions(
            schema,
            &self.own_records.permission_prefix,
            &self.separator,
        );
        if permissions.is_empty() || self.is_super_admin(principal) {
            return Ok(None);
        }
        let Some(column) =
            own_records::resolve_owner_column(schema, &self.own_records.owner_columns)
        else {
            return Ok(None);
        };
        if !self
            .holds_view_own(principal, &permissions, &schema.name, tenant)
            .await?
        {
            return Ok(None);
        }
        let column_type = schema.columns.get(&column).map(|c| c.col_type);
        Ok(Some(OwnRecordsScope::new(
            schema.name.clone(),
            column,
            principal.id.clone(),
            column_type,
        )))
    }

    async fn holds_view_own(
        &self,
        principal: &AuthenticatedPrincipal,
        permissions: &[String],
        table: &str,
        tenant: Option<&str>,
    ) -> Result<bool, SpApiError> {
        let action = Action::ViewOwn;
        if let Some(authorizer) = &self.authorizer
            && permissions
                .iter()
                .any(|perm| authorizer.authorize(principal, perm, table, action))
        {
            return Ok(true);
        }
        if let Some(service) = &self.permissions
            && service.has_any(&principal.id, tenant, permissions).await?
        {
            return Ok(true);
        }
        Ok(self.policies.get(table).is_some_and(|policy| {
            permissions
                .iter()
                .any(|perm| policy.allows(principal, perm, table, action))
        }))
    }

    /// Runs the 5-step pipeline for `action` on `schema`.
    pub async fn decide(
        &self,
        schema: &TableSchema,
        action: Action,
        principal: Option<&AuthenticatedPrincipal>,
        tenant: Option<&str>,
    ) -> Result<Decision, SpApiError> {
        // 1. Table auth flags.
        if Self::is_public(schema, action) {
            return Ok(Decision::Allowed);
        }
        // 2. User resolution.
        let Some(principal) = principal else {
            return Ok(Decision::Unauthenticated);
        };
        // 3. Permission map (no permission asked => authentication is enough).
        let Some(permissions) = Self::permissions_for_action(schema, action, &self.separator)
        else {
            return Ok(Decision::Allowed);
        };
        if self.is_super_admin(principal) {
            return Ok(Decision::Allowed);
        }
        // 4 + 5. Custom authorizer, else permission service / policy.
        Ok(
            if self
                .principal_has_any(principal, &permissions, &schema.name, action, tenant)
                .await?
            {
                Decision::Allowed
            } else {
                Decision::Forbidden
            },
        )
    }

    /// [`Self::decide`] as `Ok(())` / `401` / `403`.
    pub async fn authorize_action(
        &self,
        schema: &TableSchema,
        action: Action,
        principal: Option<&AuthenticatedPrincipal>,
        tenant: Option<&str>,
    ) -> Result<(), SpApiError> {
        self.decide(schema, action, principal, tenant)
            .await?
            .into_result()
    }

    /// Authorizes the nested relation writes of `payload` (PHP
    /// `NestedWriteAuthorizer::authorizeChild`): every child table must have `can_create`
    /// (`422` otherwise) and the caller must pass the pipeline for `create` on it, at every
    /// depth. Nested children are always inserted, so `create` is the action checked.
    pub fn authorize_nested<'a>(
        &'a self,
        schema: &'a TableSchema,
        payload: &'a Value,
        registry: &'a TableRegistry,
        principal: Option<&'a AuthenticatedPrincipal>,
        tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), SpApiError>> {
        Box::pin(async move {
            let Some(obj) = payload.as_object() else {
                return Ok(());
            };
            for (key, value) in obj {
                let Some(rel) = schema.relations.get(key) else {
                    continue;
                };
                if value.is_null() {
                    continue;
                }
                let child = registry.get(&rel.target_table)?;
                if !child.can_create {
                    return Err(SpApiError::new(
                        422,
                        HttpErrorCode::InvalidRequest,
                        format!(
                            "Cannot create item in relationship '{key}' for table '{}': canCreate is disabled on table '{}'.",
                            schema.name, child.name
                        ),
                    ));
                }
                self.authorize_action(child, Action::Create, principal, tenant)
                    .await?;
                let items: &[Value] = match value {
                    Value::Array(items) => items,
                    other => std::slice::from_ref(other),
                };
                for item in items {
                    self.authorize_nested(child, item, registry, principal, tenant)
                        .await?;
                }
            }
            Ok(())
        })
    }
}
