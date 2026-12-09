//! `rpc` module: global and table-level custom functions.
//!
//! Routes (see [`crate::http::router::register_api_routes`]):
//!
//! - global: `ANY /{api}/{rpc_prefix}/{function}` (`ANY /{api}/{function}` when
//!   `rpc_prefix == ""`);
//! - table: `ANY /{api}/{table}/{rpc_prefix}/{function}`;
//! - record: `ANY /{api}/{table}/{id}/{rpc_prefix}/{function}`.
//!
//! Dispatch follows PHP `HasFunctionOperations` / `RecordService::executeTableFunction`,
//! `executeGlobalFunction` and `executeCustomFunction`, except that authentication comes
//! first (as it does in PHP hosts that set `middleware_map.function = ['auth:sanctum']`):
//!
//! 1. a caller without an authenticated principal gets `401` / `10002` "Authentication
//!    required" unless the call names a public function without `pms_name` of an existing
//!    table (or such a global function), so unknown tables, tenant-scoped tables and
//!    unknown functions all look the same to it;
//! 2. table scopes resolve the table (`404`) and its tenant context (`422` / `10001` when
//!    tenancy is on and the tenant header is missing);
//! 3. the function is looked up by exact name, then by `{param}` pattern in registration
//!    order (`404` / `10009` "Function 'x' not found[ for table 't']");
//! 4. a function with `pms_name` needs one of those permissions (`403` / `10008`, see
//!    [`crate::auth`]); such a function always needs authentication, even when public;
//! 5. the request method must be one the function allows (`405` / `10000`, with an `Allow`
//!    header);
//! 6. the handler's `Ok(value)` is wrapped in the standard envelope as `data`; an `Err` is
//!    rendered as its own envelope.
//!
//! The tenant comes **only** from the tenant header and the caller **only** from the
//! [`AuthenticatedPrincipal`] request extension; body fields such as `tenant_id` and
//! headers such as `X-Actor-Id` are never consulted. A record-scoped call first loads the
//! record through [`RecordService::show`] scoped to that tenant, so a caller can never run a
//! record function against another tenant's row (it answers `404`). The handler gets the
//! row with hidden columns stripped as [`RpcContext::record`].
//!
//! Writes a handler makes through [`RpcContext::records`] invalidate the query cache like any
//! other write (see [`crate::cache`]). Deferred: caching function results
//! (`disableCache` / `cacheTTL` / `clearCacheTables`) and per-function middleware.

#![allow(clippy::result_large_err, clippy::too_many_arguments)]

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::axum::body::Bytes;
use laravel::axum::extract::rejection::JsonRejection;
use laravel::axum::extract::{Extension, FromRequest, FromRequestParts, Json, Query, Request};
use laravel::axum::http::request::Parts;
use laravel::axum::http::{HeaderMap, Method, header};
use laravel::container::Inject;
use laravel::routing::Params;
use serde::Serialize;
use serde_json::Value;

use crate::auth::Action;
use crate::config::SpRecordConfig;
use crate::crud::active::ActiveRecordStore;
use crate::crud::sanitize;
use crate::crud::service::RecordService;
use crate::crud::validation::WriteOptions;
use crate::envelope::{ApiResponse, MetaRegistry};
use crate::error::{HttpErrorCode, SpApiError};
use crate::http::handlers::records::{
    self, AuthenticatedPrincipal, guard_reserved, header_str, parse_path_id, request_id_from_ext,
};
use crate::http::middleware::RequestId;

/// Methods a function accepts unless it narrows them with [`RpcFunction::methods`]
/// (the verbs PHP mounts the function routes for).
const DEFAULT_METHODS: [Method; 5] = [
    Method::GET,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
];

/// Tenant of the call, read from the configured tenant header (`X-Tenant-ID` by default).
/// Never taken from the request body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TenantId(pub Option<String>);

impl TenantId {
    pub fn as_deref(&self) -> Option<&str> {
        self.0.as_deref()
    }

    pub fn is_some(&self) -> bool {
        self.0.is_some()
    }
}

/// Authenticated caller, taken from the [`AuthenticatedPrincipal`] request extension an auth
/// layer sets. Client headers such as `X-Actor-Id` are never trusted.
///
/// Also an extractor for host handlers: `AuthUser` rejects an unauthenticated request with
/// the `401` / `10002` envelope, `Option<AuthUser>` never rejects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthUser {
    pub id: String,
}

impl<S: Send + Sync> FromRequestParts<S> for AuthUser {
    type Rejection = laravel::http::Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        match parts.extensions.get::<AuthenticatedPrincipal>() {
            Some(principal) => Ok(Self {
                id: principal.id.clone(),
            }),
            None => {
                let request_id = parts
                    .extensions
                    .get::<RequestId>()
                    .map(|id| id.as_str().to_owned())
                    .unwrap_or_default();
                Err(laravel::http::IntoResponse::into_response(unauthenticated(
                    request_id,
                )))
            }
        }
    }
}

impl<S: Send + Sync> laravel::axum::extract::OptionalFromRequestParts<S> for AuthUser {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<AuthenticatedPrincipal>()
            .map(|principal| Self {
                id: principal.id.clone(),
            }))
    }
}

/// Everything a function handler gets about its call.
pub struct RpcContext {
    /// The function name as requested (decoded), e.g. `export` or `reports/2026`.
    pub function: String,
    /// Values bound by `{param}` segments of a pattern name such as `reports/{year}`.
    pub params: BTreeMap<String, String>,
    /// Table of a table- or record-scoped call.
    pub table: Option<String>,
    /// Record id of a record-scoped call, typed by the table's `id_type`.
    pub id: Option<Value>,
    /// The record of a record-scoped call, loaded within the caller's tenant, hidden
    /// columns and `deleted_at` stripped.
    pub record: Option<Value>,
    pub method: Method,
    /// Query string parameters (the last value wins for a repeated key).
    pub query: BTreeMap<String, String>,
    /// JSON body; `Null` when the body is empty or not JSON.
    pub body: Value,
    /// Raw body bytes, for handlers that accept non-JSON payloads.
    pub raw_body: Bytes,
    pub headers: HeaderMap,
    pub tenant: TenantId,
    pub user: Option<AuthUser>,
    pub request_id: String,
    tenant_enabled: bool,
    records: Inject<RecordService<ActiveRecordStore>>,
}

impl RpcContext {
    /// The application's [`RecordService`], for reads and writes from the handler.
    pub fn records(&self) -> &RecordService<ActiveRecordStore> {
        &self.records
    }

    /// Write options for reads and writes from the handler: the header tenant, the
    /// authenticated caller as the userstamp and create-audit actor, and the caller's
    /// own-records restriction (PHP `OwnRecordsScope` scopes every query of the logged-in
    /// user, RPC included). Nested-write and include authorization is off: handlers are
    /// trusted code (PHP `NestedWriteAuthorizer::trusted`).
    pub fn write_options(&self) -> WriteOptions {
        WriteOptions {
            enforce_access: false,
            scope_own_records: true,
            ..WriteOptions::for_http(
                self.tenant_enabled,
                self.tenant.0.clone(),
                self.user.as_ref().map(|user| user.id.clone()),
            )
        }
    }

    /// A body field, falling back to the query string (PHP `$request->input()`).
    pub fn input(&self, key: &str) -> Option<Value> {
        self.body
            .get(key)
            .cloned()
            .or_else(|| self.query.get(key).map(|v| Value::String(v.clone())))
    }
}

impl fmt::Debug for RpcContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcContext")
            .field("function", &self.function)
            .field("params", &self.params)
            .field("table", &self.table)
            .field("id", &self.id)
            .field("method", &self.method)
            .field("tenant", &self.tenant)
            .field("user", &self.user)
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

/// Boxed future a function handler returns.
pub type RpcFuture = Pin<Box<dyn Future<Output = Result<Value, SpApiError>> + Send>>;
/// Type-erased function handler.
pub type RpcHandler = Arc<dyn Fn(RpcContext) -> RpcFuture + Send + Sync>;

/// A non-JSON reply (a file download): sent as is, without the envelope.
#[derive(Debug, Clone)]
pub struct RawReply {
    pub status: u16,
    /// Response headers (`Content-Type`, `Content-Disposition`, ...); each replaces a
    /// header of the same name.
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

/// A JSON reply that also sets `meta` entries and response headers (a paginated list).
#[derive(Debug, Clone, Default)]
pub struct JsonReply {
    pub data: Value,
    /// Added to the envelope's `meta` (`next_cursor`, `total`, ...).
    pub meta: Vec<(String, Value)>,
    pub headers: Vec<(String, String)>,
}

/// Boxed future a [`JsonReply`] handler returns.
pub type JsonReplyFuture = Pin<Box<dyn Future<Output = Result<JsonReply, SpApiError>> + Send>>;
/// Type-erased [`JsonReply`] handler.
pub type JsonReplyHandler = Arc<dyn Fn(RpcContext) -> JsonReplyFuture + Send + Sync>;

/// Boxed future a raw handler returns.
pub type RawRpcFuture = Pin<Box<dyn Future<Output = Result<RawReply, SpApiError>> + Send>>;
/// Type-erased raw handler.
pub type RawRpcHandler = Arc<dyn Fn(RpcContext) -> RawRpcFuture + Send + Sync>;

/// One registered function: its handler, accepted methods and whether it is public.
///
/// Functions are **not** public by default (PHP `isPublic = false`): a call without an
/// authenticated principal answers `401`.
#[derive(Clone)]
pub struct RpcFunction {
    handler: RpcHandler,
    raw_handler: Option<RawRpcHandler>,
    reply_handler: Option<JsonReplyHandler>,
    max_body_bytes: Option<usize>,
    body_limit_field: Option<String>,
    tenant_query_param: Option<String>,
    methods: Vec<Method>,
    public: bool,
    pms_name: Vec<String>,
    description: Option<String>,
    payload_schema: Option<Value>,
    query_schema: Option<Value>,
    response_schema: Option<Value>,
}

impl RpcFunction {
    pub fn new<F, Fut>(handler: F) -> Self
    where
        F: Fn(RpcContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, SpApiError>> + Send + 'static,
    {
        Self {
            handler: Arc::new(move |ctx| Box::pin(handler(ctx))),
            raw_handler: None,
            reply_handler: None,
            max_body_bytes: None,
            body_limit_field: None,
            tenant_query_param: None,
            methods: DEFAULT_METHODS.to_vec(),
            public: false,
            pms_name: Vec::new(),
            description: None,
            payload_schema: None,
            query_schema: None,
            response_schema: None,
        }
    }

    /// A function that answers with a raw body (a file) instead of the JSON envelope. Errors
    /// the handler returns are still rendered as envelopes.
    pub fn new_raw<F, Fut>(handler: F) -> Self
    where
        F: Fn(RpcContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<RawReply, SpApiError>> + Send + 'static,
    {
        let mut function = Self::new(|_| async { Ok(Value::Null) });
        function.raw_handler = Some(Arc::new(move |ctx| Box::pin(handler(ctx))));
        function
    }

    /// A function whose JSON reply also sets `meta` entries and headers (cursor pagination).
    pub fn new_reply<F, Fut>(handler: F) -> Self
    where
        F: Fn(RpcContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<JsonReply, SpApiError>> + Send + 'static,
    {
        let mut function = Self::new(|_| async { Ok(Value::Null) });
        function.reply_handler = Some(Arc::new(move |ctx| Box::pin(handler(ctx))));
        function
    }

    /// Reads the tenant from this query parameter when the tenant header is absent. Only for
    /// functions that verify a signature binding the tenant (a signed preview link opened
    /// by a browser cannot send headers); the value is otherwise client-controlled.
    pub fn tenant_query_param(mut self, name: impl Into<String>) -> Self {
        self.tenant_query_param = Some(name.into());
        self
    }

    /// Caps the request body this function reads. The body is read through a limit, so an
    /// oversized one is refused (`422` / `10004`) as soon as it crosses the cap, and a
    /// declared `Content-Length` over it is refused before any byte is read.
    pub fn max_body_bytes(mut self, limit: usize) -> Self {
        self.max_body_bytes = Some(limit);
        self
    }

    /// Reports the oversized-body refusal as a validation error on this field
    /// (`errors.<field>`), as a file field's own size rule would.
    pub fn body_limit_error_field(mut self, field: impl Into<String>) -> Self {
        self.body_limit_field = Some(field.into());
        self
    }

    /// Restricts the accepted methods (default `GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
    pub fn methods(mut self, methods: impl IntoIterator<Item = Method>) -> Self {
        self.methods = methods.into_iter().collect();
        self
    }

    /// `true` lets unauthenticated callers run the function.
    pub fn public(mut self, public: bool) -> Self {
        self.public = public;
        self
    }

    /// Permissions any one of which the caller must hold (PHP `pmsName`); `403` / `10008`
    /// otherwise. A function with permissions always requires authentication, even when
    /// [`Self::public`].
    pub fn pms_name<I, S>(mut self, permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.pms_name = permissions
            .into_iter()
            .map(Into::into)
            .filter(|p: &String| !p.trim().is_empty())
            .collect();
        self
    }

    pub fn permissions(&self) -> &[String] {
        &self.pms_name
    }

    /// Whether an unauthenticated caller may run it: public and without permissions.
    fn open_to_guests(&self) -> bool {
        self.public && self.pms_name.is_empty()
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Documents the request body as a JSON Schema object (PHP `RecordFunctionType::payloadSchema`), for example
    /// `json!({ "properties": { "email": { "type": "string", "description": "Email address" } }, "required": ["email"] })`.
    /// `type: object` is added when missing. It only describes the body (OpenAPI); the handler still validates its input.
    pub fn payload_schema(mut self, schema: Value) -> Self {
        self.payload_schema = Some(with_object_type(schema));
        self
    }

    pub fn payload_schema_value(&self) -> Option<&Value> {
        self.payload_schema.as_ref()
    }

    /// Documents the query string of a `GET` as a JSON Schema object (PHP `RecordFunctionType::querySchema`):
    /// each property becomes an OpenAPI query parameter, `required` marks the mandatory ones.
    /// `type: object` is added when missing. Documentation only; the handler still validates its input.
    pub fn query_schema(mut self, schema: Value) -> Self {
        self.query_schema = Some(with_object_type(schema));
        self
    }

    pub fn query_schema_value(&self) -> Option<&Value> {
        self.query_schema.as_ref()
    }

    /// Documents the successful response as a JSON Schema (PHP `RecordFunctionType::responseSchema`).
    /// Like PHP it replaces the whole documented `200` body schema. Documentation only.
    pub fn response_schema(mut self, schema: Value) -> Self {
        self.response_schema = Some(schema);
        self
    }

    pub fn response_schema_value(&self) -> Option<&Value> {
        self.response_schema.as_ref()
    }

    pub fn allowed_methods(&self) -> &[Method] {
        &self.methods
    }

    pub fn is_public(&self) -> bool {
        self.public
    }

    pub fn description_text(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// `Allow` header value: the accepted methods, with `HEAD` after `GET`.
    pub fn allow_header(&self) -> String {
        let mut methods: Vec<&str> = Vec::new();
        for method in &self.methods {
            if !methods.contains(&method.as_str()) {
                methods.push(method.as_str());
            }
            if method == Method::GET && !self.methods.contains(&Method::HEAD) {
                methods.push("HEAD");
            }
        }
        methods.join(", ")
    }

    fn allows(&self, method: &Method) -> bool {
        let method = if method == Method::HEAD {
            &Method::GET
        } else {
            method
        };
        self.methods.iter().any(|m| m == method)
    }
}

fn with_object_type(mut schema: Value) -> Value {
    if let Some(object) = schema.as_object_mut() {
        object
            .entry("type")
            .or_insert_with(|| Value::String("object".into()));
    }
    schema
}

impl fmt::Debug for RpcFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcFunction")
            .field("methods", &self.methods)
            .field("public", &self.public)
            .field("pms_name", &self.pms_name)
            .field("description", &self.description)
            .finish_non_exhaustive()
    }
}

/// Registered global and per-table functions, in registration order.
///
/// A name may hold `{param}` placeholders (`reports/{year}`, `export-{format}`); each matches
/// one or more characters other than `/`. Exact names win over patterns; patterns are tried
/// in registration order. Registering a name again replaces the earlier function.
#[derive(Debug, Clone, Default)]
pub struct RpcRegistry {
    global: Vec<(String, RpcFunction)>,
    tables: BTreeMap<String, Vec<(String, RpcFunction)>>,
}

/// A function resolved for a requested name, with its bound pattern parameters.
#[derive(Debug, Clone)]
pub struct ResolvedFunction {
    pub function: RpcFunction,
    pub params: BTreeMap<String, String>,
}

impl RpcRegistry {
    pub fn register_global(&mut self, name: impl Into<String>, function: RpcFunction) -> &mut Self {
        upsert_entry(&mut self.global, name.into(), function);
        self
    }

    pub fn register_table(
        &mut self,
        table: impl Into<String>,
        name: impl Into<String>,
        function: RpcFunction,
    ) -> &mut Self {
        upsert_entry(
            self.tables.entry(table.into()).or_default(),
            name.into(),
            function,
        );
        self
    }

    /// Every registered function as `(table, name, function)`; `table` is `None` for a global one.
    pub fn functions(&self) -> impl Iterator<Item = (Option<&str>, &str, &RpcFunction)> {
        let global = self.global.iter().map(|(n, f)| (None, n.as_str(), f));
        let tables = self.tables.iter().flat_map(|(t, entries)| {
            entries
                .iter()
                .map(move |(n, f)| (Some(t.as_str()), n.as_str(), f))
        });
        global.chain(tables)
    }

    pub fn global_names(&self) -> impl Iterator<Item = &str> {
        self.global.iter().map(|(name, _)| name.as_str())
    }

    pub fn table_names(&self, table: &str) -> impl Iterator<Item = &str> {
        self.tables
            .get(table)
            .into_iter()
            .flatten()
            .map(|(name, _)| name.as_str())
    }

    pub fn find_global(&self, requested: &str) -> Option<ResolvedFunction> {
        resolve(&self.global, requested)
    }

    pub fn find_table(&self, table: &str, requested: &str) -> Option<ResolvedFunction> {
        resolve(self.tables.get(table)?, requested)
    }
}

fn upsert_entry(entries: &mut Vec<(String, RpcFunction)>, name: String, function: RpcFunction) {
    match entries.iter_mut().find(|(existing, _)| *existing == name) {
        Some(slot) => slot.1 = function,
        None => entries.push((name, function)),
    }
}

fn resolve(entries: &[(String, RpcFunction)], requested: &str) -> Option<ResolvedFunction> {
    if requested.is_empty() || requested.len() > MAX_FUNCTION_NAME_LEN {
        return None;
    }
    if let Some((_, function)) = entries.iter().find(|(name, _)| name == requested) {
        return Some(ResolvedFunction {
            function: function.clone(),
            params: BTreeMap::new(),
        });
    }
    entries
        .iter()
        .filter(|(name, _)| name.contains('{'))
        .find_map(|(name, function)| {
            match_pattern(name, requested).map(|params| ResolvedFunction {
                function: function.clone(),
                params,
            })
        })
}

/// Longest function name (in bytes) the registry will try to match.
pub const MAX_FUNCTION_NAME_LEN: usize = 1024;

enum Token<'a> {
    Literal(&'a str),
    Param(&'a str),
}

fn tokenize(pattern: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut rest = pattern;
    while !rest.is_empty() {
        match rest.find('{') {
            Some(start) => {
                let Some(len) = rest[start..].find('}') else {
                    tokens.push(Token::Literal(rest));
                    break;
                };
                if start > 0 {
                    tokens.push(Token::Literal(&rest[..start]));
                }
                tokens.push(Token::Param(&rest[start + 1..start + len]));
                rest = &rest[start + len + 1..];
            }
            None => {
                tokens.push(Token::Literal(rest));
                break;
            }
        }
    }
    tokens
}

/// Matches `requested` against a `{param}` pattern the way PHP's
/// `extractRouteParamsFromFunctionPattern` regex does (`{x}` is a greedy `([^/]+)`, anchored).
///
/// Runs in `O(tokens × len)` with no backtracking: a backward pass marks, for every token
/// and position, whether the rest of the pattern can match the rest of the name; captures
/// are then read off front to back, each `{param}` taking the longest run that still lets
/// the rest match (the regex's greedy choice). Names over [`MAX_FUNCTION_NAME_LEN`] bytes
/// never match.
fn match_pattern(pattern: &str, requested: &str) -> Option<BTreeMap<String, String>> {
    if requested.len() > MAX_FUNCTION_NAME_LEN {
        return None;
    }
    let tokens = tokenize(pattern);
    let literals: Vec<Option<Vec<char>>> = tokens
        .iter()
        .map(|token| match token {
            Token::Literal(lit) => Some(lit.chars().collect()),
            Token::Param(_) => None,
        })
        .collect();
    let s: Vec<char> = requested.chars().collect();
    let n = s.len();

    // fin[t][p]: tokens[t..] match s[p..] exactly.
    let mut fin = vec![vec![false; n + 1]; tokens.len() + 1];
    fin[tokens.len()][n] = true;
    for t in (0..tokens.len()).rev() {
        match &literals[t] {
            Some(lit) => {
                for p in 0..=n {
                    let end = p + lit.len();
                    fin[t][p] = end <= n && s[p..end] == lit[..] && fin[t + 1][end];
                }
            }
            None => {
                // A param at `p` matches s[p..e] for any e in (p, next '/' or n]. Walking
                // right to left, `reach` is "some such e leaves a matchable rest".
                let mut reach = false;
                for p in (0..n).rev() {
                    reach = s[p] != '/' && (fin[t + 1][p + 1] || reach);
                    fin[t][p] = reach;
                }
            }
        }
    }
    if !fin[0][0] {
        return None;
    }

    let mut params = BTreeMap::new();
    let mut p = 0;
    for (t, token) in tokens.iter().enumerate() {
        match token {
            Token::Literal(_) => p += literals[t].as_ref().map_or(0, Vec::len),
            Token::Param(name) => {
                let limit = s[p..].iter().position(|c| *c == '/').map_or(n, |i| p + i);
                let end = (p + 1..=limit).rev().find(|&e| fin[t + 1][e])?;
                params.insert((*name).to_owned(), s[p..end].iter().collect());
                p = end;
            }
        }
    }
    Some(params)
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

/// Which route a call came through.
#[derive(Debug, Clone, Copy)]
enum Scope<'a> {
    Global,
    Table(&'a str),
    Record(&'a str, &'a str),
}

fn unauthenticated(request_id: String) -> SpApiError {
    SpApiError::new(401, HttpErrorCode::InvalidAccess, "Authentication required")
        .with_request_id(request_id)
}

/// Methods the bare `/{table}` handler serves itself.
const BARE_ROOT_ALLOW: &str = "GET, HEAD, POST";
/// Methods the bare `/{table}/{id}` handler serves itself.
const BARE_TABLE_ALLOW: &str = "GET, HEAD, PUT, PATCH, DELETE";

fn method_not_allowed(request_id: &str, allow: &str) -> SpApiError {
    SpApiError::from_package_status(405, request_id.to_owned())
        .expect("405 is mapped")
        .with_allow(allow)
}

fn function_not_found(function: &str, table: Option<&str>, request_id: &str) -> SpApiError {
    let message = match table {
        Some(table) => format!("Function '{function}' not found for table '{table}'"),
        None => format!("Function '{function}' not found"),
    };
    SpApiError::new(404, HttpErrorCode::ResourceNotFound, message)
        .with_request_id(request_id.to_owned())
}

/// Reads the body as JSON when it is JSON (or untyped); a malformed JSON body is the
/// `422` / `10004` envelope like the CRUD routes.
fn parse_body(headers: &HeaderMap, bytes: &Bytes, request_id: &str) -> Result<Value, SpApiError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Null);
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);
    let declared_json = content_type
        .as_deref()
        .is_some_and(|ct| ct.starts_with("application/json") || ct.contains("+json"));
    match serde_json::from_slice::<Value>(bytes) {
        Ok(value) => Ok(value),
        Err(_) if declared_json || content_type.is_none() => Err(SpApiError::new(
            422,
            HttpErrorCode::InvalidRequest,
            "Malformed JSON request body.",
        )
        .with_request_id(request_id.to_owned())),
        Err(_) => Ok(Value::Null),
    }
}

async fn dispatch(
    scope: Scope<'_>,
    requested: &str,
    rpc: &RpcRegistry,
    service: Inject<RecordService<ActiveRecordStore>>,
    meta: &MetaRegistry,
    request_id: String,
    principal: Option<AuthenticatedPrincipal>,
    request: Request,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let tenant = TenantId(header_str(request.headers(), &config.tenant_header).map(str::to_owned));
    let mut tenant = tenant;

    let table = match scope {
        Scope::Global => None,
        Scope::Table(table) | Scope::Record(table, _) => Some(table),
    };
    if let Some(table) = table {
        guard_reserved(table, config, &request_id)?;
    }
    let schema = table.and_then(|table| service.registry().get(table).ok().cloned());
    let resolved = match table {
        Some(table) if schema.is_some() => rpc.find_table(table, requested),
        Some(_) => None,
        None => rpc.find_global(requested),
    };

    if tenant.0.is_none()
        && let Some(param) = resolved
            .as_ref()
            .and_then(|r| r.function.tenant_query_param.as_deref())
        && let Ok(Query(pairs)) = Query::<BTreeMap<String, String>>::try_from_uri(request.uri())
        && let Some(value) = pairs.get(param).filter(|v| !v.is_empty())
    {
        tenant = TenantId(Some(value.clone()));
    }
    let tenant_enabled = config.enable_tenant_id || tenant.is_some();

    // 1. Authentication first. PHP's controller checks the table, tenant and function
    //    before `executeCustomFunction` authenticates, relying on the host's
    //    `middleware_map` (`'function' => ['auth:sanctum']`) to authenticate earlier.
    //    Without that, an unauthenticated caller could tell existing tables, tenant-scoped
    //    tables and registered functions apart. So unless the call names a public function
    //    of an existing table (or a public global function), it gets the same 401.
    let user = principal.map(|p| AuthUser { id: p.id });
    if user.is_none()
        && !resolved
            .as_ref()
            .is_some_and(|r| r.function.open_to_guests())
    {
        return Err(unauthenticated(request_id));
    }

    // 2. Then PHP's order: table (404), tenant context (422 / 10001), function (404).
    let schema = match (table, schema) {
        (Some(table), None) => {
            return Err(service
                .registry()
                .get(table)
                .expect_err("schema lookup already failed")
                .with_request_id(request_id));
        }
        (_, schema) => schema,
    };
    if let Some(schema) = &schema
        && tenant_enabled
        && schema.tenant_column.is_some()
        && !tenant.is_some()
    {
        return Err(SpApiError::new(
            422,
            HttpErrorCode::InvalidTenantId,
            "Tenant ID is required for tenant-scoped operation",
        )
        .with_request_id(request_id));
    }
    let resolved = resolved.ok_or_else(|| function_not_found(requested, table, &request_id))?;

    // 3. Permissions (PHP `executeCustomFunction`: `pmsName`, any one grants), through the
    //    same grant sources as tables (super admin, custom authorizer, permission service,
    //    the table's policy).
    if !resolved.function.pms_name.is_empty() {
        let principal = user
            .as_ref()
            .map(|u| AuthenticatedPrincipal { id: u.id.clone() })
            .ok_or_else(|| unauthenticated(request_id.clone()))?;
        let access = service.access();
        let granted = access.is_super_admin(&principal)
            || access
                .principal_has_any(
                    &principal,
                    &resolved.function.pms_name,
                    table.unwrap_or(""),
                    Action::Execute,
                    tenant.as_deref(),
                )
                .await
                .map_err(|e| e.with_request_id(request_id.clone()))?;
        if !granted {
            // PHP RecordService RPC dispatch: missing permission message.
            return Err(SpApiError::new(
                403,
                HttpErrorCode::PermissionDenied,
                "Insufficient permissions",
            )
            .with_request_id(request_id));
        }
    }

    // 4. Method.
    let method = request.method().clone();
    if !resolved.function.allows(&method) {
        return Err(SpApiError::new(
            405,
            HttpErrorCode::GeneralError,
            format!("Method '{method}' not allowed for this function"),
        )
        .with_allow(resolved.function.allow_header())
        .with_request_id(request_id));
    }

    // Request inputs.
    let query = Query::<BTreeMap<String, String>>::try_from_uri(request.uri())
        .map(|Query(q)| q)
        .map_err(|_| {
            SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                "Malformed query string.",
            )
            .with_request_id(request_id.clone())
        })?;
    let headers = request.headers().clone();
    let raw_body = match resolved.function.max_body_bytes {
        Some(limit) => {
            let field = resolved.function.body_limit_field.clone();
            let too_large = || {
                let message = "The request body is too large.";
                match &field {
                    Some(field) => SpApiError::validation(
                        message,
                        BTreeMap::from([(field.clone(), vec![message.to_owned()])]),
                    ),
                    None => SpApiError::new(422, HttpErrorCode::InvalidRequest, message),
                }
                .with_request_id(request_id.clone())
            };
            let declared = headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            if declared.is_some_and(|n| n > limit as u64) {
                return Err(too_large());
            }
            laravel::axum::body::to_bytes(request.into_body(), limit)
                .await
                .map_err(|_| too_large())?
        }
        None => Bytes::from_request(request, &()).await.map_err(|_| {
            SpApiError::new(
                422,
                HttpErrorCode::InvalidRequest,
                "Unreadable request body.",
            )
            .with_request_id(request_id.clone())
        })?,
    };
    let body = parse_body(&headers, &raw_body, &request_id)?;

    // Record scope: load the row as the caller before the handler runs: within its tenant
    // and, through `enforce_access`, its own-records restriction. A row the caller may not
    // reach is the same `404` as a missing one, and never reaches the handler.
    let (id, record) = match (scope, &schema) {
        (Scope::Record(table, raw_id), Some(schema)) => {
            let id = parse_path_id(raw_id, schema);
            let opts = WriteOptions::for_http(
                tenant_enabled,
                tenant.0.clone(),
                user.as_ref().map(|u| u.id.clone()),
            );
            let row = service
                .show(table, &id, &opts, false)
                .await
                .map_err(|e| e.with_request_id(request_id.clone()))?;
            let row = sanitize::sanitize_record(row, schema, service.registry());
            (Some(id), Some(row))
        }
        _ => (None, None),
    };

    let ctx = RpcContext {
        function: requested.to_owned(),
        params: resolved.params,
        table: table.map(str::to_owned),
        id,
        record,
        method,
        query,
        body,
        raw_body,
        headers,
        tenant,
        user,
        request_id: request_id.clone(),
        tenant_enabled,
        records: service,
    };

    if let Some(raw) = &resolved.function.raw_handler {
        let reply = raw(ctx)
            .await
            .map_err(|e| e.with_request_id(request_id.clone()))?;
        let mut response = ApiResponse::ok(Value::Null, request_id)
            .with_status(reply.status)
            .with_raw_body(reply.body);
        for (name, value) in reply.headers {
            response = response.with_header(name, value);
        }
        return Ok(response);
    }
    if let Some(reply_handler) = &resolved.function.reply_handler {
        let reply = reply_handler(ctx)
            .await
            .map_err(|e| e.with_request_id(request_id.clone()))?;
        let mut response = ApiResponse::ok(reply.data, request_id).with_meta_registry(meta);
        for (key, value) in reply.meta {
            response = response.with_meta(key, value);
        }
        for (name, value) in reply.headers {
            response = response.with_header(name, value);
        }
        return Ok(response);
    }
    let data = (resolved.function.handler)(ctx)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;
    Ok(ApiResponse::ok(data, request_id).with_meta_registry(meta))
}

fn principal_of(ext: Option<Extension<AuthenticatedPrincipal>>) -> Option<AuthenticatedPrincipal> {
    ext.map(|Extension(p)| p)
}

/// `ANY /{rpc_prefix}/{*function}`
pub async fn global(
    Params(function): Params<String>,
    rpc: Inject<RpcRegistry>,
    service: Inject<RecordService<ActiveRecordStore>>,
    meta: Inject<MetaRegistry>,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    request: Request,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    dispatch(
        Scope::Global,
        &function,
        &rpc,
        service,
        &meta,
        request_id,
        principal_of(principal),
        request,
        config,
    )
    .await
}

/// `ANY /{table}/{rpc_prefix}/{*function}`
pub async fn table(
    Params((table, function)): Params<(String, String)>,
    rpc: Inject<RpcRegistry>,
    service: Inject<RecordService<ActiveRecordStore>>,
    meta: Inject<MetaRegistry>,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    request: Request,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    dispatch(
        Scope::Table(&table),
        &function,
        &rpc,
        service,
        &meta,
        request_id,
        principal_of(principal),
        request,
        config,
    )
    .await
}

/// `ANY /{table}/{id}/{rpc_prefix}/{*function}`
pub async fn record(
    Params((table, id, function)): Params<(String, String, String)>,
    rpc: Inject<RpcRegistry>,
    service: Inject<RecordService<ActiveRecordStore>>,
    meta: Inject<MetaRegistry>,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    request: Request,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    dispatch(
        Scope::Record(&table, &id),
        &function,
        &rpc,
        service,
        &meta,
        request_id,
        principal_of(principal),
        request,
        config,
    )
    .await
}

// ---------------------------------------------------------------------------
// `rpc_prefix == ""`: functions share paths with CRUD, so one handler per path shape
// decides. Static routes (`/{table}/upsert`, `/{table}/bulk[/...]`,
// `/{table}/{id}/restore`, `/{table}/{id}/force`) are matched by the router first and never
// reach these handlers, matching PHP's exclusions of `upsert`, `bulk`, `restore`, `force`.
// ---------------------------------------------------------------------------

async fn json_body(request: Request) -> Result<Json<Value>, JsonRejection> {
    Json::<Value>::from_request(request, &()).await
}

/// `ANY /{segment}` without a prefix: a global function named `segment`, else
/// `GET` list / `POST` create on table `segment`.
pub async fn bare_root(
    Params(segment): Params<String>,
    rpc: Inject<RpcRegistry>,
    service: Inject<RecordService<ActiveRecordStore>>,
    meta: Inject<MetaRegistry>,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    request: Request,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id.clone());
    if rpc.find_global(&segment).is_some() {
        return dispatch(
            Scope::Global,
            &segment,
            &rpc,
            service,
            &meta,
            request_id,
            principal_of(principal),
            request,
            config,
        )
        .await;
    }
    match *request.method() {
        Method::GET | Method::HEAD => {
            records::index(
                &segment,
                &service,
                &meta,
                request.headers(),
                request.uri(),
                request_id,
                principal.as_ref().map(|Extension(p)| p),
                config,
            )
            .await
        }
        Method::POST => {
            let headers = request.headers().clone();
            let body = json_body(request).await;
            records::create(
                Params(segment),
                service,
                meta,
                headers,
                req_id,
                principal,
                body,
                config,
            )
            .await
        }
        _ => Err(method_not_allowed(&request_id, BARE_ROOT_ALLOW)),
    }
}

/// `ANY /{table}/{segment}` without a prefix: a global function `table/segment`, else a
/// table function `segment` (never a numeric id), else `GET` show / `PUT` update /
/// `PATCH` patch / `DELETE` delete of record `segment`.
pub async fn bare_table(
    Params((table, segment)): Params<(String, String)>,
    rpc: Inject<RpcRegistry>,
    service: Inject<RecordService<ActiveRecordStore>>,
    meta: Inject<MetaRegistry>,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    request: Request,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id.clone());
    let full = format!("{table}/{segment}");
    if rpc.find_global(&full).is_some() {
        return dispatch(
            Scope::Global,
            &full,
            &rpc,
            service,
            &meta,
            request_id,
            principal_of(principal),
            request,
            config,
        )
        .await;
    }
    let numeric = segment.bytes().all(|b| b.is_ascii_digit());
    if !numeric && rpc.find_table(&table, &segment).is_some() {
        return dispatch(
            Scope::Table(&table),
            &segment,
            &rpc,
            service,
            &meta,
            request_id,
            principal_of(principal),
            request,
            config,
        )
        .await;
    }

    let headers = request.headers().clone();
    let params = Params((table, segment));
    match request.method().clone() {
        Method::GET | Method::HEAD => {
            let uri = request.uri().clone();
            records::show(
                params, service, meta, headers, uri, req_id, principal, config,
            )
            .await
        }
        Method::PUT => {
            let body = json_body(request).await;
            records::update(
                params, service, meta, headers, req_id, principal, body, config,
            )
            .await
        }
        Method::PATCH => {
            let body = json_body(request).await;
            records::patch(
                params, service, meta, headers, req_id, principal, body, config,
            )
            .await
        }
        Method::DELETE => {
            records::delete(params, service, meta, headers, req_id, principal, config).await
        }
        _ => Err(method_not_allowed(&request_id, BARE_TABLE_ALLOW)),
    }
}

/// `ANY /{table}/{segment}/{*rest}` without a prefix: a global function
/// `table/segment/rest`, else a table function `segment/rest`, else the record function
/// `rest` on record `segment`.
pub async fn bare_record(
    Params((table, segment, rest)): Params<(String, String, String)>,
    rpc: Inject<RpcRegistry>,
    service: Inject<RecordService<ActiveRecordStore>>,
    meta: Inject<MetaRegistry>,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    request: Request,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    let principal = principal_of(principal);
    let full = format!("{table}/{segment}/{rest}");
    if rpc.find_global(&full).is_some() {
        return dispatch(
            Scope::Global,
            &full,
            &rpc,
            service,
            &meta,
            request_id,
            principal,
            request,
            config,
        )
        .await;
    }
    let table_level = format!("{segment}/{rest}");
    if segment != "upsert" && segment != "bulk" && rpc.find_table(&table, &table_level).is_some() {
        return dispatch(
            Scope::Table(&table),
            &table_level,
            &rpc,
            service,
            &meta,
            request_id,
            principal,
            request,
            config,
        )
        .await;
    }
    dispatch(
        Scope::Record(&table, &segment),
        &rest,
        &rpc,
        service,
        &meta,
        request_id,
        principal,
        request,
        config,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(params: Option<BTreeMap<String, String>>) -> Option<Vec<(String, String)>> {
        params.map(|p| p.into_iter().collect())
    }

    #[test]
    fn patterns_bind_whole_and_partial_segments() {
        assert_eq!(
            names(match_pattern("reports/{year}", "reports/2026")),
            Some(vec![("year".into(), "2026".into())])
        );
        assert_eq!(
            names(match_pattern("export-{format}", "export-csv")),
            Some(vec![("format".into(), "csv".into())])
        );
        assert_eq!(
            names(match_pattern("{a}/x/{b}", "1/x/2")),
            Some(vec![("a".into(), "1".into()), ("b".into(), "2".into())])
        );
        assert!(match_pattern("reports/{year}", "reports/2026/q1").is_none());
        assert!(match_pattern("reports/{year}", "reports/").is_none());
        assert!(match_pattern("reports", "reports/2026").is_none());
    }

    #[test]
    fn patterns_capture_greedily_like_the_php_regex() {
        // `([^/]+)-([^/]+)` on `a-b-c`: the first group is greedy, so it takes `a-b`.
        assert_eq!(
            names(match_pattern("{x}-{y}", "a-b-c")),
            Some(vec![("x".into(), "a-b".into()), ("y".into(), "c".into())])
        );
        assert_eq!(
            names(match_pattern("{a}-{b}-{c}-{d}!", "w-x-y-z!")),
            Some(vec![
                ("a".into(), "w".into()),
                ("b".into(), "x".into()),
                ("c".into(), "y".into()),
                ("d".into(), "z".into()),
            ])
        );
        // Multi-byte characters are captured whole.
        assert_eq!(
            names(match_pattern("r/{name}", "r/café")),
            Some(vec![("name".into(), "café".into())])
        );
    }

    #[test]
    fn adversarial_names_do_not_backtrack_super_linearly() {
        // Four params separated only by literals, and a final literal that never matches:
        // a backtracking matcher tries O(n^4) splits of the name.
        let pattern = "{a}-{b}-{c}-{d}!";
        let name = "a-".repeat(MAX_FUNCTION_NAME_LEN / 2);
        assert!(name.len() <= MAX_FUNCTION_NAME_LEN);
        let started = std::time::Instant::now();
        assert!(match_pattern(pattern, &name).is_none());
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "match took {elapsed:?}"
        );

        // Over-long names are never matched (or scanned).
        let too_long = format!("{}!", "a-".repeat(MAX_FUNCTION_NAME_LEN));
        assert!(match_pattern(pattern, &too_long).is_none());
        let mut reg = RpcRegistry::default();
        reg.register_global("{x}", RpcFunction::new(|_| async { Ok(Value::Null) }));
        assert!(reg.find_global("short").is_some());
        assert!(
            reg.find_global(&"a".repeat(MAX_FUNCTION_NAME_LEN + 1))
                .is_none()
        );
    }

    #[test]
    fn exact_names_win_over_patterns_and_reregistering_replaces() {
        let tag = |t: &'static str| RpcFunction::new(move |_| async move { Ok(Value::from(t)) });
        let mut reg = RpcRegistry::default();
        reg.register_global("reports/{year}", tag("pattern"));
        reg.register_global("reports/latest", tag("exact"));
        reg.register_global("reports/latest", tag("exact").public(true));
        assert_eq!(reg.global_names().count(), 2);
        let exact = reg.find_global("reports/latest").unwrap();
        assert!(exact.function.is_public());
        assert!(exact.params.is_empty());
        assert_eq!(
            reg.find_global("reports/2026").unwrap().params["year"],
            "2026"
        );
        assert!(reg.find_global("").is_none());
        assert!(reg.find_table("posts", "reports/2026").is_none());
    }

    #[test]
    fn head_counts_as_get_for_method_checks() {
        let f = RpcFunction::new(|_| async { Ok(Value::Null) }).methods([Method::GET]);
        assert!(f.allows(&Method::HEAD));
        assert!(!f.allows(&Method::POST));
    }
}
