//! `openapi` module (SPAPI-35, feature `openapi`): the live OpenAPI 3.1 document, `llms.txt`,
//! the Scalar `/api-docs` page and the `export-openapi` command.
//!
//! Port of sp-laravel-api `OpenApiService` (+ `OpenApiDocumentBuilder`,
//! `OpenApiContributionService`) and the `routes/web.php` docs routes. PHP is the contract
//! owner and the JS `typegen` the consumer (`{Name}Read` / `{Name}Write` component schemas
//! named by [`schema_name`], `required` = non-nullable columns, every table served at
//! `/{api}/{table}`); deviations are listed in `docs/rust/api-rust/modules-and-cli.md`.
//!
//! The document is built from the same registries the routes use (the [`TableRegistry`], the
//! [`RpcRegistry`], the [`AccessControl`] and the settings), so it describes the routes that
//! exist: a built-in table is in it only when its module is enabled, a table's disabled
//! endpoints are absent, and a table named like a reserved route prefix (`docs`, `mcp`, the RPC
//! prefix) is skipped because its routes answer `404`.
//!
//! What it never contains: hidden columns (not even write-only ones like a webhook `secret`),
//! `deleted_at`, row data, tenant ids, filesystem paths or environment values other than the
//! public server URL.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::auth::{AccessControl, Action};
use crate::config::{SpApiDocsConfig, SpRecordConfig};
use crate::error::HttpErrorCode;
use crate::http::router::is_reserved;
use crate::modules::rpc::{RpcFunction, RpcRegistry};
use crate::query::catalog::{DbDialect, FilterOperatorCatalog};
use crate::schema::{ColumnDef, ColumnType, IdType, TableRegistry, TableSchema};

pub mod commands;
pub mod contributions;
pub mod docs_ui;
pub mod fs;
pub mod http;

pub use contributions::{OpenApiContributions, OpenApiDocumentBuilder, OpenApiDocumentContributor};

/// `Content-Type` of `/docs/openapi.json` (PHP).
pub const OPENAPI_CONTENT_TYPE: &str = "application/vnd.oai.openapi+json; charset=utf-8";
/// `Content-Type` of `/docs/llms.txt` and `/docs/llms.mdx` (PHP).
pub const LLMS_CONTENT_TYPE: &str = "text/markdown; charset=utf-8";
/// The OpenAPI version the document declares.
pub const OPENAPI_VERSION: &str = "3.1.0";

#[derive(Debug, thiserror::Error)]
pub enum OpenApiError {
    /// A contribution broke a rule (PHP `OpenApiContributionException`).
    #[error("{0}")]
    Contribution(String),
}

/// What the document needs from the configuration.
#[derive(Debug, Clone)]
pub struct OpenApiSettings {
    pub app_name: String,
    /// `servers[0].url`; empty omits `servers`.
    pub server_url: String,
    /// `api_prefix` without surrounding slashes.
    pub api_prefix: String,
    /// `rpc_prefix` without surrounding slashes; empty mounts functions next to the tables.
    pub rpc_prefix: String,
    pub tenant_enabled: bool,
    pub tenant_header: String,
    pub default_per_page: u32,
    pub per_page_max: u32,
    pub bulk_operations: bool,
    pub bulk_max: u32,
    pub max_depth: u32,
    pub skip_total_default: bool,
    /// PHP `api_docs.login_api`: a request to this path stores the token in an export.
    pub login_api: String,
    pub access_token_key: String,
    /// Default file of `export-openapi`.
    pub export_output: String,
}

impl Default for OpenApiSettings {
    fn default() -> Self {
        Self {
            app_name: "API".to_owned(),
            server_url: String::new(),
            api_prefix: "api/v1".to_owned(),
            rpc_prefix: "rpc".to_owned(),
            tenant_enabled: false,
            tenant_header: "X-Tenant-ID".to_owned(),
            default_per_page: 25,
            per_page_max: 10_000,
            bulk_operations: true,
            bulk_max: 1_000,
            max_depth: 10,
            skip_total_default: false,
            login_api: "/v1/auth/login".to_owned(),
            access_token_key: "access_token".to_owned(),
            export_output: "openapi-schema.json".to_owned(),
        }
    }
}

impl OpenApiSettings {
    pub fn from_config(
        record: &SpRecordConfig,
        docs: &SpApiDocsConfig,
        app_name: &str,
        app_url: &str,
    ) -> Self {
        let server_url = docs
            .server_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(app_url);
        Self {
            app_name: app_name.to_owned(),
            server_url: server_url.trim_end_matches('/').to_owned(),
            api_prefix: record.api_prefix.trim_matches('/').to_owned(),
            rpc_prefix: record.rpc_prefix.trim_matches('/').to_owned(),
            tenant_enabled: record.enable_tenant_id,
            tenant_header: record.tenant_header.clone(),
            default_per_page: record.default_per_page,
            per_page_max: record.per_page_max,
            bulk_operations: record.bulk_operations,
            bulk_max: record.bulk_max,
            max_depth: record.max_depth,
            skip_total_default: record.skip_total_default,
            login_api: docs.login_api.clone(),
            access_token_key: docs.access_token_key.clone(),
            export_output: docs.export_output.clone(),
        }
    }
}

/// PHP `OpenApiService::schemaName()`: `str_replace(['-', ' '], '_', ucwords(strtolower($table)))`,
/// with any other character outside `[A-Za-z0-9._]` also made `_` (component names are
/// restricted). The JS `typegen` derives table names from this exact function.
pub fn schema_name(table: &str) -> String {
    let mut out = String::with_capacity(table.len());
    let mut start = true;
    for c in table.to_lowercase().chars() {
        let upper = if start {
            c.to_uppercase().next().unwrap_or(c)
        } else {
            c
        };
        start = c.is_whitespace();
        out.push(match upper {
            c if c.is_ascii_alphanumeric() || c == '.' || c == '_' => c,
            _ => '_',
        });
    }
    out
}

/// `ucwords(str_replace('_', ' ', $table))`: the tag (and Bruno/Postman folder) of a table.
fn tag_name(table: &str) -> String {
    let mut out = String::with_capacity(table.len());
    let mut start = true;
    for c in table.chars() {
        let c = if c == '_' { ' ' } else { c };
        if start {
            out.extend(c.to_uppercase());
        } else {
            out.push(c);
        }
        start = c.is_whitespace();
    }
    out
}

/// `listSpAuditLogs`-style identifier part.
fn pascal(text: &str) -> String {
    let mut out = String::new();
    let mut upper = true;
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            if upper {
                out.push(c.to_ascii_uppercase());
            } else {
                out.push(c);
            }
            upper = false;
        } else {
            upper = true;
        }
    }
    out
}

fn schema_ref(name: &str) -> Value {
    json!({ "$ref": format!("#/components/schemas/{name}") })
}

fn param_ref(name: &str) -> Value {
    json!({ "$ref": format!("#/components/parameters/{name}") })
}

fn response_ref(name: &str) -> Value {
    json!({ "$ref": format!("#/components/responses/{name}") })
}

fn header_ref(name: &str) -> Value {
    json!({ "$ref": format!("#/components/headers/{name}") })
}

/// The live OpenAPI document (`/docs/openapi.json`), `llms.txt` and export source.
#[derive(Clone)]
pub struct OpenApiService {
    tables: TableRegistry,
    rpc: RpcRegistry,
    access: AccessControl,
    settings: OpenApiSettings,
    contributions: OpenApiContributions,
    contributors: Vec<contributions::ContributorHandle>,
}

impl std::fmt::Debug for OpenApiService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenApiService")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl OpenApiService {
    pub fn new(
        tables: TableRegistry,
        rpc: RpcRegistry,
        access: AccessControl,
        settings: OpenApiSettings,
    ) -> Self {
        Self {
            tables,
            rpc,
            access,
            settings,
            contributions: OpenApiContributions::default(),
            contributors: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_contributions(mut self, contributions: OpenApiContributions) -> Self {
        self.contributions = contributions;
        self
    }

    #[must_use]
    pub fn with_contributor(mut self, contributor: Arc<dyn OpenApiDocumentContributor>) -> Self {
        self.contributors.push(contributor);
        self
    }

    pub fn settings(&self) -> &OpenApiSettings {
        &self.settings
    }

    /// PHP `OpenApiService::generateInternal()`. Deterministic: same registries, same bytes.
    pub fn generate(&self) -> Result<Value, OpenApiError> {
        let document = Generator::new(self).document();
        contributions::apply(document, &self.contributions, &self.contributors)
    }

    /// PHP `OpenApiService::generateLlmMdx()` (`/docs/llms.txt`, `/docs/llms.mdx`): a short
    /// agent contract pointing at the OpenAPI document. Counts only; no table or column names.
    pub fn generate_llms(&self) -> String {
        let s = &self.settings;
        let api = &s.api_prefix;
        let open_api_path = join_path(api, "docs/openapi.json");
        let open_api_url = md_url(&if s.server_url.is_empty() {
            open_api_path
        } else {
            format!("{}{open_api_path}", s.server_url)
        });
        let global_rpc = if s.rpc_prefix.is_empty() {
            join_path(api, "{functionName}")
        } else {
            join_path(api, &format!("{}/{{functionName}}", s.rpc_prefix))
        };
        let table_rpc = if s.rpc_prefix.is_empty() {
            join_path(api, "{table}/{functionName}")
        } else {
            join_path(api, &format!("{{table}}/{}/{{functionName}}", s.rpc_prefix))
        };
        let tables = self.exposed_tables().count();
        let functions = self.rpc.global_names().count();
        let tenant = if s.tenant_enabled {
            format!(
                "- Tenant header: {} (required on tenant-scoped tables)\n",
                md_code(&s.tenant_header)
            )
        } else {
            String::new()
        };
        let base = join_path(api, "{table}");
        format!(
            "# {name} API Agent Contract\n\n\
This API is private/internal. Prefer OpenAPI as the source of truth.\n\n\
## OpenAPI\n\n\
- Schema URL: {open_api_url}\n\
- Content-Type: application/vnd.oai.openapi+json\n\
- Auth: Bearer token\n\
{tenant}\n\
## Key Notes\n\n\
- OpenAPI schema is the only source of truth for modules, fields, and relationships.\n\
- Do not duplicate or hardcode relationship details from this document.\n\
- If OpenAPI and any prose differ, always follow OpenAPI.\n\n\
## Endpoint Patterns\n\n\
- List: GET {base}\n\
- Detail: GET {base}/{{id}}\n\
- Create: POST {base}\n\
- Update: PUT|PATCH {base}/{{id}}\n\
- Delete: DELETE {base}/{{id}}\n\
- Global RPC: {global_rpc}\n\
- Table RPC: {table_rpc}\n\n\
## Runtime Snapshot\n\n\
- Configured tables: {tables}\n\
- Configured global functions: {functions}\n\n\
## Agent Rules\n\n\
- Do not invent fields or endpoints.\n\
- Generate frontend types and API clients from the OpenAPI schema URL.\n\
- Use error_code and message from API responses for UI handling.\n\
- Pagination is cursor based: pass `meta.cursor` back verbatim.\n\
- Respect tenant header and auth on every request.\n",
            name = md_inline(&s.app_name),
        )
    }

    /// Tables that have routes: every registered table except one named like a reserved prefix.
    fn exposed_tables(&self) -> impl Iterator<Item = &TableSchema> {
        let rpc_prefix = self.settings.rpc_prefix.clone();
        self.tables.tables().filter(move |t| {
            !t.name.is_empty() && !is_reserved(&t.name, &rpc_prefix) && !t.name.contains('/')
        })
    }
}

/// Config text for one line of Markdown: control characters (newlines included) become spaces
/// and Markdown/HTML punctuation is backslash-escaped, so a value cannot start a heading,
/// open a link or inject markup.
fn md_inline(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.push(' ');
        } else if "\\`*_[]<>#|~&".contains(c) {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out.trim().to_owned()
}

/// Config text as an inline code span (header names such as `X-Tenant_ID` stay verbatim, as
/// in PHP): control characters become spaces and backticks are dropped, so the span cannot end
/// early.
fn md_code(text: &str) -> String {
    let clean: String = text
        .chars()
        .filter(|c| *c != '`')
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("`{}`", clean.trim())
}

/// A URL for one line of Markdown: whitespace, control characters and the characters that
/// open a link, tag or code span are percent-encoded (an ordinary URL is unchanged).
fn md_url(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for c in url.chars() {
        if c.is_control() || c.is_whitespace() || "<>[]()`\\*|".contains(c) {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn join_path(api: &str, tail: &str) -> String {
    if api.is_empty() {
        format!("/{tail}")
    } else {
        format!("/{api}/{tail}")
    }
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

struct Generator<'a> {
    svc: &'a OpenApiService,
    s: &'a OpenApiSettings,
    paths: BTreeMap<String, Map<String, Value>>,
    operation_ids: BTreeSet<String>,
    schema_names: BTreeMap<String, String>,
}

impl<'a> Generator<'a> {
    fn new(svc: &'a OpenApiService) -> Self {
        // Distinct component names even when two tables normalise to the same name.
        let mut taken = BTreeSet::new();
        let mut schema_names = BTreeMap::new();
        for table in svc.exposed_tables() {
            let mut name = schema_name(&table.name);
            while taken.contains(&name) {
                name.push('_');
            }
            taken.insert(name.clone());
            schema_names.insert(table.name.clone(), name);
        }
        Self {
            svc,
            s: &svc.settings,
            paths: BTreeMap::new(),
            operation_ids: BTreeSet::new(),
            schema_names,
        }
    }

    fn document(mut self) -> Value {
        let mut schemas = self.shared_schemas();
        let tables: Vec<&TableSchema> = self.svc.exposed_tables().collect();
        for table in &tables {
            let name = self.schema_names[&table.name].clone();
            schemas.insert(name.clone(), self.table_schema(table, TableView::Full));
            schemas.insert(
                format!("{name}Read"),
                self.table_schema(table, TableView::Read),
            );
            schemas.insert(
                format!("{name}Write"),
                self.table_schema(table, TableView::Write),
            );
        }
        for table in &tables {
            self.table_paths(table);
        }
        self.rpc_paths();
        let tags = self.tags(&tables);

        let paths: Map<String, Value> = std::mem::take(&mut self.paths)
            .into_iter()
            .map(|(path, ops)| (path, Value::Object(ops)))
            .collect();

        let mut document = Map::new();
        document.insert("openapi".into(), json!(OPENAPI_VERSION));
        document.insert(
            "info".into(),
            json!({
                "title": format!("{} - API Documentation", self.s.app_name),
                "version": crate::CRATE_VERSION,
                "description": self.description(),
            }),
        );
        if !self.s.server_url.is_empty() {
            document.insert(
                "servers".into(),
                json!([{ "url": self.s.server_url, "description": "Primary API server" }]),
            );
        }
        document.insert("tags".into(), Value::Array(tags));
        document.insert("paths".into(), Value::Object(paths));
        document.insert(
            "components".into(),
            json!({
                "schemas": schemas,
                "parameters": self.shared_parameters(),
                "headers": shared_headers(),
                "responses": shared_responses(),
                "securitySchemes": {
                    "bearerAuth": {
                        "type": "http",
                        "scheme": "bearer",
                        "bearerFormat": "JWT",
                        "description": "Use `Authorization: Bearer <token>`.",
                    }
                },
            }),
        );
        document.insert("security".into(), json!([{ "bearerAuth": [] }]));
        document.insert(
            "x-sp-pagination".into(),
            json!({
                "mode": "cursor",
                "default_per_page": self.s.default_per_page,
                "max_per_page": self.s.per_page_max,
                "skip_total_default": self.s.skip_total_default,
            }),
        );
        document.insert(
            "x-sp-tenant".into(),
            json!({ "enabled": self.s.tenant_enabled, "header": self.s.tenant_header }),
        );
        document.insert("x-sp-filter-operators".into(), filter_operators());
        Value::Object(document)
    }

    // ---- shared components -------------------------------------------------

    fn shared_schemas(&self) -> Map<String, Value> {
        let mut out = Map::new();
        let codes: Vec<u16> = ERROR_CODES.iter().map(|(code, _, _)| *code).collect();
        out.insert(
            "ErrorEnvelope".into(),
            json!({
                "type": "object",
                "description": "Every error response. Branch on `error_code`, not on `message`.",
                "properties": {
                    "success": { "type": "boolean", "const": false },
                    "error_code": { "type": "integer", "enum": codes },
                    "message": { "type": "string" },
                    "errors": {
                        "type": "object",
                        "description": "Field -> messages on `422`; `current_record` (the stored row) on `409`; `retry_after_seconds` on `429`.",
                        "properties": {
                            "current_record": { "type": "object" },
                            "retry_after_seconds": { "type": "integer" },
                        },
                        "additionalProperties": { "type": "array", "items": { "type": "string" } },
                    },
                    "meta": { "$ref": "#/components/schemas/ResponseMeta" },
                },
                "required": ["success", "error_code", "message", "meta"],
            }),
        );
        out.insert(
            "ResponseMeta".into(),
            json!({
                "type": "object",
                "properties": {
                    "request_id": { "type": "string", "description": "Echo of `X-Request-ID` (generated when absent)." },
                    "timestamp": { "type": "string", "format": "date-time" },
                },
                "required": ["request_id"],
            }),
        );
        out.insert(
            "ListMeta".into(),
            json!({
                "type": "object",
                "description": "Cursor pagination metadata. Pass `cursor` back verbatim (an opaque token when paging on a non-key column).",
                "properties": {
                    "request_id": { "type": "string" },
                    "timestamp": { "type": "string", "format": "date-time" },
                    "cursor": { "type": ["string", "null"], "description": "Token of the last row on the page (alias of `next_cursor`)." },
                    "next_cursor": { "type": ["string", "null"] },
                    "prev_cursor": { "type": ["string", "null"], "description": "Token of the first row on the page." },
                    "direction": { "type": "string", "enum": ["next", "prev"] },
                    "cursor_column": { "type": "string", "description": "The column the list pages on (follows `sortby`)." },
                    "total": { "type": "integer", "description": "Omitted when no total was computed (`total=false`)." },
                    "first_cursor": { "type": ["string", "null"], "description": "Always null (kept for wire parity)." },
                    "last_cursor": { "type": ["string", "null"], "description": "`cursor=<last_cursor>&direction=next` opens the last page." },
                },
                "required": ["request_id", "cursor", "next_cursor", "prev_cursor", "direction", "cursor_column"],
            }),
        );
        out
    }

    fn shared_parameters(&self) -> Map<String, Value> {
        let mut p = Map::new();
        let query = |name: &str, description: String, schema: Value| json!({ "name": name, "in": "query", "required": false, "description": description, "schema": schema });
        p.insert("TenantHeader".into(), json!({
            "name": self.s.tenant_header, "in": "header", "required": true,
            "description": "Tenant scope. Required (`422` otherwise) on tenant-scoped tables; scopes queries, includes, bulk operations and caches.",
            "schema": { "type": "string" },
        }));
        p.insert("IfMatch".into(), json!({
            "name": "If-Match", "in": "header", "required": false,
            "description": "Optimistic concurrency on tables with a version column: the row version (optionally quoted). A stale version answers `409` / `10016` with `errors.current_record`.",
            "schema": { "type": "string" },
        }));
        p.insert("RequestId".into(), json!({
            "name": "X-Request-ID", "in": "header", "required": false,
            "description": "Correlation id (letters, digits, `-_.:`, up to 128 characters); generated when absent or invalid. Echoed in `meta.request_id` and the response header.",
            "schema": { "type": "string", "maxLength": 128 },
        }));
        p.insert("Select".into(), query("select", "Comma-separated columns to return; `*` for all. Embed relations with parentheses: `relation(cols)`, nested up to the configured depth.".into(), json!({ "type": "string", "example": "*" })));
        p.insert(
            "With".into(),
            query(
                "with",
                "Relations to embed (alias of relation entries in `select`).".into(),
                json!({ "type": "string" }),
            ),
        );
        p.insert(
            "Order".into(),
            query(
                "order",
                "Sort direction.".into(),
                json!({ "type": "string", "enum": ["asc", "desc"], "default": "desc" }),
            ),
        );
        p.insert(
            "Distinct".into(),
            query(
                "distinct",
                "Return distinct rows.".into(),
                json!({ "type": "boolean", "default": false }),
            ),
        );
        p.insert(
            "Trashed".into(),
            query(
                "trashed",
                "Soft-deleted rows: `with` (include) or `only`; default excludes them.".into(),
                json!({ "type": "string", "enum": ["with", "only"] }),
            ),
        );
        p.insert("Aggregate".into(), query("aggregate", "Aggregates instead of rows: comma-separated `count`, `sum:column`, `avg:column`, `min:column`, `max:column`.".into(), json!({ "type": "string", "example": "count,sum:total" })));
        p.insert(
            "GroupBy".into(),
            query(
                "group_by",
                "Comma-separated columns to group the `aggregate` by.".into(),
                json!({ "type": "string" }),
            ),
        );
        p.insert(
            "Cursor".into(),
            query(
                "cursor",
                "Cursor from the previous page's `meta.cursor` (`0` or absent: first page).".into(),
                json!({ "type": "string" }),
            ),
        );
        p.insert(
            "Direction".into(),
            query(
                "direction",
                "Cursor direction; only used with `cursor`.".into(),
                json!({ "type": "string", "enum": ["next", "prev"], "default": "next" }),
            ),
        );
        p.insert(
            "CursorColumn".into(),
            query(
                "cursor_column",
                "Column to page on; defaults to the sort column.".into(),
                json!({ "type": "string" }),
            ),
        );
        p.insert("PerPage".into(), query("per_page", format!("Rows per page (default {}, max {}).", self.s.default_per_page, self.s.per_page_max), json!({ "type": "integer", "minimum": 1, "maximum": self.s.per_page_max, "default": self.s.default_per_page })));
        p.insert("Total".into(), query("total", "Include the total count (`X-Total-Count`, `meta.total`). `total=false` skips the count query; non-boolean values such as `total=gte.100` are ordinary column filters.".into(), json!({ "type": "boolean", "default": !self.s.skip_total_default })));
        p.insert("SkipTotal".into(), json!({ "name": "skip_total", "in": "query", "required": false, "deprecated": true, "description": "Legacy alias for `total=false`.", "schema": { "type": "boolean", "default": self.s.skip_total_default } }));
        p.insert("MatchOn".into(), json!({ "name": "match_on", "in": "query", "required": true, "description": "Comma-separated columns that identify an existing row.", "schema": { "type": "string", "example": "sku,name" } }));
        p
    }

    fn description(&self) -> String {
        let operators = FilterOperatorCatalog::all_operators()
            .iter()
            .map(|op| format!("`{}`", op.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        let codes = ERROR_CODES
            .iter()
            .map(|(code, name, meaning)| format!("- `{code}` ({name}): {meaning}"))
            .collect::<Vec<_>>()
            .join("\n");
        let tenant = if self.s.tenant_enabled {
            format!(
                "Send `{}: <tenant-id>` on tenant-scoped tables; records are filtered by their tenant column and a missing header answers `422`.",
                self.s.tenant_header
            )
        } else {
            "Tenancy is disabled for this API.".to_owned()
        };
        format!(
            "Config-driven CRUD API: every table is served at one endpoint pattern with filtering, relation embedding, cursor pagination, bulk operations and custom RPC functions.\n\n\
## Authentication\n\n\
Operations document their requirement (`security` and `x-sp-auth`). Public operations need no token; all others need `Authorization: Bearer <token>` (`401` / `10002` without one, `403` / `10008` when the caller lacks permission).\n\n\
## Envelope\n\n\
Every response is `{{ success, error_code, message, data, meta }}` with `meta.request_id`; errors add `errors`. Branch on `error_code`:\n\n{codes}\n\n\
## Tenancy\n\n{tenant}\n\n\
## Filtering\n\n\
Filters are top-level query parameters `{{column}}={{operator}}.{{value}}` (for example `status=eq.PAID`, `total=between.100,1000`, `id=in.(5,6,9)`); `not.<operator>` negates, `any`/`all` modify list values (`name=like(any).{{ACME,SHOP}}`) and `and=(...)` / `or=(...)` group conditions. Operators: {operators}. Operators a database does not support answer `422`. Hidden columns cannot be filtered, sorted, aggregated or paged on.\n\n\
## Pagination\n\n\
Cursor only: `per_page` (max {max}), `cursor`, `direction`, `cursor_column`. The response carries `meta.cursor`, `meta.next_cursor`, `meta.prev_cursor`, `meta.last_cursor` and the headers `X-Cursor` (next cursor, empty when none) and `X-Total-Count`.\n\n\
## Writes\n\n\
Unknown payload fields answer `422`. `If-Match` guards tables with a version column (`409` / `10016` on a stale version, with `errors.current_record`). Bulk routes accept at most {bulk_max} items (`413` on the mixed `/bulk` route, `422` on the typed ones).\n",
            max = self.s.per_page_max,
            bulk_max = self.s.bulk_max,
        )
    }

    // ---- tables ------------------------------------------------------------

    fn column_schema(&self, def: &ColumnDef, table: &TableSchema) -> Value {
        let mut schema = match def.col_type {
            ColumnType::Integer => json!({ "type": "integer", "format": "int32" }),
            ColumnType::BigInt => json!({ "type": "integer", "format": "int64" }),
            ColumnType::Float => json!({ "type": "number", "format": "double" }),
            ColumnType::Decimal => json!({ "type": "number", "format": "decimal" }),
            ColumnType::Boolean => json!({ "type": "boolean" }),
            ColumnType::String | ColumnType::Text => json!({ "type": "string" }),
            ColumnType::Date => json!({ "type": "string", "format": "date" }),
            ColumnType::DateTime => json!({ "type": "string", "format": "date-time" }),
            ColumnType::Uuid => json!({ "type": "string", "format": "uuid" }),
            ColumnType::Json => json!({ "type": "object" }),
        };
        if table.primary_key == def.name && table.id_type == IdType::Uuid {
            schema = json!({ "type": "string", "format": "uuid" });
        }
        if def.nullable
            && table.primary_key != def.name
            && let Some(Value::String(t)) = schema.get("type").cloned()
        {
            schema["type"] = json!([t, "null"]);
            // 3.1 expresses nullability in the type array; the PHP contract (3.0.3) used
            // `nullable`. Keep both so 3.0-style readers still see the flag.
            schema["nullable"] = json!(true);
        }
        schema
    }

    fn table_schema(&self, table: &TableSchema, view: TableView) -> Value {
        let mut properties = Map::new();
        let mut required: Vec<String> = Vec::new();
        for (name, def) in &table.columns {
            if table.is_hidden_column(name) {
                continue;
            }
            let timestamp = matches!(name.as_str(), "created_at" | "updated_at");
            match view {
                TableView::Full => {}
                TableView::Read => {
                    if timestamp {
                        continue;
                    }
                }
                TableView::Write => {
                    let server_managed = timestamp
                        || (table.userstamps
                            && matches!(name.as_str(), "created_by" | "updated_by"))
                        || table.version_column.as_deref() == Some(name.as_str())
                        || (self.s.tenant_enabled
                            && table.tenant_column.as_deref() == Some(name.as_str()))
                        || (*name == table.primary_key && table.id_type == IdType::Integer);
                    if server_managed {
                        continue;
                    }
                }
            }
            let mut property = self.column_schema(def, table);
            if view == TableView::Write && def.read_only {
                property["readOnly"] = json!(true);
                property["description"] = json!("Server-computed: sending it is ignored.");
            }
            properties.insert(name.clone(), property);
            if !def.nullable
                && !matches!(name.as_str(), "id" | "created_at" | "updated_at")
                && *name != table.primary_key
            {
                required.push(name.clone());
            }
        }
        let relations: Vec<String> = table.relations.keys().map(|r| format!("`{r}`")).collect();
        let note = match view {
            TableView::Full => format!(
                "Schema for table `{}` (excludes soft delete and hidden columns).",
                table.name
            ),
            TableView::Read => format!(
                "Read schema for table `{}` (excludes system timestamps, soft delete and hidden columns).",
                table.name
            ),
            TableView::Write => {
                let mut note = format!(
                    "Write schema for table `{}` (excludes system-managed fields).",
                    table.name
                );
                note.push_str(if table.id_type == IdType::Integer {
                    " `id` is auto-increment and must not be sent."
                } else {
                    " `id` is a UUID; omit it to have the server generate one."
                });
                if !relations.is_empty() {
                    note.push_str(&format!(
                        " Relationship keys accepted in the payload: {}.",
                        relations.join(", ")
                    ));
                }
                note
            }
        };
        json!({ "type": "object", "properties": properties, "required": required, "description": note })
    }

    fn operation_id(&mut self, base: String) -> String {
        let mut id = base.clone();
        let mut n = 2;
        while !self.operation_ids.insert(id.clone()) {
            id = format!("{base}{n}");
            n += 1;
        }
        id
    }

    fn add_operation(&mut self, path: &str, method: &str, operation: Value) {
        let item = self.paths.entry(path.to_owned()).or_default();
        item.entry(method.to_owned()).or_insert(operation);
    }

    fn set_path_parameters(&mut self, path: &str, parameters: Vec<Value>) {
        if self.paths.contains_key(path) && !parameters.is_empty() {
            self.paths
                .entry(path.to_owned())
                .or_default()
                .insert("parameters".into(), Value::Array(parameters));
        }
    }

    fn auth(&self, table: &TableSchema, action: Action) -> AuthDoc {
        let public = AccessControl::is_public(table, action);
        let permissions = if public {
            Vec::new()
        } else {
            AccessControl::permissions_for_action(table, action, self.svc.access.separator())
                .unwrap_or_default()
        };
        AuthDoc {
            public,
            mode: if action.is_read() { "read" } else { "write" },
            flag: if action.is_read() {
                "auth_read"
            } else {
                "auth_write"
            },
            flag_value: if action.is_read() {
                table.auth_read
            } else {
                table.auth_write
            },
            permissions,
            tenant: self.s.tenant_enabled && table.tenant_column.is_some(),
        }
    }

    fn id_schema(table: &TableSchema) -> Value {
        match table.id_type {
            IdType::Uuid => json!({ "type": "string", "format": "uuid" }),
            IdType::Integer => json!({ "type": "integer" }),
        }
    }

    fn envelope(data: Value, meta: Value) -> Value {
        json!({
            "type": "object",
            "properties": {
                "success": { "type": "boolean", "const": true },
                "error_code": { "type": "integer", "const": 0 },
                "message": { "type": "string" },
                "data": data,
                "meta": meta,
            },
            "required": ["success", "error_code", "message", "data", "meta"],
        })
    }

    fn json_content(schema: Value) -> Value {
        json!({ "application/json": { "schema": schema } })
    }

    /// Standard error responses of an operation.
    fn error_responses(auth: &AuthDoc, tenant: bool, extra: &[(&str, &str)]) -> Map<String, Value> {
        let mut responses = Map::new();
        if !auth.public {
            responses.insert("401".into(), response_ref("Unauthorized"));
            responses.insert("403".into(), response_ref("Forbidden"));
        }
        for (code, component) in extra {
            responses.insert((*code).to_owned(), response_ref(component));
        }
        if tenant {
            responses.insert("422".into(), response_ref("ValidationError"));
        }
        responses
    }

    #[allow(clippy::too_many_arguments)]
    fn operation(
        &mut self,
        tag: &str,
        summary: String,
        description: String,
        id_base: String,
        auth: &AuthDoc,
        responses: Map<String, Value>,
        request_body: Option<Value>,
        parameters: Vec<Value>,
    ) -> Value {
        let mut op = Map::new();
        op.insert("tags".into(), json!([tag]));
        op.insert("summary".into(), json!(summary));
        op.insert(
            "description".into(),
            json!(append_auth_note(description, auth)),
        );
        let operation_id = self.operation_id(id_base);
        op.insert("operationId".into(), json!(operation_id));
        if !parameters.is_empty() {
            op.insert("parameters".into(), Value::Array(parameters));
        }
        if let Some(body) = request_body {
            op.insert("requestBody".into(), body);
        }
        op.insert("responses".into(), Value::Object(responses));
        op.insert(
            "security".into(),
            if auth.public {
                json!([])
            } else {
                json!([{ "bearerAuth": [] }])
            },
        );
        op.insert("x-sp-auth".into(), auth.extension());
        Value::Object(op)
    }

    fn table_paths(&mut self, table: &TableSchema) {
        let api = self.s.api_prefix.clone();
        let tag = tag_name(&table.name);
        let name = self.schema_names[&table.name].clone();
        let ident = pascal(&name);
        let base = join_path(&api, &table.name);
        let item_path = format!("{base}/{{id}}");
        let read = schema_ref(&format!("{name}Read"));
        let full = schema_ref(&name);
        let write = schema_ref(&format!("{name}Write"));
        let tenant = self.s.tenant_enabled && table.tenant_column.is_some();
        let single = |data: &Value| Self::envelope(data.clone(), schema_ref("ResponseMeta"));
        let json_body = |schema: Value| -> Value {
            json!({ "required": true, "content": Self::json_content(schema) })
        };
        let mut tenant_param = Vec::new();
        if tenant {
            tenant_param.push(param_ref("TenantHeader"));
        }
        let id_param = json!({
            "name": "id", "in": "path", "required": true,
            "description": "Primary key of the record.", "schema": Self::id_schema(table),
        });
        let concurrency = table.version_column.is_some();

        // List
        if table.can_read {
            let auth = self.auth(table, Action::Read);
            let mut responses = Map::new();
            let list = Self::envelope(
                json!({ "type": "array", "items": read }),
                schema_ref("ListMeta"),
            );
            responses.insert(
                "200".into(),
                json!({
                    "description": "One page of records.",
                    "headers": {
                        "X-Request-ID": header_ref("XRequestId"),
                        "X-Total-Count": header_ref("XTotalCount"),
                        "X-Cursor": header_ref("XCursor"),
                    },
                    "content": Self::json_content(list),
                }),
            );
            responses.extend(Self::error_responses(&auth, true, &[("404", "NotFound")]));
            let mut parameters = self.list_parameters(table);
            if table.soft_deletes {
                parameters.push(param_ref("Trashed"));
            }
            let op = self.operation(
                &tag,
                format!("List {tag}"),
                format!(
                    "Retrieve {tag} records, filtered, sorted and cursor-paginated.{}",
                    self.relation_note(table)
                ),
                format!("list{ident}"),
                &auth,
                responses,
                None,
                parameters,
            );
            self.add_operation(&base, "get", op);
        }
        // Create
        if table.can_create {
            let auth = self.auth(table, Action::Create);
            let mut responses = Map::new();
            responses.insert(
                "201".into(),
                json!({
                    "description": "Created.",
                    "headers": { "X-Request-ID": header_ref("XRequestId") },
                    "content": Self::json_content(single(&full)),
                }),
            );
            responses.extend(Self::error_responses(&auth, true, &[("404", "NotFound")]));
            let op = self.operation(
                &tag,
                format!("Create {tag}"),
                format!("Create a {tag} record.{}", self.relation_note(table)),
                format!("create{ident}"),
                &auth,
                responses,
                Some(json_body(write.clone())),
                Vec::new(),
            );
            self.add_operation(&base, "post", op);
        }
        self.set_path_parameters(&base, tenant_param.clone());

        // Upsert
        if table.can_upsert {
            let auth = self.auth(table, Action::Create);
            let mut responses = Map::new();
            responses.insert("200".into(), json!({
                "description": "Upserted records; `meta.created_count` and `meta.updated_count` count the outcomes.",
                "headers": { "X-Request-ID": header_ref("XRequestId") },
                "content": Self::json_content(Self::envelope(json!({ "type": "array", "items": full }), schema_ref("ResponseMeta"))),
            }));
            responses.extend(Self::error_responses(&auth, true, &[("404", "NotFound")]));
            let body = json_body(json!({ "oneOf": [
                write.clone(),
                { "type": "array", "items": write.clone() },
                { "type": "object", "properties": { "records": { "type": "array", "items": write.clone() }, "conflict_keys": { "type": "array", "items": { "type": "string" } } }, "required": ["records"] },
            ] }));
            let op = self.operation(&tag, format!("Upsert {tag}"), format!("Create or update {tag} records, matched on `conflict_keys` (default: the primary key)."), format!("upsert{ident}"), &auth, responses, Some(body), Vec::new());
            let path = format!("{base}/upsert");
            self.add_operation(&path, "post", op);
            self.set_path_parameters(&path, tenant_param.clone());
        }

        // Bulk
        #[cfg(feature = "bulk")]
        if self.s.bulk_operations {
            let item = write.clone();
            let bare = json!({ "type": "array", "items": item.clone() });
            let wrap = |key: &str, items: Value| json!({ "type": "object", "properties": { key: items }, "required": [key] });
            let ids = json!({ "type": "array", "items": { "oneOf": [Self::id_schema(table), { "type": "object" }] } });
            let bulk: [(&str, &str, bool, Value, Value); 5] = [
                (
                    "bulk",
                    "Bulk",
                    table.can_create && table.can_update && table.can_delete,
                    json!({ "oneOf": [wrap("items", bare.clone()), bare.clone()] }),
                    json!({ "type": "array", "items": full.clone() }),
                ),
                (
                    "bulk/create",
                    "Bulk create",
                    table.can_create,
                    json!({ "oneOf": [wrap("items", bare.clone()), bare.clone()] }),
                    json!({ "type": "array", "items": full.clone() }),
                ),
                (
                    "bulk/update",
                    "Bulk update",
                    table.can_update,
                    json!({ "oneOf": [wrap("items", bare.clone()), bare.clone()] }),
                    json!({ "type": "array", "items": full.clone() }),
                ),
                (
                    "bulk/delete",
                    "Bulk delete",
                    table.can_delete,
                    json!({ "oneOf": [wrap("ids", ids.clone()), ids.clone()] }),
                    json!({ "type": "array", "items": { "type": "object" } }),
                ),
                (
                    "bulk/upsert",
                    "Bulk upsert",
                    table.can_upsert,
                    json!({ "oneOf": [wrap("items", bare.clone()), bare.clone()] }),
                    json!({ "type": "object", "properties": { "count": { "type": "integer" } } }),
                ),
            ];
            for (suffix, label, allowed, body_schema, data) in bulk {
                if !allowed {
                    continue;
                }
                let action = if suffix.ends_with("delete") {
                    Action::Delete
                } else if suffix.ends_with("update") {
                    Action::Update
                } else {
                    Action::Create
                };
                let auth = self.auth(table, action);
                let mut responses = Map::new();
                responses.insert("200".into(), json!({
                    "description": format!("{label} done; `meta.affected` counts the processed records."),
                    "headers": { "X-Request-ID": header_ref("XRequestId") },
                    "content": Self::json_content(Self::envelope(data, schema_ref("ResponseMeta"))),
                }));
                let mut errors = vec![("404", "NotFound")];
                if suffix == "bulk" {
                    errors.push(("413", "PayloadTooLarge"));
                }
                responses.extend(Self::error_responses(&auth, true, &errors));
                let mut parameters = Vec::new();
                if suffix == "bulk/upsert" {
                    parameters.push(param_ref("MatchOn"));
                }
                let id_part = pascal(&suffix.replace('/', "_"));
                let op = self.operation(&tag, format!("{label} {tag}"), format!("{label} {tag} records in one transaction (at most {} items; any failing item rolls the batch back).", self.s.bulk_max), format!("{}{ident}", lower_first(&id_part)), &auth, responses, Some(json_body(body_schema)), parameters);
                let path = format!("{base}/{suffix}");
                self.add_operation(&path, "post", op);
                self.set_path_parameters(&path, tenant_param.clone());
            }
        }

        // Record routes
        let mut record_params = tenant_param.clone();
        record_params.push(id_param.clone());
        let with_match = |this: &mut Self,
                          method: &str,
                          summary: String,
                          desc: String,
                          id: String,
                          action: Action,
                          ok: Value,
                          body: Option<Value>| {
            let auth = this.auth(table, action);
            let mut responses = Map::new();
            responses.insert(
                "200".into(),
                json!({
                    "description": "OK.",
                    "headers": { "X-Request-ID": header_ref("XRequestId") },
                    "content": Self::json_content(ok),
                }),
            );
            let mut errors = vec![("404", "NotFound")];
            if concurrency && (body.is_some() || method == "delete") {
                errors.push(("409", "Conflict"));
            }
            responses.extend(Self::error_responses(&auth, true, &errors));
            let mut parameters = Vec::new();
            if concurrency && matches!(method, "put" | "patch" | "delete") {
                parameters.push(param_ref("IfMatch"));
            }
            let op = this.operation(&tag, summary, desc, id, &auth, responses, body, parameters);
            this.add_operation(&item_path, method, op);
        };
        if table.can_read {
            with_match(
                self,
                "get",
                format!("Get {tag}"),
                format!("Retrieve one {tag} record by id; `select` embeds relations."),
                format!("get{ident}"),
                Action::Read,
                single(&read),
                None,
            );
        }
        if table.can_update {
            with_match(
                self,
                "put",
                format!("Update {tag}"),
                format!("Update a {tag} record (partial payloads are accepted)."),
                format!("update{ident}"),
                Action::Update,
                single(&full),
                Some(json_body(write.clone())),
            );
            with_match(
                self,
                "patch",
                format!("Patch {tag}"),
                format!("Partially update a {tag} record."),
                format!("patch{ident}"),
                Action::Update,
                single(&full),
                Some(json_body(write.clone())),
            );
        }
        if table.can_delete {
            with_match(
                self,
                "delete",
                format!("Delete {tag}"),
                format!(
                    "Delete a {tag} record (soft delete when the table has soft deletes); returns the deleted row."
                ),
                format!("delete{ident}"),
                Action::Delete,
                single(&full),
                None,
            );
        }
        self.set_path_parameters(&item_path, record_params.clone());
        if table.soft_deletes && table.can_update {
            let path = format!("{item_path}/restore");
            with_match_path(
                self,
                table,
                &tag,
                &path,
                "post",
                format!("Restore {tag}"),
                format!("Restore a soft-deleted {tag} record."),
                format!("restore{ident}"),
                Action::Restore,
                single(&full),
            );
            self.set_path_parameters(&path, record_params.clone());
        }
        if table.soft_deletes && table.can_delete {
            let path = format!("{item_path}/force");
            with_match_path(
                self,
                table,
                &tag,
                &path,
                "delete",
                format!("Force delete {tag}"),
                format!("Permanently delete a {tag} record."),
                format!("forceDelete{ident}"),
                Action::ForceDelete,
                single(&full),
            );
            self.set_path_parameters(&path, record_params);
        }
    }

    fn relation_note(&self, table: &TableSchema) -> String {
        if table.relations.is_empty() {
            return String::new();
        }
        let names: Vec<String> = table.relations.keys().map(|r| format!("`{r}`")).collect();
        format!("\n\nRelations available to `select`: {}.", names.join(", "))
    }

    /// Parameters of the list operation (shared ones by reference).
    fn list_parameters(&self, table: &TableSchema) -> Vec<Value> {
        let visible: Vec<&String> = table
            .columns
            .keys()
            .filter(|c| !table.is_hidden_column(c))
            .collect();
        let sortable: Vec<&&String> = visible
            .iter()
            .filter(|c| table.sortable.is_empty() || table.sortable.contains(c.as_str()))
            .collect();
        let searchable: Vec<&String> = table
            .searchable
            .iter()
            .filter(|c| !table.is_hidden_column(c))
            .collect();
        let mut out = vec![
            param_ref("Select"),
            param_ref("With"),
            json!({
                "name": "sortby", "in": "query", "required": false, "description": "Column to sort by.",
                "schema": if sortable.is_empty() { json!({ "type": "string" }) } else { json!({ "type": "string", "enum": sortable }) },
            }),
            param_ref("Order"),
            json!({
                "name": "search", "in": "query", "required": false,
                "description": if searchable.is_empty() {
                    "Search the table's searchable columns (none configured).".to_owned()
                } else {
                    format!("Search the table's searchable columns: {}.", searchable.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", "))
                },
                "schema": { "type": "string" },
            }),
            param_ref("Distinct"),
            param_ref("Aggregate"),
            param_ref("GroupBy"),
            param_ref("Cursor"),
            param_ref("Direction"),
            param_ref("CursorColumn"),
            param_ref("PerPage"),
            param_ref("Total"),
            param_ref("SkipTotal"),
        ];
        const RESERVED: [&str; 18] = [
            "select",
            "with",
            "search",
            "s",
            "sortby",
            "order",
            "distinct",
            "trashed",
            "aggregate",
            "group_by",
            "cursor",
            "direction",
            "cursor_column",
            "per_page",
            "total",
            "skip_total",
            "add_total",
            "page",
        ];
        for column in visible {
            let filterable = table.filterable.is_empty() || table.filterable.contains(column);
            if !filterable || RESERVED.contains(&column.as_str()) {
                continue;
            }
            let example = match table.columns[column].col_type {
                ColumnType::Integer
                | ColumnType::BigInt
                | ColumnType::Float
                | ColumnType::Decimal => "gte.100",
                ColumnType::Date | ColumnType::DateTime => "gte.2026-01-01",
                ColumnType::Boolean => "eq.true",
                _ => "eq.value",
            };
            out.push(json!({
                "name": column, "in": "query", "required": false,
                "description": format!("Filter on `{column}`: `{{operator}}.{{value}}`."),
                "schema": { "type": "string" }, "example": example,
            }));
        }
        out
    }

    // ---- RPC ---------------------------------------------------------------

    fn rpc_paths(&mut self) {
        let prefix = self.s.rpc_prefix.clone();
        let api = self.s.api_prefix.clone();
        let mut groups = BTreeSet::new();
        let globals: Vec<(String, RpcFunction)> = self
            .svc
            .rpc
            .global_names()
            .filter_map(|n| {
                self.svc
                    .rpc
                    .find_global(n)
                    .map(|r| (n.to_owned(), r.function))
            })
            .collect();
        for (name, function) in globals {
            let (path_name, params) = rpc_path(&name, &[]);
            let tail = if prefix.is_empty() {
                path_name
            } else {
                format!("{prefix}/{path_name}")
            };
            let path = join_path(&api, &tail);
            let group = name.trim_matches('/').split('/').next().unwrap_or("");
            let tag = if group.is_empty() || group == name.trim_matches('/') {
                "RPC".to_owned()
            } else {
                groups.insert(group.to_owned());
                format!("RPC - {}", tag_name(group))
            };
            self.function_operations(&path, &tag, "globalRpc", &name, &function, &params, None);
        }
        let tables: Vec<TableSchema> = self.svc.exposed_tables().cloned().collect();
        for table in &tables {
            let functions: Vec<(String, RpcFunction)> = self
                .svc
                .rpc
                .table_names(&table.name)
                .filter_map(|n| {
                    self.svc
                        .rpc
                        .find_table(&table.name, n)
                        .map(|r| (n.to_owned(), r.function))
                })
                .collect();
            let tag = tag_name(&table.name);
            for (name, function) in functions {
                let (table_name, params) = rpc_path(&name, &[]);
                let (record_name, record_params) = rpc_path(&name, &["id"]);
                let tail = |n: &str| {
                    if prefix.is_empty() {
                        n.to_owned()
                    } else {
                        format!("{prefix}/{n}")
                    }
                };
                let table_path = join_path(&api, &format!("{}/{}", table.name, tail(&table_name)));
                let record_path = join_path(
                    &api,
                    &format!("{}/{{id}}/{}", table.name, tail(&record_name)),
                );
                let ident = pascal(&self.schema_names[&table.name]);
                self.function_operations(
                    &table_path,
                    &tag,
                    &format!("tableRpc{ident}"),
                    &name,
                    &function,
                    &params,
                    Some(table),
                );
                let mut with_id = vec![
                    json!({ "name": "id", "in": "path", "required": true, "schema": Self::id_schema(table) }),
                ];
                with_id.extend(record_params.iter().map(|p| path_param(p)));
                self.function_operations(
                    &record_path,
                    &tag,
                    &format!("recordRpc{ident}"),
                    &name,
                    &function,
                    &[],
                    Some(table),
                );
                self.set_extra_path_parameters(&record_path, with_id);
            }
        }
    }

    fn set_extra_path_parameters(&mut self, path: &str, extra: Vec<Value>) {
        let Some(item) = self.paths.get_mut(path) else {
            return;
        };
        let mut params = match item.remove("parameters") {
            Some(Value::Array(existing)) => existing,
            _ => Vec::new(),
        };
        params.extend(extra);
        item.insert("parameters".into(), Value::Array(params));
    }

    #[allow(clippy::too_many_arguments)]
    fn function_operations(
        &mut self,
        path: &str,
        tag: &str,
        id_prefix: &str,
        name: &str,
        function: &RpcFunction,
        params: &[String],
        table: Option<&TableSchema>,
    ) {
        let public = function.is_public() && function.permissions().is_empty();
        let tenant = table.is_some_and(|t| self.s.tenant_enabled && t.tenant_column.is_some());
        let auth = AuthDoc {
            public,
            mode: "function",
            flag: "public",
            flag_value: function.is_public(),
            permissions: function.permissions().to_vec(),
            tenant,
        };
        let summary = function
            .description_text()
            .map(str::to_owned)
            .unwrap_or_else(|| {
                tag_name(&name.replace(['/', '{', '}'], " "))
                    .trim()
                    .to_owned()
            });
        let summary = if summary.is_empty() {
            name.to_owned()
        } else {
            summary
        };
        let mut methods: Vec<String> = function
            .allowed_methods()
            .iter()
            .map(|m| m.as_str().to_ascii_lowercase())
            .filter(|m| matches!(m.as_str(), "get" | "post" | "put" | "patch" | "delete"))
            .collect();
        methods.sort();
        methods.dedup();
        let mut path_params: Vec<Value> = params.iter().map(|p| path_param(p)).collect();
        if tenant {
            path_params.insert(0, param_ref("TenantHeader"));
        }
        for method in methods {
            let mut responses = Map::new();
            let ok_schema = function
                .response_schema_value()
                .cloned()
                .unwrap_or_else(|| Self::envelope(json!({}), schema_ref("ResponseMeta")));
            responses.insert(
                "200".into(),
                json!({
                    "description": "The function's result in `data`.",
                    "headers": { "X-Request-ID": header_ref("XRequestId") },
                    "content": Self::json_content(ok_schema),
                }),
            );
            let mut errors = vec![("405", "MethodNotAllowed"), ("404", "NotFound")];
            errors.sort_unstable();
            responses.extend(Self::error_responses(&auth, true, &errors));
            let body = matches!(method.as_str(), "post" | "put" | "patch").then(|| {
                let schema = function
                    .payload_schema_value()
                    .cloned()
                    .unwrap_or_else(|| json!({ "type": "object" }));
                let required = schema
                    .get("required")
                    .and_then(Value::as_array)
                    .is_some_and(|fields| !fields.is_empty());
                json!({ "required": required, "content": Self::json_content(schema) })
            });
            let query_params = if method == "get" {
                function
                    .query_schema_value()
                    .map(schema_to_query_parameters)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let id_base = format!("{id_prefix}{}{}", pascal(name), pascal(&method));
            let before = self
                .paths
                .get(path)
                .is_some_and(|i| i.contains_key(&method));
            if before {
                continue;
            }
            let description = format!("Custom function `{name}`.");
            let op = self.operation(
                tag,
                summary.clone(),
                description,
                id_base,
                &auth,
                responses,
                body,
                query_params,
            );
            self.add_operation(path, &method, op);
        }
        if self.paths.contains_key(path) {
            self.set_path_parameters(path, path_params);
        }
    }

    fn tags(&self, tables: &[&TableSchema]) -> Vec<Value> {
        let mut tags = Vec::new();
        let mut seen = BTreeSet::new();
        for table in tables {
            let name = tag_name(&table.name);
            if seen.insert(name.clone()) {
                tags.push(json!({ "name": name, "description": format!("Operations for `{}` records", table.name) }));
            }
        }
        tags.push(json!({ "name": "RPC", "description": "Global RPC functions" }));
        let mut groups = BTreeSet::new();
        for name in self.svc.rpc.global_names() {
            let trimmed = name.trim_matches('/');
            if let Some((group, _)) = trimmed.split_once('/')
                && !group.is_empty()
            {
                groups.insert(group.to_owned());
            }
        }
        for group in groups {
            tags.push(json!({ "name": format!("RPC - {}", tag_name(&group)), "description": format!("Global RPC functions under `{group}/*`") }));
        }
        tags
    }
}

#[allow(clippy::too_many_arguments)]
fn with_match_path(
    g: &mut Generator<'_>,
    table: &TableSchema,
    tag: &str,
    path: &str,
    method: &str,
    summary: String,
    description: String,
    id: String,
    action: Action,
    ok: Value,
) {
    let auth = g.auth(table, action);
    let mut responses = Map::new();
    responses.insert(
        "200".into(),
        json!({
            "description": "OK.",
            "headers": { "X-Request-ID": header_ref("XRequestId") },
            "content": Generator::json_content(ok),
        }),
    );
    responses.extend(Generator::error_responses(
        &auth,
        true,
        &[("404", "NotFound")],
    ));
    let op = g.operation(
        tag,
        summary,
        description,
        id,
        &auth,
        responses,
        None,
        Vec::new(),
    );
    g.add_operation(path, method, op);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TableView {
    Full,
    Read,
    Write,
}

struct AuthDoc {
    public: bool,
    mode: &'static str,
    flag: &'static str,
    flag_value: bool,
    permissions: Vec<String>,
    tenant: bool,
}

impl AuthDoc {
    fn extension(&self) -> Value {
        json!({
            "auth": if self.public { "public" } else { "bearer" },
            "mode": self.mode,
            "flag": self.flag,
            "flag_value": self.flag_value,
            "public": self.public,
            "permissions": self.permissions,
            "tenant": self.tenant,
        })
    }
}

fn append_auth_note(description: String, auth: &AuthDoc) -> String {
    let mode = if auth.mode == "function" {
        "function call".to_owned()
    } else {
        format!("{} auth", auth.mode)
    };
    let mut lines = vec![if auth.public {
        format!(
            "**Authorization:** Public: no authentication required (`{}={}`)",
            auth.flag, auth.flag_value
        )
    } else {
        format!(
            "**Authorization:** Bearer token required: {mode} (`{}={}`)",
            auth.flag, auth.flag_value
        )
    }];
    if !auth.permissions.is_empty() {
        lines.push(format!(
            "**Permission scope(s):** {}",
            auth.permissions
                .iter()
                .map(|p| format!("`{p}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let note = lines.join("\n");
    if description.is_empty() {
        note
    } else {
        format!("{description}\n\n{note}")
    }
}

fn lower_first(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// PHP `schemaToQueryParameters`: one query parameter per schema property.
fn schema_to_query_parameters(schema: &Value) -> Vec<Value> {
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };
    properties
        .iter()
        .map(|(name, prop)| {
            let mut prop = prop.clone();
            let description = prop
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if let Some(object) = prop.as_object_mut() {
                object.remove("description");
                object.remove("required");
            }
            json!({
                "name": name,
                "in": "query",
                "required": required.contains(&name.as_str()),
                "description": description,
                "schema": prop,
            })
        })
        .collect()
}

fn path_param(name: &str) -> Value {
    json!({ "name": name, "in": "path", "required": true, "description": format!("{name} parameter"), "schema": { "type": "string" } })
}

/// `reports/{year}` -> (`reports/{year}`, [`year`]); a placeholder named like one of `taken`
/// (`id`) is renamed `fn_id` so the path template stays unambiguous.
fn rpc_path(name: &str, taken: &[&str]) -> (String, Vec<String>) {
    let mut out = String::new();
    let mut params = Vec::new();
    let mut rest = name.trim_matches('/');
    while let Some(start) = rest.find('{') {
        let Some(len) = rest[start..].find('}') else {
            break;
        };
        out.push_str(&rest[..start]);
        let mut param = rest[start + 1..start + len].to_owned();
        if taken.contains(&param.as_str()) || param == "table" {
            param = format!("fn_{param}");
        }
        out.push('{');
        out.push_str(&param);
        out.push('}');
        params.push(param);
        rest = &rest[start + len + 1..];
    }
    out.push_str(rest);
    (out, params)
}

fn shared_headers() -> Value {
    json!({
        "XRequestId": { "description": "Correlation id of the request.", "schema": { "type": "string" } },
        "XTotalCount": { "description": "Total rows matching the query; absent when no total was computed.", "schema": { "type": "integer" } },
        "XCursor": { "description": "Next cursor, or an empty string when there is no next page.", "schema": { "type": "string" } },
    })
}

/// `(error_code, name, meaning)` of every code the envelope carries.
const ERROR_CODES: [(u16, &str, &str); 18] = [
    (
        HttpErrorCode::Success as u16,
        "SUCCESS",
        "request processed",
    ),
    (
        HttpErrorCode::GeneralError as u16,
        "GENERAL_ERROR",
        "unclassified error",
    ),
    (
        HttpErrorCode::InvalidTenantId as u16,
        "INVALID_TENANT_ID",
        "a tenant-scoped write without a tenant",
    ),
    (
        HttpErrorCode::InvalidAccess as u16,
        "INVALID_ACCESS",
        "authentication required or failed",
    ),
    (
        HttpErrorCode::InvalidToken as u16,
        "INVALID_TOKEN",
        "token malformed or not accepted",
    ),
    (
        HttpErrorCode::InvalidRequest as u16,
        "INVALID_REQUEST",
        "invalid payload or parameters (422)",
    ),
    (
        HttpErrorCode::InvalidResource as u16,
        "INVALID_RESOURCE",
        "invalid resource identifier",
    ),
    (
        HttpErrorCode::InvalidPermission as u16,
        "INVALID_PERMISSION",
        "missing permission scope",
    ),
    (
        HttpErrorCode::InvalidCredential as u16,
        "INVALID_CREDENTIAL",
        "credentials incorrect",
    ),
    (
        HttpErrorCode::PermissionDenied as u16,
        "PERMISSION_DENIED",
        "authenticated but not allowed (403)",
    ),
    (
        HttpErrorCode::ResourceNotFound as u16,
        "RESOURCE_NOT_FOUND",
        "entity or endpoint not found (404)",
    ),
    (
        HttpErrorCode::InternalServerError as u16,
        "INTERNAL_SERVER_ERROR",
        "unexpected server error",
    ),
    (
        HttpErrorCode::UnknownError as u16,
        "UNKNOWN_ERROR",
        "cause cannot be determined",
    ),
    (
        HttpErrorCode::TenantNotFound as u16,
        "TENANT_NOT_FOUND",
        "tenant does not exist",
    ),
    (
        HttpErrorCode::TenantDisabled as u16,
        "TENANT_DISABLED",
        "tenant is disabled",
    ),
    (
        HttpErrorCode::NoTenantPmsAccess as u16,
        "NO_TENANT_PMS_ACCESS",
        "tenant has no access for this operation",
    ),
    (
        HttpErrorCode::TokenExpired as u16,
        "TOKEN_EXPIRED",
        "token expired",
    ),
    (
        HttpErrorCode::VersionConflict as u16,
        "VERSION_CONFLICT",
        "stale `If-Match` version (409)",
    ),
];

fn shared_responses() -> Value {
    let error = |description: &str| {
        json!({
            "description": description,
            "headers": { "X-Request-ID": header_ref("XRequestId") },
            "content": { "application/json": { "schema": schema_ref("ErrorEnvelope") } },
        })
    };
    json!({
        "Unauthorized": error("Authentication required (`error_code` 10002)."),
        "Forbidden": error("Authenticated but not permitted (`error_code` 10008)."),
        "NotFound": error("Unknown table, record or disabled endpoint (`error_code` 10009)."),
        "MethodNotAllowed": error("Method not allowed on this route; see the `Allow` header."),
        "Conflict": error("Stale `If-Match` version (`error_code` 10016); `errors.current_record` holds the stored row."),
        "PayloadTooLarge": error("More items than the bulk limit."),
        "ValidationError": error("Validation failed or a required header is missing (`error_code` 10004 / 10001)."),
    })
}

fn filter_operators() -> Value {
    Value::Array(
        FilterOperatorCatalog::all_operators()
            .iter()
            .map(|op| {
                let dialects: Vec<&str> =
                    [DbDialect::Postgres, DbDialect::Mysql, DbDialect::Sqlite]
                        .into_iter()
                        .filter(|d| op.supports_dialect(*d))
                        .map(DbDialect::as_str)
                        .collect();
                json!({ "name": op.as_str(), "dialects": dialects })
            })
            .collect(),
    )
}
