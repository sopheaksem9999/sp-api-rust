#![allow(clippy::result_large_err, clippy::too_many_arguments)]

use laravel::axum::extract::rejection::JsonRejection;
use laravel::axum::extract::{Extension, Json, Query};
use laravel::axum::http::Uri;
use laravel::container::Inject;
use laravel::http::HeaderMap;
use laravel::routing::Params;
use serde_json::{Value, json};

use crate::auth::{Action, resource_not_available};
use crate::config::SpRecordConfig;
use crate::crud::sanitize;
use crate::crud::service::{InMemoryRecordStore, ListOptions, RecordService};
use crate::crud::validation::WriteOptions;
use crate::envelope::{ApiResponse, MetaRegistry};
use crate::error::{HttpErrorCode, SpApiError};
use crate::http::middleware::RequestId;
use crate::http::router::is_reserved;
use crate::schema::{IdType, TableRegistry, TableSchema};

pub(crate) fn request_id_from_ext(ext: Option<Extension<RequestId>>) -> String {
    ext.map(|Extension(id)| id.as_str().to_owned())
        .unwrap_or_default()
}

pub(crate) fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name.to_ascii_lowercase().as_str())
        .or_else(|| headers.get(name))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Re-exported from [`crate::auth`], where the pipeline that consumes it lives.
pub use crate::auth::AuthenticatedPrincipal;

pub(crate) fn principal_from_ext(
    ext: Option<Extension<AuthenticatedPrincipal>>,
) -> Option<AuthenticatedPrincipal> {
    ext.map(|Extension(p)| p)
}

pub(crate) fn actor_of(principal: Option<&AuthenticatedPrincipal>) -> Option<String> {
    principal.map(|p| p.id.clone())
}

/// Endpoint switch then the authorization pipeline, in PHP's order: a disabled endpoint
/// (`can_create = false`, ...) is `404` "Resource not available" for everyone, then each
/// of `actions` must pass [`crate::auth::AccessControl::authorize_action`] (`401` / `403`).
/// Runs after the table is resolved and before the tenant context is checked.
pub(crate) async fn authorize(
    service: &RecordService<InMemoryRecordStore>,
    schema: &TableSchema,
    enabled: bool,
    actions: &[Action],
    principal: Option<&AuthenticatedPrincipal>,
    opts: &WriteOptions,
    request_id: &str,
) -> Result<(), SpApiError> {
    if !enabled {
        return Err(resource_not_available().with_request_id(request_id.to_owned()));
    }
    for action in actions {
        service
            .access()
            .authorize_action(schema, *action, principal, opts.tenant_id.as_deref())
            .await
            .map_err(|e| e.with_request_id(request_id.to_owned()))?;
    }
    Ok(())
}

/// Authorizes the nested relation writes of `payload` (one row, or an array of rows).
pub(crate) async fn authorize_nested(
    service: &RecordService<InMemoryRecordStore>,
    schema: &TableSchema,
    payload: &Value,
    principal: Option<&AuthenticatedPrincipal>,
    opts: &WriteOptions,
    request_id: &str,
) -> Result<(), SpApiError> {
    let rows: &[Value] = match payload {
        Value::Array(rows) => rows,
        other => std::slice::from_ref(other),
    };
    for row in rows {
        service
            .access()
            .authorize_nested(
                schema,
                row,
                service.registry(),
                principal,
                opts.tenant_id.as_deref(),
            )
            .await
            .map_err(|e| e.with_request_id(request_id.to_owned()))?;
    }
    Ok(())
}

pub(crate) fn write_options_from_headers(
    headers: &HeaderMap,
    config: &SpRecordConfig,
    actor_id: Option<String>,
) -> WriteOptions {
    let tenant_id = header_str(headers, &config.tenant_header).map(str::to_owned);
    WriteOptions {
        override_timestamps: false,
        tenant_enabled: config.enable_tenant_id || tenant_id.is_some(),
        tenant_id,
        actor_id,
    }
}

pub(crate) fn parse_path_id(raw: &str, schema: &TableSchema) -> Value {
    if schema.id_type == IdType::Integer
        && let Ok(n) = raw.parse::<i64>()
    {
        return Value::Number(n.into());
    }
    Value::String(raw.to_owned())
}

/// Strips hidden columns and `deleted_at` from `record` and, per relation, from each nested
/// child using that child table's own schema.
fn sanitize_record(record: Value, schema: &TableSchema, registry: &TableRegistry) -> Value {
    sanitize::sanitize_record(record, schema, registry)
}

/// JSON body extractor result: a malformed body or a missing/incorrect `Content-Type`
/// is rendered inside the envelope as `422` / `10004` (PHP treats an unreadable body as
/// a validation failure) instead of axum's plain-text rejection.
pub(crate) type JsonBody = Result<Json<Value>, JsonRejection>;

pub(crate) fn json_payload(body: JsonBody, request_id: &str) -> Result<Value, SpApiError> {
    body.map(|Json(payload)| payload).map_err(|rejection| {
        let reason = match rejection {
            JsonRejection::MissingJsonContentType(_) => {
                "Request body must be JSON (Content-Type: application/json)."
            }
            _ => "Malformed JSON request body.",
        };
        SpApiError::new(422, HttpErrorCode::InvalidRequest, reason)
            .with_request_id(request_id.to_owned())
    })
}

pub(crate) fn guard_reserved(
    table: &str,
    config: &SpRecordConfig,
    request_id: &str,
) -> Result<(), SpApiError> {
    let rpc_prefix = config.rpc_prefix.trim_matches('/');
    if is_reserved(table, rpc_prefix) {
        return Err(
            SpApiError::from_package_status(404, request_id.to_owned()).expect("404 is mapped")
        );
    }
    Ok(())
}

/// `GET /{table}`: one cursor page of `table`.
///
/// Responds `{ success, data: [rows], meta: { request_id, timestamp, cursor, next_cursor,
/// prev_cursor, direction, cursor_column, total, first_cursor, last_cursor } }` with the
/// `X-Total-Count` header (when a total is computed) and `X-Cursor` (next cursor or `""`).
/// Rows are sanitized (hidden columns and `deleted_at` removed); the tenant comes only from
/// the configured tenant header. Every error is an envelope carrying the request id.
pub(crate) async fn index(
    table: &str,
    service: &RecordService<InMemoryRecordStore>,
    meta: &MetaRegistry,
    headers: &HeaderMap,
    uri: &Uri,
    request_id: String,
    principal: Option<&AuthenticatedPrincipal>,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    guard_reserved(table, config, &request_id)?;
    let schema = service
        .registry()
        .get(table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let opts = write_options_from_headers(headers, config, None);
    authorize(
        service,
        &schema,
        schema.can_read,
        &[Action::Read],
        principal,
        &opts,
        &request_id,
    )
    .await?;
    let Query(params) = Query::<Vec<(String, String)>>::try_from_uri(uri).map_err(|_| {
        SpApiError::new(
            422,
            HttpErrorCode::InvalidRequest,
            "Malformed query string.",
        )
        .with_request_id(request_id.clone())
    })?;
    let params: Vec<(&str, &str)> = params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let page = service
        .list(table, &params, &opts, &ListOptions::from_config(config))
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    let mut response =
        ApiResponse::ok(Value::Array(page.rows), request_id.clone()).with_meta_registry(meta);
    let cursor_meta = serde_json::to_value(&page.meta).map_err(|err| {
        SpApiError::new(
            500,
            HttpErrorCode::InternalServerError,
            format!("Failed to serialize cursor meta: {err}"),
        )
        .with_request_id(request_id.clone())
    })?;
    if let Value::Object(map) = cursor_meta {
        for (key, value) in map {
            response = response.with_meta(key, value);
        }
    }
    if let Some(total) = page.total {
        response = response.with_header("X-Total-Count", total.to_string());
    }
    Ok(response.with_header("X-Cursor", page.x_cursor))
}

/// `GET /{table}/{id}`
pub async fn show(
    Params((table, raw_id)): Params<(String, String)>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let id = parse_path_id(&raw_id, &schema);
    let principal = principal_from_ext(principal);
    let opts = write_options_from_headers(&headers, config, None);
    authorize(
        &service,
        &schema,
        schema.can_read,
        &[Action::Read],
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;

    let record = service
        .show(&table, &id, &opts, false)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(
        sanitize_record(record, &schema, service.registry()),
        request_id,
    )
    .with_meta_registry(&meta))
}

/// `POST /{table}`
pub async fn create(
    Params(table): Params<String>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    body: JsonBody,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let principal = principal_from_ext(principal);
    let opts = write_options_from_headers(&headers, config, actor_of(principal.as_ref()));
    authorize(
        &service,
        &schema,
        schema.can_create,
        &[Action::Create],
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;
    let payload = json_payload(body, &request_id)?;
    authorize_nested(
        &service,
        &schema,
        &payload,
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;

    let created = service
        .create(&table, payload, &opts)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::created(
        sanitize_record(created, &schema, service.registry()),
        request_id,
    )
    .with_meta_registry(&meta))
}

/// `PUT /{table}/{id}`
pub async fn update(
    Params((table, raw_id)): Params<(String, String)>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    body: JsonBody,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let id = parse_path_id(&raw_id, &schema);
    let principal = principal_from_ext(principal);
    let opts = write_options_from_headers(&headers, config, actor_of(principal.as_ref()));
    authorize(
        &service,
        &schema,
        schema.can_update,
        &[Action::Update],
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;
    let payload = json_payload(body, &request_id)?;
    authorize_nested(
        &service,
        &schema,
        &payload,
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;
    let if_match = header_str(&headers, "if-match");

    let updated = service
        .update(&table, &id, payload, &opts, if_match)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(
        sanitize_record(updated, &schema, service.registry()),
        request_id,
    )
    .with_meta_registry(&meta))
}

/// `PATCH /{table}/{id}`
pub async fn patch(
    Params((table, raw_id)): Params<(String, String)>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    body: JsonBody,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let id = parse_path_id(&raw_id, &schema);
    let principal = principal_from_ext(principal);
    let opts = write_options_from_headers(&headers, config, actor_of(principal.as_ref()));
    authorize(
        &service,
        &schema,
        schema.can_update,
        &[Action::Update],
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;
    let payload = json_payload(body, &request_id)?;
    authorize_nested(
        &service,
        &schema,
        &payload,
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;
    let if_match = header_str(&headers, "if-match");

    let updated = service
        .patch(&table, &id, payload, &opts, if_match)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(
        sanitize_record(updated, &schema, service.registry()),
        request_id,
    )
    .with_meta_registry(&meta))
}

/// `DELETE /{table}/{id}`
pub async fn delete(
    Params((table, raw_id)): Params<(String, String)>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let id = parse_path_id(&raw_id, &schema);
    let principal = principal_from_ext(principal);
    let opts = write_options_from_headers(&headers, config, actor_of(principal.as_ref()));
    authorize(
        &service,
        &schema,
        schema.can_delete,
        &[Action::Delete],
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;
    let if_match = header_str(&headers, "if-match");

    let deleted = service
        .delete(&table, &id, &opts, if_match)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(
        sanitize_record(deleted, &schema, service.registry()),
        request_id,
    )
    .with_meta_registry(&meta))
}

/// `POST /{table}/{id}/restore`
pub async fn restore(
    Params((table, raw_id)): Params<(String, String)>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let id = parse_path_id(&raw_id, &schema);
    let principal = principal_from_ext(principal);
    let opts = write_options_from_headers(&headers, config, actor_of(principal.as_ref()));
    authorize(
        &service,
        &schema,
        schema.can_update,
        &[Action::Restore],
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;

    let restored = service
        .restore(&table, &id, &opts)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(
        sanitize_record(restored, &schema, service.registry()),
        request_id,
    )
    .with_meta_registry(&meta))
}

/// `DELETE /{table}/{id}/force`
pub async fn force_delete(
    Params((table, raw_id)): Params<(String, String)>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let id = parse_path_id(&raw_id, &schema);
    let principal = principal_from_ext(principal);
    let opts = write_options_from_headers(&headers, config, actor_of(principal.as_ref()));
    authorize(
        &service,
        &schema,
        schema.can_delete,
        &[Action::ForceDelete],
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;

    let deleted = service
        .force_delete(&table, &id, &opts)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(
        sanitize_record(deleted, &schema, service.registry()),
        request_id,
    )
    .with_meta_registry(&meta))
}

/// `POST /{table}/upsert`
pub async fn upsert(
    Params(table): Params<String>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    body: JsonBody,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let principal = principal_from_ext(principal);
    let opts = write_options_from_headers(&headers, config, actor_of(principal.as_ref()));
    authorize(
        &service,
        &schema,
        schema.can_upsert,
        &[Action::Create, Action::Update],
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;
    let payload = json_payload(body, &request_id)?;

    let (records_payload, conflict_keys) = match payload {
        Value::Object(mut obj) => {
            if let Some(records) = obj.remove("records") {
                let keys = obj
                    .get("conflict_keys")
                    .or_else(|| obj.get("unique_by"))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                (records, keys)
            } else {
                (Value::Object(obj), Vec::new())
            }
        }
        other => (other, Vec::new()),
    };
    authorize_nested(
        &service,
        &schema,
        &records_payload,
        principal.as_ref(),
        &opts,
        &request_id,
    )
    .await?;

    let result = service
        .upsert(&table, records_payload, &conflict_keys, &opts)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    let sanitized: Vec<Value> = result
        .records
        .into_iter()
        .map(|r| sanitize_record(r, &schema, service.registry()))
        .collect();

    Ok(ApiResponse::ok(json!(sanitized), request_id)
        .with_meta("created_count", result.created_count)
        .with_meta("updated_count", result.updated_count)
        .with_meta_registry(&meta))
}
