#![allow(clippy::result_large_err, clippy::too_many_arguments)]

use laravel::axum::extract::{Extension, Json};
use laravel::container::Inject;
use laravel::http::HeaderMap;
use laravel::routing::Params;
use serde_json::{Value, json};

use crate::config::SpRecordConfig;
use crate::crud::service::{InMemoryRecordStore, RecordService};
use crate::crud::validation::WriteOptions;
use crate::envelope::{ApiResponse, MetaRegistry, strip_fields};
use crate::error::SpApiError;
use crate::http::middleware::RequestId;
use crate::http::router::is_reserved;
use crate::schema::{IdType, TableSchema};

fn request_id_from_ext(ext: Option<Extension<RequestId>>) -> String {
    ext.map(|Extension(id)| id.as_str().to_owned())
        .unwrap_or_default()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name.to_ascii_lowercase().as_str())
        .or_else(|| headers.get(name))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Authenticated principal placed in request extensions by an auth layer.
/// Client-supplied headers (e.g. `X-Actor-Id`) are never trusted for userstamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub id: String,
}

fn actor_from_ext(ext: Option<Extension<AuthenticatedPrincipal>>) -> Option<String> {
    ext.map(|Extension(p)| p.id)
}

fn write_options_from_headers(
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

fn parse_path_id(raw: &str, schema: &TableSchema) -> Value {
    if schema.id_type == IdType::Integer
        && let Ok(n) = raw.parse::<i64>()
    {
        return Value::Number(n.into());
    }
    Value::String(raw.to_owned())
}

fn sanitize_record(record: Value, schema: &TableSchema) -> Value {
    let mut hidden: Vec<&str> = schema.hidden.iter().map(String::as_str).collect();
    for col in schema.columns.values() {
        if col.hidden && !hidden.contains(&col.name.as_str()) {
            hidden.push(col.name.as_str());
        }
    }
    strip_fields(record, &hidden)
}

fn guard_reserved(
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

/// `GET /{table}/{id}`
pub async fn show(
    Params((table, raw_id)): Params<(String, String)>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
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
    let opts = write_options_from_headers(&headers, config, None);

    let record = service
        .show(&table, &id, &opts, false)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(sanitize_record(record, &schema), request_id).with_meta_registry(&meta))
}

/// `POST /{table}`
pub async fn create(
    Params(table): Params<String>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    Json(payload): Json<Value>,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let opts = write_options_from_headers(&headers, config, actor_from_ext(principal));

    let created = service
        .create(&table, payload, &opts)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(
        ApiResponse::created(sanitize_record(created, &schema), request_id)
            .with_meta_registry(&meta),
    )
}

/// `PUT /{table}/{id}`
pub async fn update(
    Params((table, raw_id)): Params<(String, String)>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    Json(payload): Json<Value>,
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
    let opts = write_options_from_headers(&headers, config, actor_from_ext(principal));
    let if_match = header_str(&headers, "if-match");

    let updated = service
        .update(&table, &id, payload, &opts, if_match)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(sanitize_record(updated, &schema), request_id).with_meta_registry(&meta))
}

/// `PATCH /{table}/{id}`
pub async fn patch(
    Params((table, raw_id)): Params<(String, String)>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    Json(payload): Json<Value>,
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
    let opts = write_options_from_headers(&headers, config, actor_from_ext(principal));
    let if_match = header_str(&headers, "if-match");

    let updated = service
        .patch(&table, &id, payload, &opts, if_match)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(sanitize_record(updated, &schema), request_id).with_meta_registry(&meta))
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
    let opts = write_options_from_headers(&headers, config, actor_from_ext(principal));
    let if_match = header_str(&headers, "if-match");

    let deleted = service
        .delete(&table, &id, &opts, if_match)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(sanitize_record(deleted, &schema), request_id).with_meta_registry(&meta))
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
    let opts = write_options_from_headers(&headers, config, actor_from_ext(principal));

    let restored = service
        .restore(&table, &id, &opts)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(sanitize_record(restored, &schema), request_id).with_meta_registry(&meta))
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
    let opts = write_options_from_headers(&headers, config, actor_from_ext(principal));

    let deleted = service
        .force_delete(&table, &id, &opts)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    Ok(ApiResponse::ok(sanitize_record(deleted, &schema), request_id).with_meta_registry(&meta))
}

/// `POST /{table}/upsert`
pub async fn upsert(
    Params(table): Params<String>,
    service: Inject<RecordService<InMemoryRecordStore>>,
    meta: Inject<MetaRegistry>,
    headers: HeaderMap,
    req_id: Option<Extension<RequestId>>,
    principal: Option<Extension<AuthenticatedPrincipal>>,
    Json(payload): Json<Value>,
    config: &SpRecordConfig,
) -> Result<ApiResponse<Value>, SpApiError> {
    let request_id = request_id_from_ext(req_id);
    guard_reserved(&table, config, &request_id)?;
    let schema = service
        .registry()
        .get(&table)
        .map_err(|e| e.with_request_id(request_id.clone()))?
        .clone();
    let opts = write_options_from_headers(&headers, config, actor_from_ext(principal));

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

    let result = service
        .upsert(&table, records_payload, &conflict_keys, &opts)
        .await
        .map_err(|e| e.with_request_id(request_id.clone()))?;

    let sanitized: Vec<Value> = result
        .records
        .into_iter()
        .map(|r| sanitize_record(r, &schema))
        .collect();

    Ok(ApiResponse::ok(json!(sanitized), request_id)
        .with_meta("created_count", result.created_count)
        .with_meta("updated_count", result.updated_count)
        .with_meta_registry(&meta))
}
