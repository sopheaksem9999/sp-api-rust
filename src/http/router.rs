use laravel::container::Inject;
use laravel::http::Request;
use laravel::routing::{Params, Router};
use serde_json::json;

use crate::config::SpRecordConfig;
use crate::envelope::{ApiResponse, MetaRegistry};
use crate::error::SpApiError;
use crate::http::handlers::records;
use crate::http::middleware::RequestId;
use crate::http::package_error::fallback_not_found;
use crate::schema::TableRegistry;

/// Returns `true` when `segment` is a reserved package route prefix (`docs`, `mcp`, or `rpc_prefix`).
pub fn is_reserved(segment: &str, rpc_prefix: &str) -> bool {
    segment == "docs" || segment == "mcp" || (!rpc_prefix.is_empty() && segment == rpc_prefix)
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

fn request_id_from_request(request: &Request) -> String {
    request
        .extension::<RequestId>()
        .map(|id| id.as_str().to_owned())
        .unwrap_or_default()
}

/// Registers the package HTTP routes on `router` with literal reserved groups
/// mounted before `{table}` wildcard routes.
pub fn register_api_routes(router: &mut Router, config: &SpRecordConfig) {
    let api_prefix = normalize_prefix(&config.api_prefix);
    let rpc_prefix = config.rpc_prefix.trim_matches('/').to_owned();
    let docs_private = config.docs_private;
    let shared_cfg = config.clone();

    router.prefix(&api_prefix).group(move |route| {
        // 1. Literal reserved groups first (before `{table}` wildcard routes).
        route.get(
            "/docs/openapi",
            move |meta: Inject<MetaRegistry>, request: Request| async move {
                openapi_placeholder(docs_private, &meta, &request)
            },
        );
        route.get(
            "/docs/openapi.json",
            move |meta: Inject<MetaRegistry>, request: Request| async move {
                openapi_placeholder(docs_private, &meta, &request)
            },
        );

        route.post(
            "/mcp/schema",
            |meta: Inject<MetaRegistry>, request: Request| async move {
                let request_id = request_id_from_request(&request);
                ApiResponse::ok(json!({ "mcp": "schema" }), request_id).with_meta_registry(&meta)
            },
        );
        route.post(
            "/mcp",
            |meta: Inject<MetaRegistry>, request: Request| async move {
                let request_id = request_id_from_request(&request);
                ApiResponse::ok(json!({ "mcp": "data" }), request_id).with_meta_registry(&meta)
            },
        );

        if !rpc_prefix.is_empty() {
            let rpc_path = format!("/{rpc_prefix}/{{function}}");
            route.any(
                &rpc_path,
                |Params(function): Params<String>,
                 meta: Inject<MetaRegistry>,
                 request: Request| async move {
                    let request_id = request_id_from_request(&request);
                    ApiResponse::ok(json!({ "function": function }), request_id)
                        .with_meta_registry(&meta)
                },
            );
        }

        // 2. Wildcard `{table}` route after literal reserved routes.
        let rpc_guard = rpc_prefix.clone();
        route.get(
            "/{table}",
            move |Params(table): Params<String>,
                  registry: Inject<TableRegistry>,
                  meta: Inject<MetaRegistry>,
                  request: Request| async move {
                let request_id = request_id_from_request(&request);
                if is_reserved(&table, &rpc_guard) {
                    return Err(
                        SpApiError::from_package_status(404, request_id).expect("404 is mapped")
                    );
                }
                let schema = registry
                    .get(&table)
                    .map_err(|err| err.with_request_id(request_id.clone()))?;
                Ok(ApiResponse::ok(json!({ "table": schema.name }), request_id)
                    .with_meta_registry(&meta))
            },
        );
        let cfg = shared_cfg.clone();
        route.post(
            "/{table}",
            move |params, service, meta, headers, req_id, principal, payload| {
                let cfg = cfg.clone();
                async move {
                    records::create(
                        params, service, meta, headers, req_id, principal, payload, &cfg,
                    )
                    .await
                }
            },
        );
        let cfg = shared_cfg.clone();
        route.post(
            "/{table}/upsert",
            move |params, service, meta, headers, req_id, principal, payload| {
                let cfg = cfg.clone();
                async move {
                    records::upsert(
                        params, service, meta, headers, req_id, principal, payload, &cfg,
                    )
                    .await
                }
            },
        );
        #[cfg(feature = "bulk")]
        register_bulk_routes(route, &shared_cfg);
        let cfg = shared_cfg.clone();
        route.get(
            "/{table}/{id}",
            move |params, service, meta, headers, req_id| {
                let cfg = cfg.clone();
                async move { records::show(params, service, meta, headers, req_id, &cfg).await }
            },
        );
        let cfg = shared_cfg.clone();
        route.put(
            "/{table}/{id}",
            move |params, service, meta, headers, req_id, principal, payload| {
                let cfg = cfg.clone();
                async move {
                    records::update(
                        params, service, meta, headers, req_id, principal, payload, &cfg,
                    )
                    .await
                }
            },
        );
        let cfg = shared_cfg.clone();
        route.patch(
            "/{table}/{id}",
            move |params, service, meta, headers, req_id, principal, payload| {
                let cfg = cfg.clone();
                async move {
                    records::patch(
                        params, service, meta, headers, req_id, principal, payload, &cfg,
                    )
                    .await
                }
            },
        );
        let cfg = shared_cfg.clone();
        route.delete(
            "/{table}/{id}",
            move |params, service, meta, headers, req_id, principal| {
                let cfg = cfg.clone();
                async move {
                    records::delete(params, service, meta, headers, req_id, principal, &cfg).await
                }
            },
        );
        let cfg = shared_cfg.clone();
        route.post(
            "/{table}/{id}/restore",
            move |params, service, meta, headers, req_id, principal| {
                let cfg = cfg.clone();
                async move {
                    records::restore(params, service, meta, headers, req_id, principal, &cfg).await
                }
            },
        );
        let cfg = shared_cfg;
        route.delete(
            "/{table}/{id}/force",
            move |params, service, meta, headers, req_id, principal| {
                let cfg = cfg.clone();
                async move {
                    records::force_delete(params, service, meta, headers, req_id, principal, &cfg)
                        .await
                }
            },
        );

        route.fallback(fallback_not_found);
    });
}

/// Mounts `POST /{table}/bulk` and `/{table}/bulk/{create,update,delete,upsert}`.
///
/// The routes are always mounted; with `bulk_operations = false` they answer the
/// package `404` envelope (rather than a `405` from the neighbouring `/{table}/{id}`
/// routes), matching PHP where the routes are simply not registered.
#[cfg(feature = "bulk")]
fn register_bulk_routes(route: &mut Router, config: &SpRecordConfig) {
    use crate::modules::bulk::{self, BulkAction};

    for (path, action) in [
        ("/{table}/bulk", BulkAction::Mixed),
        ("/{table}/bulk/create", BulkAction::Create),
        ("/{table}/bulk/update", BulkAction::Update),
        ("/{table}/bulk/delete", BulkAction::Delete),
        ("/{table}/bulk/upsert", BulkAction::Upsert),
    ] {
        let cfg = config.clone();
        route.post(
            path,
            move |params, service, meta, headers, req_id, principal, query, payload| {
                let cfg = cfg.clone();
                async move {
                    bulk::handle(
                        action, params, service, meta, headers, req_id, principal, query, payload,
                        &cfg,
                    )
                    .await
                }
            },
        );
    }
}

#[allow(clippy::result_large_err)]
fn openapi_placeholder(
    docs_private: bool,
    meta: &MetaRegistry,
    request: &Request,
) -> Result<ApiResponse<serde_json::Value>, SpApiError> {
    let request_id = request_id_from_request(request);
    if docs_private {
        return Err(SpApiError::from_package_status(404, request_id).expect("404 is mapped"));
    }
    Ok(ApiResponse::ok(json!({ "openapi": "3.1.0" }), request_id).with_meta_registry(meta))
}
