use laravel::axum::extract::Extension;
use laravel::container::Inject;
use laravel::http::Request;
use laravel::routing::{Params, Router};
#[cfg(not(feature = "mcp"))]
use serde_json::json;

use crate::config::SpRecordConfig;
use crate::crud::active::ActiveRecordStore;
use crate::crud::service::RecordService;
#[cfg(not(feature = "mcp"))]
use crate::envelope::ApiResponse;
use crate::envelope::MetaRegistry;
use crate::http::handlers::records::{self, AuthenticatedPrincipal, request_id_from_ext};
use crate::http::middleware::{RequestId, RequestIdMiddleware};
use crate::http::package_error::fallback_not_found;
use crate::modules::rpc;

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

#[cfg(not(feature = "mcp"))]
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
    #[cfg_attr(not(feature = "openapi"), allow(unused_variables))]
    let docs_private = config.docs_private;
    #[cfg_attr(not(feature = "openapi"), allow(unused_variables))]
    let docs_enabled = config.docs_enabled;
    let shared_cfg = config.clone();

    // PHP's web routes (`/api-docs`, outside `api_prefix`).
    #[cfg(feature = "openapi")]
    if docs_enabled {
        crate::modules::openapi::http::register_web_routes(router, docs_private);
    }

    // RFC 9728 Protected Resource Metadata (outside `api_prefix`).
    #[cfg(feature = "mcp")]
    {
        use crate::modules::mcp::http as mcp_http;
        router.get(
            "/.well-known/oauth-protected-resource",
            mcp_http::oauth_protected_resource,
        );
        router.get(
            "/.well-known/oauth-protected-resource/{*path}",
            mcp_http::oauth_protected_resource,
        );
    }

    // RequestIdMiddleware is idempotent: the package installs it so the request id, client
    // address and user agent are always known to the audit trail, host-installed or not.
    router
        .prefix(&api_prefix)
        .middleware(RequestIdMiddleware)
        .group(move |route| {
            // 1. Literal reserved groups first (before `{table}` wildcard routes).
            #[cfg(feature = "openapi")]
            if docs_enabled {
                crate::modules::openapi::http::register_docs_routes(route, docs_private);
            }

            #[cfg(feature = "mcp")]
            {
                use crate::modules::mcp::http as mcp_http;
                route.post("/mcp/schema", mcp_http::schema);
                route.post("/mcp", mcp_http::data);
                route.get("/mcp", mcp_http::method_not_allowed);
                route.post("/mcp/message", mcp_http::data);
                route.get("/mcp/sse", mcp_http::sse);
            }
            #[cfg(not(feature = "mcp"))]
            {
                route.post(
                    "/mcp/schema",
                    |meta: Inject<MetaRegistry>, request: Request| async move {
                        let request_id = request_id_from_request(&request);
                        ApiResponse::ok(json!({ "mcp": "schema" }), request_id)
                            .with_meta_registry(&meta)
                    },
                );
                route.post(
                    "/mcp",
                    |meta: Inject<MetaRegistry>, request: Request| async move {
                        let request_id = request_id_from_request(&request);
                        ApiResponse::ok(json!({ "mcp": "data" }), request_id)
                            .with_meta_registry(&meta)
                    },
                );
            }

            if !rpc_prefix.is_empty() {
                // Global RPC: literal prefix, so it is matched before `{table}` routes.
                let cfg = shared_cfg.clone();
                route.any(
                    &format!("/{rpc_prefix}/{{*function}}"),
                    move |params, rpc, service, meta, req_id, principal, request| {
                        let cfg = cfg.clone();
                        async move {
                            rpc::global(
                                params, rpc, service, meta, req_id, principal, request, &cfg,
                            )
                            .await
                        }
                    },
                );
            }

            // 2. Wildcard `{table}` routes after literal reserved routes.
            if rpc_prefix.is_empty() {
                // Functions share `/{x}` and `/{table}/{x}` with CRUD: one handler decides.
                let cfg = shared_cfg.clone();
                route.any(
                    "/{table}",
                    move |params, rpc, service, meta, req_id, principal, request| {
                        let cfg = cfg.clone();
                        async move {
                            rpc::bare_root(
                                params, rpc, service, meta, req_id, principal, request, &cfg,
                            )
                            .await
                        }
                    },
                );
            } else {
                let cfg = shared_cfg.clone();
                route.get(
                    "/{table}",
                    move |Params(table): Params<String>,
                          service: Inject<RecordService<ActiveRecordStore>>,
                          meta: Inject<MetaRegistry>,
                          req_id: Option<Extension<RequestId>>,
                          request: Request| {
                        let cfg = cfg.clone();
                        async move {
                            records::index(
                                &table,
                                &service,
                                &meta,
                                request.headers(),
                                request.uri(),
                                request_id_from_ext(req_id),
                                request.extension::<AuthenticatedPrincipal>(),
                                &cfg,
                            )
                            .await
                        }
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
            }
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
            if rpc_prefix.is_empty() {
                let cfg = shared_cfg.clone();
                route.any(
                    "/{table}/{id}",
                    move |params, rpc, service, meta, req_id, principal, request| {
                        let cfg = cfg.clone();
                        async move {
                            rpc::bare_table(
                                params, rpc, service, meta, req_id, principal, request, &cfg,
                            )
                            .await
                        }
                    },
                );
                let cfg = shared_cfg.clone();
                route.any(
                    "/{table}/{id}/{*function}",
                    move |params, rpc, service, meta, req_id, principal, request| {
                        let cfg = cfg.clone();
                        async move {
                            rpc::bare_record(
                                params, rpc, service, meta, req_id, principal, request, &cfg,
                            )
                            .await
                        }
                    },
                );
            } else {
                // Table and record RPC: the literal `rpc_prefix` segment outranks `{id}`.
                let cfg = shared_cfg.clone();
                route.any(
                    &format!("/{{table}}/{rpc_prefix}/{{*function}}"),
                    move |params, rpc, service, meta, req_id, principal, request| {
                        let cfg = cfg.clone();
                        async move {
                            rpc::table(params, rpc, service, meta, req_id, principal, request, &cfg)
                                .await
                        }
                    },
                );
                let cfg = shared_cfg.clone();
                route.any(
                    &format!("/{{table}}/{{id}}/{rpc_prefix}/{{*function}}"),
                    move |params, rpc, service, meta, req_id, principal, request| {
                        let cfg = cfg.clone();
                        async move {
                            rpc::record(
                                params, rpc, service, meta, req_id, principal, request, &cfg,
                            )
                            .await
                        }
                    },
                );
                let cfg = shared_cfg.clone();
                route.get(
                    "/{table}/{id}",
                    move |params, service, meta, headers, uri, req_id, principal| {
                        let cfg = cfg.clone();
                        async move {
                            records::show(
                                params, service, meta, headers, uri, req_id, principal, &cfg,
                            )
                            .await
                        }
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
                            records::delete(params, service, meta, headers, req_id, principal, &cfg)
                                .await
                        }
                    },
                );
            }
            let cfg = shared_cfg.clone();
            route.post(
                "/{table}/{id}/restore",
                move |params, service, meta, headers, req_id, principal| {
                    let cfg = cfg.clone();
                    async move {
                        records::restore(params, service, meta, headers, req_id, principal, &cfg)
                            .await
                    }
                },
            );
            let cfg = shared_cfg;
            route.delete(
                "/{table}/{id}/force",
                move |params, service, meta, headers, req_id, principal| {
                    let cfg = cfg.clone();
                    async move {
                        records::force_delete(
                            params, service, meta, headers, req_id, principal, &cfg,
                        )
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
