//! SPAPI-35: OpenAPI 3.1, `llms.txt`, the Scalar `/api-docs` page and the Bruno/Postman
//! exporters.

#![allow(clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::sync::Arc;

use laravel::config::Config;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
use sp_api_rust::http::middleware::RequestIdMiddleware;
use sp_api_rust::http::router::register_api_routes;
use sp_api_rust::modules::rpc::RpcFunction;
use sp_api_rust::schema::{ColumnDef, ColumnType, IdType, RelationDef, RelationKind, TableSchema};
use sp_api_rust::testing::InsecureAnyBearer;
use sp_api_rust::{SpApiRegistry, SpApiRustServiceProvider, SpRecordConfig};

#[cfg(feature = "openapi")]
use sp_api_rust::modules::openapi::{
    OPENAPI_CONTENT_TYPE, OpenApiContributions, OpenApiDocumentBuilder, OpenApiDocumentContributor,
    OpenApiError, OpenApiSettings, schema_name,
};

const CONTENT_TYPE: &str = "application/vnd.oai.openapi+json; charset=utf-8";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn products() -> TableSchema {
    TableSchema::new("products")
        .pms_name("product")
        .version_column("version")
        .soft_deletes(true)
        .hidden(["cost_secret"])
        .searchable(["name"])
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("name", ColumnType::String).nullable(false))
        .column(ColumnDef::new("price", ColumnType::Decimal).nullable(true))
        .column(ColumnDef::new("active", ColumnType::Boolean).nullable(true))
        .column(ColumnDef::new("meta", ColumnType::Json).nullable(true))
        .column(ColumnDef::new("version", ColumnType::Integer).nullable(true))
        .column(ColumnDef::new("cost_secret", ColumnType::String).nullable(true))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
        .column(ColumnDef::new("created_at", ColumnType::DateTime).nullable(true))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime).nullable(true))
        .relation(RelationDef::new(
            "reviews",
            RelationKind::HasMany,
            "reviews",
            "product_id",
            "id",
        ))
}

fn reviews() -> TableSchema {
    TableSchema::new("reviews")
        .id_type(IdType::Uuid)
        .auth_read(false)
        .can_delete(false)
        .column(ColumnDef::new("id", ColumnType::Uuid).nullable(false))
        .column(ColumnDef::new("body", ColumnType::Text).nullable(false))
        .column(ColumnDef::new("product_id", ColumnType::Integer).nullable(true))
}

fn build_app(
    configure: impl FnOnce(&mut SpApiRegistry) + 'static,
    config: impl FnOnce(&mut Config) + 'static,
) -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(configure));
        })
        .with_config(move |cfg, _| {
            cfg.app.url = "https://api.example.com".to_owned();
            cfg.app.name = "Shop".to_owned();
            config(cfg);
        })
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(InsecureAnyBearer);
            middleware.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| register_api_routes(route, &cfg));
        })
        .create()
}

fn default_app() -> Application {
    build_app(
        |reg| {
            reg.register_table(products());
            reg.register_table(reviews());
        },
        |_| {},
    )
}

// ---------------------------------------------------------------------------
// Structural OpenAPI validator
// ---------------------------------------------------------------------------

fn deref<'a>(doc: &'a Value, value: &'a Value) -> &'a Value {
    match value.get("$ref").and_then(Value::as_str) {
        Some(reference) => doc
            .pointer(reference.strip_prefix('#').expect("local ref"))
            .unwrap_or_else(|| panic!("dangling $ref {reference}")),
        None => value,
    }
}

fn collect_refs(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                if key == "$ref"
                    && let Some(reference) = nested.as_str()
                {
                    out.push(reference.to_owned());
                }
                collect_refs(nested, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|i| collect_refs(i, out)),
        _ => {}
    }
}

fn placeholders(path: &str) -> Vec<String> {
    path.split('/')
        .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .map(str::to_owned)
        .collect()
}

/// OpenAPI 3.1 structure the package guarantees: required fields, every `$ref` resolves,
/// unique non-empty operationIds, path templates fully parameterised, unique parameters,
/// declared tags and security schemes, valid schema `type`s.
fn assert_valid_openapi(doc: &Value) {
    assert_eq!(doc["openapi"], "3.1.0");
    assert!(doc["info"]["title"].as_str().is_some_and(|t| !t.is_empty()));
    assert!(
        doc["info"]["version"]
            .as_str()
            .is_some_and(|t| !t.is_empty())
    );
    assert!(doc["paths"].is_object() && doc["components"].is_object());

    let mut refs = Vec::new();
    collect_refs(doc, &mut refs);
    for reference in &refs {
        let pointer = reference
            .strip_prefix('#')
            .unwrap_or_else(|| panic!("non-local ref {reference}"));
        assert!(doc.pointer(pointer).is_some(), "dangling $ref {reference}");
    }

    let tags: BTreeSet<&str> = doc["tags"]
        .as_array()
        .map(|t| t.iter().filter_map(|t| t["name"].as_str()).collect())
        .unwrap_or_default();
    let schemes: BTreeSet<&str> = doc["components"]["securitySchemes"]
        .as_object()
        .map(|s| s.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let mut operation_ids = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        assert!(path.starts_with('/'), "{path}");
        let path_params: Vec<&Value> = item
            .get("parameters")
            .and_then(Value::as_array)
            .map(|p| p.iter().map(|p| deref(doc, p)).collect())
            .unwrap_or_default();
        for (method, op) in item.as_object().unwrap() {
            if method == "parameters" {
                continue;
            }
            assert!(
                [
                    "get", "put", "post", "delete", "options", "head", "patch", "trace"
                ]
                .contains(&method.as_str()),
                "{path} {method}"
            );
            let id = op["operationId"]
                .as_str()
                .unwrap_or_else(|| panic!("{method} {path} has no operationId"));
            assert!(
                !id.is_empty() && operation_ids.insert(id.to_owned()),
                "duplicate operationId {id}"
            );
            assert!(
                op["summary"].as_str().is_some_and(|s| !s.is_empty()),
                "{method} {path} summary"
            );
            assert!(
                op["responses"].as_object().is_some_and(|r| !r.is_empty()),
                "{method} {path} responses"
            );
            for code in op["responses"].as_object().unwrap().keys() {
                assert!(
                    code.len() == 3 && code.parse::<u16>().is_ok(),
                    "{path} status {code}"
                );
            }
            for tag in op["tags"].as_array().into_iter().flatten() {
                assert!(
                    tags.contains(tag.as_str().unwrap()),
                    "undeclared tag {tag} on {method} {path}"
                );
            }
            let mut all: Vec<&Value> = path_params.clone();
            all.extend(
                op.get("parameters")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|p| deref(doc, p)),
            );
            let mut seen = BTreeSet::new();
            for parameter in &all {
                let key = (
                    parameter["name"].as_str().unwrap().to_owned(),
                    parameter["in"].as_str().unwrap().to_owned(),
                );
                assert!(
                    seen.insert(key.clone()),
                    "duplicate parameter {key:?} on {method} {path}"
                );
                if parameter["in"] == "path" {
                    assert_eq!(parameter["required"], true, "{path}");
                }
            }
            for name in placeholders(path) {
                assert!(
                    all.iter()
                        .any(|p| p["in"] == "path" && p["name"] == name.as_str()),
                    "{method} {path} lacks path parameter {name}"
                );
            }
            for requirement in op["security"].as_array().into_iter().flatten() {
                for scheme in requirement.as_object().unwrap().keys() {
                    assert!(schemes.contains(scheme.as_str()), "unknown scheme {scheme}");
                }
            }
        }
    }
    assert_schema_types(&doc["components"]["schemas"]);
}

fn assert_schema_types(value: &Value) {
    const TYPES: [&str; 7] = [
        "string", "number", "integer", "boolean", "array", "object", "null",
    ];
    match value {
        Value::Object(map) => {
            if let Some(t) = map.get("type") {
                let ok = |t: &Value| t.as_str().is_some_and(|t| TYPES.contains(&t));
                assert!(
                    ok(t)
                        || t.as_array()
                            .is_some_and(|a| !a.is_empty() && a.iter().all(ok)),
                    "bad type {t}"
                );
            }
            map.values().for_each(assert_schema_types);
        }
        Value::Array(items) => items.iter().for_each(assert_schema_types),
        _ => {}
    }
}

async fn fetch_spec(app: &Application) -> Value {
    let response = app.get("/api/v1/docs/openapi.json").await;
    response.assert_ok();
    response.json()
}

fn keys(value: &Value) -> Vec<String> {
    value
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// /docs/openapi.json
// ---------------------------------------------------------------------------

#[cfg(feature = "openapi")]
#[laravel::test]
async fn openapi_json_has_the_vendor_content_type_and_a_valid_structure() {
    let app = default_app();
    for path in ["/api/v1/docs/openapi", "/api/v1/docs/openapi.json"] {
        let response = app.get(path).await;
        response.assert_ok();
        response.assert_header("content-type", CONTENT_TYPE);
        response.assert_header("x-content-type-options", "nosniff");
        assert_valid_openapi(&response.json());
    }
    assert_eq!(OPENAPI_CONTENT_TYPE, CONTENT_TYPE);
}

#[cfg(feature = "openapi")]
#[laravel::test]
async fn openapi_json_describes_the_live_routes_and_behaviour() {
    let app = default_app();
    let doc = fetch_spec(&app).await;
    assert_valid_openapi(&doc);

    // Routes: every table, only its enabled endpoints.
    let paths = keys(&doc["paths"]);
    for expected in [
        "/api/v1/products",
        "/api/v1/products/{id}",
        "/api/v1/products/upsert",
        "/api/v1/products/{id}/restore",
        "/api/v1/products/{id}/force",
        "/api/v1/reviews",
    ] {
        assert!(
            paths.contains(&expected.to_owned()),
            "missing {expected} in {paths:?}"
        );
    }
    assert!(
        doc["paths"]["/api/v1/reviews/{id}"]["delete"].is_null(),
        "can_delete(false)"
    );
    assert!(doc["paths"]["/api/v1/reviews/{id}"]["get"].is_object());
    // Soft delete routes only exist on soft-deleting tables.
    assert!(doc["paths"].get("/api/v1/reviews/{id}/restore").is_none());

    // typegen contract: {Name}Read / {Name}Write, `required` = non-nullable columns.
    let schemas = &doc["components"]["schemas"];
    let read = &schemas["ProductsRead"];
    assert_eq!(read["properties"]["name"]["type"], "string");
    assert_eq!(
        read["properties"]["price"]["type"],
        json!(["number", "null"])
    );
    assert_eq!(read["properties"]["price"]["format"], "decimal");
    assert_eq!(
        read["properties"]["price"]["nullable"], true,
        "3.0-style readers keep the flag"
    );
    assert!(read["properties"]["name"].get("nullable").is_none());
    assert_eq!(
        read["properties"]["price"]["nullable"], true,
        "3.0-style readers (Dart typegen) keep the flag"
    );
    assert!(read["properties"]["name"].get("nullable").is_none());
    assert_eq!(read["required"], json!(["name"]));
    assert!(
        read["properties"].get("created_at").is_none()
            && read["properties"].get("updated_at").is_none()
    );
    assert!(
        schemas["Products"]["properties"]
            .get("created_at")
            .is_some(),
        "full schema keeps timestamps"
    );
    let write = &schemas["ProductsWrite"];
    assert!(
        write["properties"].get("id").is_none(),
        "integer ids are server-managed"
    );
    assert!(
        write["properties"].get("version").is_none(),
        "version column is server-managed"
    );
    assert_eq!(
        schemas["ReviewsWrite"]["properties"]["id"]["format"],
        "uuid"
    );
    assert_eq!(
        doc["paths"]["/api/v1/reviews/{id}"]["parameters"][0]["schema"]["format"],
        "uuid"
    );

    // Never: hidden columns, deleted_at.
    assert!(
        !doc.to_string().contains("cost_secret"),
        "hidden column leaked"
    );
    for name in ["Products", "ProductsRead", "ProductsWrite"] {
        assert!(
            schemas[name]["properties"].get("deleted_at").is_none(),
            "{name}"
        );
    }

    // Auth: auth_read=false is public, the rest needs a bearer token and documents 401/403.
    let list_reviews = &doc["paths"]["/api/v1/reviews"]["get"];
    assert_eq!(list_reviews["security"], json!([]));
    assert!(list_reviews["responses"].get("401").is_none());
    assert_eq!(
        doc["paths"]["/api/v1/reviews"]["post"]["security"],
        json!([{"bearerAuth": []}])
    );
    let list_products = &doc["paths"]["/api/v1/products"]["get"];
    assert_eq!(list_products["security"], json!([{"bearerAuth": []}]));
    assert_eq!(
        list_products["responses"]["401"]["$ref"],
        "#/components/responses/Unauthorized"
    );
    assert_eq!(
        list_products["responses"]["403"]["$ref"],
        "#/components/responses/Forbidden"
    );
    assert_eq!(
        list_products["x-sp-auth"]["permissions"],
        json!(["view:product"])
    );
    assert_eq!(list_products["x-sp-auth"]["public"], false);

    // List: cursor pagination, headers, meta.
    let headers = &list_products["responses"]["200"]["headers"];
    for header in ["X-Total-Count", "X-Cursor", "X-Request-ID"] {
        assert!(headers.get(header).is_some(), "{header}");
        let reference = headers[header]["$ref"].as_str().unwrap();
        assert!(doc.pointer(reference.trim_start_matches('#')).is_some());
    }
    let list_params: Vec<Value> = list_products["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| deref(&doc, p).clone())
        .collect();
    let names: Vec<&str> = list_params
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    for expected in [
        "cursor",
        "direction",
        "cursor_column",
        "per_page",
        "total",
        "sortby",
        "order",
        "search",
        "select",
        "name",
        "price",
    ] {
        assert!(names.contains(&expected), "{expected} in {names:?}");
    }
    assert!(
        !names.contains(&"page"),
        "cursor-only: no offset pagination"
    );
    assert!(!names.contains(&"cost_secret"));
    let meta = &doc["components"]["schemas"]["ListMeta"]["properties"];
    for field in [
        "cursor",
        "next_cursor",
        "prev_cursor",
        "last_cursor",
        "first_cursor",
        "direction",
        "cursor_column",
        "total",
        "request_id",
    ] {
        assert!(meta.get(field).is_some(), "{field}");
    }
    let sort = list_params.iter().find(|p| p["name"] == "sortby").unwrap();
    assert!(!sort["schema"]["enum"].to_string().contains("cost_secret"));
    assert!(
        sort["schema"]["enum"]
            .as_array()
            .unwrap()
            .contains(&json!("price"))
    );
    assert_eq!(doc["x-sp-pagination"]["mode"], "cursor");

    // Optimistic concurrency only where there is a version column.
    let put = &doc["paths"]["/api/v1/products/{id}"]["put"];
    assert!(put["parameters"].to_string().contains("IfMatch"));
    assert!(put["responses"].get("409").is_some());
    assert!(doc["paths"]["/api/v1/reviews/{id}"]["put"]["parameters"].is_null());

    // Envelope and error codes.
    let error = &doc["components"]["schemas"]["ErrorEnvelope"]["properties"]["error_code"]["enum"];
    for code in [0, 10002, 10004, 10008, 10009, 10010, 10016] {
        assert!(error.as_array().unwrap().contains(&json!(code)), "{code}");
    }
    let ok = &doc["paths"]["/api/v1/products/{id}"]["get"]["responses"]["200"]["content"]["application/json"]
        ["schema"];
    assert_eq!(
        ok["required"],
        json!(["success", "error_code", "message", "data", "meta"])
    );

    // Bulk (default features include `bulk`).
    #[cfg(feature = "bulk")]
    {
        assert!(doc["paths"]["/api/v1/products/bulk"]["post"].is_object());
        assert!(
            doc["paths"]["/api/v1/products/bulk"]["post"]["responses"]
                .get("413")
                .is_some()
        );
        assert!(
            doc["paths"]["/api/v1/products/bulk/upsert"]["post"]["parameters"]
                .to_string()
                .contains("MatchOn")
        );
        assert!(
            doc["paths"]["/api/v1/reviews/bulk/delete"].is_null(),
            "can_delete(false)"
        );
    }

    // No secrets or environment values: only the public server URL.
    assert_eq!(doc["servers"][0]["url"], "https://api.example.com");
    let text = doc.to_string();
    assert!(!text.contains("/Users/") && !text.contains(env!("CARGO_MANIFEST_DIR")));
}

#[cfg(feature = "openapi")]
#[laravel::test]
async fn tenant_header_is_documented_only_for_tenant_scoped_tables_when_tenancy_is_on() {
    let app = build_app(
        |reg| {
            reg.register_table(
                products()
                    .tenant("tenant_id")
                    .column(ColumnDef::new("tenant_id", ColumnType::String)),
            );
            reg.register_table(reviews());
        },
        |cfg| cfg.section_mut::<SpRecordConfig>().enable_tenant_id = true,
    );
    let doc = fetch_spec(&app).await;
    assert_valid_openapi(&doc);
    assert_eq!(
        doc["components"]["parameters"]["TenantHeader"]["name"],
        "X-Tenant-ID"
    );
    assert!(
        doc["paths"]["/api/v1/products"]["parameters"]
            .to_string()
            .contains("TenantHeader")
    );
    assert!(doc["paths"]["/api/v1/reviews"]["parameters"].is_null());
    assert!(
        doc["components"]["schemas"]["ProductsWrite"]["properties"]
            .get("tenant_id")
            .is_none(),
        "tenant column is server-set"
    );
    assert_eq!(
        doc["x-sp-tenant"],
        json!({"enabled": true, "header": "X-Tenant-ID"})
    );
}

#[cfg(feature = "openapi")]
#[laravel::test]
async fn a_new_table_appears_and_a_table_named_like_a_reserved_route_does_not() {
    let one = build_app(
        |reg| {
            reg.register_table(products());
        },
        |_| {},
    );
    let two = build_app(
        |reg| {
            reg.register_table(products());
            reg.register_table(reviews());
            reg.register_table(
                TableSchema::new("docs").column(ColumnDef::new("id", ColumnType::Integer)),
            );
            reg.register_table(
                TableSchema::new("rpc").column(ColumnDef::new("id", ColumnType::Integer)),
            );
        },
        |_| {},
    );
    let (a, b) = (fetch_spec(&one).await, fetch_spec(&two).await);
    assert!(a["paths"].get("/api/v1/reviews").is_none());
    assert!(b["paths"].get("/api/v1/reviews").is_some());
    assert!(b["components"]["schemas"].get("ReviewsRead").is_some());
    // `docs` and `rpc` are routes, not tables: their paths would answer 404.
    assert!(b["paths"].get("/api/v1/docs").is_none() && b["paths"].get("/api/v1/rpc").is_none());
    assert!(b["components"]["schemas"].get("Docs").is_none());
    assert_valid_openapi(&b);
}

#[cfg(feature = "openapi")]
#[laravel::test]
async fn the_document_is_deterministic_whatever_the_registration_order() {
    let a = build_app(
        |reg| {
            reg.register_table(products());
            reg.register_table(reviews());
        },
        |_| {},
    );
    let b = build_app(
        |reg| {
            reg.register_table(reviews());
            reg.register_table(products());
        },
        |_| {},
    );
    let first = a.get("/api/v1/docs/openapi.json").await.text();
    assert_eq!(first, a.get("/api/v1/docs/openapi.json").await.text());
    assert_eq!(first, b.get("/api/v1/docs/openapi.json").await.text());
}

#[cfg(feature = "openapi")]
#[test]
fn schema_names_follow_php_and_the_typegen() {
    assert_eq!(schema_name("customers"), "Customers");
    assert_eq!(schema_name("sp_roles"), "Sp_roles");
    assert_eq!(schema_name("foo-bar"), "Foo_bar");
    assert_eq!(schema_name("Foo Bar"), "Foo_Bar");
    assert_eq!(schema_name("a/../b"), "A_.._b");
}

#[cfg(feature = "openapi")]
#[laravel::test]
async fn functions_are_documented_with_their_methods_auth_and_paths() {
    let app = build_app(
        |reg| {
            reg.register_table(products());
            reg.register_global_fn(
                "ping",
                RpcFunction::new(|_| async { Ok(json!("pong")) })
                    .public(true)
                    .description("Liveness probe")
                    .methods([laravel::axum::http::Method::GET]),
            );
            reg.register_global_fn(
                "reports/{year}",
                RpcFunction::new(|_| async { Ok(json!({})) })
                    .pms_name(["view:report"])
                    .payload_schema(json!({
                        "properties": { "format": { "type": "string", "description": "pdf or csv" } },
                        "required": ["format"],
                    })),
            );
            reg.register_table_fn(
                "products",
                "stats",
                RpcFunction::new(|_| async { Ok(json!({})) }),
            );
        },
        |_| {},
    );
    let doc = fetch_spec(&app).await;
    assert_valid_openapi(&doc);
    let ping = &doc["paths"]["/api/v1/rpc/ping"];
    assert_eq!(
        keys(ping),
        vec!["get".to_owned()],
        "only the allowed method"
    );
    assert_eq!(ping["get"]["security"], json!([]));
    assert_eq!(ping["get"]["summary"], "Liveness probe");
    let report = &doc["paths"]["/api/v1/rpc/reports/{year}"]["post"];
    assert_eq!(report["x-sp-auth"]["permissions"], json!(["view:report"]));
    assert!(report["responses"].get("403").is_some());
    let body = &report["requestBody"];
    assert_eq!(
        body["required"], true,
        "a required field makes the body required"
    );
    let schema = &body["content"]["application/json"]["schema"];
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["properties"]["format"]["description"], "pdf or csv");
    assert!(doc["paths"]["/api/v1/products/rpc/stats"]["get"].is_object());
    assert!(doc["paths"]["/api/v1/products/{id}/rpc/stats"]["get"].is_object());
    assert!(doc["tags"].to_string().contains("RPC - Reports"));
}

#[cfg(feature = "openapi")]
#[laravel::test]
async fn function_query_and_response_schemas_are_documented_like_php() {
    let app = build_app(
        |reg| {
            reg.register_table(products());
            reg.register_global_fn(
                "reports/summary",
                RpcFunction::new(|_| async { Ok(json!({})) })
                    .methods([laravel::axum::http::Method::GET])
                    .query_schema(json!({
                        "properties": {
                            "year": { "type": "integer", "description": "Report year" },
                            "format": { "type": "string" },
                        },
                        "required": ["year"],
                    }))
                    .response_schema(json!({
                        "type": "object",
                        "properties": { "total": { "type": "number" } },
                    })),
            );
        },
        |_| {},
    );
    let doc = fetch_spec(&app).await;
    assert_valid_openapi(&doc);
    let get = &doc["paths"]["/api/v1/rpc/reports/summary"]["get"];
    let params = get["parameters"].as_array().expect("query parameters");
    let year = params
        .iter()
        .find(|p| p["name"] == "year")
        .expect("year param");
    assert_eq!(year["in"], "query");
    assert_eq!(year["required"], true);
    assert_eq!(year["description"], "Report year");
    assert_eq!(year["schema"], json!({ "type": "integer" }));
    let format = params
        .iter()
        .find(|p| p["name"] == "format")
        .expect("format param");
    assert_eq!(format["required"], false);
    let ok = &get["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(ok["properties"]["total"]["type"], "number");
}

// ---------------------------------------------------------------------------
// Built-in modules reflect their enabled state
// ---------------------------------------------------------------------------

#[cfg(all(feature = "openapi", feature = "webhooks"))]
#[laravel::test]
async fn webhook_tables_appear_only_when_enabled_and_never_expose_the_secret() {
    use sp_api_rust::SpWebhooksConfig;
    let off = fetch_spec(&build_app(
        |reg| {
            reg.register_table(products());
        },
        |_| {},
    ))
    .await;
    assert!(
        !keys(&off["paths"]).iter().any(|p| p.contains("sp_webhook")),
        "module disabled"
    );

    let on = build_app(
        |reg| {
            reg.register_table(products());
        },
        |cfg| cfg.section_mut::<SpWebhooksConfig>().enabled = true,
    );
    let doc = fetch_spec(&on).await;
    assert_valid_openapi(&doc);
    assert!(doc["paths"].get("/api/v1/sp_webhook_endpoints").is_some());
    for name in [
        "Sp_webhook_endpoints",
        "Sp_webhook_endpointsRead",
        "Sp_webhook_endpointsWrite",
    ] {
        let props = &doc["components"]["schemas"][name]["properties"];
        assert!(props.is_object(), "{name}");
        assert!(
            props.get("secret").is_none(),
            "{name} exposes the webhook secret"
        );
        assert!(props.get("url").is_some());
    }
    // Deliveries are read only.
    assert!(
        doc["paths"]["/api/v1/sp_webhook_deliveries"]
            .get("post")
            .is_none()
    );
}

#[cfg(all(feature = "openapi", feature = "audit"))]
#[laravel::test]
async fn the_audit_table_is_documented_only_when_the_module_is_enabled() {
    use sp_api_rust::SpAuditConfig;
    let off = build_app(
        |reg| {
            reg.register_table(products());
        },
        |cfg| cfg.section_mut::<SpAuditConfig>().enabled = false,
    );
    assert!(
        !keys(&fetch_spec(&off).await["paths"])
            .iter()
            .any(|p| p.contains("sp_audit_logs"))
    );
    let on = build_app(
        |reg| {
            reg.register_table(products());
        },
        |_| {},
    );
    let doc = fetch_spec(&on).await;
    assert!(doc["paths"].get("/api/v1/sp_audit_logs").is_some());
    assert_valid_openapi(&doc);
}

// ---------------------------------------------------------------------------
// is_private, llms.txt, contributions, failure handling
// ---------------------------------------------------------------------------

#[cfg(feature = "openapi")]
#[laravel::test]
async fn private_docs_answer_404_on_every_docs_route() {
    let app = build_app(
        |reg| {
            reg.register_table(products());
        },
        |cfg| cfg.section_mut::<SpRecordConfig>().docs_private = true,
    );
    for path in [
        "/api/v1/docs/openapi",
        "/api/v1/docs/openapi.json",
        "/api/v1/docs/llms.txt",
        "/api/v1/docs/llms.mdx",
    ] {
        let response = app
            .get(path)
            .header("Authorization", "Bearer anything")
            .await;
        response.assert_status(404);
        let body = response.json();
        assert_eq!(body["success"], false);
        assert_eq!(body["error_code"], 10009, "{path}");
        assert!(!body.to_string().contains("products"));
    }
}

#[cfg(feature = "openapi")]
#[laravel::test]
async fn llms_txt_is_a_short_agent_contract_without_the_api_shape() {
    let app = default_app();
    for path in ["/api/v1/docs/llms.txt", "/api/v1/docs/llms.mdx"] {
        let response = app.get(path).await;
        response.assert_ok();
        response.assert_header("content-type", "text/markdown; charset=utf-8");
        response.assert_header("x-content-type-options", "nosniff");
        let text = response.text();
        assert!(text.contains("https://api.example.com/api/v1/docs/openapi.json"));
        assert!(text.contains("application/vnd.oai.openapi+json"));
        assert!(text.contains("- Configured tables: "));
        assert!(text.contains("Pagination is cursor based"));
        for leaked in ["products", "reviews", "cost_secret", "name"] {
            assert!(!text.contains(&format!("`{leaked}`")), "{leaked}");
        }
        assert!(!text.contains("cost_secret"));
    }
}

#[cfg(feature = "openapi")]
struct AddsPing;

#[cfg(feature = "openapi")]
impl OpenApiDocumentContributor for AddsPing {
    fn contribute(&self, builder: &mut OpenApiDocumentBuilder) -> Result<(), OpenApiError> {
        builder.add_path(
            "/health/{kind}",
            json!({
                "parameters": [{"name": "kind", "in": "path", "required": true, "schema": {"type": "string"}}],
                "get": {"summary": "Health", "operationId": "health", "responses": {"200": {"description": "ok"}}},
            }),
        )
    }
}

#[cfg(feature = "openapi")]
#[laravel::test]
async fn contributions_are_merged_and_validated() {
    let app = build_app(
        |reg| {
            reg.register_table(products());
            let mut contributions = OpenApiContributions::default();
            contributions
                .components
                .entry("schemas".into())
                .or_default()
                .insert("Money".into(), json!({"type": "string"}));
            contributions.tags.push(json!({"name": "Custom"}));
            contributions
                .extensions
                .insert("x-owner".into(), json!("platform"));
            reg.openapi_contributions(contributions);
            reg.openapi_contributor(AddsPing);
        },
        |_| {},
    );
    let doc = fetch_spec(&app).await;
    assert_valid_openapi(&doc);
    assert_eq!(doc["components"]["schemas"]["Money"]["type"], "string");
    assert_eq!(doc["x-owner"], "platform");
    assert!(doc["paths"]["/health/{kind}"]["get"].is_object());

    // Conflicts and invalid contributions are rejected without leaking details.
    let bad = build_app(
        |reg| {
            reg.register_table(products());
            let mut contributions = OpenApiContributions::default();
            contributions
                .extensions
                .insert("x-sp-secret".into(), json!(1));
            reg.openapi_contributions(contributions);
        },
        |_| {},
    );
    let response = bad.get("/api/v1/docs/openapi.json").await;
    response.assert_status(500);
    assert_eq!(
        response.json()["message"],
        "Failed to generate OpenAPI specification"
    );
    assert!(!response.text().contains("x-sp-secret"));
}

#[cfg(feature = "openapi")]
#[test]
fn the_builder_validates_like_php() {
    let doc = json!({"openapi": "3.1.0", "paths": {"/a": {"get": {"summary": "A", "operationId": "a", "responses": {"200": {"description": "ok"}}}}}, "components": {"schemas": {}}, "tags": [{"name": "T"}]});
    let mut builder = OpenApiDocumentBuilder::new(doc);
    let op = |id: &str| json!({"get": {"summary": "S", "operationId": id, "responses": {"200": {"description": "ok"}}}});
    assert!(builder.add_path("a", op("x")).is_err(), "must begin with /");
    assert!(builder.add_path("/a", op("x")).is_err(), "path conflict");
    assert!(
        builder.add_path("/b", op("a")).is_err(),
        "operationId conflict"
    );
    assert!(
        builder.add_path("/c/{id}", op("c")).is_err(),
        "missing path parameter"
    );
    assert!(
        builder
            .add_path(
                "/d",
                json!({"get": {"operationId": "d", "responses": {"200": {}}}})
            )
            .is_err(),
        "summary required"
    );
    assert!(builder.add_path("/e", op("e")).is_ok());
    assert!(
        builder
            .add_component("schemas", "bad name", json!({}))
            .is_err()
    );
    assert!(builder.add_component("nope", "X", json!({})).is_err());
    assert!(builder.add_tag(json!({"name": "T"})).is_err());
    assert!(builder.add_tag(json!({})).is_err());
    assert!(builder.add_extension("owner", json!(1)).is_err());
    assert!(builder.add_extension("x-sp-a", json!(1)).is_err());
    assert!(builder.add_extension("x-ok", json!(1)).is_ok());
    assert!(builder.add_extension("x-ok", json!(2)).is_err());
}

#[cfg(feature = "openapi")]
#[test]
fn settings_default_to_the_config_defaults() {
    let settings = OpenApiSettings::default();
    assert_eq!(settings.api_prefix, "api/v1");
    assert_eq!(settings.per_page_max, 10_000);
}

// ---------------------------------------------------------------------------
// Scalar /api-docs
// ---------------------------------------------------------------------------

#[cfg(feature = "openapi")]
mod scalar {
    use super::*;
    use sp_api_rust::modules::openapi::docs_ui::{
        DocsService, DocsSettings, escape_html, json_for_html,
    };

    #[test]
    fn json_in_html_cannot_close_the_script_element() {
        let hostile = json!({
            "a": "</script><script>alert(1)</script>",
            "b": "<!-- x -->",
            "c": "line\u{2028}sep\u{2029}",
            "d": "a&b",
        });
        let out = json_for_html(&hostile);
        for forbidden in ["</", "<!--", "<script", ">", "&", "\u{2028}", "\u{2029}"] {
            assert!(!out.contains(forbidden), "{forbidden:?} in {out}");
        }
        let round: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(round, hostile, "escaping must not change the data");
        assert_eq!(
            escape_html("<a href=\"x\">'&"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;"
        );
    }

    #[test]
    fn the_page_escapes_every_dynamic_value_and_carries_a_matching_csp() {
        let settings = DocsSettings {
            app_name: "<img src=x onerror=alert(1)>".to_owned(),
            access_token_key: "</script><script>alert(2)</script>".to_owned(),
            ..DocsSettings::default()
        };
        let page = DocsService::new(settings).render_page("abc123nonce");
        assert!(!page.html.contains("<img src=x"), "title is escaped");
        assert!(
            !page.html.contains("</script><script>alert(2)"),
            "settings JSON is escaped"
        );
        assert!(page.html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        // Exactly the scripts we ship: the pinned Scalar bundle, the JSON block and our code.
        assert_eq!(page.html.matches("<script").count(), 3);
        assert!(
            page.html
                .contains("<script type=\"application/json\" id=\"docs-settings\">")
        );
        assert!(page.html.contains("nonce=\"abc123nonce\""));
        assert!(
            page.csp.contains("script-src 'nonce-abc123nonce';"),
            "{}",
            page.csp
        );
        assert!(!page.csp.contains("jsdelivr"), "no CDN origin in the CSP");
        assert!(
            page.html.contains("proxyUrl: ''"),
            "Scalar's hosted proxy is disabled"
        );
        assert!(
            page.csp.contains("default-src 'none'") && page.csp.contains("frame-ancestors 'none'")
        );
        assert!(page.csp.contains("connect-src 'self'") && page.csp.contains("base-uri 'none'"));
        assert!(
            !page.csp.contains("unsafe-eval") && !page.csp.contains("script-src 'unsafe-inline'")
        );
        assert!(!page.html.contains("{{"), "every placeholder is filled");
        // The settings block parses back to the hostile value as data.
        let start =
            page.html.find("id=\"docs-settings\">").unwrap() + "id=\"docs-settings\">".len();
        let end = page.html[start..].find("</script>").unwrap() + start;
        let data: Value = serde_json::from_str(&page.html[start..end]).unwrap();
        assert_eq!(data["accessTokenKey"], "</script><script>alert(2)</script>");
        assert_eq!(data["specUrl"], "/api-docs/openapi.json");
    }

    #[test]
    fn the_only_third_party_script_is_pinned_with_an_integrity_hash() {
        let page = DocsService::new(DocsSettings::default()).render_page("n");
        let external: Vec<&str> = page
            .html
            .match_indices("src=\"")
            .map(|(i, _)| &page.html[i + 5..])
            .map(|s| &s[..s.find('"').unwrap()])
            .collect();
        assert_eq!(external.len(), 1, "{external:?}");
        assert!(
            external[0].starts_with("https://cdn.jsdelivr.net/npm/@scalar/api-reference@1."),
            "version pinned"
        );
        assert!(page.html.contains("integrity=\"sha384-"));
        assert!(page.html.contains("crossorigin=\"anonymous\""));
        assert!(page.html.contains("telemetry: false"), "no telemetry");
        assert!(
            !page.html.contains("innerHTML"),
            "dynamic text only through textContent"
        );
    }

    #[laravel::test]
    async fn api_docs_is_served_with_safe_headers_and_the_nonce_in_both_places() {
        let app = build_app(
            |reg| {
                reg.register_table(products());
            },
            |cfg| {
                cfg.section_mut::<sp_api_rust::SpApiDocsConfig>()
                    .access_token_key = "</script><script>alert(3)</script>".to_owned()
            },
        );
        let first = app.get("/api-docs").await;
        first.assert_ok();
        first.assert_header("content-type", "text/html; charset=utf-8");
        first.assert_header("x-content-type-options", "nosniff");
        first.assert_header("x-frame-options", "DENY");
        first.assert_header("cache-control", "no-store");
        first.assert_header("referrer-policy", "no-referrer");
        let csp = first.header("content-security-policy").unwrap().to_owned();
        let html = first.text();
        let nonce = csp
            .split("'nonce-")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap()
            .to_owned();
        assert!(nonce.len() >= 32);
        assert!(html.contains(&format!("nonce=\"{nonce}\"")));
        assert!(!html.contains("</script><script>alert(3)"));
        // A fresh nonce per response.
        let second = app.get("/api-docs").await;
        assert_ne!(second.header("content-security-policy").unwrap(), csp);
        // The page never embeds the document.
        assert!(!html.contains("products"));
    }

    #[laravel::test]
    async fn private_api_docs_spec_needs_an_authenticated_caller() {
        let app = build_app(
            |reg| {
                reg.register_table(products());
            },
            |cfg| cfg.section_mut::<SpRecordConfig>().docs_private = true,
        );
        // The shell is public (it holds no API shape); the spec is not.
        app.get("/api-docs").await.assert_ok();
        let denied = app.get("/api-docs/openapi.json").await;
        denied.assert_status(401);
        assert_eq!(denied.json()["error_code"], 10002);
        assert!(!denied.text().contains("products"));
        let ok = app
            .get("/api-docs/openapi.json")
            .header("Authorization", "Bearer t")
            .await;
        ok.assert_ok();
        ok.assert_header("content-type", CONTENT_TYPE);
        ok.assert_header("cache-control", "no-store");
        assert_valid_openapi(&ok.json());
    }

    #[laravel::test]
    async fn public_api_docs_spec_is_served_to_anyone() {
        let app = default_app();
        let ok = app.get("/api-docs/openapi.json").await;
        ok.assert_ok();
        assert_valid_openapi(&ok.json());
    }
}

// ---------------------------------------------------------------------------
// /api-docs/auth/login: SSRF guard
// ---------------------------------------------------------------------------

#[cfg(feature = "openapi")]
mod login {
    use super::*;
    use sp_api_rust::modules::openapi::docs_ui::{
        DocsService, DocsSettings, FakeLoginSender, LoginSendError,
    };
    use sp_api_rust::security::StaticResolver;

    fn service(settings: DocsSettings) -> (DocsService, FakeLoginSender, StaticResolver) {
        let sender = FakeLoginSender::new();
        let resolver = StaticResolver::new();
        resolver.set("api.example.com", &["93.184.216.34"]);
        resolver.set("rebind.example.com", &["10.0.0.5"]);
        resolver.set("evil.example.org", &["93.184.216.35"]);
        let svc = DocsService::new(settings)
            .with_sender(Arc::new(sender.clone()))
            .with_resolver(Arc::new(resolver.clone()));
        (svc, sender, resolver)
    }

    fn settings() -> DocsSettings {
        DocsSettings {
            app_url: "https://api.example.com".to_owned(),
            ..DocsSettings::default()
        }
    }

    fn creds(endpoint: Option<&str>) -> Value {
        let mut body = json!({"username": "ann@example.com", "password": "hunter2"});
        if let Some(endpoint) = endpoint {
            body["endpoint"] = json!(endpoint);
        }
        body
    }

    #[laravel::test]
    async fn a_client_endpoint_on_another_host_is_refused_without_a_request() {
        let (svc, sender, _) = service(settings());
        for endpoint in [
            "https://evil.example.org/login",
            "http://evil.example.org/login",
            "http://127.0.0.1/login",
            "http://[::1]/login",
            "http://169.254.169.254/latest/meta-data",
            "http://localhost/login",
            "http://10.0.0.1/login",
            "https://api.example.com:8443/login",
            "http://api.example.com/login",
            "https://api.example.com.evil.example.org/login",
            "https://user:pw@api.example.com/login",
            "ftp://api.example.com/login",
            "file:///etc/passwd",
        ] {
            let failure = svc
                .login(&creds(Some(endpoint)), endpoint)
                .await
                .expect_err(endpoint);
            assert_eq!(failure.status, 422, "{endpoint}");
            assert!(
                !failure.message.contains("example"),
                "message must not echo the URL"
            );
        }
        assert!(
            sender.requests().is_empty(),
            "nothing may be sent to a refused endpoint"
        );
    }

    #[laravel::test]
    async fn a_allowed_host_that_resolves_to_a_private_address_is_refused() {
        let (svc, sender, _) = service(DocsSettings {
            app_url: "https://rebind.example.com".to_owned(),
            ..DocsSettings::default()
        });
        let failure = svc.login(&creds(None), "c").await.unwrap_err();
        assert_eq!(failure.status, 422);
        assert!(sender.requests().is_empty());
    }

    #[laravel::test]
    async fn the_configured_login_is_called_once_pinned_and_the_token_is_returned() {
        let (svc, sender, _) = service(settings());
        sender.push_response(
            200,
            r#"{"data": {"nested": [{"access_token": "tok-123"}]}, "token_type": "Basic"}"#,
        );
        let token = svc.login(&creds(None), "c").await.unwrap();
        assert_eq!(
            token,
            json!({"access_token": "tok-123", "token_type": "Bearer"})
        );
        let sent = sender.requests();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].target.url.as_str(),
            "https://api.example.com/v1/auth/login"
        );
        assert_eq!(
            sent[0]
                .target
                .addrs
                .iter()
                .map(|a| a.ip().to_string())
                .collect::<Vec<_>>(),
            vec!["93.184.216.34"]
        );
        assert!(sent[0].timeout.as_secs() <= 10 && sent[0].max_response_bytes <= 64 * 1024);
        let body: Value = serde_json::from_slice(&sent[0].body).unwrap();
        assert_eq!(body["username"], "ann@example.com");
        assert_eq!(body["password"], "hunter2");
    }

    #[laravel::test]
    async fn an_endpoint_on_the_app_origin_is_accepted_and_relative_ones_stay_on_it() {
        let (svc, sender, _) = service(settings());
        sender.push_response(200, r#"{"access_token": "a"}"#);
        svc.login(&creds(Some("https://api.example.com/custom/login")), "c")
            .await
            .unwrap();
        sender.push_response(200, r#"{"access_token": "b"}"#);
        svc.login(&creds(Some("/other/login?x=1")), "c")
            .await
            .unwrap();
        // `//evil` and backslash tricks can only ever become a path on the app host.
        sender.push_response(200, r#"{"access_token": "c"}"#);
        svc.login(&creds(Some("//evil.example.org/login")), "c")
            .await
            .unwrap();
        let failure = svc
            .login(&creds(Some("\\\\evil.example.org")), "c")
            .await
            .unwrap_err();
        assert_eq!(failure.status, 422);
        let urls: Vec<String> = sender
            .requests()
            .iter()
            .map(|r| r.target.url.to_string())
            .collect();
        assert_eq!(
            urls,
            vec![
                "https://api.example.com/custom/login",
                "https://api.example.com/other/login?x=1",
                "https://api.example.com/evil.example.org/login",
            ]
        );
        assert!(
            sender
                .requests()
                .iter()
                .all(|r| r.target.url.host_str() == Some("api.example.com"))
        );
    }

    #[laravel::test]
    async fn an_absolute_login_api_is_an_operator_choice_but_still_guarded() {
        let (svc, sender, _) = service(DocsSettings {
            login_api: "https://evil.example.org/auth".to_owned(),
            ..settings()
        });
        sender.push_response(200, r#"{"access_token": "z"}"#);
        svc.login(&creds(None), "c").await.unwrap();
        assert_eq!(
            sender.requests()[0].target.url.host_str(),
            Some("evil.example.org")
        );
        // ...yet a loopback login URL is refused unless private addresses are allowed.
        let (svc, sender, _) = service(DocsSettings {
            login_api: "http://127.0.0.1:8000/login".to_owned(),
            ..settings()
        });
        assert_eq!(svc.login(&creds(None), "c").await.unwrap_err().status, 422);
        assert!(sender.requests().is_empty());
        let (svc, sender, _) = service(DocsSettings {
            login_api: "http://127.0.0.1:8000/login".to_owned(),
            allow_private_ips: true,
            ..settings()
        });
        sender.push_response(200, r#"{"access_token": "dev"}"#);
        svc.login(&creds(None), "c").await.unwrap();
    }

    #[laravel::test]
    async fn upstream_bodies_and_credentials_are_never_reflected() {
        let (svc, sender, _) = service(settings());
        sender.push_response(
            401,
            r#"{"message": "<script>alert(1)</script> internal-detail hunter2"}"#,
        );
        let failure = svc.login(&creds(None), "c").await.unwrap_err();
        assert_eq!((failure.status, failure.message), (401, "Login failed"));
        sender.push_response(200, r#"{"message": "no token here"}"#);
        assert_eq!(svc.login(&creds(None), "c").await.unwrap_err().status, 401);
        sender.push_response(500, "stack trace /srv/app");
        assert_eq!(svc.login(&creds(None), "c").await.unwrap_err().status, 502);
        sender.push_response(200, "not json at all");
        assert_eq!(svc.login(&creds(None), "c").await.unwrap_err().status, 401);
        for error in [
            LoginSendError::Timeout,
            LoginSendError::Connect,
            LoginSendError::Other,
        ] {
            sender.push_error(error);
            let failure = svc.login(&creds(None), "c").await.unwrap_err();
            assert_eq!(
                (failure.status, failure.message),
                (502, "Login endpoint unavailable")
            );
        }
        // An oversized or control-character token is not a token.
        sender.push_response(
            200,
            &format!(r#"{{"access_token": "{}"}}"#, "x".repeat(9000)),
        );
        assert_eq!(svc.login(&creds(None), "c").await.unwrap_err().status, 401);
        sender.push_response(200, r#"{"access_token": "a\nb"}"#);
        assert_eq!(svc.login(&creds(None), "c").await.unwrap_err().status, 401);
    }

    #[laravel::test]
    async fn the_fixed_docs_account_and_payload_limits_are_enforced() {
        let (svc, sender, _) = service(DocsSettings {
            email: Some("docs@example.com".to_owned()),
            ..settings()
        });
        let failure = svc.login(&creds(None), "c").await.unwrap_err();
        assert_eq!(failure.status, 401);
        assert!(sender.requests().is_empty());
        sender.push_response(200, r#"{"access_token": "t"}"#);
        svc.login(
            &json!({"username": "DOCS@example.com", "password": "p"}),
            "c",
        )
        .await
        .unwrap();
        let body: Value = serde_json::from_slice(&sender.requests()[0].body).unwrap();
        assert_eq!(
            body["email"], "docs@example.com",
            "the configured account is what is sent"
        );
        let (svc, _, _) = service(settings());
        let huge = json!({"username": "a".repeat(5000), "password": "p"});
        assert_eq!(svc.login(&huge, "c").await.unwrap_err().status, 422);
        let (svc, _, _) = service(DocsSettings {
            login_api: String::new(),
            ..settings()
        });
        assert_eq!(
            svc.login(&creds(None), "c").await.unwrap_err().message,
            "Login endpoint is required"
        );
    }

    #[laravel::test]
    async fn logins_are_rate_limited_per_client() {
        let (svc, sender, _) = service(DocsSettings {
            login_rate_limit_per_minute: 2,
            ..settings()
        });
        for _ in 0..2 {
            sender.push_response(401, "{}");
            assert_eq!(
                svc.login(&creds(None), "1.1.1.1").await.unwrap_err().status,
                401
            );
        }
        let limited = svc.login(&creds(None), "1.1.1.1").await.unwrap_err();
        assert_eq!(limited.status, 429);
        assert!(limited.retry_after_seconds.is_some());
        assert_eq!(
            sender.requests().len(),
            2,
            "the limited attempt is not forwarded"
        );
        sender.push_response(401, "{}");
        assert_eq!(
            svc.login(&creds(None), "2.2.2.2").await.unwrap_err().status,
            401,
            "per client"
        );
    }

    #[laravel::test]
    async fn the_http_route_refuses_external_hosts_and_accepts_the_allowed_one() {
        let sender = FakeLoginSender::new();
        let resolver = StaticResolver::new();
        resolver.set("api.example.com", &["93.184.216.34"]);
        let (s, r) = (sender.clone(), resolver.clone());
        let app = build_app(
            move |reg| {
                reg.register_table(products());
                reg.docs_login_sender(s);
                reg.docs_login_resolver(r);
            },
            |_| {},
        );
        let external = app
            .post("/api-docs/auth/login")
            .json(
                json!({"username": "a", "password": "b", "endpoint": "https://evil.example.org/x"}),
            )
            .await;
        external.assert_status(422);
        external.assert_header("cache-control", "no-store");
        assert_eq!(
            external.json()["message"],
            "Custom login endpoint is not allowed"
        );
        assert!(sender.requests().is_empty());

        sender.push_response(200, r#"{"access_token": "tok"}"#);
        let ok = app
            .post("/api-docs/auth/login")
            .json(json!({"username": "a", "password": "b"}))
            .await;
        ok.assert_ok();
        ok.assert_header("cache-control", "no-store");
        assert_eq!(
            ok.json(),
            json!({"access_token": "tok", "token_type": "Bearer"})
        );
        assert!(!ok.text().contains("\"b\""), "credentials are not echoed");

        // Not JSON: no forwarding either.
        app.post("/api-docs/auth/login")
            .body("username=a")
            .await
            .assert_status(422);
        assert_eq!(sender.requests().len(), 1);
        app.post("/api-docs/auth/logout").await.assert_ok();
    }
}

// ---------------------------------------------------------------------------
// Feature flags
// ---------------------------------------------------------------------------

#[cfg(not(feature = "openapi"))]
#[laravel::test]
async fn without_the_openapi_feature_the_docs_routes_are_absent() {
    let app = default_app();
    for path in [
        "/api/v1/docs/openapi",
        "/api/v1/docs/openapi.json",
        "/api/v1/docs/llms.txt",
        "/api/v1/docs/llms.mdx",
        "/api-docs",
        "/api-docs/openapi.json",
    ] {
        let response = app.get(path).await;
        response.assert_status(404);
    }
    app.post("/api-docs/auth/login")
        .json(json!({}))
        .await
        .assert_status(404);
}

// ---------------------------------------------------------------------------
// Exporters
// ---------------------------------------------------------------------------

#[cfg(feature = "exporters")]
mod exporters {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    use sp_api_rust::modules::openapi::OpenApiService;

    use super::*;
    use sp_api_rust::modules::exporters::fs::{
        confined_path, load_existing_directory, sanitize_file_name, write_files,
    };
    use sp_api_rust::modules::exporters::{
        ApiClientEmitter, ApiClientExportService, BrunoEmitter, ExportResult, ExportSettings,
        PostmanEmitter, bruno::BrunoExisting,
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("sp-api-rust-export-{}", laravel::str::uuid()));
            fs::create_dir_all(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }

        fn join(&self, tail: &str) -> PathBuf {
            self.0.join(tail)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct AddsLogin;

    impl OpenApiDocumentContributor for AddsLogin {
        fn contribute(&self, builder: &mut OpenApiDocumentBuilder) -> Result<(), OpenApiError> {
            builder.add_path(
                "/v1/auth/login",
                json!({"post": {
                    "tags": ["Auth"], "summary": "Login", "operationId": "login", "security": [],
                    "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"email": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "ok"}},
                }}),
            )?;
            builder.add_tag(json!({"name": "Auth"}))
        }
    }

    fn service_with(tables: Vec<TableSchema>, server_url: &str) -> OpenApiService {
        let mut registry = sp_api_rust::schema::TableRegistry::default();
        for table in tables {
            registry.register_table(table);
        }
        let mut rpc = SpApiRegistry::default();
        rpc.register_global_fn(
            "ping",
            RpcFunction::new(|_| async { Ok(json!(1)) }).public(true),
        );
        let settings = OpenApiSettings {
            app_name: "Shop".to_owned(),
            server_url: server_url.to_owned(),
            ..OpenApiSettings::default()
        };
        OpenApiService::new(
            registry,
            rpc.rpc_registry().clone(),
            Default::default(),
            settings,
        )
        .with_contributor(Arc::new(AddsLogin))
    }

    fn service() -> OpenApiService {
        service_with(vec![products(), reviews()], "https://api.example.com")
    }

    fn export_settings(svc: &OpenApiService) -> ExportSettings {
        ExportSettings::new(
            &svc.settings().app_name,
            &svc.settings().server_url,
            &svc.settings().api_prefix,
            "/v1/auth/login",
            "access_token",
        )
    }

    fn bruno(
        svc: &OpenApiService,
        existing: Option<&BTreeMap<String, String>>,
        regen: Option<&[String]>,
        force: bool,
    ) -> (ExportResult, BTreeMap<String, String>) {
        let spec = svc.generate().unwrap();
        let existing: Option<BrunoExisting> = existing.map(|e| e.clone().into());
        let existing = existing.as_ref();
        let result = ApiClientExportService::new(export_settings(svc)).build(
            &spec,
            existing,
            regen,
            &BrunoEmitter,
        );
        let files = BrunoEmitter.render(&result, existing, force);
        (result, files)
    }

    fn postman(
        svc: &OpenApiService,
        existing: Option<&Value>,
        regen: Option<&[String]>,
        force: bool,
    ) -> (ExportResult, Value) {
        let spec = svc.generate().unwrap();
        let result = ApiClientExportService::new(export_settings(svc)).build(
            &spec,
            existing,
            regen,
            &PostmanEmitter,
        );
        let out = PostmanEmitter.render(&result, existing, force);
        (result, out)
    }

    fn walk(root: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    stack.push(path);
                } else {
                    out.push(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn bruno_first_run_adds_everything_in_a_stable_layout() {
        let svc = service();
        let (result, files) = bruno(&svc, None, None, false);
        assert!(result.regenerated.is_empty() && result.skipped.is_empty());
        assert!(result.added.contains(&"List Products".to_owned()));
        assert!(!result.added.is_empty());
        for path in [
            "bruno.json",
            "collection.bru",
            "environments/Local.bru",
            "Products/List Products.bru",
            "Products/Get Products.bru",
            "Reviews/Create Reviews.bru",
            "Auth/Login.bru",
            "RPC/Ping.bru",
        ] {
            assert!(
                files.contains_key(path),
                "{path} in {:?}",
                files.keys().collect::<Vec<_>>()
            );
        }
        // Folder order: tables, then Auth, RPC last.
        let order: Vec<&str> = result.folders.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(order.last(), Some(&"RPC"));
        let list = &files["Products/List Products.bru"];
        assert!(list.starts_with("meta {\n  name: List Products\n  type: http\n  seq: 1\n}\n"));
        assert!(list.contains(
            "get {\n  url: {{baseUrl}}{{apiPrefix}}/products\n  body: none\n  auth: none\n}"
        ));
        assert!(list.contains("Authorization: Bearer {{authToken}}"));
        assert!(list.contains("~select: "));
        assert!(!list.contains("~cost_secret"));
        let get = &files["Products/Get Products.bru"];
        assert!(
            get.contains("url: {{baseUrl}}{{apiPrefix}}/products/:id")
                && get.contains("params:path {\n  id: 1\n}")
        );
        // Login stores the token and sends none; a public request sends no Authorization.
        let login = &files["Auth/Login.bru"];
        assert!(
            login.contains("script:post-response")
                && login.contains("bru.setVar(\"authToken\", token)")
        );
        assert!(!login.contains("Authorization: Bearer"));
        assert!(!files["RPC/Ping.bru"].contains("Authorization: Bearer"));
        assert!(files["Products/Create Products.bru"].contains("body:json {"));
    }

    #[test]
    fn bruno_output_is_deterministic() {
        let svc = service();
        let first = bruno(&svc, None, None, false).1;
        assert_eq!(first, bruno(&svc, None, None, false).1);
        let reversed = service_with(vec![reviews(), products()], "https://api.example.com");
        assert_eq!(first, bruno(&reversed, None, None, false).1);
    }

    #[test]
    fn bruno_buckets_added_regenerated_and_skipped_and_never_touch_skipped_files() {
        let svc = service();
        let (_, files) = bruno(&svc, None, None, false);
        let mut disk = files.clone();
        // A hand edit in Products and one in Reviews.
        let edited = format!("{}\n// hand edited\n", disk["Products/List Products.bru"]);
        disk.insert("Products/List Products.bru".to_owned(), edited.clone());
        disk.insert(
            "Reviews/List Reviews.bru".to_owned(),
            "meta {\n  name: List Reviews\n}\nmy own\n".to_owned(),
        );
        disk.remove("Reviews/Create Reviews.bru");

        // Second run, no --regen: existing requests are skipped (absent from the output), the
        // deleted one is added back.
        let (result, out) = bruno(&svc, Some(&disk), None, false);
        assert_eq!(result.added, vec!["Create Reviews".to_owned()]);
        assert!(result.regenerated.is_empty());
        assert!(
            result.skipped.contains(&"List Products".to_owned())
                && result.skipped.contains(&"List Reviews".to_owned())
        );
        assert_eq!(
            out.keys().cloned().collect::<Vec<_>>(),
            vec!["Reviews/Create Reviews.bru".to_owned()],
            "only the added file is written"
        );

        // --regen reviews: Reviews requests regenerate, Products stay skipped.
        let (result, out) = bruno(&svc, Some(&disk), Some(&["reviews".to_owned()]), false);
        assert!(result.regenerated.contains(&"List Reviews".to_owned()));
        assert!(result.skipped.contains(&"List Products".to_owned()));
        assert!(
            out.contains_key("Reviews/List Reviews.bru")
                && !out.contains_key("Products/List Products.bru")
        );
        assert!(
            out["Reviews/List Reviews.bru"].contains("url: {{baseUrl}}{{apiPrefix}}/reviews"),
            "overwritten by the generated one"
        );

        // --force: everything is regenerated, support files included.
        let spec = svc.generate().unwrap();
        let disk_ex: BrunoExisting = disk.clone().into();
        let result = ApiClientExportService::new(export_settings(&svc)).build(
            &spec,
            Some(&disk_ex),
            Some(&["all".to_owned()]),
            &BrunoEmitter,
        );
        let out = BrunoEmitter.render(&result, Some(&disk_ex), true);
        assert!(result.skipped.is_empty());
        assert!(out.contains_key("bruno.json") && out.contains_key("Products/List Products.bru"));
        assert_eq!(
            &out["Products/List Products.bru"],
            &files["Products/List Products.bru"]
        );
    }

    #[test]
    fn a_hand_renamed_request_at_a_generated_path_is_skipped_not_overwritten() {
        let svc = service();
        let (_, files) = bruno(&svc, None, None, false);
        let mut disk = files;
        disk.insert(
            "Products/List Products.bru".to_owned(),
            "meta {\n  name: My renamed list\n}\n".to_owned(),
        );
        let (result, out) = bruno(&svc, Some(&disk), None, false);
        assert!(
            result.skipped.contains(&"List Products".to_owned()),
            "{:?}",
            result.added
        );
        assert!(!out.contains_key("Products/List Products.bru"));
    }

    #[test]
    fn an_existing_environment_only_gains_the_missing_secret_slot() {
        let svc = service();
        let (_, files) = bruno(&svc, None, None, false);
        let mut disk = files;
        disk.insert(
            "environments/Local.bru".to_owned(),
            "vars {\n  baseUrl: http://mine\n  extra: 1\n}\n\nvars:secret [\n  other\n]\n"
                .to_owned(),
        );
        let (_, out) = bruno(&svc, Some(&disk), None, false);
        let env = &out["environments/Local.bru"];
        assert!(
            env.contains("baseUrl: http://mine")
                && env.contains("extra: 1")
                && env.contains("other")
                && env.contains("authToken")
        );
        disk.insert("environments/Local.bru".to_owned(), env.clone());
        assert!(
            !bruno(&svc, Some(&disk), None, false)
                .1
                .contains_key("environments/Local.bru"),
            "idempotent: {}",
            disk["environments/Local.bru"]
        );
    }

    #[test]
    fn no_secrets_reach_a_bruno_environment_or_a_postman_variable() {
        let svc = service_with(vec![products()], "https://admin:s3cr3t@api.example.com/");
        let (_, files) = bruno(&svc, None, None, false);
        let (_, collection) = postman(&svc, None, None, false);
        let everything = format!(
            "{}{}",
            files.values().cloned().collect::<String>(),
            collection
        );
        assert!(
            !everything.contains("s3cr3t") && !everything.contains("admin:"),
            "server URL user info stripped"
        );
        let env = &files["environments/Local.bru"];
        assert!(env.contains("baseUrl: https://api.example.com\n"));
        assert!(
            env.contains("vars:secret [\n  authToken\n]"),
            "a secret slot, never a value"
        );
        assert!(!everything.contains("Bearer ey"));
        let variables = collection["variable"].as_array().unwrap();
        let token = variables.iter().find(|v| v["key"] == "authToken").unwrap();
        assert_eq!(token["value"], "");
    }

    fn odd_tables() -> Vec<TableSchema> {
        [
            "..",
            ".hidden",
            "a\\b",
            "c:",
            "nl\nname",
            "x*?\"<>|y",
            "-",
            "con",
            "a b",
        ]
        .into_iter()
        .map(|name| TableSchema::new(name).column(ColumnDef::new("id", ColumnType::Integer)))
        .collect()
    }

    #[test]
    fn hostile_table_and_request_names_cannot_leave_the_output_directory() {
        let tmp = TempDir::new();
        let out = tmp.join("out");
        let mut tables = odd_tables();
        tables.push(products());
        let mut rpc = SpApiRegistry::default();
        for name in ["../../evil", "/abs/evil", "a/b", "..", "x\\y"] {
            rpc.register_global_fn(name, RpcFunction::new(|_| async { Ok(json!(1)) }));
        }
        let mut registry = sp_api_rust::schema::TableRegistry::default();
        tables.into_iter().for_each(|t| {
            registry.register_table(t);
        });
        let svc = OpenApiService::new(
            registry,
            rpc.rpc_registry().clone(),
            Default::default(),
            OpenApiSettings::default(),
        );
        let (_, files) = bruno(&svc, None, None, false);
        assert!(files.len() > 10);
        for relative in files.keys() {
            assert!(
                confined_path(&out, relative).is_ok(),
                "{relative:?} escapes"
            );
        }
        let written = write_files(&out, &files).unwrap();
        assert_eq!(written.len(), files.len());
        // Nothing but the output directory was created next to it.
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 1);
        for path in walk(&out) {
            assert!(
                !path.split('/').any(|c| c == ".." || c.starts_with('.')),
                "{path}"
            );
        }
        // Only `bruno.json`, `collection.bru`, `environments/Local.bru` and request files.
        assert!(
            walk(&out)
                .iter()
                .all(|p| p.ends_with(".bru") || p == "bruno.json")
        );
        let on_disk = load_existing_directory(&out);
        assert_eq!(on_disk.len(), files.len());
        // Nothing was written under the filesystem root or the parent by an absolute name.
        assert!(!Path::new("/abs").exists());
    }

    #[test]
    fn confined_paths_reject_traversal_and_odd_components() {
        let root = Path::new("/tmp/root");
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a/./b",
            "a//b",
            ".hidden/x.bru",
            "a\\b.bru",
            "C:/x",
            "a/b/",
            "x\0y",
        ] {
            assert!(confined_path(root, bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            confined_path(root, "Products/List Products.bru").unwrap(),
            root.join("Products").join("List Products.bru")
        );
        assert_eq!(sanitize_file_name("../x"), "_.._x");
        assert_eq!(sanitize_file_name(".."), "_._");
        assert_eq!(sanitize_file_name(""), "_");
        assert_eq!(sanitize_file_name("a/b\\c:d"), "a_b_c_d");
        assert_eq!(sanitize_file_name("name."), "name_");
        assert!(sanitize_file_name(&"x".repeat(500)).chars().count() <= 120);
    }

    #[cfg(unix)]
    #[test]
    fn writes_never_follow_symlinks_out_of_the_output_directory() {
        use std::os::unix::fs::symlink;
        let tmp = TempDir::new();
        let out = tmp.join("out");
        let outside = tmp.join("outside");
        fs::create_dir_all(&out).unwrap();
        fs::create_dir_all(&outside).unwrap();
        // A folder that is a symlink to elsewhere.
        symlink(&outside, out.join("Products")).unwrap();
        let svc = service();
        let (_, files) = bruno(&svc, None, None, false);
        let error = write_files(&out, &files).unwrap_err();
        assert!(error.to_string().contains("symlink"), "{error}");
        assert!(
            fs::read_dir(&outside).unwrap().next().is_none(),
            "nothing written through the link"
        );

        // A file that is a symlink to a victim file.
        let victim = tmp.join("victim.txt");
        fs::write(&victim, "precious").unwrap();
        let out2 = tmp.join("out2");
        fs::create_dir_all(&out2).unwrap();
        symlink(&victim, out2.join("bruno.json")).unwrap();
        let mut one = BTreeMap::new();
        one.insert("bruno.json".to_owned(), "{}".to_owned());
        assert!(write_files(&out2, &one).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "precious");
        // The output directory itself being a symlink is refused too.
        let link = tmp.join("link");
        symlink(&outside, &link).unwrap();
        assert!(write_files(&link, &one).is_err());
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[test]
    fn writes_are_atomic_and_leave_no_temporary_files() {
        let tmp = TempDir::new();
        let out = tmp.join("out");
        let svc = service();
        let (_, files) = bruno(&svc, None, None, false);
        write_files(&out, &files).unwrap();
        assert!(walk(&out).iter().all(|p| !p.contains(".tmp")));
        // Rewriting replaces the content in place.
        let mut changed = BTreeMap::new();
        changed.insert("collection.bru".to_owned(), "new".to_owned());
        write_files(&out, &changed).unwrap();
        assert_eq!(
            fs::read_to_string(out.join("collection.bru")).unwrap(),
            "new"
        );
        assert!(walk(&out).iter().all(|p| !p.contains(".tmp")));
        // A directory where a file belongs is an error, not a deletion.
        fs::create_dir_all(out.join("blocked.bru")).unwrap();
        let mut blocked = BTreeMap::new();
        blocked.insert("blocked.bru".to_owned(), "x".to_owned());
        assert!(write_files(&out, &blocked).is_err());
    }

    #[test]
    fn postman_v21_collection_shape_and_determinism() {
        let svc = service();
        let (result, collection) = postman(&svc, None, None, false);
        assert_eq!(
            collection["info"]["schema"],
            "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
        );
        assert_eq!(collection["info"]["name"], "Shop API");
        let keys: Vec<&str> = collection["variable"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["key"].as_str().unwrap())
            .collect();
        assert_eq!(keys, ["baseUrl", "apiPrefix", "authToken"]);
        let folders: Vec<&str> = collection["item"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        assert_eq!(folders.last(), Some(&"RPC"));
        let products_folder = collection["item"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == "Products")
            .unwrap();
        let list = products_folder["item"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "List Products")
            .unwrap();
        assert_eq!(list["request"]["method"], "GET");
        assert_eq!(
            list["request"]["url"]["raw"],
            "{{baseUrl}}{{apiPrefix}}/products"
        );
        assert_eq!(list["request"]["url"]["path"], json!(["products"]));
        assert_eq!(
            list["request"]["header"][1],
            json!({"key": "Authorization", "value": "Bearer {{authToken}}"})
        );
        assert!(
            list["request"]["description"]
                .as_str()
                .unwrap()
                .contains("Tip: append ?select=")
        );
        let create = products_folder["item"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "Create Products")
            .unwrap();
        assert_eq!(create["request"]["body"]["mode"], "raw");
        assert!(!result.added.is_empty());
        let login = collection["item"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|f| f["item"].as_array().unwrap().iter())
            .find(|i| i["name"] == "Login")
            .unwrap();
        assert_eq!(login["event"][0]["listen"], "test");
        assert!(
            login["request"]["header"]
                .as_array()
                .unwrap()
                .iter()
                .all(|h| h["key"] != "Authorization")
        );
        assert_eq!(collection, postman(&svc, None, None, false).1);
        assert_eq!(
            serde_json::to_string(&collection).unwrap(),
            serde_json::to_string(
                &postman(
                    &service_with(vec![reviews(), products()], "https://api.example.com"),
                    None,
                    None,
                    false
                )
                .1
            )
            .unwrap()
        );
    }

    #[test]
    fn postman_merge_keeps_hand_edits_unless_regenerated() {
        let svc = service();
        let (_, mut disk) = postman(&svc, None, None, false);
        disk["info"]["description"] = json!("mine");
        disk["variable"][2]["value"] = json!("my-own-token");
        disk["item"][0]["item"][0]["request"]["description"] = json!("HAND EDITED");
        let hand_edited_folder = disk["item"][0]["name"].as_str().unwrap().to_owned();
        let hand_edited_request = disk["item"][0]["item"][0]["name"]
            .as_str()
            .unwrap()
            .to_owned();
        disk["item"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "Mine", "item": []}));

        let (result, out) = postman(&svc, Some(&disk), None, false);
        assert!(result.added.is_empty() && result.regenerated.is_empty());
        assert!(!result.skipped.is_empty());
        assert_eq!(out, disk, "nothing to add: the collection is untouched");

        let key = hand_edited_folder.to_lowercase();
        let (result, out) = postman(&svc, Some(&disk), Some(&[key]), false);
        assert!(result.regenerated.contains(&hand_edited_request));
        assert_ne!(
            out["item"][0]["item"][0]["request"]["description"],
            "HAND EDITED"
        );
        assert_eq!(
            out["info"]["description"], "mine",
            "unknown top-level keys survive"
        );
        assert_eq!(out["variable"][2]["value"], "my-own-token");
        assert!(
            out["item"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["name"] == "Mine")
        );
        let (_, forced) = postman(&svc, Some(&disk), None, true);
        assert_eq!(
            forced["variable"][2]["value"], "my-own-token",
            "force keeps a stored authToken (SPAPI-75 B-M7)"
        );
    }

    #[test]
    fn duplicate_request_names_in_a_folder_get_distinct_files() {
        let mut rpc = SpApiRegistry::default();
        rpc.register_global_fn(
            "a/x",
            RpcFunction::new(|_| async { Ok(json!(1)) }).description("Same"),
        );
        rpc.register_global_fn(
            "b/x",
            RpcFunction::new(|_| async { Ok(json!(1)) }).description("Same"),
        );
        let svc = OpenApiService::new(
            Default::default(),
            rpc.rpc_registry().clone(),
            Default::default(),
            OpenApiSettings::default(),
        );
        let (result, files) = bruno(&svc, None, None, false);
        let rpc_files: Vec<&String> = files.keys().filter(|k| k.starts_with("RPC")).collect();
        assert_eq!(rpc_files.len(), result.added.len());
        assert_eq!(rpc_files.len(), 10, "{rpc_files:?}");
    }

    #[cfg(unix)]
    #[laravel::test]
    async fn the_commands_are_wired_and_follow_the_php_options() {
        let tmp = TempDir::new();
        let app = build_app(
            |reg| {
                reg.register_table(products());
                reg.register_table(reviews());
            },
            |_| {},
        );
        let spec_path = tmp.join("nested/openapi.json");
        app.command(&format!(
            "sp-api:export-openapi --output {} --pretty",
            spec_path.display()
        ))
        .await
        .assert_successful()
        .assert_output_contains("Output");
        let exported: Value =
            serde_json::from_str(&fs::read_to_string(&spec_path).unwrap()).unwrap();
        assert_valid_openapi(&exported);
        assert_eq!(
            exported,
            fetch_spec(&app).await,
            "the export is the served document"
        );
        // YAML switches the extension; a bad format fails.
        app.command(&format!(
            "sp-api:export-openapi --output {} --format yaml",
            tmp.join("o.json").display()
        ))
        .await
        .assert_successful();
        let yaml = fs::read_to_string(tmp.join("o.yaml")).unwrap();
        assert!(yaml.starts_with("\"openapi\": \"3.1.0\"") && yaml.contains("\"paths\":"));
        app.command(&format!(
            "sp-api:export-openapi --output {} --format toml",
            tmp.join("o.toml").display()
        ))
        .await
        .assert_failed();
        assert!(!tmp.join("o.toml").exists());

        // Bruno.
        let bruno_dir = tmp.join("api-client/bruno");
        app.command(&format!(
            "sp-api:export-bruno --output {} --dry-run",
            bruno_dir.display()
        ))
        .await
        .assert_successful()
        .assert_output_contains("+ Added");
        assert!(!bruno_dir.exists(), "--dry-run writes nothing");
        app.command(&format!(
            "sp-api:export-bruno --output {}",
            bruno_dir.display()
        ))
        .await
        .assert_successful();
        assert!(
            bruno_dir.join("Products/List Products.bru").is_file()
                && bruno_dir.join("environments/Local.bru").is_file()
        );
        let edited = bruno_dir.join("Products/List Products.bru");
        fs::write(&edited, "meta {\n  name: List Products\n}\nHAND\n").unwrap();
        app.command(&format!(
            "sp-api:export-bruno --output {}",
            bruno_dir.display()
        ))
        .await
        .assert_successful()
        .assert_output_contains("- Skipped");
        assert_eq!(
            fs::read_to_string(&edited).unwrap(),
            "meta {\n  name: List Products\n}\nHAND\n",
            "skipped files are untouched"
        );
        app.command(&format!(
            "sp-api:export-bruno --output {} --regen products",
            bruno_dir.display()
        ))
        .await
        .assert_successful();
        assert!(
            fs::read_to_string(&edited)
                .unwrap()
                .contains("url: {{baseUrl}}{{apiPrefix}}/products")
        );
        fs::write(&edited, "HAND2").unwrap();
        app.command(&format!(
            "sp-api:export-bruno --output {} --regen reviews",
            bruno_dir.display()
        ))
        .await
        .assert_successful();
        assert_eq!(fs::read_to_string(&edited).unwrap(), "HAND2");
        app.command(&format!(
            "sp-api:export-bruno --output {} --force",
            bruno_dir.display()
        ))
        .await
        .assert_successful();
        assert!(fs::read_to_string(&edited).unwrap().contains("meta {"));
        app.command(&format!(
            "sp-api:export-bruno --output {} --regen nope",
            bruno_dir.display()
        ))
        .await
        .assert_exit_code(2);
        app.command(&format!(
            "sp-api:export-bruno --output {} --regen all --force",
            bruno_dir.display()
        ))
        .await
        .assert_exit_code(2);

        // Postman.
        let postman_file = tmp.join("api-client/postman/collection.json");
        app.command(&format!(
            "sp-api:export-postman --output {}",
            postman_file.display()
        ))
        .await
        .assert_successful();
        let collection: Value =
            serde_json::from_str(&fs::read_to_string(&postman_file).unwrap()).unwrap();
        assert!(
            collection["info"]["schema"]
                .as_str()
                .unwrap()
                .contains("v2.1.0")
        );
        let mut edited_collection = collection.clone();
        edited_collection["item"][0]["item"][0]["request"]["description"] = json!("HAND");
        fs::write(
            &postman_file,
            serde_json::to_string(&edited_collection).unwrap(),
        )
        .unwrap();
        app.command(&format!(
            "sp-api:export-postman --output {}",
            postman_file.display()
        ))
        .await
        .assert_successful();
        let after: Value =
            serde_json::from_str(&fs::read_to_string(&postman_file).unwrap()).unwrap();
        assert_eq!(
            after["item"][0]["item"][0]["request"]["description"],
            "HAND"
        );
        fs::write(&postman_file, "not json").unwrap();
        app.command(&format!(
            "sp-api:export-postman --output {}",
            postman_file.display()
        ))
        .await
        .assert_failed();
        assert_eq!(
            fs::read_to_string(&postman_file).unwrap(),
            "not json",
            "an unreadable collection is never overwritten"
        );
        // A directory where the file belongs is refused.
        app.command(&format!(
            "sp-api:export-postman --output {}",
            tmp.join("api-client").display()
        ))
        .await
        .assert_failed();
        // And no `.tmp` leftovers anywhere.
        assert!(walk(&tmp.0).iter().all(|p| !p.contains(".tmp")));
    }
}

#[cfg(feature = "openapi")]
mod review_fixes_a {
    use super::*;
    use sp_api_rust::modules::openapi::docs_ui::{DocsService, DocsSettings, FakeLoginSender};
    use sp_api_rust::security::StaticResolver;

    #[laravel::test]
    async fn filling_the_rate_limiter_never_locks_out_unseen_clients() {
        let sender = FakeLoginSender::new();
        let resolver = StaticResolver::new();
        resolver.set("api.example.com", &["93.184.216.34"]);
        let svc = DocsService::new(DocsSettings {
            app_url: "https://api.example.com".to_owned(),
            login_rate_limit_per_minute: 2,
            ..DocsSettings::default()
        })
        .with_sender(Arc::new(sender.clone()))
        .with_resolver(Arc::new(resolver));
        let body = json!({"username": "a", "password": "b"});
        for _ in 0..10_050 {
            sender.push_response(401, "{}");
        }
        for i in 0..10_050 {
            let _ = svc.login(&body, &format!("attacker-{i}")).await;
        }
        // A client never seen before is served (401 from upstream), not refused with 429.
        sender.push_response(401, "{}");
        assert_eq!(svc.login(&body, "newcomer").await.unwrap_err().status, 401);
        // The most recent keys keep counting, so one client is still throttled.
        for _ in 0..1 {
            sender.push_response(401, "{}");
            assert_eq!(svc.login(&body, "newcomer").await.unwrap_err().status, 401);
        }
        let failure = svc.login(&body, "newcomer").await.unwrap_err();
        assert_eq!(failure.status, 429);
        assert!(failure.retry_after_seconds.is_some());
    }

    #[laravel::test]
    async fn clients_without_an_address_share_a_wider_bucket_and_ipv6_counts_per_64() {
        use sp_api_rust::modules::openapi::docs_ui::{UNKNOWN_CLIENT_KEY, client_rate_key};
        assert_eq!(client_rate_key(None), UNKNOWN_CLIENT_KEY);
        assert_eq!(client_rate_key(Some("  ")), UNKNOWN_CLIENT_KEY);
        assert_eq!(client_rate_key(Some("203.0.113.9")), "203.0.113.9");
        assert_eq!(
            client_rate_key(Some("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
            client_rate_key(Some("2001:db8:1:2:1::9"))
        );
        assert_ne!(
            client_rate_key(Some("2001:db8:1:3::1")),
            client_rate_key(Some("2001:db8:1:2::1"))
        );
        let sender = FakeLoginSender::new();
        let resolver = StaticResolver::new();
        resolver.set("api.example.com", &["93.184.216.34"]);
        let svc = DocsService::new(DocsSettings {
            app_url: "https://api.example.com".to_owned(),
            login_rate_limit_per_minute: 1,
            ..DocsSettings::default()
        })
        .with_sender(Arc::new(sender.clone()))
        .with_resolver(Arc::new(resolver));
        let body = json!({"username": "a", "password": "b"});
        // 10x the per-client limit for the shared "unknown" bucket.
        for _ in 0..10 {
            sender.push_response(401, "{}");
            assert_eq!(
                svc.login(&body, UNKNOWN_CLIENT_KEY)
                    .await
                    .unwrap_err()
                    .status,
                401
            );
        }
        assert_eq!(
            svc.login(&body, UNKNOWN_CLIENT_KEY)
                .await
                .unwrap_err()
                .status,
            429
        );
    }

    #[test]
    fn template_substitution_is_single_pass() {
        use sp_api_rust::modules::openapi::docs_ui::render_template;
        let out = render_template(
            "{{A}}|{{B}}|{{C}}",
            &[("A", "{{B}}"), ("B", "x{{A}}"), ("D", "y")],
        );
        assert_eq!(out, "{{B}}|x{{A}}|{{C}}");
        let page = DocsService::new(DocsSettings {
            app_name: "{{NONCE}}".to_owned(),
            ..DocsSettings::default()
        })
        .render_page("n0nce");
        assert!(page.html.contains("<title>{{NONCE}} - API Docs</title>"));
        // img-src no longer allows any https host.
        assert!(page.csp.contains("img-src 'self' data:;"), "{}", page.csp);
        assert!(!page.csp.contains("https:"));
    }

    #[test]
    fn allow_private_ips_is_ignored_outside_development_unless_explicit() {
        let on = DocsSettings {
            allow_private_ips: true,
            ..DocsSettings::default()
        };
        assert!(on.clone().for_environment(true).allow_private_ips);
        assert!(!on.clone().for_environment(false).allow_private_ips);
        let explicit = DocsSettings {
            allow_private_ips_in_production: true,
            ..on
        };
        assert!(explicit.for_environment(false).allow_private_ips);
    }

    #[laravel::test]
    async fn the_docs_routes_can_be_switched_off_at_runtime() {
        let app = build_app(
            |reg| {
                reg.register_table(products());
            },
            |cfg| cfg.section_mut::<SpRecordConfig>().docs_enabled = false,
        );
        for path in [
            "/api/v1/docs/openapi.json",
            "/api/v1/docs/llms.txt",
            "/api-docs",
            "/api-docs/openapi.json",
        ] {
            app.get(path).await.assert_status(404);
        }
        app.post("/api-docs/auth/login")
            .json(json!({}))
            .await
            .assert_status(404);
        // Default: on.
        default_app().get("/api-docs").await.assert_ok();
    }

    #[laravel::test]
    async fn llms_txt_escapes_config_strings() {
        use sp_api_rust::modules::openapi::OpenApiService;
        let mut registry = sp_api_rust::schema::TableRegistry::default();
        registry.register_table(products());
        let svc = OpenApiService::new(
            registry,
            Default::default(),
            Default::default(),
            OpenApiSettings {
                app_name: "Evil\n# Injected [x](http://e.example) `a` <b>".to_owned(),
                server_url: "https://x.example/a b\n[l](u)".to_owned(),
                tenant_enabled: true,
                tenant_header: "X-T\nenant_*".to_owned(),
                ..OpenApiSettings::default()
            },
        );
        let text = svc.generate_llms();
        assert!(text.starts_with("# Evil"), "{text}");
        assert!(!text.lines().any(|l| l.starts_with("# Injected")), "{text}");
        assert_eq!(
            text.lines().filter(|l| l.starts_with("# ")).count(),
            1,
            "{text}"
        );
        assert!(!text.contains("[x]") && !text.contains("[l]") && !text.contains("<b>"));
        assert!(text.contains("%0A") || !text.contains("a b"));
        // Header names are code spans (verbatim, no escaping); free text stays escaped.
        assert!(text.contains("`X-T enant_*`"), "{text}");
        assert!(text.contains("Evil \\#"), "{text}");
    }

    /// A small bearer "auth package": unlike `InsecureAnyBearer` it accepts one token only and
    /// attaches the principal on every route, as a host's real JWT middleware would.
    #[derive(Clone, Copy)]
    struct OneTokenAuth;
    impl laravel::http::Middleware for OneTokenAuth {
        async fn handle(
            &self,
            mut request: laravel::http::Request,
            next: laravel::http::Next,
        ) -> laravel::Result<laravel::http::Response> {
            if request.header("authorization") == Some("Bearer real-token") {
                request
                    .extensions_mut()
                    .insert(sp_api_rust::auth::AuthenticatedPrincipal {
                        id: "user-1".to_owned(),
                    });
            }
            Ok(next.run(request).await)
        }
    }

    #[laravel::test]
    async fn private_docs_work_behind_a_real_auth_style_middleware() {
        let app = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(SpApiRustServiceProvider::new(|reg| {
                    reg.register_table(products());
                }));
            })
            .with_config(|cfg, _| {
                cfg.app.url = "https://api.example.com".to_owned();
                cfg.section_mut::<SpRecordConfig>().docs_private = true;
            })
            .with_middleware(|middleware, _| {
                middleware.append(RequestIdMiddleware);
                middleware.append(OneTokenAuth);
                middleware.append(PackageEnvelopeErrorMiddleware);
            })
            .with_routing(|routing, config| {
                let cfg = config.section::<SpRecordConfig>().clone();
                routing.routes(move |route| register_api_routes(route, &cfg));
            })
            .create();
        let no_token = app.get("/api-docs/openapi.json").await;
        no_token.assert_status(401);
        assert_eq!(no_token.json()["error_code"], 10002);
        app.get("/api-docs/openapi.json")
            .header("Authorization", "Bearer forged")
            .await
            .assert_status(401);
        let ok = app
            .get("/api-docs/openapi.json")
            .header("Authorization", "Bearer real-token")
            .await;
        ok.assert_ok();
        assert_valid_openapi(&ok.json());
        // The `/docs/*` copies stay 404 for everyone when private.
        app.get("/api/v1/docs/openapi.json")
            .header("Authorization", "Bearer real-token")
            .await
            .assert_status(404);
    }

    #[test]
    fn rate_keys_are_canonical_and_garbage_shares_the_unknown_bucket() {
        use sp_api_rust::modules::openapi::docs_ui::{UNKNOWN_CLIENT_KEY, client_rate_key};
        assert_eq!(client_rate_key(Some("::ffff:203.0.113.9")), "203.0.113.9");
        assert_eq!(
            client_rate_key(Some("::ffff:203.0.113.9")),
            client_rate_key(Some("203.0.113.9"))
        );
        assert_eq!(
            client_rate_key(Some("::1")),
            client_rate_key(Some("0:0:0:0:0:0:0:1"))
        );
        for junk in ["not an ip", "1.2.3.4.5", &"x".repeat(5000), "<script>"] {
            assert_eq!(client_rate_key(Some(junk)), UNKNOWN_CLIENT_KEY, "{junk}");
        }
    }

    #[laravel::test]
    async fn eviction_keeps_the_recent_keys_counting() {
        let sender = FakeLoginSender::new();
        let resolver = StaticResolver::new();
        resolver.set("api.example.com", &["93.184.216.34"]);
        let svc = DocsService::new(DocsSettings {
            app_url: "https://api.example.com".to_owned(),
            login_rate_limit_per_minute: 2,
            ..DocsSettings::default()
        })
        .with_sender(Arc::new(sender.clone()))
        .with_resolver(Arc::new(resolver));
        let body = json!({"username": "a", "password": "b"});
        for _ in 0..10_300 {
            sender.push_response(401, "{}");
        }
        for i in 0..10_200 {
            let _ = svc.login(&body, &format!("k-{i}")).await;
        }
        // k-10199 is among the newest: its first attempt still counts.
        assert_eq!(svc.login(&body, "k-10199").await.unwrap_err().status, 401);
        assert_eq!(svc.login(&body, "k-10199").await.unwrap_err().status, 429);
    }

    /// Rejects every non-docs request without the real token (a strict host auth layer) and
    /// attaches the principal when the token is right.
    #[derive(Clone, Copy)]
    struct RejectingAuth;
    impl laravel::http::Middleware for RejectingAuth {
        async fn handle(
            &self,
            mut request: laravel::http::Request,
            next: laravel::http::Next,
        ) -> laravel::Result<laravel::http::Response> {
            let ok = request.header("authorization") == Some("Bearer real-token");
            if ok {
                request
                    .extensions_mut()
                    .insert(sp_api_rust::auth::AuthenticatedPrincipal {
                        id: "user-1".to_owned(),
                    });
            } else if !request.path().starts_with("/api-docs") {
                return Ok(laravel::http::Json(json!({"message": "rejected"}))
                    .with_status(401)
                    .with_header("X-Rejected", "1"));
            }
            Ok(next.run(request).await)
        }
    }

    #[laravel::test]
    async fn private_docs_behave_behind_a_layer_that_rejects_unauthenticated_calls() {
        let app = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(SpApiRustServiceProvider::new(|reg| {
                    reg.register_table(products());
                }));
            })
            .with_config(|cfg, _| {
                cfg.app.url = "https://api.example.com".to_owned();
                cfg.section_mut::<SpRecordConfig>().docs_private = true;
                // No login endpoint: the helper answers 422 without touching the network.
                cfg.section_mut::<sp_api_rust::SpApiDocsConfig>().login_api = String::new();
            })
            .with_middleware(|middleware, _| {
                middleware.append(RequestIdMiddleware);
                middleware.append(RejectingAuth);
                middleware.append(PackageEnvelopeErrorMiddleware);
            })
            .with_routing(|routing, config| {
                let cfg = config.section::<SpRecordConfig>().clone();
                routing.routes(move |route| register_api_routes(route, &cfg));
            })
            .create();
        // The layer does reject ordinary API calls...
        app.get("/api/v1/products").await.assert_status(401);
        // ...but the docs shell and login helper stay reachable (they must, to sign in)...
        app.get("/api-docs").await.assert_ok();
        app.post("/api-docs/auth/login")
            .json(json!({"username": "a", "password": "b"}))
            .await
            .assert_status(422);
        // ...and the spec itself needs the token.
        let denied = app.get("/api-docs/openapi.json").await;
        denied.assert_status(401);
        assert_eq!(denied.json()["error_code"], 10002);
        let ok = app
            .get("/api-docs/openapi.json")
            .header("Authorization", "Bearer real-token")
            .await;
        ok.assert_ok();
        assert_valid_openapi(&ok.json());
    }

    #[laravel::test]
    async fn contributions_reject_non_local_refs() {
        for bad in [
            "http://internal/x.json#/a",
            "file:///etc/passwd",
            "other.json#/a",
            "#/paths/~1x",
        ] {
            let app = build_app(
                move |reg| {
                    reg.register_table(products());
                    let mut contributions = OpenApiContributions::default();
                    contributions
                        .components
                        .entry("schemas".into())
                        .or_default()
                        .insert("Bad".into(), json!({"$ref": bad}));
                    reg.openapi_contributions(contributions);
                },
                |_| {},
            );
            app.get("/api/v1/docs/openapi.json")
                .await
                .assert_status(500);
        }
    }
}

#[cfg(feature = "exporters")]
mod review_fixes_b {
    use std::collections::BTreeMap;
    use std::fs;

    use super::*;
    use sp_api_rust::modules::exporters::fs::{
        confined_path, load_existing_directory, sanitize_file_name, write_atomic,
        write_files_guarded,
    };
    use sp_api_rust::modules::exporters::{
        ApiClientEmitter, ApiClientExportService, BrunoEmitter, ExportSettings,
        bruno::BrunoExisting,
    };
    use sp_api_rust::modules::openapi::OpenApiService;

    struct Tmp(std::path::PathBuf);
    impl Tmp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("sp-fixb-{}", laravel::str::uuid()));
            fs::create_dir_all(&p).unwrap();
            Self(p.canonicalize().unwrap())
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn app() -> Application {
        build_app(
            |reg| {
                reg.register_table(products());
                reg.register_table(reviews());
            },
            |_| {},
        )
    }

    fn service(rpc_names: &[(&str, &str)]) -> OpenApiService {
        let mut rpc = SpApiRegistry::default();
        for (name, description) in rpc_names {
            rpc.register_global_fn(
                *name,
                RpcFunction::new(|_| async { Ok(json!(1)) }).description(*description),
            );
        }
        let mut registry = sp_api_rust::schema::TableRegistry::default();
        registry.register_table(products());
        OpenApiService::new(
            registry,
            rpc.rpc_registry().clone(),
            Default::default(),
            OpenApiSettings::default(),
        )
    }

    fn build(
        svc: &OpenApiService,
        existing: Option<&BTreeMap<String, String>>,
    ) -> (
        sp_api_rust::modules::exporters::ExportResult,
        BTreeMap<String, String>,
    ) {
        let spec = svc.generate().unwrap();
        let settings = ExportSettings::new(
            "Shop",
            "https://api.example.com",
            "api/v1",
            "/v1/auth/login",
            "access_token",
        );
        let existing: Option<BrunoExisting> = existing.map(|e| e.clone().into());
        let existing = existing.as_ref();
        let result =
            ApiClientExportService::new(settings).build(&spec, existing, None, &BrunoEmitter);
        let files = BrunoEmitter.render(&result, existing, false);
        (result, files)
    }

    #[laravel::test]
    async fn unreadable_existing_files_are_skipped_never_overwritten() {
        let tmp = Tmp::new();
        let dir = tmp.0.join("bruno");
        let folder = dir.join("Products");
        fs::create_dir_all(&folder).unwrap();
        let latin1: Vec<u8> = b"meta {\n  name: List Products\n}\n\xe9 hand edit\n".to_vec();
        fs::write(folder.join("List Products.bru"), &latin1).unwrap();
        let big = vec![b'x'; 3 * 1024 * 1024];
        fs::write(folder.join("Get Products.bru"), &big).unwrap();
        // They are seen as existing even though they cannot be read back.
        let loaded = load_existing_directory(&dir);
        assert!(
            loaded.contains_key("Products/List Products.bru")
                && loaded.contains_key("Products/Get Products.bru")
        );
        app()
            .command(&format!("sp-api:export-bruno --output {}", dir.display()))
            .await
            .assert_successful();
        assert_eq!(fs::read(folder.join("List Products.bru")).unwrap(), latin1);
        assert_eq!(fs::read(folder.join("Get Products.bru")).unwrap(), big);
    }

    #[test]
    fn create_only_writes_never_replace_whatever_is_there_in_any_letter_case() {
        let tmp = Tmp::new();
        let root = tmp.0.join("out");
        fs::create_dir_all(root.join("Products")).unwrap();
        fs::write(root.join("Products/list products.bru"), "mine").unwrap();
        fs::write(root.join("Products/Get Products.bru"), "mine too").unwrap();
        let mut files = BTreeMap::new();
        for name in [
            "Products/List Products.bru",
            "Products/Get Products.bru",
            "Products/New.bru",
            "Products/Forced.bru",
        ] {
            files.insert(name.to_owned(), "generated".to_owned());
        }
        fs::write(root.join("Products/Forced.bru"), "old").unwrap();
        let written = write_files_guarded(&root, &files, |p| p == "Products/Forced.bru").unwrap();
        assert_eq!(
            written,
            vec![
                "Products/Forced.bru".to_owned(),
                "Products/New.bru".to_owned()
            ]
        );
        assert_eq!(
            fs::read_to_string(root.join("Products/list products.bru")).unwrap(),
            "mine"
        );
        assert_eq!(
            fs::read_to_string(root.join("Products/Get Products.bru")).unwrap(),
            "mine too"
        );
        assert_eq!(
            fs::read_to_string(root.join("Products/Forced.bru")).unwrap(),
            "generated"
        );
        let names: Vec<String> = fs::read_dir(root.join("Products"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_lowercase())
            .collect();
        assert_eq!(
            names.iter().filter(|n| *n == "list products.bru").count(),
            1,
            "no case-variant twin: {names:?}"
        );
        assert!(names.iter().all(|n| !n.ends_with(".tmp")));
    }

    #[test]
    fn colliding_sanitised_names_get_stable_suffixes_and_no_request_is_lost() {
        let svc = service(&[
            ("a", "A/B"),
            ("b", "A_B"),
            ("c", "a_b"),
            ("d", &"x".repeat(130)),
            ("e", &"x".repeat(125)),
        ]);
        let (result, files) = build(&svc, None);
        let requests: usize = result.folders.iter().map(|f| f.requests.len()).sum();
        let rpc_files = files.keys().filter(|k| k.starts_with("RPC")).count();
        let rpc_requests: usize = result
            .folders
            .iter()
            .filter(|f| f.name.starts_with("RPC"))
            .map(|f| f.requests.len())
            .sum();
        assert_eq!(rpc_files, rpc_requests, "one file per request");
        assert!(requests >= rpc_requests);
        assert_eq!(
            result.added.len(),
            requests,
            "the report counts every request once"
        );
        // Same input, same names.
        assert_eq!(files, build(&svc, None).1);
        let lower: std::collections::BTreeSet<String> =
            files.keys().map(|k| k.to_lowercase()).collect();
        assert_eq!(lower.len(), files.len(), "no two files differ only by case");
    }

    #[test]
    fn bruno_classification_is_folder_scoped_and_matches_what_is_written() {
        let svc = service(&[]);
        let (_, all) = build(&svc, None);
        let mut disk: BTreeMap<String, String> = all.clone();
        disk.remove("Products/List Products.bru");
        // Same name in another folder does not count; the request is added and written.
        disk.insert(
            "Elsewhere/Whatever.bru".to_owned(),
            "meta {\n  name: List Products\n}\n".to_owned(),
        );
        let (result, out) = build(&svc, Some(&disk));
        assert!(
            result.added.contains(&"List Products".to_owned()),
            "{:?}",
            result.added
        );
        assert!(out.contains_key("Products/List Products.bru"));
        // Renamed file inside the same folder: skipped, and not written either.
        disk.remove("Elsewhere/Whatever.bru");
        disk.insert(
            "Products/Mine.bru".to_owned(),
            "meta {\n  name: List Products\n}\n".to_owned(),
        );
        let (result, out) = build(&svc, Some(&disk));
        assert!(result.skipped.contains(&"List Products".to_owned()));
        assert!(
            !out.contains_key("Products/List Products.bru"),
            "skipped means untouched and not recreated"
        );
        // Case-only difference of the path counts as existing.
        disk.remove("Products/Mine.bru");
        disk.insert("products/list products.bru".to_owned(), "hand".to_owned());
        let (result, out) = build(&svc, Some(&disk));
        assert!(result.skipped.contains(&"List Products".to_owned()));
        assert!(!out.contains_key("Products/List Products.bru"));
    }

    #[test]
    fn windows_device_names_and_bidi_controls_are_neutralised() {
        for name in [
            "CON", "con", "NUL", "aux", "COM1", "lpt9", "nul.txt", "Prn.bru",
        ] {
            let clean = sanitize_file_name(name);
            assert!(clean.starts_with('_'), "{name} -> {clean}");
            assert!(
                confined_path(std::path::Path::new("/tmp/r"), &format!("{name}/x.bru")).is_err(),
                "{name}"
            );
        }
        assert_eq!(sanitize_file_name("COM10"), "COM10");
        assert_eq!(sanitize_file_name("console"), "console");
        let spoof = sanitize_file_name("List\u{202e}ur.bru\u{200b}\u{feff}");
        assert!(
            !spoof
                .chars()
                .any(|c| matches!(c, '\u{202e}' | '\u{200b}' | '\u{feff}')),
            "{spoof}"
        );
        assert!(confined_path(std::path::Path::new("/tmp/r"), "a\u{202e}b/x.bru").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn modes_are_kept_on_replace_and_never_wider_than_0644_on_create() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = Tmp::new();
        let private = tmp.0.join("private.bru");
        fs::write(&private, "old").unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&private, b"new").unwrap();
        assert_eq!(
            fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let fresh = tmp.0.join("fresh.bru");
        write_atomic(&fresh, b"x").unwrap();
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o022,
            0
        );
        assert!(fs::metadata(&fresh).unwrap().permissions().mode() & 0o777 <= 0o644);
    }

    #[laravel::test]
    async fn an_all_skipped_postman_run_leaves_the_file_byte_identical() {
        let tmp = Tmp::new();
        let file = tmp.0.join("collection.json");
        let app = app();
        app.command(&format!(
            "sp-api:export-postman --output {}",
            file.display()
        ))
        .await
        .assert_successful();
        // Re-save it the way a user's editor might: compact JSON, different key order of nothing.
        let value: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        let compact = serde_json::to_string(&value).unwrap();
        fs::write(&file, &compact).unwrap();
        app.command(&format!(
            "sp-api:export-postman --output {}",
            file.display()
        ))
        .await
        .assert_successful();
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            compact,
            "nothing to add: not rewritten"
        );
    }
}

#[cfg(feature = "exporters")]
mod followups_exporters {
    use std::collections::BTreeMap;
    use std::fs;

    use super::*;
    use sp_api_rust::modules::exporters::fs::{
        MAX_BASE_NAME_BYTES, confined_path, load_existing_directory, sanitize_file_name,
        write_atomic,
    };
    use sp_api_rust::modules::exporters::{
        ApiClientEmitter, ApiClientExportService, BrunoEmitter, ExportSettings,
        bruno::BrunoExisting,
    };

    struct Tmp(std::path::PathBuf);
    impl Tmp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("sp-fu-{}", laravel::str::uuid()));
            fs::create_dir_all(&p).unwrap();
            Self(p.canonicalize().unwrap())
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn app() -> Application {
        build_app(
            |reg| {
                reg.register_table(products());
                reg.register_table(reviews());
            },
            |_| {},
        )
    }

    fn bruno_for(spec: &Value, existing: Option<&BrunoExisting>) -> BTreeMap<String, String> {
        let settings = ExportSettings::new(
            "Shop",
            "https://api.example.com",
            "api/v1",
            "/v1/auth/login",
            "access_token",
        );
        let result =
            ApiClientExportService::new(settings).build(spec, existing, None, &BrunoEmitter);
        BrunoEmitter.render(&result, existing, false)
    }

    #[test]
    fn long_multibyte_names_stay_within_name_max_and_cut_on_a_char_boundary() {
        for unit in ["\u{1780}", "\u{4e2d}", "\u{1F600}"] {
            let clean = sanitize_file_name(&unit.repeat(200));
            assert!(clean.len() <= 120, "{} bytes", clean.len());
            assert!(clean.chars().all(|c| unit.starts_with(c)), "no split char");
            assert!(format!(".{clean}.bru").len() <= 255);
        }
        // The de-duplicator's base always leaves room for ` (n)`.
        assert!(MAX_BASE_NAME_BYTES + " (999)".len() <= 120);
    }

    #[test]
    fn more_windows_device_names_and_invisible_fillers_are_neutralised() {
        for name in [
            "COM\u{b9}",
            "lpt\u{b2}",
            "COM\u{b3}.txt",
            "CONIN$",
            "conout$",
            "CLOCK$",
        ] {
            let clean = sanitize_file_name(name);
            assert!(clean.starts_with('_'), "{name} -> {clean}");
        }
        assert_eq!(sanitize_file_name("COM\u{b9}\u{b9}"), "COM\u{b9}\u{b9}");
        let clean = sanitize_file_name("a\u{3164}b\u{115f}c\u{34f}d\u{e0041}e\u{ffa0}f");
        assert_eq!(clean, "a_b_c_d_e_f");
        assert!(confined_path(std::path::Path::new("/tmp/r"), "CONIN$/x.bru").is_err());
    }

    #[test]
    fn a_tag_named_environments_cannot_shadow_the_environment_file() {
        for reserved in [
            "environments",
            "Environments",
            "node_modules",
            "bruno.json",
            "collection.bru",
        ] {
            assert!(sanitize_file_name(reserved).starts_with('_'), "{reserved}");
        }
        let spec = json!({
            "openapi": "3.1.0",
            "tags": [{"name": "environments"}],
            "paths": {"/api/v1/x": {"get": {"summary": "Local", "tags": ["environments"]}}},
        });
        let files = bruno_for(&spec, None);
        assert!(files.contains_key("environments/Local.bru"), "env file");
        assert!(files.contains_key("_environments/Local.bru"), "request");
        assert!(files["environments/Local.bru"].contains("baseUrl"));
    }

    #[test]
    fn the_existing_collection_map_is_bounded() {
        let tmp = Tmp::new();
        let dir = tmp.0.join("many");
        fs::create_dir_all(&dir).unwrap();
        for i in 0..20_050 {
            fs::write(dir.join(format!("r{i:05}.bru")), "").unwrap();
        }
        let loaded = load_existing_directory(&tmp.0);
        assert_eq!(loaded.len(), 20_000);
    }

    #[test]
    fn existing_requests_are_found_by_an_index_not_a_scan() {
        let mut files = BTreeMap::new();
        for i in 0..2_000 {
            files.insert(
                format!("Products/f{i}.bru"),
                format!("meta {{\n  name: Req {i}\n}}\n"),
            );
        }
        let existing: BrunoExisting = files.into();
        let started = std::time::Instant::now();
        for i in 0..2_000 {
            assert!(BrunoEmitter.is_existing(Some(&existing), "Products", &format!("Req {i}")));
            assert!(!BrunoEmitter.is_existing(Some(&existing), "Products", &format!("Nope {i}")));
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        // Names compare in the normalised form that render writes.
        let hand: BrunoExisting = BTreeMap::from([(
            "Products/Mine.bru".to_owned(),
            "meta {\n  name:   Spaced    out  \n}\n".to_owned(),
        )])
        .into();
        assert!(BrunoEmitter.is_existing(Some(&hand), "Products", "Spaced out"));
    }

    #[test]
    fn env_top_up_keeps_the_files_line_ending() {
        let spec = json!({"openapi": "3.1.0", "paths": {}});
        for (env, eol) in [
            (
                "vars {\r\n  baseUrl: x\r\n}\r\n\r\nvars:secret [\r\n  other\r\n]\r\n",
                "\r\n",
            ),
            ("vars {\n  baseUrl: x\n}\n", "\n"),
        ] {
            let existing: BrunoExisting = BTreeMap::from([
                ("bruno.json".to_owned(), "{}".to_owned()),
                ("environments/Local.bru".to_owned(), env.to_owned()),
            ])
            .into();
            let out = bruno_for(&spec, Some(&existing));
            let topped = &out["environments/Local.bru"];
            assert!(topped.contains("authToken"));
            if eol == "\r\n" {
                assert_eq!(
                    topped.matches('\n').count(),
                    topped.matches("\r\n").count(),
                    "{topped:?}"
                );
            } else {
                assert!(!topped.contains('\r'));
            }
        }
    }

    #[test]
    fn names_with_a_colon_or_leading_tilde_are_left_out_of_bru_key_lines() {
        let spec = json!({
            "openapi": "3.1.0",
            "paths": {"/api/v1/t": {"get": {
                "summary": "List", "tags": ["T"],
                "parameters": [
                    {"name": "ok", "in": "query", "schema": {"default": 1}},
                    {"name": "a: b", "in": "query", "schema": {"default": 1}},
                    {"name": "~off", "in": "query", "schema": {"default": 1}},
                ],
            }}},
        });
        let bru = &bruno_for(&spec, None)["T/List.bru"];
        assert!(bru.contains("  ok: 1"), "{bru}");
        assert!(!bru.contains("a: b") && !bru.contains("~off"), "{bru}");
    }

    #[cfg(unix)]
    #[test]
    fn replacing_a_0600_file_keeps_it_private_and_a_non_regular_target_aborts_before_any_write() {
        use sp_api_rust::modules::exporters::fs::write_files;
        use std::os::unix::fs::PermissionsExt;
        let tmp = Tmp::new();
        let f = tmp.0.join("secret.bru");
        fs::write(&f, "old").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&f, b"new").unwrap();
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Pre-validation: a directory where a file should go refuses the run up front.
        let root = tmp.0.join("out");
        fs::create_dir_all(root.join("b.bru")).unwrap();
        let files = BTreeMap::from([
            ("a.bru".to_owned(), "x".to_owned()),
            ("b.bru".to_owned(), "y".to_owned()),
        ]);
        assert!(write_files(&root, &files).is_err());
        assert!(!root.join("a.bru").exists(), "nothing was written");
    }

    #[laravel::test]
    async fn a_file_skipped_at_write_time_is_reported_as_skipped() {
        let tmp = Tmp::new();
        let dir = tmp.0.join("bruno");
        let folder = dir.join("Products");
        fs::create_dir_all(&folder).unwrap();
        // The loader ignores `.BRU`, the plan says "added", the write-time check says no.
        fs::write(folder.join("List Products.BRU"), "mine").unwrap();
        let run = app()
            .command(&format!("sp-api:export-bruno --output {}", dir.display()))
            .await;
        run.assert_successful();
        assert_eq!(
            fs::read_to_string(folder.join("List Products.BRU")).unwrap(),
            "mine"
        );
        let out = run.output();
        let skipped = out.lines().find(|l| l.contains("Skipped")).unwrap();
        assert!(skipped.contains("List Products"), "{out}");
        let added = out.lines().find(|l| l.contains("Added")).unwrap();
        assert!(!added.contains("List Products"), "{out}");
    }

    #[laravel::test]
    async fn postman_force_keeps_the_stored_token() {
        let tmp = Tmp::new();
        let file = tmp.0.join("c.json");
        let app = app();
        app.command(&format!(
            "sp-api:export-postman --output {}",
            file.display()
        ))
        .await
        .assert_successful();
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        for var in v["variable"].as_array_mut().unwrap() {
            if var["key"] == "authToken" {
                var["value"] = json!("keep-me");
            }
            if var["key"] == "baseUrl" {
                var["value"] = json!("http://edited.example");
            }
        }
        fs::write(&file, serde_json::to_string(&v).unwrap()).unwrap();
        app.command(&format!(
            "sp-api:export-postman --output {} --force",
            file.display()
        ))
        .await
        .assert_successful();
        let after: Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        let get = |k: &str| {
            after["variable"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["key"] == k)
                .unwrap()["value"]
                .clone()
        };
        assert_eq!(get("authToken"), "keep-me");
        assert_ne!(
            get("baseUrl"),
            "http://edited.example",
            "--force refreshes generated vars"
        );
    }

    #[test]
    fn a_truncated_existing_map_never_lets_the_env_file_be_replaced() {
        use sp_api_rust::modules::exporters::fs::load_existing_directory_checked;
        let tmp = Tmp::new();
        let dir = tmp.0.join("bruno");
        fs::create_dir_all(dir.join("environments")).unwrap();
        // the walk visits "z" first (stack order) and fills the cap.
        fs::create_dir_all(dir.join("z")).unwrap();
        for i in 0..20_010 {
            fs::write(dir.join("z").join(format!("r{i:05}.bru")), "").unwrap();
        }
        fs::write(
            dir.join("environments/Local.bru"),
            "vars {\n  baseUrl: mine\n}\n",
        )
        .unwrap();
        let (map, truncated) = load_existing_directory_checked(&dir);
        assert!(truncated);
        assert!(
            !map.contains_key("environments/Local.bru"),
            "beyond the cap"
        );
        let write = BrunoExisting::new(map).with_truncated(truncated);
        assert!(write.truncated());
        let svc = {
            let mut registry = sp_api_rust::schema::TableRegistry::default();
            registry.register_table(products());
            sp_api_rust::modules::openapi::OpenApiService::new(
                registry,
                Default::default(),
                Default::default(),
                OpenApiSettings::default(),
            )
        };
        let spec = svc.generate().unwrap();
        let settings = ExportSettings::new(
            "Shop",
            "https://api.example.com",
            "api/v1",
            "",
            "access_token",
        );
        let result =
            ApiClientExportService::new(settings).build(&spec, Some(&write), None, &BrunoEmitter);
        let files = BrunoEmitter.render(&result, Some(&write), false);
        assert!(
            files.contains_key("environments/Local.bru"),
            "planned (not in the map)"
        );
        // The write step must treat it as create-only: the user's file survives.
        sp_api_rust::modules::exporters::fs::write_files_guarded(&dir, &files, |rel| {
            BrunoEmitter::may_replace(rel, &result, Some(&write), false)
        })
        .unwrap();
        assert!(
            fs::read_to_string(dir.join("environments/Local.bru"))
                .unwrap()
                .contains("mine")
        );
        let warnings = BrunoEmitter.warnings(&result, Some(&write));
        assert!(warnings.iter().any(|w| w.contains("20000")), "{warnings:?}");
    }

    #[test]
    fn dropped_bruno_names_are_reported() {
        let spec = json!({
            "openapi": "3.1.0",
            "paths": {"/api/v1/t": {"get": {
                "summary": "List", "tags": ["T"],
                "parameters": [
                    {"name": "a: b", "in": "query", "schema": {"default": 1}},
                    {"name": "~off", "in": "query", "schema": {"default": 1}},
                ],
            }}},
        });
        let settings = ExportSettings::new(
            "Shop",
            "https://api.example.com",
            "api/v1",
            "",
            "access_token",
        );
        let result = ApiClientExportService::new(settings).build(&spec, None, None, &BrunoEmitter);
        let warnings = BrunoEmitter.warnings(&result, None);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("T/List") && w.contains("a: b") && w.contains("~off")),
            "{warnings:?}"
        );
    }

    #[laravel::test]
    async fn skipped_at_write_time_is_matched_by_path_not_by_name() {
        // Two tables with an operation of the same name: only the one whose file exists
        // (as `.BRU`, invisible to the loader) may move to "skipped".
        let tmp = Tmp::new();
        let dir = tmp.0.join("bruno");
        fs::create_dir_all(dir.join("Products")).unwrap();
        fs::write(dir.join("Products/List Products.BRU"), "mine").unwrap();
        let run = app()
            .command(&format!("sp-api:export-bruno --output {}", dir.display()))
            .await;
        run.assert_successful();
        let out = run.output();
        let added = out.lines().find(|l| l.contains("Added")).unwrap();
        let skipped = out.lines().find(|l| l.contains("Skipped")).unwrap();
        assert!(skipped.contains("(1)"), "{out}");
        assert!(
            added.contains("Get Products") || added.contains("List Reviews"),
            "{out}"
        );
    }
}
