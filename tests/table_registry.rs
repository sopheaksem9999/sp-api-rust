use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::schema::{
    ColumnDef, ColumnType, IdType, RelationDef, RelationKind, SpModelSchema, TableRegistry,
    TableSchema,
};

struct MockPostModel;

impl SpModelSchema for MockPostModel {
    fn base_schema() -> TableSchema {
        TableSchema::new("posts")
            .primary_key("uuid")
            .id_type(IdType::Uuid)
            .column(
                ColumnDef::new("uuid", ColumnType::Uuid)
                    .nullable(false)
                    .read_only(true),
            )
            .column(ColumnDef::new("title", ColumnType::String).nullable(false))
            .column(ColumnDef::new("internal_notes", ColumnType::Text).hidden(true))
            .tenant("tenant_id")
            .version_column("version")
    }
}

#[test]
fn registry_resolves_known_and_rejects_unknown_tables() {
    let mut reg = TableRegistry::default();
    reg.register_table(
        TableSchema::new("posts")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String))
            .searchable(["title"])
            .filterable(["id", "title"])
            .sortable(["id"]),
    );

    assert!(reg.get("posts").is_ok());
    let err = reg.get("missing").unwrap_err();
    assert_eq!(err.status_code(), 404);
    assert_eq!(err.error_code(), HttpErrorCode::ResourceNotFound);
    assert_eq!(err.to_string(), "Dynamic Table [missing] not found.");
}

#[test]
fn registry_supports_register_model_relations_and_schema_options() {
    let mut reg = TableRegistry::default();
    reg.register_model::<MockPostModel>(|schema| {
        schema
            .searchable(["title"])
            .filterable(["uuid", "title"])
            .sortable(["title"])
            .hidden(["internal_notes", "tenant_id"])
            .soft_deletes(true)
            .userstamps(true)
            .auth_read(false)
            .auth_write(true)
            .relation(RelationDef::new(
                "author",
                RelationKind::BelongsTo,
                "users",
                "author_id",
                "id",
            ))
            .relation(RelationDef::new(
                "comments",
                RelationKind::HasMany,
                "comments",
                "post_uuid",
                "uuid",
            ))
    });

    let posts = reg.get("posts").expect("posts should be registered");
    assert_eq!(posts.primary_key, "uuid");
    assert_eq!(posts.id_type, IdType::Uuid);
    assert_eq!(posts.tenant_column.as_deref(), Some("tenant_id"));
    assert_eq!(posts.version_column.as_deref(), Some("version"));
    assert!(posts.soft_deletes);
    assert!(posts.userstamps);
    assert!(!posts.auth_read);
    assert!(posts.auth_write);

    assert!(posts.hidden.contains("internal_notes"));
    assert!(posts.hidden.contains("tenant_id"));
    assert!(posts.columns["uuid"].read_only);
    assert!(!posts.columns["uuid"].nullable);
    assert!(posts.columns["internal_notes"].hidden);

    let author = posts.relations.get("author").expect("author relation");
    assert_eq!(author.kind, RelationKind::BelongsTo);
    assert_eq!(author.target_table, "users");
    assert_eq!(author.foreign_key, "author_id");
    assert_eq!(author.owner_key, "id");

    let comments = posts.relations.get("comments").expect("comments relation");
    assert_eq!(comments.kind, RelationKind::HasMany);
    assert_eq!(comments.target_table, "comments");
}

#[test]
fn reserved_segments_guard_literal_prefixes_not_prefixed_tables() {
    assert!(sp_api_rust::http::router::is_reserved("docs", "rpc"));
    assert!(sp_api_rust::http::router::is_reserved("mcp", "rpc"));
    assert!(sp_api_rust::http::router::is_reserved("rpc", "rpc"));
    assert!(!sp_api_rust::http::router::is_reserved("mcp_logs", "rpc"));
    assert!(!sp_api_rust::http::router::is_reserved("posts", "rpc"));
}

#[laravel::test]
async fn provider_registers_tables_and_enforces_reserved_route_precedence() {
    use laravel::container::Inject;
    use laravel::testing::prelude::*;
    use sp_api_rust::envelope::ApiResponse;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::{REQUEST_ID_HEADER, RequestIdMiddleware};
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::{SpApiRegistry, SpApiRustServiceProvider, SpRecordConfig};

    async fn check_registries(
        sp_reg: Inject<SpApiRegistry>,
        tbl_reg: Inject<TableRegistry>,
    ) -> ApiResponse<serde_json::Value> {
        ApiResponse::ok(
            serde_json::json!({
                "table_names": sp_reg.table_names(),
                "has_mcp_logs": tbl_reg.get("mcp_logs").is_ok(),
                "has_posts": tbl_reg.get("posts").is_ok(),
            }),
            "req-check",
        )
    }

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                // Public reads: anonymous list calls below prove route precedence.
                reg.register_table(TableSchema::new("mcp_logs").auth_read(false))
                    .register_model::<MockPostModel>(|schema| {
                        schema.searchable(["title"]).auth_read(false)
                    });
            }));
        })
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let sp_cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| {
                route.get("/_test/registries", check_registries);
                register_api_routes(route, &sp_cfg);
            });
        })
        .create();

    let reg_res = app.get("/_test/registries").await;
    reg_res.assert_ok();
    let reg_body = reg_res.json();
    // Host tables first, then exactly the built-in tables the enabled features add.
    let names: Vec<String> = reg_body["data"]["table_names"]
        .as_array()
        .expect("names")
        .iter()
        .map(|n| n.as_str().expect("name").to_owned())
        .collect();
    let mut builtin: Vec<&str> = Vec::new();
    if cfg!(feature = "permissions") {
        builtin.extend(["sp_permissions", "sp_roles"]);
    }
    if cfg!(feature = "audit") {
        builtin.push("sp_audit_logs");
    }
    if cfg!(feature = "attachments") {
        builtin.extend([
            "sp_attachment_folders",
            "sp_attachment_links",
            "sp_attachments",
        ]);
    }
    builtin.sort_unstable();
    let mut expected: Vec<&str> = vec!["mcp_logs", "posts"];
    expected.extend(builtin);
    assert_eq!(names, expected);
    assert_eq!(reg_body["data"]["has_mcp_logs"], true);
    assert_eq!(reg_body["data"]["has_posts"], true);

    // Literal reserved group: GET /api/v1/mcp/schema -> 405 Method Not Allowed (never 404 Dynamic Table [mcp])
    let mcp_schema_get = app
        .get("/api/v1/mcp/schema")
        .header(REQUEST_ID_HEADER, "req-mcp-schema-get")
        .await;
    mcp_schema_get.assert_status(405);
    mcp_schema_get.assert_header(REQUEST_ID_HEADER, "req-mcp-schema-get");
    let mcp_schema_get_body = mcp_schema_get.json();
    assert_eq!(mcp_schema_get_body["success"], false);
    assert_eq!(mcp_schema_get_body["error_code"], 10000);
    assert_eq!(mcp_schema_get_body["message"], "Method Not Allowed");
    assert_eq!(
        mcp_schema_get_body["meta"]["request_id"],
        "req-mcp-schema-get"
    );

    // Literal reserved group: GET /api/v1/mcp -> 405 Method Not Allowed (literal wins over `{table}`)
    let mcp_get = app
        .get("/api/v1/mcp")
        .header(REQUEST_ID_HEADER, "req-mcp-get")
        .await;
    mcp_get.assert_status(405);
    assert_eq!(mcp_get.json()["error_code"], 10000);

    // POST /api/v1/mcp/schema & POST /api/v1/mcp -> 200
    // Stub handlers answer 200 only without the `mcp` feature; with it the real
    // (disabled-by-default) handlers answer 404, covered in tests/mcp.rs.
    #[cfg(not(feature = "mcp"))]
    {
        app.post("/api/v1/mcp/schema").await.assert_ok();
        app.post("/api/v1/mcp").await.assert_ok();
    }
    #[cfg(feature = "mcp")]
    {
        app.post("/api/v1/mcp/schema").await.assert_status(404);
        app.post("/api/v1/mcp").await.assert_status(404);
    }

    // Docs literal routes -> 200
    app.get("/api/v1/docs/openapi").await.assert_ok();
    app.get("/api/v1/docs/openapi.json").await.assert_ok();
    // The RPC literal wins over `{table}`: an unauthenticated call to an unregistered
    // function is the RPC dispatcher's 401, never "Dynamic Table [rpc] not found".
    let rpc = app.post("/api/v1/rpc/ping").await;
    rpc.assert_status(401);
    assert_eq!(rpc.json()["error_code"], 10002);
    assert_eq!(rpc.json()["message"], "Authentication required");

    // Prefixed table name `mcp_logs` hits the `{table}` list route -> 200 (empty page)
    let mcp_logs = app.get("/api/v1/mcp_logs").await;
    mcp_logs.assert_ok();
    assert_eq!(mcp_logs.json()["data"], serde_json::json!([]));

    // Registered model `posts` hits the `{table}` list route -> 200 (empty page)
    let posts = app.get("/api/v1/posts").await;
    posts.assert_ok();
    assert_eq!(posts.json()["data"], serde_json::json!([]));
    assert_eq!(posts.json()["meta"]["next_cursor"], serde_json::Value::Null);

    // Unregistered table hits `{table}` wildcard -> 404 Dynamic Table [...] not found.
    let missing = app
        .get("/api/v1/unregistered_tbl")
        .header(REQUEST_ID_HEADER, "req-missing")
        .await;
    missing.assert_status(404);
    let missing_body = missing.json();
    assert_eq!(missing_body["success"], false);
    assert_eq!(missing_body["error_code"], 10009);
    assert_eq!(
        missing_body["message"],
        "Dynamic Table [unregistered_tbl] not found."
    );
    assert_eq!(missing_body["meta"]["request_id"], "req-missing");
}

#[laravel::test]
async fn docs_private_returns_404_for_openapi_routes() {
    use laravel::testing::prelude::*;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
        .with_config(|config, _| {
            config.section_mut::<SpRecordConfig>().docs_private = true;
        })
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let sp_cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| {
                register_api_routes(route, &sp_cfg);
            });
        })
        .create();

    app.get("/api/v1/docs/openapi").await.assert_status(404);
    app.get("/api/v1/docs/openapi.json")
        .await
        .assert_status(404);
}
