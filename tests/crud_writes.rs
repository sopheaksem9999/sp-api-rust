use serde_json::{Value, json};
use sp_api_rust::crud::service::{ExpectedVersion, check_optimistic_concurrency, parse_if_match};
use sp_api_rust::crud::validation::{
    DefaultValidator, RecordPayloadExtractor, RecordValidator, WriteAction, WriteOptions,
};
use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::schema::{ColumnDef, ColumnType, TableSchema};

fn posts_schema() -> TableSchema {
    TableSchema::new("posts")
        .tenant("tenant_id")
        .version_column("version")
        .userstamps(true)
        .soft_deletes(true)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(false))
        .column(ColumnDef::new("views", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("rating", ColumnType::Float).nullable(true))
        .column(ColumnDef::new("published", ColumnType::Boolean).nullable(true))
        .column(
            ColumnDef::new("computed_slug", ColumnType::String)
                .nullable(false)
                .read_only(true),
        )
        .column(ColumnDef::new("created_at", ColumnType::DateTime).nullable(false))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime).nullable(false))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
}

#[test]
fn extractor_strips_timestamps_read_only_and_version_fields_and_applies_userstamps() {
    let schema = posts_schema();
    let opts = WriteOptions {
        override_timestamps: false,
        tenant_enabled: true,
        tenant_id: Some("t-1".to_owned()),
        actor_id: Some("user-42".to_owned()),
    };

    let payload = json!({
        "title": "Hello",
        "views": 10,
        "computed_slug": "should-be-stripped",
        "created_at": "2020-01-01T00:00:00Z",
        "updated_at": "2020-01-01T00:00:00Z",
        "deleted_at": "2020-01-01T00:00:00Z",
        "expected_version": 1,
        "_version": 1
    });

    let extracted =
        RecordPayloadExtractor::extract(payload.clone(), &schema, WriteAction::Create, &opts)
            .expect("create payload should extract");

    assert!(!extracted.contains_key("created_at"));
    assert!(!extracted.contains_key("updated_at"));
    assert!(!extracted.contains_key("deleted_at"));
    assert!(!extracted.contains_key("computed_slug"));
    assert!(!extracted.contains_key("expected_version"));
    assert!(!extracted.contains_key("_version"));
    assert_eq!(extracted.get("tenant_id"), Some(&json!("t-1")));
    assert_eq!(extracted.get("created_by"), Some(&json!("user-42")));
    assert_eq!(extracted.get("updated_by"), Some(&json!("user-42")));
    assert_eq!(extracted.get("title"), Some(&json!("Hello")));

    // Update sets updated_by but not created_by
    let updated = RecordPayloadExtractor::extract(
        json!({"title": "Updated"}),
        &schema,
        WriteAction::Update,
        &opts,
    )
    .expect("update payload should extract");
    assert!(!updated.contains_key("created_by"));
    assert_eq!(updated.get("updated_by"), Some(&json!("user-42")));

    // override_timestamps preserves timestamps
    let override_opts = WriteOptions {
        override_timestamps: true,
        ..opts
    };
    let with_ts =
        RecordPayloadExtractor::extract(payload, &schema, WriteAction::Create, &override_opts)
            .expect("override_timestamps should extract");
    assert_eq!(
        with_ts.get("created_at"),
        Some(&json!("2020-01-01T00:00:00Z"))
    );
    assert_eq!(
        with_ts.get("updated_at"),
        Some(&json!("2020-01-01T00:00:00Z"))
    );
}

#[test]
fn extractor_rejects_non_object_and_missing_tenant() {
    let schema = posts_schema();
    let opts = WriteOptions {
        tenant_enabled: true,
        tenant_id: None,
        ..Default::default()
    };

    let non_obj = RecordPayloadExtractor::extract(
        json!(["not", "an", "object"]),
        &schema,
        WriteAction::Create,
        &opts,
    )
    .expect_err("array payload must fail");
    assert_eq!(non_obj.status_code(), 422);
    assert_eq!(non_obj.error_code(), HttpErrorCode::InvalidRequest);

    let missing_tenant = RecordPayloadExtractor::extract(
        json!({"title": "A", "views": 1}),
        &schema,
        WriteAction::Create,
        &opts,
    )
    .expect_err("missing tenant_id must fail");
    assert_eq!(missing_tenant.status_code(), 422);
    assert_eq!(missing_tenant.error_code(), HttpErrorCode::InvalidTenantId);
}

#[test]
fn default_validator_returns_422_with_all_field_errors() {
    let schema = posts_schema();
    let validator = DefaultValidator;

    // Missing required `title`, wrong type for `views` and `published`
    let data = json!({
        "views": "not-an-int",
        "published": "not-a-bool"
    })
    .as_object()
    .unwrap()
    .clone();

    let err = validator
        .validate(&data, &schema, WriteAction::Create)
        .expect_err("validation should fail");

    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    assert_eq!(err.error_code().as_u16(), 10004);

    let body = err.to_json_body("req-1");
    assert_eq!(body["error_code"], 10004);
    assert!(body["errors"]["title"].is_array());
    assert!(body["errors"]["views"].is_array());
    assert!(body["errors"]["published"].is_array());
    // Excluded columns must not be required
    assert!(body["errors"].get("id").is_none());
    assert!(body["errors"].get("tenant_id").is_none());
    assert!(body["errors"].get("computed_slug").is_none());
    assert!(body["errors"].get("created_at").is_none());

    // Patch does not require omitted non-nullable fields
    let patch_data = json!({"title": "Valid"}).as_object().unwrap().clone();
    validator
        .validate(&patch_data, &schema, WriteAction::Patch)
        .expect("partial patch should pass");
}

#[test]
fn parse_if_match_handles_weak_quotes_wildcard_and_rejects_malformed_with_412() {
    assert_eq!(parse_if_match("\"3\"").unwrap(), json!(3));
    assert_eq!(parse_if_match("W/\"3\"").unwrap(), json!(3));
    assert_eq!(parse_if_match("3").unwrap(), json!(3));
    assert_eq!(parse_if_match("W/\"abc-1\"").unwrap(), json!("abc-1"));
    assert_eq!(parse_if_match("*").unwrap(), json!("*"));

    assert_eq!(
        ExpectedVersion::from_if_match("*").unwrap(),
        ExpectedVersion::Any
    );
    assert_eq!(
        ExpectedVersion::from_if_match("W/\"7\"").unwrap(),
        ExpectedVersion::Exact(json!(7))
    );

    for bad in ["", "   ", "W/", "\"\"", "\"3", "3\"", "a b"] {
        let err = parse_if_match(bad).expect_err(&format!("expected 412 for {bad:?}"));
        assert_eq!(err.status_code(), 412);
        assert_eq!(err.error_code(), HttpErrorCode::GeneralError);
    }
}

#[test]
fn optimistic_concurrency_returns_409_10016_with_current_record_on_mismatch() {
    let schema = posts_schema();
    let current = json!({
        "id": 1,
        "title": "Server Title",
        "version": 5
    });

    // Matching If-Match and expected_version pass
    check_optimistic_concurrency(&current, &schema, None, Some("W/\"5\""))
        .expect("matching If-Match should pass");
    check_optimistic_concurrency(&current, &schema, None, Some("*"))
        .expect("wildcard If-Match should pass");
    let v5 = Value::from(5);
    check_optimistic_concurrency(&current, &schema, Some(&v5), None)
        .expect("matching expected_version should pass");

    // Stale expected_version -> 409 / 10016 with current_record
    let v4 = Value::from(4);
    let err = check_optimistic_concurrency(&current, &schema, Some(&v4), None)
        .expect_err("stale expected_version must fail");
    assert_eq!(err.status_code(), 409);
    assert_eq!(err.error_code(), HttpErrorCode::VersionConflict);
    assert_eq!(err.error_code().as_u16(), 10016);
    let body = err.to_json_body("req-409");
    assert_eq!(body["error_code"], 10016);
    assert_eq!(body["current_record"], current);

    // Stale If-Match -> 409 / 10016 with current_record
    let err_if_match = check_optimistic_concurrency(&current, &schema, None, Some("\"4\""))
        .expect_err("stale If-Match must fail");
    assert_eq!(err_if_match.status_code(), 409);
    assert_eq!(err_if_match.error_code(), HttpErrorCode::VersionConflict);
    assert_eq!(
        err_if_match.to_json_body("req-409-2")["current_record"],
        current
    );

    // Invalid If-Match -> 412
    let err_bad = check_optimistic_concurrency(&current, &schema, None, Some("\"unterminated"))
        .expect_err("malformed If-Match must fail with 412");
    assert_eq!(err_bad.status_code(), 412);
}

#[test]
fn extractor_strips_tenant_column_on_update_and_patch() {
    let schema = posts_schema();
    let opts = WriteOptions {
        override_timestamps: false,
        tenant_enabled: true,
        tenant_id: Some("t-1".to_owned()),
        actor_id: Some("user-42".to_owned()),
    };

    let updated = RecordPayloadExtractor::extract(
        json!({"title": "New", "tenant_id": "t-evil"}),
        &schema,
        WriteAction::Update,
        &opts,
    )
    .expect("update should extract");
    assert!(!updated.contains_key("tenant_id"));

    let patched = RecordPayloadExtractor::extract(
        json!({"title": "New", "tenant_id": "t-evil"}),
        &schema,
        WriteAction::Patch,
        &opts,
    )
    .expect("patch should extract");
    assert!(!patched.contains_key("tenant_id"));
}

#[tokio::test]
async fn nested_write_unauthorized_child_table_returns_403_and_rolls_back_parent() {
    use sp_api_rust::crud::nested::NestedWriteAuthorizer;
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::{RelationDef, RelationKind, TableRegistry};
    use std::sync::Arc;

    let mut registry = TableRegistry::default();
    let posts = posts_schema().relation(RelationDef::new(
        "comments",
        RelationKind::HasMany,
        "comments",
        "post_id",
        "id",
    ));
    let comments = TableSchema::new("comments")
        .tenant("tenant_id")
        .auth_write(false)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("post_id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("body", ColumnType::String).nullable(false));

    registry.register_table(posts);
    registry.register_table(comments);

    let store = InMemoryRecordStore::new();
    let service = RecordService::new(store.clone(), registry)
        .with_authorizer(Arc::new(|table, _opts| table != "comments"));

    let opts = WriteOptions {
        tenant_enabled: true,
        tenant_id: Some("t-1".to_owned()),
        actor_id: Some("user-1".to_owned()),
        ..Default::default()
    };

    let payload = json!({
        "title": "Parent Post",
        "views": 1,
        "comments": [
            { "body": "Child comment" }
        ]
    });

    let err = service
        .create("posts", payload, &opts)
        .await
        .expect_err("unauthorized child table must fail with 403");
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.error_code(), HttpErrorCode::PermissionDenied);

    // Parent must be rolled back
    assert_eq!(store.count("posts").await, 0);
    assert_eq!(store.count("comments").await, 0);

    // Also verify NestedWriteAuthorizer directly when auth_write == false
    let mut reg2 = TableRegistry::default();
    reg2.register_table(posts_schema().relation(RelationDef::new(
        "comments",
        RelationKind::HasMany,
        "comments",
        "post_id",
        "id",
    )));
    reg2.register_table(TableSchema::new("comments").auth_write(false));
    let auth_err = NestedWriteAuthorizer::authorize(
        reg2.get("posts").unwrap(),
        &json!({"title": "A", "comments": [{"body": "x"}]}),
        &reg2,
        &opts,
        None,
    )
    .expect_err("auth_write=false child must be 403");
    assert_eq!(auth_err.status_code(), 403);
}

#[tokio::test]
async fn record_service_soft_delete_restore_force_delete_and_userstamps() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::TableRegistry;
    use sp_api_rust::triggers::RecordEvent;
    use std::sync::{Arc, Mutex};

    let mut registry = TableRegistry::default();
    registry.register_table(posts_schema());

    let events: Arc<Mutex<Vec<RecordEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_clone = Arc::clone(&events);

    let store = InMemoryRecordStore::new();
    let service =
        RecordService::new(store.clone(), registry).with_event_sink(Arc::new(move |ev| {
            events_clone.lock().unwrap().push(ev);
        }));

    let opts_creator = WriteOptions {
        tenant_enabled: true,
        tenant_id: Some("t-1".to_owned()),
        actor_id: Some("creator-1".to_owned()),
        ..Default::default()
    };
    let created = service
        .create(
            "posts",
            json!({"title": "Lifecycle", "views": 5}),
            &opts_creator,
        )
        .await
        .expect("create should succeed");
    let id = created["id"].clone();
    assert_eq!(created["created_by"], "creator-1");
    assert_eq!(created["updated_by"], "creator-1");

    // Soft delete sets deleted_at & deleted_by
    let opts_deleter = WriteOptions {
        actor_id: Some("deleter-2".to_owned()),
        ..opts_creator.clone()
    };
    let deleted = service
        .delete("posts", &id, &opts_deleter, None)
        .await
        .expect("soft delete should succeed");
    assert!(deleted["deleted_at"].is_string());
    assert_eq!(deleted["deleted_by"], "deleter-2");

    // show without trashed returns 404
    let missing = service
        .show("posts", &id, &opts_creator, false)
        .await
        .expect_err("soft-deleted record should be hidden");
    assert_eq!(missing.status_code(), 404);

    // Restore clears deleted_at and sets updated_by
    let opts_restorer = WriteOptions {
        actor_id: Some("restorer-3".to_owned()),
        ..opts_creator.clone()
    };
    let restored = service
        .restore("posts", &id, &opts_restorer)
        .await
        .expect("restore should succeed");
    assert!(restored.get("deleted_at").is_none() || restored["deleted_at"].is_null());
    assert_eq!(restored["updated_by"], "restorer-3");

    // Force delete removes permanently
    service
        .force_delete("posts", &id, &opts_deleter)
        .await
        .expect("force delete should succeed");
    let gone = service
        .show("posts", &id, &opts_creator, true)
        .await
        .expect_err("force-deleted record must be gone even with trashed");
    assert_eq!(gone.status_code(), 404);

    let recorded = events.lock().unwrap();
    assert!(matches!(recorded[0], RecordEvent::RecordCreated { .. }));
    assert!(matches!(recorded[1], RecordEvent::RecordDeleted { .. }));
    assert!(matches!(recorded[2], RecordEvent::RecordRestored { .. }));
    assert!(matches!(
        recorded[3],
        RecordEvent::RecordForceDeleted { .. }
    ));
}

#[tokio::test]
async fn record_service_upsert_and_triggers_work() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::error::SpApiError;
    use sp_api_rust::schema::{IdType, TableRegistry};
    use sp_api_rust::triggers::{RecordTrigger, TriggerFuture};
    use std::sync::{Arc, Mutex};

    struct SlugTrigger {
        log: Arc<Mutex<Vec<String>>>,
    }

    impl RecordTrigger for SlugTrigger {
        fn before_create<'a>(
            &'a self,
            table: &'a str,
            data: &'a mut serde_json::Map<String, Value>,
        ) -> TriggerFuture<'a> {
            Box::pin(async move {
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("before_create:{table}"));
                if let Some(title) = data.get("title").and_then(Value::as_str) {
                    data.insert(
                        "title".to_owned(),
                        Value::String(format!("{title} [triggered]")),
                    );
                }
                Ok(())
            })
        }

        fn after_create<'a>(&'a self, table: &'a str, record: &'a Value) -> TriggerFuture<'a> {
            Box::pin(async move {
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("after_create:{table}:{}", record["id"]));
                Ok(())
            })
        }

        fn before_update<'a>(
            &'a self,
            _table: &'a str,
            _id: &'a Value,
            data: &'a mut serde_json::Map<String, Value>,
        ) -> TriggerFuture<'a> {
            Box::pin(async move {
                if data.get("title").and_then(Value::as_str) == Some("forbidden") {
                    return Err(SpApiError::new(
                        422,
                        HttpErrorCode::InvalidRequest,
                        "Title forbidden by trigger",
                    ));
                }
                Ok(())
            })
        }
    }

    let mut registry = TableRegistry::default();
    let items_schema = TableSchema::new("items")
        .id_type(IdType::Uuid)
        .tenant("tenant_id")
        .userstamps(true)
        .column(ColumnDef::new("id", ColumnType::Uuid).nullable(false))
        .column(ColumnDef::new("code", ColumnType::String).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(false));
    registry.register_table(items_schema);

    let log = Arc::new(Mutex::new(Vec::new()));
    let store = InMemoryRecordStore::new();
    let mut service = RecordService::new(store, registry);
    service.register_trigger(
        "items",
        Arc::new(SlugTrigger {
            log: Arc::clone(&log),
        }),
    );

    let opts = WriteOptions {
        tenant_enabled: true,
        tenant_id: Some("t-1".to_owned()),
        actor_id: Some("u-1".to_owned()),
        ..Default::default()
    };

    // Upsert batch: inserts two UUID records
    let res = service
        .upsert(
            "items",
            json!([
                {"code": "A1", "title": "First"},
                {"code": "A2", "title": "Second"}
            ]),
            &["code".to_owned()],
            &opts,
        )
        .await
        .expect("batch upsert should succeed");
    assert_eq!(res.records.len(), 2);
    assert!(res.records[0]["id"].as_str().unwrap().len() >= 32);
    assert_eq!(res.records[0]["title"], "First [triggered]");

    // Upsert existing code A1 updates it
    let res2 = service
        .upsert(
            "items",
            json!({"code": "A1", "title": "First Updated"}),
            &["code".to_owned()],
            &opts,
        )
        .await
        .expect("single upsert update should succeed");
    assert_eq!(res2.records.len(), 1);
    assert_eq!(res2.records[0]["id"], res.records[0]["id"]);
    assert_eq!(res2.records[0]["title"], "First Updated");

    // before_update trigger can abort with 422
    let err = service
        .patch(
            "items",
            &res.records[0]["id"],
            json!({"title": "forbidden"}),
            &opts,
            None,
        )
        .await
        .expect_err("trigger should abort update");
    assert_eq!(err.status_code(), 422);

    let entries = log.lock().unwrap();
    assert!(entries.iter().any(|e| e == "before_create:items"));
    assert!(entries.iter().any(|e| e.starts_with("after_create:items:")));
}

#[laravel::test]
async fn http_record_handlers_end_to_end() {
    use laravel::testing::prelude::*;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                reg.register_table(
                    posts_schema()
                        .hidden(["secret_note"])
                        .column(ColumnDef::new("secret_note", ColumnType::String)),
                );
            }));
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

    // POST /api/v1/posts -> 201 Created, strips hidden & deleted_at
    let created = app
        .post("/api/v1/posts")
        .header("X-Tenant-ID", "t-1")
        .header("X-Actor-Id", "spoofed")
        .json(json!({
            "title": "Hello HTTP",
            "views": 10,
            "secret_note": "top-secret"
        }))
        .await;
    created.assert_status(201);
    let created_body = created.json();
    assert_eq!(created_body["data"]["title"], "Hello HTTP");
    assert!(created_body["data"].get("secret_note").is_none());
    assert!(created_body["data"].get("deleted_at").is_none());
    // X-Actor-Id is untrusted: no authenticated principal, so no userstamp.
    assert!(created_body["data"].get("created_by").is_none());
    let id = created_body["data"]["id"].as_i64().unwrap();

    // GET /api/v1/posts/{id} -> 200
    let shown = app
        .get(format!("/api/v1/posts/{id}"))
        .header("X-Tenant-ID", "t-1")
        .await;
    shown.assert_ok();
    assert_eq!(shown.json()["data"]["title"], "Hello HTTP");

    // PATCH /api/v1/posts/{id} with stale If-Match -> 409
    let conflict = app
        .patch(format!("/api/v1/posts/{id}"))
        .header("X-Tenant-ID", "t-1")
        .header("If-Match", "W/\"999\"")
        .json(json!({"title": "Stale"}))
        .await;
    conflict.assert_status(409);
    assert_eq!(conflict.json()["error_code"], 10016);

    // DELETE -> POST restore -> DELETE force
    app.delete(format!("/api/v1/posts/{id}"))
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_ok();
    app.post(format!("/api/v1/posts/{id}/restore"))
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_ok();
    app.delete(format!("/api/v1/posts/{id}/force"))
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_ok();
    app.get(format!("/api/v1/posts/{id}"))
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_status(404);
}

// ---- fix round 1 ----

fn actor_opts(actor: Option<&str>) -> WriteOptions {
    WriteOptions {
        tenant_enabled: true,
        tenant_id: Some("t-1".to_owned()),
        actor_id: actor.map(str::to_owned),
        ..Default::default()
    }
}

#[test]
fn extractor_always_strips_version_and_userstamp_columns() {
    let schema = TableSchema::new("notes")
        .version_column("rev")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String));
    let payload = json!({
        "title": "x", "rev": 99, "created_by": "evil", "updated_by": "evil", "deleted_by": "evil"
    });
    for action in [
        WriteAction::Create,
        WriteAction::Update,
        WriteAction::Patch,
        WriteAction::Upsert,
    ] {
        let out =
            RecordPayloadExtractor::extract(payload.clone(), &schema, action, &actor_opts(None))
                .unwrap();
        for k in ["rev", "created_by", "updated_by", "deleted_by"] {
            assert!(!out.contains_key(k), "{k} must be stripped for {action:?}");
        }
        assert_eq!(out.get("title"), Some(&json!("x")));
    }
}

#[test]
fn validator_does_not_require_server_managed_columns_on_create() {
    let schema = TableSchema::new("notes")
        .version_column("rev")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("rev", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("created_by", ColumnType::String).nullable(false))
        .column(ColumnDef::new("updated_by", ColumnType::String).nullable(false))
        .column(ColumnDef::new("deleted_by", ColumnType::String).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(false));
    let data = json!({"title": "t"}).as_object().unwrap().clone();
    DefaultValidator
        .validate(&data, &schema, WriteAction::Create)
        .expect("server-managed columns are not required");
}

#[tokio::test]
async fn upsert_update_branch_preserves_created_by() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::TableRegistry;

    let mut registry = TableRegistry::default();
    registry.register_table(
        TableSchema::new("items")
            .userstamps(true)
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("code", ColumnType::String).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String).nullable(false)),
    );
    let service = RecordService::new(InMemoryRecordStore::new(), registry);
    let keys = ["code".to_owned()];
    service
        .upsert(
            "items",
            json!({"code": "A", "title": "1"}),
            &keys,
            &actor_opts(Some("alice")),
        )
        .await
        .unwrap();
    let res = service
        .upsert(
            "items",
            json!({"code": "A", "title": "2"}),
            &keys,
            &actor_opts(Some("bob")),
        )
        .await
        .unwrap();
    assert_eq!(res.updated_count, 1);
    assert_eq!(res.records[0]["created_by"], "alice");
    assert_eq!(res.records[0]["updated_by"], "bob");
}

#[tokio::test]
async fn upsert_rejects_unknown_or_hidden_conflict_keys() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::TableRegistry;

    let mut registry = TableRegistry::default();
    registry.register_table(
        TableSchema::new("items")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("code", ColumnType::String))
            .column(ColumnDef::new("secret", ColumnType::String).hidden(true)),
    );
    let service = RecordService::new(InMemoryRecordStore::new(), registry);
    for key in ["nope", "secret"] {
        let err = service
            .upsert(
                "items",
                json!({"code": "A"}),
                &[key.to_owned()],
                &actor_opts(None),
            )
            .await
            .expect_err("bad conflict key");
        assert_eq!(err.status_code(), 422, "{key}");
    }
}

#[tokio::test]
async fn restore_and_force_delete_require_soft_deletes_and_trashed_row() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::TableRegistry;

    let mut registry = TableRegistry::default();
    registry.register_table(
        TableSchema::new("plain")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String)),
    );
    registry.register_table(posts_schema());
    let service = RecordService::new(InMemoryRecordStore::new(), registry);
    let opts = actor_opts(None);

    let plain = service
        .create("plain", json!({"title": "a"}), &opts)
        .await
        .unwrap();
    let id = plain["id"].clone();
    assert_eq!(
        service
            .restore("plain", &id, &opts)
            .await
            .unwrap_err()
            .status_code(),
        422
    );
    assert_eq!(
        service
            .force_delete("plain", &id, &opts)
            .await
            .unwrap_err()
            .status_code(),
        422
    );
    assert!(service.show("plain", &id, &opts, false).await.is_ok());

    let post = service
        .create("posts", json!({"title": "a", "views": 1}), &opts)
        .await
        .unwrap();
    let err = service
        .restore("posts", &post["id"], &opts)
        .await
        .expect_err("restoring a live row must fail");
    assert_eq!(err.status_code(), 422);
}

fn nested_registry(
    kind: sp_api_rust::schema::RelationKind,
    morph: bool,
) -> sp_api_rust::schema::TableRegistry {
    use sp_api_rust::schema::{RelationDef, TableRegistry};
    let mut rel = RelationDef::new("comments", kind, "comments", "post_id", "id");
    if morph {
        rel = rel.morph_type("commentable_type", "posts");
    }
    let mut registry = TableRegistry::default();
    registry.register_table(posts_schema().relation(rel));
    registry.register_table(
        TableSchema::new("comments")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("post_id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("commentable_type", ColumnType::String))
            .column(ColumnDef::new("body", ColumnType::String).nullable(false)),
    );
    registry
}

#[tokio::test]
async fn nested_children_overwrite_fk_set_morph_type_and_reject_unsupported_kinds() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::RelationKind;

    let store = InMemoryRecordStore::new();
    let service = RecordService::new(
        store.clone(),
        nested_registry(RelationKind::MorphHasMany, true),
    );
    let post = service
        .create(
            "posts",
            json!({"title": "p", "views": 1, "comments": [{"body": "c", "post_id": 9999, "commentable_type": "evil"}]}),
            &actor_opts(None),
        )
        .await
        .unwrap();
    let child = &post["comments"][0];
    assert_eq!(child["post_id"], post["id"]);
    assert_eq!(child["commentable_type"], "posts");

    for kind in [
        RelationKind::BelongsTo,
        RelationKind::BelongsToMany,
        RelationKind::HasManyThrough,
        RelationKind::MorphToMany,
    ] {
        let store = InMemoryRecordStore::new();
        let service = RecordService::new(store.clone(), nested_registry(kind, false));
        let err = service
            .create(
                "posts",
                json!({"title": "p", "views": 1, "comments": [{"body": "c"}]}),
                &actor_opts(None),
            )
            .await
            .expect_err("unsupported nested relation");
        assert_eq!(err.status_code(), 422, "{kind:?}");
        assert_eq!(store.count("posts").await, 0);
        assert_eq!(store.count("comments").await, 0);
    }
}

#[tokio::test]
async fn after_hooks_and_events_see_nested_children() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::RelationKind;
    use sp_api_rust::triggers::{RecordEvent, RecordTrigger, TriggerFuture};
    use std::sync::{Arc, Mutex};

    struct Spy(Arc<Mutex<Vec<bool>>>);
    impl RecordTrigger for Spy {
        fn after_create<'a>(&'a self, _t: &'a str, record: &'a Value) -> TriggerFuture<'a> {
            Box::pin(async move {
                self.0
                    .lock()
                    .unwrap()
                    .push(record.get("comments").is_some());
                Ok(())
            })
        }
        fn after_update<'a>(&'a self, _t: &'a str, record: &'a Value) -> TriggerFuture<'a> {
            Box::pin(async move {
                self.0
                    .lock()
                    .unwrap()
                    .push(record.get("comments").is_some());
                Ok(())
            })
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let events: Arc<Mutex<Vec<RecordEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let ev = Arc::clone(&events);
    let mut service = RecordService::new(
        InMemoryRecordStore::new(),
        nested_registry(RelationKind::HasMany, false),
    )
    .with_event_sink(Arc::new(move |e| ev.lock().unwrap().push(e)));
    service.register_trigger("posts", Arc::new(Spy(Arc::clone(&seen))));

    let post = service
        .create(
            "posts",
            json!({"title": "p", "views": 1, "comments": [{"body": "c"}]}),
            &actor_opts(None),
        )
        .await
        .unwrap();
    service
        .patch(
            "posts",
            &post["id"],
            json!({"title": "q", "comments": [{"body": "d"}]}),
            &actor_opts(None),
            None,
        )
        .await
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![true, true]);
    let recorded = events.lock().unwrap();
    for e in recorded.iter() {
        if let RecordEvent::RecordCreated { table, record, .. }
        | RecordEvent::RecordUpdated { table, record, .. } = e
            && table == "posts"
        {
            assert!(record.get("comments").is_some());
        }
    }
}
