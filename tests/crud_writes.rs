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
        enforce_access: false,
        scope_own_records: false,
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
        ..WriteOptions::trusted()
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
fn parse_if_match_accepts_only_strong_numeric_etag_or_wildcard() {
    assert_eq!(parse_if_match("\"3\"").unwrap(), json!(3));
    assert_eq!(parse_if_match("  \"42\"  ").unwrap(), json!(42));
    assert_eq!(parse_if_match("*").unwrap(), json!("*"));

    assert_eq!(
        ExpectedVersion::from_if_match("*").unwrap(),
        ExpectedVersion::Any
    );
    assert_eq!(
        ExpectedVersion::from_if_match("\"7\"").unwrap(),
        ExpectedVersion::Exact(json!(7))
    );

    for bad in [
        "",
        "   ",
        "W/",
        "\"\"",
        "\"3",
        "3\"",
        "a b",
        "3",
        "W/\"3\"",
        "\"abc-1\"",
        "\"-1\"",
        "\"1.5\"",
        "\"1\", \"2\"",
        "\"99999999999999999999999\"",
    ] {
        let err = parse_if_match(bad).expect_err(&format!("expected 412 for {bad:?}"));
        assert_eq!(err.status_code(), 412, "{bad:?}");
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
    check_optimistic_concurrency(&current, &schema, None, Some("\"5\""))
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
    assert_eq!(body["errors"]["current_record"], current);
    assert!(body.get("current_record").is_none());

    // Stale If-Match -> 409 / 10016 with current_record
    let err_if_match = check_optimistic_concurrency(&current, &schema, None, Some("\"4\""))
        .expect_err("stale If-Match must fail");
    assert_eq!(err_if_match.status_code(), 409);
    assert_eq!(err_if_match.error_code(), HttpErrorCode::VersionConflict);
    assert_eq!(
        err_if_match.to_json_body("req-409-2")["errors"]["current_record"],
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
        enforce_access: false,
        scope_own_records: false,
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
        ..WriteOptions::trusted()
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

    // NestedWriteAuthorizer denies only through the callback (auth_write means
    // "requires authentication", not "deny").
    let mut reg2 = TableRegistry::default();
    reg2.register_table(posts_schema().relation(RelationDef::new(
        "comments",
        RelationKind::HasMany,
        "comments",
        "post_id",
        "id",
    )));
    reg2.register_table(TableSchema::new("comments").auth_write(false));
    let nested_payload = json!({"title": "A", "comments": [{"body": "x"}]});
    NestedWriteAuthorizer::authorize(
        reg2.get("posts").unwrap(),
        &nested_payload,
        &reg2,
        &opts,
        None,
    )
    .expect("auth_write=false without a denying callback is not a 403");
    let deny_comments: sp_api_rust::crud::nested::WriteAuthorizer =
        Arc::new(|table, _opts| table != "comments");
    let auth_err = NestedWriteAuthorizer::authorize(
        reg2.get("posts").unwrap(),
        &nested_payload,
        &reg2,
        &opts,
        Some(&deny_comments),
    )
    .expect_err("callback denial must be 403");
    assert_eq!(auth_err.status_code(), 403);
    assert_eq!(auth_err.error_code(), HttpErrorCode::PermissionDenied);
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
        ..WriteOptions::trusted()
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
        ..WriteOptions::trusted()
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
                // Public table (auth flags off): these calls are anonymous on purpose, so
                // X-Actor-Id can be shown never to become a userstamp. Authentication and
                // permissions are covered by tests/permissions_and_rls.rs.
                reg.register_table(
                    posts_schema()
                        .auth_read(false)
                        .auth_write(false)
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

    // PATCH with a weak If-Match -> 412 (only a strong "<digits>" or * is usable)
    let weak = app
        .patch(format!("/api/v1/posts/{id}"))
        .header("X-Tenant-ID", "t-1")
        .header("If-Match", "W/\"999\"")
        .json(json!({"title": "Stale"}))
        .await;
    weak.assert_status(412);
    assert_eq!(weak.json()["success"], false);

    // PATCH /api/v1/posts/{id} with stale If-Match -> 409, sanitized errors.current_record
    let conflict = app
        .patch(format!("/api/v1/posts/{id}"))
        .header("X-Tenant-ID", "t-1")
        .header("If-Match", "\"999\"")
        .json(json!({"title": "Stale"}))
        .await;
    conflict.assert_status(409);
    let conflict_body = conflict.json();
    assert_eq!(conflict_body["error_code"], 10016);
    assert!(conflict_body.get("current_record").is_none());
    let current_record = &conflict_body["errors"]["current_record"];
    assert_eq!(current_record["title"], "Hello HTTP");
    assert!(current_record.get("secret_note").is_none());
    assert!(current_record.get("deleted_at").is_none());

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
        ..WriteOptions::trusted()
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

// ---- final fix wave ----

fn versioned_posts_with_hidden() -> TableSchema {
    posts_schema()
        .hidden(["secret_note"])
        .column(ColumnDef::new("secret_note", ColumnType::String))
        .column(ColumnDef::new("internal", ColumnType::String).hidden(true))
}

#[test]
fn conflict_current_record_is_sanitized_and_nested_under_errors() {
    let schema = versioned_posts_with_hidden();
    let current = json!({
        "id": 1,
        "title": "Server Title",
        "secret_note": "s",
        "internal": "i",
        "deleted_at": null,
        "version": 5
    });
    let err = check_optimistic_concurrency(&current, &schema, None, Some("\"4\""))
        .expect_err("stale If-Match must fail");
    assert_eq!(err.status_code(), 409);
    let body = err.to_json_body("req");
    assert!(body.get("current_record").is_none());
    let rec = &body["errors"]["current_record"];
    assert_eq!(rec["title"], "Server Title");
    assert_eq!(rec["version"], 5);
    for leaked in ["secret_note", "internal", "deleted_at"] {
        assert!(rec.get(leaked).is_none(), "{leaked} leaked into 409 body");
    }
}

#[test]
fn optimistic_concurrency_body_precedence_integer_check_and_versionless_tables() {
    let schema = posts_schema();
    let current = json!({"id": 1, "version": 5});

    // Body expected_version wins over a well-formed header.
    let v5 = json!(5);
    check_optimistic_concurrency(&current, &schema, Some(&v5), Some("\"4\""))
        .expect("body expected_version takes precedence");
    let v4 = json!(4);
    let err = check_optimistic_concurrency(&current, &schema, Some(&v4), Some("\"5\""))
        .expect_err("stale body wins over matching header");
    assert_eq!(err.status_code(), 409);

    // A malformed header is still refused even when the body carries a version.
    let err = check_optimistic_concurrency(&current, &schema, Some(&v5), Some("W/\"5\""))
        .expect_err("weak header is 412");
    assert_eq!(err.status_code(), 412);

    // Digit strings are whole numbers.
    check_optimistic_concurrency(&current, &schema, Some(&json!("5")), None)
        .expect("digit string matches");

    // Non-integer expected_version -> 422 / 10004.
    for bad in [
        json!("abc"),
        json!(1.5),
        json!(true),
        json!([5]),
        json!("5a"),
    ] {
        let err = check_optimistic_concurrency(&current, &schema, Some(&bad), None)
            .expect_err(&format!("{bad} must be rejected"));
        assert_eq!(err.status_code(), 422, "{bad}");
        assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    }

    // No version_column: the check is skipped entirely (no "version" fallback).
    let plain = TableSchema::new("plain").column(ColumnDef::new("id", ColumnType::Integer));
    let row = json!({"id": 1, "version": 5});
    check_optimistic_concurrency(&row, &plain, Some(&json!(4)), None)
        .expect("versionless table skips expected_version");
    check_optimistic_concurrency(&row, &plain, None, Some("W/\"garbage\""))
        .expect("versionless table ignores If-Match");
    check_optimistic_concurrency(&row, &plain, Some(&json!("abc")), None)
        .expect("versionless table ignores expected_version entirely");
}

#[tokio::test]
async fn patch_with_version_column_uses_body_over_header_end_to_end() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::TableRegistry;

    let mut registry = TableRegistry::default();
    registry.register_table(posts_schema());
    let service = RecordService::new(InMemoryRecordStore::new(), registry);
    let opts = actor_opts(None);
    let post = service
        .create("posts", json!({"title": "a", "views": 1}), &opts)
        .await
        .unwrap();
    assert_eq!(post["version"], 1);
    let updated = service
        .patch(
            "posts",
            &post["id"],
            json!({"title": "b", "expected_version": 1}),
            &opts,
            Some("\"7\""),
        )
        .await
        .expect("body expected_version wins");
    assert_eq!(updated["version"], 2);
}

#[tokio::test]
async fn auth_write_flag_does_not_deny_writes_only_the_callback_does() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::{RelationDef, RelationKind, TableRegistry};
    use std::sync::Arc;

    let mut registry = TableRegistry::default();
    registry.register_table(posts_schema().auth_write(false).relation(RelationDef::new(
        "comments",
        RelationKind::HasMany,
        "comments",
        "post_id",
        "id",
    )));
    registry.register_table(
        TableSchema::new("comments")
            .auth_write(false)
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("post_id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("body", ColumnType::String).nullable(false)),
    );

    // No authorizer: auth_write=false neither 403s the table nor its nested child.
    let service = RecordService::new(InMemoryRecordStore::new(), registry.clone());
    let post = service
        .create(
            "posts",
            json!({"title": "p", "views": 1, "comments": [{"body": "c"}]}),
            &actor_opts(None),
        )
        .await
        .expect("auth_write=false must not deny");
    assert_eq!(post["comments"][0]["body"], "c");

    // The callback is the only source of 403, for the table and for nested children.
    let deny_posts = RecordService::new(InMemoryRecordStore::new(), registry.clone())
        .with_authorizer(Arc::new(|table, _| table != "posts"));
    let err = deny_posts
        .create(
            "posts",
            json!({"title": "p", "views": 1}),
            &actor_opts(None),
        )
        .await
        .expect_err("callback denies posts");
    assert_eq!(err.status_code(), 403);
    assert_eq!(err.error_code(), HttpErrorCode::PermissionDenied);

    let store = InMemoryRecordStore::new();
    let deny_comments = RecordService::new(store.clone(), registry)
        .with_authorizer(Arc::new(|table, _| table != "comments"));
    let err = deny_comments
        .create(
            "posts",
            json!({"title": "p", "views": 1, "comments": [{"body": "c"}]}),
            &actor_opts(None),
        )
        .await
        .expect_err("callback denies nested comments");
    assert_eq!(err.status_code(), 403);
    assert_eq!(store.count("posts").await, 0);
}

#[test]
fn extractor_keeps_only_declared_columns_and_handles_primary_key_per_action() {
    let schema = posts_schema();
    let opts = actor_opts(None);

    // Unknown keys are rejected like PHP's validatePayloadFields (422 / 10004).
    let err = RecordPayloadExtractor::extract(
        json!({"title": "x", "views": 1, "bogus": 1}),
        &schema,
        WriteAction::Create,
        &opts,
    )
    .expect_err("unknown key");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);

    // Read-only (write-disabled) columns are dropped silently.
    let out = RecordPayloadExtractor::extract(
        json!({"title": "x", "computed_slug": "s"}),
        &schema,
        WriteAction::Patch,
        &opts,
    )
    .unwrap();
    assert!(!out.contains_key("computed_slug"));

    // Primary key: never written on Update/Patch; kept for Upsert conflict matching.
    for action in [WriteAction::Update, WriteAction::Patch] {
        let out =
            RecordPayloadExtractor::extract(json!({"id": 9, "title": "x"}), &schema, action, &opts)
                .unwrap();
        assert!(
            !out.contains_key("id"),
            "{action:?} must drop the primary key"
        );
    }
    let out = RecordPayloadExtractor::extract(
        json!({"id": 9, "title": "x"}),
        &schema,
        WriteAction::Upsert,
        &opts,
    )
    .unwrap();
    assert_eq!(out.get("id"), Some(&json!(9)));

    // Relation keys are not columns: they are not written as data (nested handling
    // receives them before extraction).
    let with_rel = posts_schema().relation(sp_api_rust::schema::RelationDef::new(
        "comments",
        sp_api_rust::schema::RelationKind::HasMany,
        "comments",
        "post_id",
        "id",
    ));
    let out = RecordPayloadExtractor::extract(
        json!({"title": "x", "comments": [{"body": "c"}]}),
        &with_rel,
        WriteAction::Upsert,
        &opts,
    )
    .unwrap();
    assert!(!out.contains_key("comments"));
}

#[tokio::test]
async fn unknown_payload_key_is_rejected_by_create_and_patch() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::TableRegistry;

    let mut registry = TableRegistry::default();
    registry.register_table(posts_schema());
    let store = InMemoryRecordStore::new();
    let service = RecordService::new(store.clone(), registry);
    let opts = actor_opts(None);
    let err = service
        .create("posts", json!({"title": "a", "views": 1, "nope": 1}), &opts)
        .await
        .expect_err("unknown key on create");
    assert_eq!(err.status_code(), 422);
    assert_eq!(store.count("posts").await, 0);

    let post = service
        .create("posts", json!({"title": "a", "views": 1}), &opts)
        .await
        .unwrap();
    let err = service
        .patch("posts", &post["id"], json!({"nope": 1}), &opts, None)
        .await
        .expect_err("unknown key on patch");
    assert_eq!(err.status_code(), 422);

    // Patch cannot move the primary key.
    let patched = service
        .patch(
            "posts",
            &post["id"],
            json!({"id": 999, "title": "b"}),
            &opts,
            None,
        )
        .await
        .unwrap();
    assert_eq!(patched["id"], post["id"]);
}

#[test]
fn sanitize_record_strips_each_nested_childs_own_hidden_columns() {
    use sp_api_rust::crud::sanitize::sanitize_record;
    use sp_api_rust::schema::{RelationDef, RelationKind, TableRegistry};

    let mut registry = TableRegistry::default();
    registry.register_table(
        TableSchema::new("posts")
            .hidden(["secret"])
            .column(ColumnDef::new("id", ColumnType::Integer))
            .column(ColumnDef::new("secret", ColumnType::String))
            .relation(RelationDef::new(
                "comments",
                RelationKind::HasMany,
                "comments",
                "post_id",
                "id",
            )),
    );
    registry.register_table(
        TableSchema::new("comments")
            .column(ColumnDef::new("id", ColumnType::Integer))
            .column(ColumnDef::new("token", ColumnType::String).hidden(true))
            .column(ColumnDef::new("secret", ColumnType::String))
            .relation(RelationDef::new(
                "replies",
                RelationKind::HasMany,
                "replies",
                "comment_id",
                "id",
            )),
    );
    registry.register_table(
        TableSchema::new("replies")
            .hidden(["ip"])
            .column(ColumnDef::new("id", ColumnType::Integer))
            .column(ColumnDef::new("ip", ColumnType::String)),
    );

    let record = json!({
        "id": 1,
        "secret": "parent-secret",
        "deleted_at": null,
        "comments": [{
            "id": 10,
            "token": "child-token",
            "secret": "child-visible",
            "deleted_at": null,
            "replies": [{"id": 100, "ip": "1.2.3.4", "deleted_at": null}]
        }]
    });
    let out = sanitize_record(record, registry.get("posts").unwrap(), &registry);
    assert!(out.get("secret").is_none());
    assert!(out.get("deleted_at").is_none());
    let child = &out["comments"][0];
    assert!(child.get("token").is_none(), "child hidden column leaked");
    assert!(child.get("deleted_at").is_none());
    assert_eq!(
        child["secret"], "child-visible",
        "parent hidden list must not apply to child"
    );
    let reply = &child["replies"][0];
    assert!(reply.get("ip").is_none(), "grandchild hidden column leaked");
    assert_eq!(reply["id"], 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_patches_from_same_version_exactly_one_wins() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::TableRegistry;
    use sp_api_rust::triggers::{RecordTrigger, TriggerFuture};
    use std::sync::Arc;

    // Yields inside the transaction so both writers would interleave without isolation.
    struct Yielder;
    impl RecordTrigger for Yielder {
        fn before_update<'a>(
            &'a self,
            _t: &'a str,
            _id: &'a Value,
            _data: &'a mut serde_json::Map<String, Value>,
        ) -> TriggerFuture<'a> {
            Box::pin(async move {
                for _ in 0..10 {
                    tokio::task::yield_now().await;
                }
                Ok(())
            })
        }
    }

    for _ in 0..20 {
        let mut registry = TableRegistry::default();
        registry.register_table(posts_schema());
        let mut service = RecordService::new(InMemoryRecordStore::new(), registry);
        service.register_trigger("posts", Arc::new(Yielder));
        let service = Arc::new(service);
        let opts = actor_opts(None);
        let post = service
            .create("posts", json!({"title": "a", "views": 1}), &opts)
            .await
            .unwrap();
        let id = post["id"].clone();

        let (s1, s2) = (Arc::clone(&service), Arc::clone(&service));
        let (id1, id2) = (id.clone(), id.clone());
        let (o1, o2) = (opts.clone(), opts.clone());
        let t1 = tokio::spawn(async move {
            s1.patch(
                "posts",
                &id1,
                json!({"title": "one", "expected_version": 1}),
                &o1,
                None,
            )
            .await
        });
        let t2 = tokio::spawn(async move {
            s2.patch(
                "posts",
                &id2,
                json!({"title": "two", "expected_version": 1}),
                &o2,
                None,
            )
            .await
        });
        let results = [t1.await.unwrap(), t2.await.unwrap()];
        let ok = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(ok, 1, "exactly one concurrent writer must win");
        let conflict = results.iter().find_map(|r| r.as_ref().err()).unwrap();
        assert_eq!(conflict.status_code(), 409);
        let stored = service.show("posts", &id, &opts, false).await.unwrap();
        assert_eq!(stored["version"], 2);
    }
}

#[tokio::test]
async fn nested_child_requires_parent_owner_key_value() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::{RelationDef, RelationKind, TableRegistry};

    let mut registry = TableRegistry::default();
    registry.register_table(
        posts_schema()
            .column(ColumnDef::new("external_ref", ColumnType::String))
            .relation(RelationDef::new(
                "comments",
                RelationKind::HasMany,
                "comments",
                "post_ref",
                "external_ref",
            )),
    );
    registry.register_table(
        TableSchema::new("comments")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("post_ref", ColumnType::String))
            .column(ColumnDef::new("body", ColumnType::String).nullable(false)),
    );
    let store = InMemoryRecordStore::new();
    let service = RecordService::new(store.clone(), registry);

    // Parent has no external_ref: the client-sent FK must not be kept.
    let err = service
        .create(
            "posts",
            json!({"title": "p", "views": 1, "comments": [{"body": "c", "post_ref": "spoof"}]}),
            &actor_opts(None),
        )
        .await
        .expect_err("absent owner key must be 422");
    assert_eq!(err.status_code(), 422);
    assert_eq!(store.count("posts").await, 0);
    assert_eq!(store.count("comments").await, 0);

    let err = service
        .create(
            "posts",
            json!({"title": "p", "views": 1, "external_ref": null, "comments": [{"body": "c", "post_ref": "spoof"}]}),
            &actor_opts(None),
        )
        .await
        .expect_err("null owner key must be 422");
    assert_eq!(err.status_code(), 422);

    let ok = service
        .create(
            "posts",
            json!({"title": "p", "views": 1, "external_ref": "R1", "comments": [{"body": "c", "post_ref": "spoof"}]}),
            &actor_opts(None),
        )
        .await
        .unwrap();
    assert_eq!(ok["comments"][0]["post_ref"], "R1");
}

#[laravel::test]
async fn malformed_or_untyped_json_bodies_render_in_the_envelope() {
    use laravel::testing::prelude::*;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                // Public table: the body is under test, not authentication (anonymous
                // writes to an auth table answer 401 before the body is read).
                reg.register_table(posts_schema().auth_read(false).auth_write(false));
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

    let malformed = app
        .post("/api/v1/posts")
        .header("X-Tenant-ID", "t-1")
        .header("Content-Type", "application/json")
        .body("{\"title\": ")
        .await;
    malformed.assert_status(422);
    let body = malformed.json();
    assert_eq!(body["success"], false);
    assert_eq!(body["error_code"], 10004);
    assert!(body["meta"]["request_id"].is_string());

    let untyped = app
        .patch("/api/v1/posts/1")
        .header("X-Tenant-ID", "t-1")
        .body("{\"title\": \"x\"}")
        .await;
    untyped.assert_status(422);
    let body = untyped.json();
    assert_eq!(body["success"], false);
    assert_eq!(body["error_code"], 10004);

    let upsert = app
        .post("/api/v1/posts/upsert")
        .header("X-Tenant-ID", "t-1")
        .header("Content-Type", "application/json")
        .body("not json")
        .await;
    upsert.assert_status(422);
    assert_eq!(upsert.json()["error_code"], 10004);
}

fn bigint_tenant_schema() -> TableSchema {
    TableSchema::new("ledgers")
        .tenant("tenant_id")
        .userstamps(true)
        .column(ColumnDef::new("id", ColumnType::BigInt).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::BigInt).nullable(false))
        .column(ColumnDef::new("name", ColumnType::String).nullable(false))
        .column(ColumnDef::new("created_by", ColumnType::BigInt))
        .column(ColumnDef::new("updated_by", ColumnType::BigInt))
}

fn tenant_opts(tenant: &str, actor: &str) -> WriteOptions {
    WriteOptions {
        override_timestamps: false,
        tenant_enabled: true,
        tenant_id: Some(tenant.to_owned()),
        actor_id: Some(actor.to_owned()),
        enforce_access: false,
        scope_own_records: false,
    }
}

#[test]
fn bigint_tenant_and_userstamp_columns_take_the_header_and_actor_as_numbers() {
    let schema = bigint_tenant_schema();
    let data = RecordPayloadExtractor::extract(
        json!({"name": "x"}),
        &schema,
        WriteAction::Create,
        &tenant_opts("42", "7"),
    )
    .expect("a numeric tenant fits a BigInt column");
    assert_eq!(data["tenant_id"], json!(42));
    assert_eq!(data["created_by"], json!(7));
    assert_eq!(data["updated_by"], json!(7));
    DefaultValidator
        .validate(&data, &schema, WriteAction::Create)
        .expect("the extracted payload validates");
}

#[test]
fn non_numeric_tenant_for_a_bigint_column_is_a_tenant_error() {
    let err = RecordPayloadExtractor::extract(
        json!({"name": "x"}),
        &bigint_tenant_schema(),
        WriteAction::Create,
        &tenant_opts("acme", "7"),
    )
    .expect_err("acme is not a BigInt");
    assert_eq!(err.status_code(), 422);
    assert!(err.to_string().contains("acme"), "{err}");
}

#[test]
fn string_tenant_columns_keep_the_text_form() {
    let data = RecordPayloadExtractor::extract(
        json!({"title": "x", "views": 1}),
        &posts_schema(),
        WriteAction::Create,
        &tenant_opts("t-1", "user-42"),
    )
    .unwrap();
    assert_eq!(data["tenant_id"], json!("t-1"));
    assert_eq!(data["created_by"], json!("user-42"));
}

#[tokio::test]
async fn in_memory_service_creates_and_scopes_bigint_tenant_rows() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::TableRegistry;
    let mut registry = TableRegistry::default();
    registry.register_table(bigint_tenant_schema());
    let service = RecordService::new(InMemoryRecordStore::new(), registry);
    let created = service
        .create("ledgers", json!({"name": "a"}), &tenant_opts("42", "7"))
        .await
        .expect("create");
    let id = created["id"].clone();
    assert_eq!(created["tenant_id"], json!(42));
    assert!(
        service
            .show("ledgers", &id, &tenant_opts("43", "7"), false)
            .await
            .is_err(),
        "another tenant must not see the row"
    );
}

#[laravel::test]
async fn host_record_trigger_via_http_validates_payload_and_reads_current_row_and_principal() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use laravel::foundation::Application;
    use laravel::testing::prelude::*;
    use sp_api_rust::auth::AuthenticatedPrincipal;
    use sp_api_rust::config::SpRecordConfig;
    use sp_api_rust::error::SpApiError;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::provider::SpApiRustServiceProvider;
    use sp_api_rust::triggers::{RecordTrigger, TriggerContext, TriggerFuture};

    struct HeaderPrincipalMiddleware;

    impl laravel::http::Middleware for HeaderPrincipalMiddleware {
        async fn handle(
            &self,
            mut request: laravel::http::Request,
            next: laravel::http::Next,
        ) -> laravel::Result<laravel::http::Response> {
            if let Some(id) = request.header("X-Test-Principal").map(str::to_owned) {
                request
                    .extensions_mut()
                    .insert(AuthenticatedPrincipal { id });
            }
            Ok(next.run(request).await)
        }
    }

    #[derive(Clone, Default)]
    struct Seen {
        order: Arc<Mutex<Vec<&'static str>>>,
        update_current_name: Arc<Mutex<Option<String>>>,
        update_actor: Arc<Mutex<Option<String>>>,
        update_tenant: Arc<Mutex<Option<String>>>,
    }

    struct PlanTrigger {
        seen: Seen,
    }

    impl RecordTrigger for PlanTrigger {
        fn before_create_with_context<'a>(
            &'a self,
            _table: &'a str,
            data: &'a mut serde_json::Map<String, Value>,
            _ctx: TriggerContext<'a>,
        ) -> TriggerFuture<'a> {
            Box::pin(async move {
                self.seen.order.lock().unwrap().push("plan_before_create");
                let max_users = data
                    .get("max_users")
                    .and_then(Value::as_i64)
                    .unwrap_or_default();
                if max_users <= 0 {
                    return Err(SpApiError::validation(
                        "Plan validation failed.",
                        BTreeMap::from([(
                            "max_users".to_owned(),
                            vec!["max_users must be greater than zero".to_owned()],
                        )]),
                    ));
                }
                Ok(())
            })
        }

        fn before_update_with_context<'a>(
            &'a self,
            _table: &'a str,
            _id: &'a Value,
            data: &'a mut serde_json::Map<String, Value>,
            ctx: TriggerContext<'a>,
        ) -> TriggerFuture<'a> {
            Box::pin(async move {
                self.seen.order.lock().unwrap().push("plan_before_update");
                *self.seen.update_current_name.lock().unwrap() = ctx
                    .current
                    .and_then(|row| row.get("name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                *self.seen.update_actor.lock().unwrap() = ctx.actor_id.map(str::to_owned);
                *self.seen.update_tenant.lock().unwrap() = ctx.tenant_id.map(str::to_owned);

                if data.get("max_users").and_then(Value::as_i64) == Some(0) {
                    return Err(SpApiError::validation(
                        "Plan validation failed.",
                        BTreeMap::from([(
                            "max_users".to_owned(),
                            vec!["max_users cannot be zero".to_owned()],
                        )]),
                    ));
                }
                Ok(())
            })
        }
    }

    struct SecondTrigger {
        seen: Seen,
    }

    impl RecordTrigger for SecondTrigger {
        fn before_create_with_context<'a>(
            &'a self,
            _table: &'a str,
            _data: &'a mut serde_json::Map<String, Value>,
            _ctx: TriggerContext<'a>,
        ) -> TriggerFuture<'a> {
            Box::pin(async move {
                self.seen.order.lock().unwrap().push("second_before_create");
                Ok(())
            })
        }
    }

    let plans_schema = TableSchema::new("plans")
        .tenant("tenant_id")
        .auth_read(false)
        .auth_write(false)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(false))
        .column(ColumnDef::new("name", ColumnType::String).nullable(false))
        .column(ColumnDef::new("max_users", ColumnType::Integer).nullable(false));

    let seen = Seen::default();
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("SP_ENABLE_TENANT_ID", "true")
        .with_providers({
            let seen = seen.clone();
            move |providers| {
                providers.add(SpApiRustServiceProvider::new(move |reg| {
                    reg.acknowledge_in_memory_store()
                        .register_table(plans_schema)
                        .record_trigger("plans", PlanTrigger { seen: seen.clone() })
                        .record_trigger("plans", SecondTrigger { seen: seen.clone() });
                }));
            }
        })
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(PackageEnvelopeErrorMiddleware);
            middleware.append(HeaderPrincipalMiddleware);
        })
        .with_routing(|routing, config| {
            let sp_cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| {
                register_api_routes(route, &sp_cfg);
            });
        })
        .create();

    // 1. Invalid create is rejected with 422 and field error; nothing is written.
    let bad = app
        .post("/api/v1/plans")
        .header("X-Tenant-ID", "t-1")
        .header("X-Test-Principal", "user-99")
        .json(json!({"name": "Free", "max_users": 0}))
        .await;
    bad.assert_status(422);
    let bad_json = bad.json();
    assert_eq!(bad_json["success"], false);
    assert_eq!(
        bad_json["errors"]["max_users"][0],
        "max_users must be greater than zero"
    );

    let list_after_bad = app.get("/api/v1/plans").header("X-Tenant-ID", "t-1").await;
    list_after_bad.assert_status(200);
    assert_eq!(list_after_bad.json()["data"], json!([]));

    // 2. Valid create succeeds and runs triggers in registration order.
    let ok = app
        .post("/api/v1/plans")
        .header("X-Tenant-ID", "t-1")
        .header("X-Test-Principal", "user-99")
        .json(json!({"name": "Starter", "max_users": 5}))
        .await;
    ok.assert_status(201);
    let created_id = ok.json()["data"]["id"].clone();
    assert_eq!(
        *seen.order.lock().unwrap(),
        vec![
            "plan_before_create",
            "plan_before_create",
            "second_before_create"
        ]
    );

    // 3. Invalid update sees current row, principal, and tenant, rejects with 422, and rolls back.
    let bad_patch = app
        .patch(format!("/api/v1/plans/{created_id}"))
        .header("X-Tenant-ID", "t-1")
        .header("X-Test-Principal", "user-42")
        .json(json!({"name": "Starter v2", "max_users": 0}))
        .await;
    bad_patch.assert_status(422);
    assert_eq!(
        seen.update_current_name.lock().unwrap().as_deref(),
        Some("Starter")
    );
    assert_eq!(
        seen.update_actor.lock().unwrap().as_deref(),
        Some("user-42")
    );
    assert_eq!(seen.update_tenant.lock().unwrap().as_deref(), Some("t-1"));

    let after_bad_patch = app
        .get(format!("/api/v1/plans/{created_id}"))
        .header("X-Tenant-ID", "t-1")
        .await;
    after_bad_patch.assert_status(200);
    assert_eq!(after_bad_patch.json()["data"]["name"], "Starter");
    assert_eq!(after_bad_patch.json()["data"]["max_users"], 5);
}

#[tokio::test]
async fn deleted_by_column_records_the_deleter_without_userstamps() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::schema::TableRegistry;

    let mut registry = TableRegistry::default();
    registry.register_table(
        TableSchema::new("files")
            .soft_deletes(true)
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String))
            .deleted_by_column(ColumnDef::new("deleted_by_id", ColumnType::String).nullable(false)),
    );
    let service = RecordService::new(InMemoryRecordStore::new(), registry);
    let actor = |id: &str| WriteOptions {
        actor_id: Some(id.to_owned()),
        ..WriteOptions::trusted()
    };

    // A client value is ignored, and the column is not required on create.
    let created = service
        .create(
            "files",
            json!({"title": "a", "deleted_by_id": "forged"}),
            &actor("creator-1"),
        )
        .await
        .expect("create");
    assert!(
        created.get("deleted_by_id").is_none_or(Value::is_null),
        "{created}"
    );
    let id = created["id"].clone();
    let updated = service
        .update(
            "files",
            &id,
            json!({"deleted_by_id": "forged"}),
            &actor("creator-1"),
            None,
        )
        .await
        .expect("update");
    assert!(
        updated.get("deleted_by_id").is_none_or(Value::is_null),
        "{updated}"
    );

    let deleted = service
        .delete("files", &id, &actor("deleter-2"), None)
        .await
        .expect("delete");
    assert_eq!(deleted["deleted_by_id"], "deleter-2");
    assert!(deleted.get("deleted_by").is_none(), "{deleted}");

    let restored = service
        .restore("files", &id, &actor("restorer-3"))
        .await
        .expect("restore");
    assert!(restored["deleted_by_id"].is_null(), "{restored}");
}
