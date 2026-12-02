//! SPAPI-30: bulk endpoints (`bulk`, `bulk/create`, `bulk/update`, `bulk/delete`,
//! `bulk/upsert`) and, later, RPC dispatch.

use std::sync::{Arc, Mutex};

use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::error::{HttpErrorCode, SpApiError};
use sp_api_rust::modules::bulk::BulkService;
use sp_api_rust::schema::{ColumnDef, ColumnType, TableRegistry, TableSchema};
use sp_api_rust::triggers::{RecordEvent, RecordTrigger, TriggerFuture};

fn posts_schema() -> TableSchema {
    TableSchema::new("posts")
        .tenant("tenant_id")
        .version_column("version")
        .userstamps(true)
        .soft_deletes(true)
        .hidden(["secret_note"])
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(false))
        .column(ColumnDef::new("code", ColumnType::String).nullable(true))
        .column(ColumnDef::new("title", ColumnType::String).nullable(false))
        .column(ColumnDef::new("views", ColumnType::Integer).nullable(true))
        .column(ColumnDef::new("secret_note", ColumnType::String).nullable(true))
        .column(ColumnDef::new("created_at", ColumnType::DateTime).nullable(false))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime).nullable(false))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
}

fn tenant_opts() -> WriteOptions {
    WriteOptions {
        tenant_enabled: true,
        tenant_id: Some("t-1".to_owned()),
        actor_id: Some("u-1".to_owned()),
        ..Default::default()
    }
}

type EventLog = Arc<Mutex<Vec<RecordEvent>>>;

fn service_with_events() -> (RecordService<InMemoryRecordStore>, EventLog) {
    let mut registry = TableRegistry::default();
    registry.register_table(posts_schema());
    let events: EventLog = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let service = RecordService::new(InMemoryRecordStore::new(), registry)
        .with_event_sink(Arc::new(move |ev| sink.lock().unwrap().push(ev)));
    (service, events)
}

/// Fails any create or update whose title is `"boom"`.
struct BoomTrigger;

impl RecordTrigger for BoomTrigger {
    fn before_create<'a>(
        &'a self,
        _table: &'a str,
        data: &'a mut serde_json::Map<String, Value>,
    ) -> TriggerFuture<'a> {
        Box::pin(async move {
            if data.get("title").and_then(Value::as_str) == Some("boom") {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    "boom refused",
                ));
            }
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
            if data.get("title").and_then(Value::as_str) == Some("boom") {
                return Err(SpApiError::new(
                    422,
                    HttpErrorCode::InvalidRequest,
                    "boom refused",
                ));
            }
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// Service level: one transaction, rollback, events only after commit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bulk_create_failure_rolls_back_every_item_and_emits_no_events() {
    let (service, events) = service_with_events();
    let bulk = BulkService::new(&service, 1000);

    // Third item misses the required `title`: the whole batch must roll back.
    let err = bulk
        .create(
            "posts",
            json!([
                {"title": "A"},
                {"title": "B"},
                {"views": 3}
            ]),
            &tenant_opts(),
        )
        .await
        .expect_err("invalid item must fail the batch");
    assert_eq!(err.status_code(), 422);
    assert_eq!(err.error_code(), HttpErrorCode::InvalidRequest);
    assert_eq!(service.store().count("posts").await, 0);
    assert!(events.lock().unwrap().is_empty());

    // The ids reserved by the rolled-back inserts are discarded with the snapshot.
    let ok = bulk
        .create("posts", json!([{"title": "C"}]), &tenant_opts())
        .await
        .expect("valid batch succeeds");
    assert_eq!(ok.records[0]["id"], 1);
}

#[tokio::test]
async fn bulk_mixed_failure_rolls_back_earlier_updates_and_deletes() {
    let (mut service, events) = service_with_events();
    service.register_trigger("posts", Arc::new(BoomTrigger));
    let opts = tenant_opts();
    let a = service
        .create("posts", json!({"title": "keep"}), &opts)
        .await
        .unwrap();
    let b = service
        .create("posts", json!({"title": "also keep"}), &opts)
        .await
        .unwrap();
    events.lock().unwrap().clear();

    let bulk = BulkService::new(&service, 1000);
    let err = bulk
        .mixed(
            "posts",
            json!([
                {"id": a["id"], "title": "changed"},
                {"id": b["id"]},
                {"title": "boom"}
            ]),
            &opts,
        )
        .await
        .expect_err("trigger failure aborts the batch");
    assert_eq!(err.status_code(), 422);

    let a_now = service.show("posts", &a["id"], &opts, false).await.unwrap();
    assert_eq!(a_now["title"], "keep");
    assert_eq!(a_now["version"], 1);
    service
        .show("posts", &b["id"], &opts, false)
        .await
        .expect("delete was rolled back");
    assert_eq!(service.store().count("posts").await, 2);
    assert!(events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn bulk_success_emits_one_event_per_item_after_commit() {
    let (service, events) = service_with_events();
    let bulk = BulkService::new(&service, 1000);
    let opts = tenant_opts();

    let created = bulk
        .create("posts", json!([{"title": "A"}, {"title": "B"}]), &opts)
        .await
        .unwrap();
    assert_eq!(created.affected, 2);
    assert_eq!(created.records[0]["tenant_id"], "t-1");
    assert_eq!(created.records[0]["created_by"], "u-1");
    {
        let log = events.lock().unwrap();
        assert_eq!(log.len(), 2);
        assert!(
            log.iter()
                .all(|e| matches!(e, RecordEvent::RecordCreated { .. }))
        );
    }

    bulk.update(
        "posts",
        json!([{"id": 1, "title": "A2"}, {"id": 2, "title": "B2"}]),
        &opts,
    )
    .await
    .unwrap();
    bulk.delete("posts", json!([1]), &opts).await.unwrap();

    let log = events.lock().unwrap();
    assert_eq!(log.len(), 5);
    assert!(matches!(log[2], RecordEvent::RecordUpdated { .. }));
    assert!(matches!(log[4], RecordEvent::RecordDeleted { .. }));
}

#[tokio::test]
async fn bulk_limits_are_enforced_before_any_write() {
    let (service, events) = service_with_events();
    let bulk = BulkService::new(&service, 2);
    let opts = tenant_opts();
    let three = json!([{"title": "A"}, {"title": "B"}, {"title": "C"}]);

    let err = bulk
        .create("posts", three.clone(), &opts)
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 422);
    let body = err.to_json_body("r");
    assert_eq!(body["message"], "Validation failed");
    assert_eq!(body["errors"]["items"][0], "Maximum 2 items allowed");

    // The legacy mixed route answers 413 like PHP `RecordService::bulkRecord`.
    let err = bulk.mixed("posts", three, &opts).await.unwrap_err();
    assert_eq!(err.status_code(), 413);
    assert_eq!(err.error_code(), HttpErrorCode::GeneralError);

    assert_eq!(service.store().count("posts").await, 0);
    assert!(events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn bulk_update_missing_record_fails_whole_batch_with_item_error() {
    let (service, _events) = service_with_events();
    let bulk = BulkService::new(&service, 1000);
    let opts = tenant_opts();
    bulk.create("posts", json!([{"title": "A"}]), &opts)
        .await
        .unwrap();

    let err = bulk
        .update(
            "posts",
            json!([{"id": 1, "title": "A2"}, {"id": 99, "title": "nope"}]),
            &opts,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 422);
    let body = err.to_json_body("r");
    assert_eq!(
        body["errors"]["items.1.id"][0],
        "Record with id '99' not found or no changes detected"
    );
    let a = service
        .show("posts", &json!(1), &opts, false)
        .await
        .unwrap();
    assert_eq!(a["title"], "A");

    let err = bulk
        .update("posts", json!([{"title": "no pk"}]), &opts)
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 422);
    assert_eq!(
        err.to_json_body("r")["errors"]["items.0.id"][0],
        "Primary key (id) is required for update operation"
    );

    let err = bulk
        .update("posts", json!([{"id": 1}]), &opts)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_json_body("r")["errors"]["items.0"][0],
        "At least one field besides the primary key must be provided for update"
    );
}

// ---------------------------------------------------------------------------
// HTTP level
// ---------------------------------------------------------------------------

fn test_app(bulk_operations: bool, bulk_max: u32) -> Application {
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                reg.register_table(posts_schema());
            }));
        })
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(move |routing, config| {
            let mut sp_cfg = config.section::<SpRecordConfig>().clone();
            sp_cfg.bulk_operations = bulk_operations;
            sp_cfg.bulk_max = bulk_max;
            routing.routes(move |route| {
                register_api_routes(route, &sp_cfg);
            });
        })
        .create()
}

#[laravel::test]
async fn http_bulk_routes_404_when_bulk_operations_disabled() {
    let app = test_app(false, 1000);
    for path in [
        "/api/v1/posts/bulk",
        "/api/v1/posts/bulk/create",
        "/api/v1/posts/bulk/update",
        "/api/v1/posts/bulk/delete",
        "/api/v1/posts/bulk/upsert?match_on=code",
    ] {
        let res = app
            .post(path)
            .header("X-Tenant-ID", "t-1")
            .json(json!([{"title": "A"}]))
            .await;
        res.assert_status(404);
        let body = res.json();
        assert_eq!(body["success"], false, "{path}");
        assert_eq!(body["error_code"], 10009, "{path}");
    }
    // Nothing was written through any of them.
    app.get("/api/v1/posts/1")
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_status(404);
}

#[laravel::test]
async fn http_bulk_max_exceeded_returns_422_and_mixed_413() {
    let app = test_app(true, 2);
    let three = json!([{"title": "A"}, {"title": "B"}, {"title": "C"}]);

    for path in [
        "/api/v1/posts/bulk/create",
        "/api/v1/posts/bulk/update",
        "/api/v1/posts/bulk/delete",
        "/api/v1/posts/bulk/upsert?match_on=title",
    ] {
        let res = app
            .post(path)
            .header("X-Tenant-ID", "t-1")
            .json(three.clone())
            .await;
        res.assert_status(422);
        let body = res.json();
        assert_eq!(body["success"], false, "{path}");
        assert_eq!(body["error_code"], 10004, "{path}");
        assert!(body["meta"]["request_id"].is_string(), "{path}");
    }

    let mixed = app
        .post("/api/v1/posts/bulk")
        .header("X-Tenant-ID", "t-1")
        .json(three)
        .await;
    mixed.assert_status(413);
    assert_eq!(mixed.json()["error_code"], 10000);

    app.get("/api/v1/posts/1")
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_status(404);
}

#[laravel::test]
async fn http_bulk_create_rolls_back_on_item_failure() {
    let app = test_app(true, 1000);
    let res = app
        .post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-1")
        .json(json!([{"title": "A"}, {"views": 1}]))
        .await;
    res.assert_status(422);
    assert_eq!(res.json()["success"], false);
    app.get("/api/v1/posts/1")
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_status(404);

    // A primary key on a create item is refused (PHP: items.{i}.{pk}).
    let res = app
        .post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-1")
        .json(json!([{"title": "A"}, {"id": 7, "title": "B"}]))
        .await;
    res.assert_status(422);
    assert_eq!(
        res.json()["errors"]["items.1.id"][0],
        "Primary key should not be provided for create operation"
    );
    app.get("/api/v1/posts/1")
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_status(404);
}

#[laravel::test]
async fn http_bulk_create_update_delete_happy_paths() {
    let app = test_app(true, 1000);

    // create: bare array, `{data: [...]}` envelope, sanitized rows, meta.affected
    let created = app
        .post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-1")
        .header("X-Actor-Id", "spoofed")
        .json(json!([
            {"title": "A", "secret_note": "s"},
            {"title": "B"}
        ]))
        .await;
    created.assert_ok();
    let body = created.json();
    assert_eq!(body["success"], true);
    assert_eq!(body["meta"]["affected"], 2);
    assert_eq!(body["data"][0]["title"], "A");
    assert_eq!(body["data"][0]["tenant_id"], "t-1");
    assert!(body["data"][0].get("secret_note").is_none());
    assert!(body["data"][0].get("deleted_at").is_none());
    assert!(body["data"][0].get("created_by").is_none());

    let wrapped = app
        .post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-1")
        .json(json!({"data": [{"title": "C"}]}))
        .await;
    wrapped.assert_ok();
    assert_eq!(wrapped.json()["data"][0]["id"], 3);

    // update: partial rows keyed by primary key
    let updated = app
        .post("/api/v1/posts/bulk/update")
        .header("X-Tenant-ID", "t-1")
        .json(json!([
            {"id": 1, "title": "A2"},
            {"id": 2, "views": 9}
        ]))
        .await;
    updated.assert_ok();
    let body = updated.json();
    assert_eq!(body["meta"]["affected"], 2);
    assert_eq!(body["data"][0]["title"], "A2");
    assert_eq!(body["data"][0]["version"], 2);
    assert_eq!(body["data"][1]["title"], "B");
    assert_eq!(body["data"][1]["views"], 9);

    // delete: bare ids, `{ids: [...]}`, rows; unknown ids are skipped
    let deleted = app
        .post("/api/v1/posts/bulk/delete")
        .header("X-Tenant-ID", "t-1")
        .json(json!({"ids": [1, 99, 1]}))
        .await;
    deleted.assert_ok();
    let body = deleted.json();
    assert_eq!(body["meta"]["affected"], 1);
    assert_eq!(body["data"], json!([{"id": 1}]));

    let deleted = app
        .post("/api/v1/posts/bulk/delete")
        .header("X-Tenant-ID", "t-1")
        .json(json!([{"id": 2}, 3]))
        .await;
    deleted.assert_ok();
    assert_eq!(deleted.json()["meta"]["affected"], 2);

    for id in [1, 2, 3] {
        app.get(format!("/api/v1/posts/{id}"))
            .header("X-Tenant-ID", "t-1")
            .await
            .assert_status(404);
    }
}

#[laravel::test]
async fn http_bulk_upsert_happy_path_and_match_on_rules() {
    let app = test_app(true, 1000);

    let missing = app
        .post("/api/v1/posts/bulk/upsert")
        .header("X-Tenant-ID", "t-1")
        .json(json!([{"code": "A", "title": "A"}]))
        .await;
    missing.assert_status(422);
    assert_eq!(
        missing.json()["message"],
        "match_on query parameter is required"
    );

    let lacking = app
        .post("/api/v1/posts/bulk/upsert?match_on=code")
        .header("X-Tenant-ID", "t-1")
        .json(json!([{"code": "A", "title": "A"}, {"title": "B"}]))
        .await;
    lacking.assert_status(422);
    assert_eq!(
        lacking.json()["message"],
        "Item at index 1 missing required matching column: code"
    );

    let first = app
        .post("/api/v1/posts/bulk/upsert?match_on=code")
        .header("X-Tenant-ID", "t-1")
        .json(json!([
            {"code": "A", "title": "A"},
            {"code": "B", "title": "B"}
        ]))
        .await;
    first.assert_ok();
    assert_eq!(first.json()["data"], json!({"count": 2}));

    let second = app
        .post("/api/v1/posts/bulk/upsert?match_on=code")
        .header("X-Tenant-ID", "t-1")
        .json(json!({"data": [
            {"code": "A", "title": "A updated"},
            {"code": "C", "title": "C"}
        ]}))
        .await;
    second.assert_ok();
    assert_eq!(second.json()["data"]["count"], 2);

    let a = app
        .get("/api/v1/posts/1")
        .header("X-Tenant-ID", "t-1")
        .await;
    a.assert_ok();
    assert_eq!(a.json()["data"]["title"], "A updated");
    app.get("/api/v1/posts/3")
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_ok();
    app.get("/api/v1/posts/4")
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_status(404);

    // URLSearchParams (the JS client) percent-encodes the comma between keys.
    let encoded = app
        .post("/api/v1/posts/bulk/upsert?match_on=code%2Ctitle")
        .header("X-Tenant-ID", "t-1")
        .json(json!([{"code": "A", "title": "A updated", "views": 5}]))
        .await;
    encoded.assert_ok();
    assert_eq!(encoded.json()["data"]["count"], 1);
    let a = app
        .get("/api/v1/posts/1")
        .header("X-Tenant-ID", "t-1")
        .await;
    assert_eq!(a.json()["data"]["views"], 5);
    app.get("/api/v1/posts/4")
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_status(404);
}

#[laravel::test]
async fn http_bulk_mixed_happy_path() {
    let app = test_app(true, 1000);
    app.post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-1")
        .json(json!([{"title": "A"}, {"title": "B"}]))
        .await
        .assert_ok();

    // Explicit `operation` tags (as the JS client sends) and inferred operations.
    let res = app
        .post("/api/v1/posts/bulk")
        .header("X-Tenant-ID", "t-1")
        .json(json!([
            {"title": "C", "operation": "create"},
            {"id": 1, "title": "A2", "operation": "update"},
            {"id": 2, "operation": "delete"},
            {"title": "D"},
            {"id": 99, "operation": "delete"}
        ]))
        .await;
    res.assert_ok();
    let body = res.json();
    // Created rows first, then updated rows; deletes are neither returned nor counted.
    assert_eq!(body["meta"]["affected"], 3);
    assert_eq!(body["data"][0]["title"], "C");
    assert_eq!(body["data"][1]["title"], "D");
    assert_eq!(body["data"][2]["title"], "A2");
    assert!(body["data"][0].get("operation").is_none());

    app.get("/api/v1/posts/2")
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_status(404);

    // `{items: [...]}` envelope with inferred update (pk + fields) and delete (pk only).
    let res = app
        .post("/api/v1/posts/bulk")
        .header("X-Tenant-ID", "t-1")
        .json(json!({"items": [{"id": 1, "title": "A3"}, {"id": 3}]}))
        .await;
    res.assert_ok();
    assert_eq!(res.json()["data"][0]["title"], "A3");
    app.get("/api/v1/posts/3")
        .header("X-Tenant-ID", "t-1")
        .await
        .assert_status(404);

    let empty = app
        .post("/api/v1/posts/bulk")
        .header("X-Tenant-ID", "t-1")
        .json(json!([]))
        .await;
    empty.assert_status(422);
    assert_eq!(empty.json()["message"], "Data array required");
}
