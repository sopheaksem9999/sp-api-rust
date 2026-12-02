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
    test_app_with(bulk_operations, bulk_max, None)
}

/// Header read by [`TestAuthMiddleware`]; stands in for a real auth layer.
const TEST_PRINCIPAL_HEADER: &str = "x-test-principal";

/// Simulates an auth layer: puts an [`AuthenticatedPrincipal`] in the request
/// extensions when the test sends `X-Test-Principal`.
struct TestAuthMiddleware;

impl laravel::http::Middleware for TestAuthMiddleware {
    async fn handle(
        &self,
        mut request: laravel::http::Request,
        next: laravel::http::Next,
    ) -> laravel::Result<laravel::http::Response> {
        use sp_api_rust::http::handlers::records::AuthenticatedPrincipal;
        if let Some(id) = request.header(TEST_PRINCIPAL_HEADER).map(str::to_owned) {
            request
                .extensions_mut()
                .insert(AuthenticatedPrincipal { id });
        }
        Ok(next.run(request).await)
    }
}

/// Like [`test_app`], optionally replacing the provider's `RecordService` (e.g. to add
/// a `WriteAuthorizer`).
fn test_app_with(
    bulk_operations: bool,
    bulk_max: u32,
    service: Option<RecordService<InMemoryRecordStore>>,
) -> Application {
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

    let mut builder = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                reg.register_table(posts_schema());
            }));
        });
    if let Some(service) = service {
        builder = builder.with_services(move |app| {
            app.instance(service);
        });
    }
    builder
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(TestAuthMiddleware);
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

/// Reads the committed row straight from the app's `RecordService` (unsanitized).
async fn stored_row(app: &Application, tenant: &str, id: i64) -> Option<Value> {
    let service = app.resolve::<RecordService<InMemoryRecordStore>>().await;
    let opts = WriteOptions {
        tenant_enabled: true,
        tenant_id: Some(tenant.to_owned()),
        ..Default::default()
    };
    service.show("posts", &json!(id), &opts, true).await.ok()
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

// ---------------------------------------------------------------------------
// Fix round 1: tenant isolation, userstamps, OCC, authorization, empty upsert
// ---------------------------------------------------------------------------

#[laravel::test]
async fn http_bulk_cannot_reach_another_tenants_rows() {
    let app = test_app(true, 1000);
    app.post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-1")
        .json(json!([{"code": "A", "title": "t1 A"}, {"code": "B", "title": "t1 B"}]))
        .await
        .assert_ok();
    let own = app
        .post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-2")
        .json(json!([{"code": "Z", "title": "t2 Z"}]))
        .await;
    own.assert_ok();
    assert_eq!(own.json()["data"][0]["id"], 3);

    // update: t-1's row is "not found" for t-2, and t-2's own earlier item rolls back.
    let res = app
        .post("/api/v1/posts/bulk/update")
        .header("X-Tenant-ID", "t-2")
        .json(json!([
            {"id": 3, "title": "t2 changed"},
            {"id": 1, "title": "hijacked"}
        ]))
        .await;
    res.assert_status(422);
    assert_eq!(
        res.json()["errors"]["items.1.id"][0],
        "Record with id '1' not found or no changes detected"
    );
    assert_eq!(stored_row(&app, "t-2", 3).await.unwrap()["title"], "t2 Z");

    // delete: t-1 ids are skipped, nothing deleted.
    let res = app
        .post("/api/v1/posts/bulk/delete")
        .header("X-Tenant-ID", "t-2")
        .json(json!([1, 2]))
        .await;
    res.assert_ok();
    assert_eq!(res.json()["meta"]["affected"], 0);
    assert_eq!(res.json()["data"], json!([]));

    // mixed: update/delete of t-1 rows are skipped.
    let res = app
        .post("/api/v1/posts/bulk")
        .header("X-Tenant-ID", "t-2")
        .json(json!([
            {"id": 1, "operation": "delete"},
            {"id": 2, "title": "hijacked", "operation": "update"}
        ]))
        .await;
    res.assert_ok();
    assert_eq!(res.json()["meta"]["affected"], 0);

    // upsert: matching on `code` must not see t-1's "A"; a body tenant_id is overridden.
    let res = app
        .post("/api/v1/posts/bulk/upsert?match_on=code")
        .header("X-Tenant-ID", "t-2")
        .json(json!([{"code": "A", "title": "t2 A", "tenant_id": "t-1"}]))
        .await;
    res.assert_ok();
    assert_eq!(res.json()["data"]["count"], 1);
    let inserted = stored_row(&app, "t-2", 4)
        .await
        .expect("upsert inserted a t-2 row");
    assert_eq!(inserted["tenant_id"], "t-2");
    assert_eq!(inserted["code"], "A");

    // t-1's rows are untouched by everything above.
    let a = stored_row(&app, "t-1", 1).await.expect("t-1 row 1 alive");
    let b = stored_row(&app, "t-1", 2).await.expect("t-1 row 2 alive");
    assert_eq!(a["title"], "t1 A");
    assert_eq!(b["title"], "t1 B");
    assert!(a["deleted_at"].is_null());
    assert!(b["deleted_at"].is_null());
    assert_eq!(a["version"], 1);
    assert!(stored_row(&app, "t-1", 4).await.is_none());
}

#[laravel::test]
async fn http_bulk_userstamps_come_from_principal_never_x_actor_id() {
    let app = test_app(true, 1000);

    // Authenticated: stamps carry the principal id even when X-Actor-Id is spoofed.
    app.post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-1")
        .header("X-Test-Principal", "user-7")
        .header("X-Actor-Id", "spoofed")
        .json(json!([{"title": "A"}]))
        .await
        .assert_ok();
    let row = stored_row(&app, "t-1", 1).await.unwrap();
    assert_eq!(row["created_by"], "user-7");
    assert_eq!(row["updated_by"], "user-7");

    app.post("/api/v1/posts/bulk")
        .header("X-Tenant-ID", "t-1")
        .header("X-Test-Principal", "user-8")
        .header("X-Actor-Id", "spoofed")
        .json(json!([{"id": 1, "title": "A2", "operation": "update"}]))
        .await
        .assert_ok();
    let row = stored_row(&app, "t-1", 1).await.unwrap();
    assert_eq!(row["created_by"], "user-7");
    assert_eq!(row["updated_by"], "user-8");

    // Unauthenticated: the spoofed header never becomes a stamp.
    app.post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-1")
        .header("X-Actor-Id", "spoofed")
        .json(json!([{"title": "B"}]))
        .await
        .assert_ok();
    app.post("/api/v1/posts/bulk/upsert?match_on=title")
        .header("X-Tenant-ID", "t-1")
        .header("X-Actor-Id", "spoofed")
        .json(json!([{"title": "C"}]))
        .await
        .assert_ok();
    for id in [2, 3] {
        let row = stored_row(&app, "t-1", id).await.unwrap();
        assert!(row.get("created_by").is_none(), "{row}");
        assert!(row.get("updated_by").is_none(), "{row}");
    }
}

#[laravel::test]
async fn http_bulk_update_stale_expected_version_aborts_with_409() {
    let app = test_app(true, 1000);
    app.post("/api/v1/posts/bulk/create")
        .header("X-Tenant-ID", "t-1")
        .json(json!([
            {"title": "A", "secret_note": "s1"},
            {"title": "B", "secret_note": "s2"}
        ]))
        .await
        .assert_ok();

    let res = app
        .post("/api/v1/posts/bulk/update")
        .header("X-Tenant-ID", "t-1")
        .json(json!([
            {"id": 1, "title": "A2", "expected_version": 1},
            {"id": 2, "title": "B2", "expected_version": 5}
        ]))
        .await;
    res.assert_status(409);
    let body = res.json();
    assert_eq!(body["success"], false);
    assert_eq!(body["error_code"], 10016);
    let current = &body["errors"]["current_record"];
    assert_eq!(current["id"], 2);
    assert_eq!(current["title"], "B");
    assert_eq!(current["version"], 1);
    assert!(current.get("secret_note").is_none());
    assert!(current.get("deleted_at").is_none());

    // The first item's matching-version update was rolled back too.
    let a = stored_row(&app, "t-1", 1).await.unwrap();
    assert_eq!(a["title"], "A");
    assert_eq!(a["version"], 1);
    assert_eq!(stored_row(&app, "t-1", 2).await.unwrap()["title"], "B");
}

#[laravel::test]
async fn http_bulk_denying_write_authorizer_returns_403_and_writes_nothing() {
    let mut registry = TableRegistry::default();
    registry.register_table(posts_schema());
    let denying = RecordService::new(InMemoryRecordStore::new(), registry)
        .with_authorizer(Arc::new(|table: &str, _: &WriteOptions| table != "posts"));
    let app = test_app_with(true, 1000, Some(denying));

    for (path, body) in [
        ("/api/v1/posts/bulk/create", json!([{"title": "A"}])),
        ("/api/v1/posts/bulk", json!([{"title": "A"}])),
        (
            "/api/v1/posts/bulk/upsert?match_on=title",
            json!([{"title": "A"}]),
        ),
    ] {
        let res = app.post(path).header("X-Tenant-ID", "t-1").json(body).await;
        res.assert_status(403);
        let json = res.json();
        assert_eq!(json["success"], false, "{path}");
        assert_eq!(json["error_code"], 10008, "{path}");
    }

    let service = app.resolve::<RecordService<InMemoryRecordStore>>().await;
    assert_eq!(service.store().count("posts").await, 0);
}

#[laravel::test]
async fn http_bulk_upsert_empty_payload_is_refused() {
    let app = test_app(true, 1000);
    for body in [json!([]), json!({}), json!({"data": []})] {
        let res = app
            .post("/api/v1/posts/bulk/upsert?match_on=code")
            .header("X-Tenant-ID", "t-1")
            .json(body.clone())
            .await;
        res.assert_status(422);
        let json = res.json();
        assert_eq!(json["error_code"], 10004, "{body}");
        assert_eq!(
            json["errors"]["items"][0], "Payload must be an array",
            "{body}"
        );
    }
}
