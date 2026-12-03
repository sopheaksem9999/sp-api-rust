//! SPAPI-33: audit trail (`sp_audit_logs`, queue job, listener, RPC reads).

use std::sync::Arc;

use laravel::http::Method;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_api_rust::SpApiRustServiceProvider;
use sp_api_rust::auth::{
    AccessControl, AuthenticatedPrincipal, InMemoryPermissionStore, PermissionService,
};
use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::http::middleware::ClientContext;
use sp_api_rust::modules::audit::{
    AUDIT_LOGS_TABLE, AuditContext, AuditEvent, AuditLogFilter, AuditLogService, AuditSettings,
    InMemoryAuditQueue, LogRecordAuditListener, StatsFilters, audit_logs_table,
};
use sp_api_rust::schema::{ColumnDef, ColumnType, IdType, TableRegistry, TableSchema};

fn notes() -> TableSchema {
    TableSchema::new("notes")
        .soft_deletes(true)
        .pms_name("note")
        .tenant("tenant_id")
        .hidden(["secret"])
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(true))
        .column(ColumnDef::new("body", ColumnType::String).nullable(true))
        .column(ColumnDef::new("password", ColumnType::String).nullable(true))
        .column(ColumnDef::new("secret", ColumnType::String).nullable(true))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
        .column(ColumnDef::new("owner_id", ColumnType::String).nullable(true))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
}

struct Harness {
    service: RecordService<InMemoryRecordStore>,
    audit: AuditLogService,
    queue: InMemoryAuditQueue,
    listener: LogRecordAuditListener,
}

fn harness() -> Harness {
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    registry.register_table(audit_logs_table(IdType::Integer, Some("tenant_id")));
    let store = InMemoryRecordStore::new();
    let settings = AuditSettings::default();
    let queue = InMemoryAuditQueue::new();
    let listener =
        LogRecordAuditListener::new(registry.clone(), settings.clone(), Arc::new(queue.clone()));
    let audit = AuditLogService::new(store.clone(), registry.clone(), settings);
    let service =
        RecordService::new(store, registry).with_audit_observer(Arc::new(listener.clone()));
    Harness {
        service,
        audit,
        queue,
        listener,
    }
}

fn opts(actor: &str, tenant: &str) -> WriteOptions {
    WriteOptions {
        actor_id: Some(actor.to_owned()),
        tenant_enabled: true,
        tenant_id: Some(tenant.to_owned()),
        ..WriteOptions::trusted()
    }
}

/// The audit observer is spawned, not awaited: give it a moment to run.
async fn settle() {
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
}

async fn drain(h: &Harness) {
    settle().await;
    for job in h.queue.take_jobs() {
        h.audit.persist(job).await.unwrap();
    }
}

#[tokio::test]
async fn update_dispatches_job_with_diff_user_tenant_and_request_context() {
    let h = harness();
    let o = opts("u1", "t1");
    h.service
        .create("notes", json!({"title": "a", "body": "same"}), &o)
        .await
        .unwrap();
    settle().await;
    h.queue.take_jobs();
    let ctx = ClientContext {
        request_id: Some("req-1".into()),
        ip_address: Some("203.0.113.9".into()),
        user_agent: Some("agent/1".into()),
    };
    ctx.scope(h.service.update(
        "notes",
        &json!(1),
        json!({"title": "b", "body": "same"}),
        &o,
        None,
    ))
    .await
    .unwrap();
    settle().await;
    let jobs = h.queue.jobs();
    assert_eq!(jobs.len(), 1);
    let job = &jobs[0];
    assert_eq!(job.event, AuditEvent::Updated);
    assert_eq!(job.entity_type, "notes");
    assert_eq!(job.entity_id.as_deref(), Some("1"));
    assert_eq!(job.old_data, Some(json!({"id": 1, "title": "a"})));
    assert_eq!(job.new_data, Some(json!({"id": 1, "title": "b"})));
    assert_eq!(job.user_id.as_deref(), Some("u1"));
    assert_eq!(job.tenant_id.as_deref(), Some("t1"));
    assert_eq!(job.request_id.as_deref(), Some("req-1"));
    assert_eq!(job.ip_address.as_deref(), Some("203.0.113.9"));
    assert_eq!(job.user_agent.as_deref(), Some("agent/1"));
}

#[tokio::test]
async fn create_delete_restore_upsert_and_bulk_items_are_audited_nested_children_are_not() {
    let h = harness();
    let o = opts("u1", "t1");
    h.service
        .create("notes", json!({"title": "a"}), &o)
        .await
        .unwrap();
    h.service
        .delete("notes", &json!(1), &o, None)
        .await
        .unwrap();
    h.service.restore("notes", &json!(1), &o).await.unwrap();
    h.service
        .upsert(
            "notes",
            json!({"id": 1, "title": "z"}),
            &["id".to_owned()],
            &o,
        )
        .await
        .unwrap();
    h.service
        .force_delete("notes", &json!(1), &o)
        .await
        .unwrap();
    settle().await;
    let events: Vec<_> = h.queue.jobs().iter().map(|j| j.event).collect();
    assert_eq!(
        events,
        vec![
            AuditEvent::Created,
            AuditEvent::Deleted,
            AuditEvent::Updated,
            AuditEvent::Updated,
            AuditEvent::Deleted
        ]
    );
    settle().await;
    let created = &h.queue.jobs()[0];
    assert_eq!(created.old_data, None);
    assert_eq!(created.new_data.as_ref().unwrap()["title"], "a");
    settle().await;
    let deleted = &h.queue.jobs()[1];
    assert_eq!(deleted.old_data.as_ref().unwrap()["title"], "a");
    assert_eq!(deleted.new_data, None);
}

#[tokio::test]
async fn hidden_and_secret_columns_never_reach_the_queue_the_table_or_the_reads() {
    let h = harness();
    let o = opts("u1", "t1");
    h.service
        .create(
            "notes",
            json!({"title": "a", "password": "hunter2", "secret": "s3"}),
            &o,
        )
        .await
        .unwrap();
    h.service
        .update(
            "notes",
            &json!(1),
            json!({"password": "x2", "secret": "s4", "title": "b"}),
            &o,
            None,
        )
        .await
        .unwrap();
    settle().await;
    let payload = serde_json::to_string(&h.queue.jobs()).unwrap();
    for leaked in ["hunter2", "s3", "s4", "x2", "password", "secret"] {
        assert!(!payload.contains(leaked), "{leaked} leaked: {payload}");
    }
    drain(&h).await;
    for field in ["password", "secret"] {
        assert!(
            h.audit
                .field_timeline("notes", "1", field, 50, Some("t1"))
                .await
                .unwrap()
                .is_empty()
        );
        let stats = h
            .audit
            .field_stats("notes", "1", field, Some("t1"))
            .await
            .unwrap();
        assert_eq!(stats["total_changes"], 0);
    }
    let timeline = h
        .audit
        .field_timeline("notes", "1", "title", 50, Some("t1"))
        .await
        .unwrap();
    assert_eq!(timeline.len(), 2);
}

#[tokio::test]
async fn persist_redacts_again_a_job_built_elsewhere() {
    let h = harness();
    let mut job = {
        let o = opts("u1", "t1");
        h.service
            .create("notes", json!({"title": "a"}), &o)
            .await
            .unwrap();
        settle().await;
        h.queue.take_jobs().remove(0)
    };
    job.new_data = Some(json!({"title": "a", "secret": "leak", "password": "pw"}));
    h.audit.persist(job).await.unwrap();
    let rows = h
        .service
        .list(
            "audit_logs_placeholder",
            &[],
            &opts("u1", "t1"),
            &Default::default(),
        )
        .await;
    assert!(rows.is_err(), "unknown table sanity");
    let rows = h
        .service
        .list(
            AUDIT_LOGS_TABLE,
            &[],
            &opts("u1", "t1"),
            &Default::default(),
        )
        .await
        .unwrap();
    let text = serde_json::to_string(&rows.rows).unwrap();
    assert!(!text.contains("leak") && !text.contains("pw"), "{text}");
}

#[tokio::test]
async fn audit_failure_never_fails_or_rolls_back_the_write() {
    let h = harness();
    let o = opts("u1", "t1");
    h.queue.fail_dispatch(true);
    h.service
        .create("notes", json!({"title": "a"}), &o)
        .await
        .unwrap();
    h.queue.fail_dispatch(false);
    h.queue.panic_on_dispatch(true);
    h.service
        .create("notes", json!({"title": "b"}), &o)
        .await
        .unwrap();
    h.service
        .update("notes", &json!(1), json!({"title": "c"}), &o, None)
        .await
        .unwrap();
    assert_eq!(h.service.store().count("notes").await, 2);
    settle().await;
    assert!(h.queue.jobs().is_empty());
    settle().await;
    assert_eq!(h.listener.failure_count(), 3);
}

struct Panicky;
impl AuditLogFilter for Panicky {
    fn should_log(
        &self,
        _: AuditEvent,
        _: &str,
        _: &Value,
        _: Option<&str>,
        _: &AuditContext,
    ) -> bool {
        panic!("filter blew up")
    }
}
struct Refuse;
impl AuditLogFilter for Refuse {
    fn should_log(
        &self,
        _: AuditEvent,
        table: &str,
        _: &Value,
        _: Option<&str>,
        _: &AuditContext,
    ) -> bool {
        table != "notes"
    }
}

#[tokio::test]
async fn filter_can_refuse_and_a_panicking_filter_retains_the_entry() {
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    registry.register_table(audit_logs_table(IdType::Integer, Some("tenant_id")));
    for (filter, expected) in [
        (Arc::new(Refuse) as Arc<dyn AuditLogFilter>, 0usize),
        (Arc::new(Panicky) as Arc<dyn AuditLogFilter>, 1usize),
    ] {
        let queue = InMemoryAuditQueue::new();
        let listener = LogRecordAuditListener::new(
            registry.clone(),
            AuditSettings::default(),
            Arc::new(queue.clone()),
        )
        .with_filter(filter);
        let service = RecordService::new(InMemoryRecordStore::new(), registry.clone())
            .with_audit_observer(Arc::new(listener));
        service
            .create("notes", json!({"title": "a"}), &opts("u", "t"))
            .await
            .unwrap();
        settle().await;
        assert_eq!(queue.jobs().len(), expected);
    }
}

#[tokio::test]
async fn no_op_update_writes_no_entry() {
    let h = harness();
    let o = opts("u1", "t1");
    h.service
        .create("notes", json!({"title": "a"}), &o)
        .await
        .unwrap();
    settle().await;
    h.queue.take_jobs();
    h.service
        .update("notes", &json!(1), json!({"title": "a"}), &o, None)
        .await
        .unwrap();
    // Only an excluded attribute changes: still nothing to record.
    h.service
        .update(
            "notes",
            &json!(1),
            json!({"title": "a", "password": "p"}),
            &o,
            None,
        )
        .await
        .unwrap();
    settle().await;
    assert!(h.queue.jobs().is_empty());
}

#[tokio::test]
async fn tenant_isolation_on_stats_timeline_and_field_stats() {
    let h = harness();
    h.service
        .create("notes", json!({"title": "a"}), &opts("u1", "t1"))
        .await
        .unwrap();
    h.service
        .create("notes", json!({"title": "b"}), &opts("u2", "t2"))
        .await
        .unwrap();
    h.service
        .update(
            "notes",
            &json!(2),
            json!({"title": "c"}),
            &opts("u2", "t2"),
            None,
        )
        .await
        .unwrap();
    drain(&h).await;
    let t1 = h
        .audit
        .stats(&StatsFilters::default(), Some("t1"), None)
        .await
        .unwrap();
    assert_eq!(t1["total"], 1);
    assert_eq!(t1["by_user"], json!({"u1": 1}));
    let t2 = h
        .audit
        .stats(&StatsFilters::default(), Some("t2"), None)
        .await
        .unwrap();
    assert_eq!(t2["total"], 2);
    assert_eq!(t2["by_event"], json!({"created": 1, "updated": 1}));
    assert_eq!(t2["by_entity"], json!({"notes": 2}));
    // Entity 2 belongs to tenant t2: t1 sees no history, no values.
    assert!(
        h.audit
            .field_timeline("notes", "2", "title", 50, Some("t1"))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        h.audit
            .field_stats("notes", "2", "title", Some("t1"))
            .await
            .unwrap()["total_changes"],
        0
    );
    let tl = h
        .audit
        .field_timeline("notes", "2", "title", 50, Some("t2"))
        .await
        .unwrap();
    assert_eq!(tl.len(), 2);
    assert_eq!(tl[0]["old_value"], "b");
    assert_eq!(tl[0]["new_value"], "c");
    assert_eq!(tl[0]["event"], "updated");
    assert_eq!(tl[1]["event"], "created");
    assert_eq!(tl[1]["old_value"], Value::Null);
    let fs = h
        .audit
        .field_stats("notes", "2", "title", Some("t2"))
        .await
        .unwrap();
    assert_eq!(fs["total_changes"], 2);
    assert_eq!(fs["current_value"], "c");
    assert_eq!(fs["changed_by_users"], json!({"u2": 2}));
    assert_eq!(fs["value_frequency"], json!({"b": 1, "c": 1}));
    assert!(fs["first_changed_at"].is_string() && fs["last_changed_at"].is_string());
    // Filters.
    let only = h
        .audit
        .stats(
            &StatsFilters {
                event: Some("created".into()),
                ..Default::default()
            },
            Some("t2"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(only["total"], 1);
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

struct TestAuth;
impl laravel::http::Middleware for TestAuth {
    async fn handle(
        &self,
        mut request: laravel::http::Request,
        next: laravel::http::Next,
    ) -> laravel::Result<laravel::http::Response> {
        if let Some(id) = request.header("x-test-principal").map(str::to_owned) {
            request
                .extensions_mut()
                .insert(AuthenticatedPrincipal { id });
        }
        Ok(next.run(request).await)
    }
}

fn http_app(queue: InMemoryAuditQueue) -> Application {
    use sp_api_rust::SpRecordConfig;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    let store = Arc::new(InMemoryPermissionStore::new());
    store.grant("auditor", "manage-audit-logs");
    store.grant("auditor", "view:note");
    store.grant("auditor", "view:audit_log");
    store.grant("auditor", "create:note");
    store.grant("auditor", "update:note");
    store.grant("own", "manage-audit-logs");
    store.grant("own", "view:note");
    store.grant("own", "viewOwn:note");
    store.grant("noread", "manage-audit-logs");
    store.grant("plain", "view:note");
    store.assign_role("a1", "auditor");
    store.assign_role("a2", "auditor");
    store.assign_role("o1", "own");
    store.assign_role("n1", "noread");
    store.assign_role("p1", "plain");
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("SP_ENABLE_TENANT_ID", "true")
        .with_providers(move |providers| {
            let queue = queue.clone();
            let store = store.clone();
            providers.add(SpApiRustServiceProvider::new(move |reg| {
                reg.register_table(notes().owner_column("owner_id"));
                reg.audit_queue(queue.clone());
                reg.access_control(
                    AccessControl::new()
                        .with_permission_service(PermissionService::new(store.clone())),
                );
            }));
        })
        .with_middleware(|m, _| {
            m.append(RequestIdMiddleware);
            m.append(TestAuth);
            m.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| register_api_routes(route, &cfg));
        })
        .create()
}

async fn drain_app(app: &Application, queue: &InMemoryAuditQueue) {
    let audit = app.resolve::<AuditLogService>().await;
    settle().await;
    for job in queue.take_jobs() {
        audit.persist(job).await.unwrap();
    }
}

async fn get(
    app: &Application,
    path: &str,
    who: Option<&str>,
    tenant: &str,
) -> laravel::testing::TestResponse {
    let mut r = app.get(path).header("X-Tenant-ID", tenant);
    if let Some(who) = who {
        r = r.header("X-Test-Principal", who);
    }
    r.await
}

#[laravel::test]
async fn http_write_dispatches_job_with_request_id_and_audit_rpcs_enforce_auth_and_tenant() {
    let queue = InMemoryAuditQueue::new();
    let app = http_app(queue.clone());
    let created = app
        .post("/api/v1/notes")
        .header("X-Tenant-ID", "t1")
        .header("X-Test-Principal", "a1")
        .header("User-Agent", "ua-test")
        .header("X-Request-ID", "rid-42")
        .json(json!({"title": "hello", "secret": "s"}))
        .await;
    created.assert_status(201);
    settle().await;
    let jobs = queue.jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].request_id.as_deref(), Some("rid-42"));
    assert_eq!(jobs[0].user_agent.as_deref(), Some("ua-test"));
    assert_eq!(jobs[0].user_id.as_deref(), Some("a1"));
    assert_eq!(jobs[0].tenant_id.as_deref(), Some("t1"));
    assert!(jobs[0].ip_address.is_some());
    app.patch("/api/v1/notes/1")
        .header("X-Tenant-ID", "t1")
        .header("X-Test-Principal", "a1")
        .json(json!({"title": "hello2"}))
        .await
        .assert_ok();
    drain_app(&app, &queue).await;

    // 401 / 403.
    for path in [
        "/api/v1/sp_audit_logs/rpc/stats",
        "/api/v1/sp_audit_logs/rpc/field-timeline/notes/1/title",
        "/api/v1/sp_audit_logs/rpc/field-stats/notes/1/title",
        "/api/v1/sp_audit_logs",
    ] {
        let res = get(&app, path, None, "t1").await;
        assert_eq!(res.status().as_u16(), 401, "{path}");
        assert_eq!(res.json()["error_code"], 10002);
    }
    for path in [
        "/api/v1/sp_audit_logs/rpc/stats",
        "/api/v1/sp_audit_logs/rpc/field-timeline/notes/1/title",
    ] {
        let res = get(&app, path, Some("p1"), "t1").await;
        assert_eq!(res.status().as_u16(), 403, "{path}");
        assert_eq!(res.json()["error_code"], 10008);
    }
    // Table read needs view:audit_log.
    assert_eq!(
        get(&app, "/api/v1/sp_audit_logs", Some("p1"), "t1")
            .await
            .status()
            .as_u16(),
        403
    );
    // Writes are disabled endpoints.
    let res = app
        .post("/api/v1/sp_audit_logs")
        .header("X-Tenant-ID", "t1")
        .header("X-Test-Principal", "a1")
        .json(json!({"event": "x"}))
        .await;
    assert_eq!(res.status().as_u16(), 404);

    // Shapes.
    let stats = get(&app, "/api/v1/sp_audit_logs/rpc/stats", Some("a1"), "t1").await;
    stats.assert_ok();
    let body = stats.json();
    assert_eq!(body["success"], true);
    assert_eq!(body["data"]["total"], 2);
    assert_eq!(
        body["data"]["by_event"],
        json!({"created": 1, "updated": 1})
    );
    assert_eq!(body["data"]["by_user"], json!({"a1": 2}));
    assert_eq!(body["data"]["by_entity"], json!({"notes": 2}));
    let tl = get(
        &app,
        "/api/v1/sp_audit_logs/rpc/field-timeline/notes/1/title?limit=1",
        Some("a1"),
        "t1",
    )
    .await
    .json();
    assert_eq!(tl["data"].as_array().unwrap().len(), 1);
    assert_eq!(tl["data"][0]["new_value"], "hello2");
    assert_eq!(tl["data"][0]["old_value"], "hello");
    for k in [
        "audit_log_id",
        "event",
        "user_id",
        "created_at",
        "old_value",
        "new_value",
    ] {
        assert!(tl["data"][0].get(k).is_some(), "{k}");
    }
    let fs = get(
        &app,
        "/api/v1/sp_audit_logs/rpc/field-stats/notes/1/title",
        Some("a1"),
        "t1",
    )
    .await
    .json();
    assert_eq!(fs["data"]["total_changes"], 2);
    // Hidden column has no history.
    let hidden = get(
        &app,
        "/api/v1/sp_audit_logs/rpc/field-timeline/notes/1/secret",
        Some("a1"),
        "t1",
    )
    .await
    .json();
    assert_eq!(hidden["data"], json!([]));

    // Another tenant (a2 is allowed everywhere) sees nothing of t1.
    let other = get(&app, "/api/v1/sp_audit_logs/rpc/stats", Some("a2"), "t2")
        .await
        .json();
    assert_eq!(other["data"]["total"], 0);
    let other_tl = get(
        &app,
        "/api/v1/sp_audit_logs/rpc/field-timeline/notes/1/title",
        Some("a2"),
        "t2",
    )
    .await
    .json();
    assert_eq!(other_tl["data"], json!([]));
    // tenant_id param may not switch tenants.
    let switched = get(
        &app,
        "/api/v1/sp_audit_logs/rpc/stats?tenant_id=t1",
        Some("a2"),
        "t2",
    )
    .await;
    assert_eq!(switched.status().as_u16(), 403);
    // Missing tenant header: 422.
    let missing = app
        .get("/api/v1/sp_audit_logs/rpc/stats")
        .header("X-Test-Principal", "a1")
        .await;
    assert_eq!(missing.status().as_u16(), 422);
    // Table listing is tenant scoped too.
    let list = get(&app, "/api/v1/sp_audit_logs", Some("a2"), "t2")
        .await
        .json();
    assert_eq!(list["data"].as_array().unwrap().len(), 0);
    let list = get(&app, "/api/v1/sp_audit_logs", Some("a1"), "t1")
        .await
        .json();
    assert_eq!(list["data"].as_array().unwrap().len(), 2);
    let text = list.to_string();
    assert!(!text.contains("\"secret\""), "{text}");
}

#[laravel::test]
async fn audit_reads_cannot_reach_entities_or_tables_the_caller_cannot_read() {
    let queue = InMemoryAuditQueue::new();
    let app = http_app(queue.clone());
    // a1 owns note 1 (owner_id u-a1); note 2 belongs to someone else.
    for (who, owner) in [("a1", "o1"), ("a1", "other")] {
        app.post("/api/v1/notes")
            .header("X-Tenant-ID", "t1")
            .header("X-Test-Principal", who)
            .json(json!({"title": "x", "owner_id": owner}))
            .await
            .assert_status(201);
    }
    drain_app(&app, &queue).await;
    // o1 holds viewOwn:note: its own note 1 has history, note 2 (foreign) none.
    let own = get(
        &app,
        "/api/v1/sp_audit_logs/rpc/field-timeline/notes/1/title",
        Some("o1"),
        "t1",
    )
    .await
    .json();
    assert_eq!(own["data"].as_array().unwrap().len(), 1, "{own}");
    let foreign = get(
        &app,
        "/api/v1/sp_audit_logs/rpc/field-timeline/notes/2/title",
        Some("o1"),
        "t1",
    )
    .await
    .json();
    assert_eq!(foreign["data"], json!([]), "{foreign}");
    let fstats = get(
        &app,
        "/api/v1/sp_audit_logs/rpc/field-stats/notes/2/title",
        Some("o1"),
        "t1",
    )
    .await
    .json();
    assert_eq!(fstats["data"]["total_changes"], 0);
    // n1 has the gate but cannot read notes at all: 403 on history, stats leave notes out.
    let res = get(
        &app,
        "/api/v1/sp_audit_logs/rpc/field-timeline/notes/1/title",
        Some("n1"),
        "t1",
    )
    .await;
    assert_eq!(res.status().as_u16(), 403);
    let stats = get(&app, "/api/v1/sp_audit_logs/rpc/stats", Some("n1"), "t1")
        .await
        .json();
    assert_eq!(stats["data"]["total"], 0);
    // o1's stats leave the own-restricted table out too.
    let stats = get(&app, "/api/v1/sp_audit_logs/rpc/stats", Some("o1"), "t1")
        .await
        .json();
    assert_eq!(stats["data"]["total"], 0);
    // a1 may read notes: sees both.
    let stats = get(&app, "/api/v1/sp_audit_logs/rpc/stats", Some("a1"), "t1")
        .await
        .json();
    assert_eq!(stats["data"]["total"], 2);
    let _ = Method::GET;
}

// ---------------------------------------------------------------------------
// Migration
// ---------------------------------------------------------------------------

fn migrated_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", "sqlite::memory:"),
            ("SP_ENABLE_TENANT_ID", "true"),
        ])
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
        .refresh_database()
        .create()
}

#[laravel::test(app = migrated_app)]
async fn migration_creates_sp_audit_logs_on_sqlite(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    assert!(db.schema().has_table("sp_audit_logs").await.unwrap());
    assert!(
        db.schema()
            .has_columns(
                "sp_audit_logs",
                [
                    "id",
                    "tenant_id",
                    "entity_name",
                    "entity_type",
                    "entity_id",
                    "user_id",
                    "event",
                    "title",
                    "subject",
                    "recap",
                    "old_data",
                    "new_data",
                    "metadata",
                    "ip_address",
                    "user_agent",
                    "request_id",
                    "created_at",
                    "updated_at"
                ],
            )
            .await
            .unwrap()
    );
    laravel::db::query!(
        "INSERT INTO sp_audit_logs (entity_type, entity_id, event, tenant_id) VALUES ('notes', '1', 'created', 't1')"
    )
    .insert()
    .await
    .unwrap();
    let id: Option<i64> = laravel::db::query!("SELECT id FROM sp_audit_logs")
        .scalar()
        .await
        .unwrap();
    assert_eq!(id, Some(1));
}

#[tokio::test]
async fn bulk_items_are_audited_one_entry_each_and_nested_children_only_through_the_parent() {
    use sp_api_rust::crud::service::BatchOp;
    use sp_api_rust::schema::{RelationDef, RelationKind};
    let mut registry = TableRegistry::default();
    registry.register_table(notes().relation(RelationDef::new(
        "tasks",
        RelationKind::HasMany,
        "tasks",
        "note_id",
        "id",
    )));
    registry.register_table(
        TableSchema::new("tasks")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("note_id", ColumnType::Integer).nullable(true))
            .column(ColumnDef::new("name", ColumnType::String).nullable(true)),
    );
    registry.register_table(audit_logs_table(IdType::Integer, Some("tenant_id")));
    let queue = InMemoryAuditQueue::new();
    let listener = LogRecordAuditListener::new(
        registry.clone(),
        AuditSettings::default(),
        Arc::new(queue.clone()),
    );
    let service = RecordService::new(InMemoryRecordStore::new(), registry)
        .with_audit_observer(Arc::new(listener));
    let o = opts("u1", "t1");
    service
        .batch(
            "notes",
            vec![
                BatchOp::Create(json!({"title": "a"})),
                BatchOp::Create(json!({"title": "b"})),
                BatchOp::Patch {
                    id: json!(1),
                    payload: json!({"title": "a2"}),
                },
                BatchOp::Delete { id: json!(2) },
            ],
            &o,
            |_, _| None,
        )
        .await
        .unwrap();
    settle().await;
    assert_eq!(queue.take_jobs().len(), 4);
    service
        .create(
            "notes",
            json!({"title": "p", "tasks": [{"name": "t1"}]}),
            &o,
        )
        .await
        .unwrap();
    settle().await;
    let jobs = queue.take_jobs();
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].entity_type, "notes");
    assert!(jobs[0].new_data.as_ref().unwrap().get("tasks").is_none());
}

#[laravel::test]
async fn laravel_queue_dispatches_an_audit_log_job() {
    use sp_api_rust::modules::audit::{AuditQueue, LaravelAuditQueue};
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .create();
    app.scope(async || {
        let fake = laravel::queue::fake();
        let h = harness();
        h.service
            .create("notes", json!({"title": "a"}), &opts("u", "t"))
            .await
            .unwrap();
        settle().await;
        let job = h.queue.take_jobs().remove(0);
        LaravelAuditQueue::default().dispatch(job).await.unwrap();
        fake.assert_pushed::<sp_api_rust::modules::audit::AuditLogJob>();
    })
    .await;
}

// ---------------------------------------------------------------------------
// Review round 1
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_slow_or_failing_queue_never_delays_the_write() {
    let h = harness();
    let o = opts("u1", "t1");
    h.queue
        .delay_dispatch(std::time::Duration::from_millis(600));
    let started = std::time::Instant::now();
    h.service
        .create("notes", json!({"title": "a"}), &o)
        .await
        .unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_millis(300),
        "{:?}",
        started.elapsed()
    );
    // The entry still arrives once the queue accepts it.
    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    assert_eq!(h.queue.jobs().len(), 1);
    // Failures stay contained.
    h.queue.fail_dispatch(true);
    h.queue.delay_dispatch(std::time::Duration::ZERO);
    h.service
        .create("notes", json!({"title": "b"}), &o)
        .await
        .unwrap();
    settle().await;
    assert_eq!(h.listener.failure_count(), 1);
}

#[tokio::test]
async fn a_bulk_write_is_one_spawned_task_not_n_awaits() {
    use sp_api_rust::crud::service::BatchOp;
    let h = harness();
    h.queue
        .delay_dispatch(std::time::Duration::from_millis(200));
    let started = std::time::Instant::now();
    h.service
        .batch(
            "notes",
            (0..10)
                .map(|i| BatchOp::Create(json!({"title": format!("n{i}")})))
                .collect(),
            &opts("u", "t"),
            |_, _| None,
        )
        .await
        .unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_millis(300),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn stats_allow_list_excludes_unregistered_entity_types_and_caps_scanned_rows() {
    let h = harness();
    let o = opts("u1", "t1");
    for i in 0..3 {
        h.service
            .create("notes", json!({"title": format!("n{i}")}), &o)
            .await
            .unwrap();
    }
    drain(&h).await;
    // A row for a table that is not registered (renamed, or written by another stack).
    let mut ghost = h.queue.take_jobs();
    let mut job = {
        h.service
            .create("notes", json!({"title": "g"}), &o)
            .await
            .unwrap();
        settle().await;
        h.queue.take_jobs().remove(0)
    };
    job.entity_type = "ghosts".into();
    job.entity_name = "ghosts".into();
    h.audit.persist(job).await.unwrap();
    ghost.clear();
    let allowed: std::collections::BTreeSet<String> = ["notes".to_owned()].into();
    let all = h
        .audit
        .stats(&StatsFilters::default(), Some("t1"), Some(&allowed))
        .await
        .unwrap();
    assert_eq!(all["total"], 3);
    assert!(all.get("truncated").is_none());
    assert_eq!(all["by_entity"], json!({"notes": 3}));
    // Cap.
    let settings = AuditSettings {
        stats_max_rows: 2,
        ..AuditSettings::default()
    };
    let capped = AuditLogService::new(
        h.service.store().clone(),
        h.service.registry().clone(),
        settings,
    );
    let stats = capped
        .stats(&StatsFilters::default(), Some("t1"), Some(&allowed))
        .await
        .unwrap();
    assert_eq!(stats["total"], 2);
    assert_eq!(stats["truncated"], true);
    assert_eq!(stats["max_rows"], 2);
}

#[tokio::test]
async fn previous_in_the_update_event_has_no_hidden_columns() {
    use std::sync::Mutex;
    let seen: Arc<Mutex<Vec<sp_api_rust::triggers::RecordEvent>>> = Arc::default();
    let sink = seen.clone();
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    let service = RecordService::new(InMemoryRecordStore::new(), registry)
        .with_event_sink(Arc::new(move |event| sink.lock().unwrap().push(event)));
    let o = opts("u", "t");
    service
        .create("notes", json!({"title": "a", "secret": "s3cret"}), &o)
        .await
        .unwrap();
    service
        .update("notes", &json!(1), json!({"title": "b"}), &o, None)
        .await
        .unwrap();
    let events = seen.lock().unwrap();
    let sp_api_rust::triggers::RecordEvent::RecordUpdated { previous, .. } = &events[1] else {
        panic!("expected update");
    };
    let previous = previous.as_ref().unwrap().to_string();
    assert!(
        previous.contains("\"a\"") && !previous.contains("s3cret"),
        "{previous}"
    );
}

fn guard_app(queue: InMemoryAuditQueue, with_request_id: bool) -> Application {
    use sp_api_rust::SpRecordConfig;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    let store = Arc::new(InMemoryPermissionStore::new());
    store.grant("writer", "create:note");
    store.grant("writer", "view:note");
    store.grant("writer", "create:payroll");
    store.grant("viewer", "view:audit_log");
    store.grant("viewer", "view:note");
    store.grant("own", "view:audit_log");
    store.grant("own", "view:payroll");
    store.grant("own", "viewOwn:payroll");
    store.assign_role("w", "writer");
    store.assign_role("v", "viewer");
    store.assign_role("o", "own");
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("SP_ENABLE_TENANT_ID", "true")
        .with_providers(move |providers| {
            let queue = queue.clone();
            let store = store.clone();
            providers.add(SpApiRustServiceProvider::new(move |reg| {
                reg.register_table(notes());
                reg.register_table(
                    TableSchema::new("payroll")
                        .pms_name("payroll")
                        .tenant("tenant_id")
                        .owner_column("owner_id")
                        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
                        .column(ColumnDef::new("amount", ColumnType::Integer).nullable(true))
                        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
                        .column(ColumnDef::new("owner_id", ColumnType::String).nullable(true)),
                );
                reg.audit_queue(queue.clone());
                reg.access_control(
                    AccessControl::new()
                        .with_permission_service(PermissionService::new(store.clone())),
                );
            }));
        })
        .with_middleware(move |m, _| {
            if with_request_id {
                m.append(RequestIdMiddleware);
            }
            m.append(TestAuth);
            m.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| register_api_routes(route, &cfg));
        })
        .create()
}

#[laravel::test]
async fn plain_table_reads_of_the_audit_trail_are_limited_to_readable_entities() {
    let queue = InMemoryAuditQueue::new();
    let app = guard_app(queue.clone(), true);
    for (path, body) in [
        ("/api/v1/notes", json!({"title": "visible"})),
        (
            "/api/v1/payroll",
            json!({"amount": 9000, "owner_id": "someone"}),
        ),
    ] {
        app.post(path)
            .header("X-Tenant-ID", "t1")
            .header("X-Test-Principal", "w")
            .json(body)
            .await
            .assert_status(201);
    }
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    drain_app(&app, &queue).await;
    // v: view:audit_log + view:note only.
    let list = get(&app, "/api/v1/sp_audit_logs", Some("v"), "t1")
        .await
        .json();
    let types: Vec<&str> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["entity_type"].as_str().unwrap())
        .collect();
    assert_eq!(types, vec!["notes"], "{list}");
    // The client's own filter cannot widen it (ANDed), by any spelling.
    for q in [
        "?entity_type=eq.payroll",
        "?entity_type=in.(payroll,notes)",
        "?or=(entity_type.eq.payroll,entity_type.eq.notes)",
    ] {
        let res = get(&app, &format!("/api/v1/sp_audit_logs{q}"), Some("v"), "t1")
            .await
            .json();
        let rows = res["data"].as_array().cloned().unwrap_or_default();
        assert!(
            rows.iter().all(|r| r["entity_type"] == "notes"),
            "{q}: {res}"
        );
    }
    let payroll_id = {
        let all = get(&app, "/api/v1/sp_audit_logs", Some("o"), "t1")
            .await
            .json();
        assert_eq!(
            all["data"].as_array().unwrap().len(),
            0,
            "own-restricted table is not listed: {all}"
        );
        2
    };
    // By id: the payroll row is a 404 for v, the notes row is readable.
    assert_eq!(
        get(
            &app,
            &format!("/api/v1/sp_audit_logs/{payroll_id}"),
            Some("v"),
            "t1"
        )
        .await
        .status()
        .as_u16(),
        404
    );
    assert_eq!(
        get(&app, "/api/v1/sp_audit_logs/1", Some("v"), "t1")
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        get(
            &app,
            &format!("/api/v1/sp_audit_logs/{payroll_id}"),
            Some("o"),
            "t1"
        )
        .await
        .status()
        .as_u16(),
        404
    );
    // Unauthenticated stays 401.
    assert_eq!(
        get(&app, "/api/v1/sp_audit_logs", None, "t1")
            .await
            .status()
            .as_u16(),
        401
    );
}

#[laravel::test]
async fn audit_entries_carry_the_request_id_even_when_the_host_installs_no_middleware() {
    let queue = InMemoryAuditQueue::new();
    let app = guard_app(queue.clone(), false);
    app.post("/api/v1/notes")
        .header("X-Tenant-ID", "t1")
        .header("X-Test-Principal", "w")
        .header("X-Request-ID", "rid-pkg")
        .header("User-Agent", "pkg-agent")
        .json(json!({"title": "x"}))
        .await
        .assert_status(201);
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let jobs = queue.jobs();
    assert_eq!(jobs[0].request_id.as_deref(), Some("rid-pkg"));
    assert_eq!(jobs[0].user_agent.as_deref(), Some("pkg-agent"));
    assert!(jobs[0].ip_address.is_some());
}

#[test]
fn the_audit_table_is_never_cached_even_when_a_host_opts_in() {
    use sp_api_rust::SpCacheConfig;
    use sp_api_rust::cache::{CacheAction, LaravelCacheStore, QueryCacheService};
    let config = SpCacheConfig {
        enabled: true,
        ..SpCacheConfig::default()
    };
    let cache = QueryCacheService::new(config, LaravelCacheStore::new(None));
    let audit = audit_logs_table(IdType::Integer, None).disable_cache(false);
    assert!(!cache.is_cacheable(&audit, CacheAction::Show, &[]));
    assert!(!cache.is_cacheable(&audit, CacheAction::List, &[]));
    // Sanity: an ordinary opted-in table is cacheable.
    assert!(cache.is_cacheable(&notes().disable_cache(false), CacheAction::Show, &[]));
}

#[test]
fn dispatch_works_without_a_tokio_runtime() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    let queue = InMemoryAuditQueue::new();
    let listener =
        LogRecordAuditListener::new(registry, AuditSettings::default(), Arc::new(queue.clone()));
    let event = sp_api_rust::triggers::RecordEvent::RecordCreated {
        table: "notes".into(),
        id: json!(1),
        record: json!({"id": 1, "title": "a"}),
        tenant_id: None,
        nested: false,
    };
    use sp_api_rust::modules::audit::AuditObserver;
    let mut fut = Box::pin(listener.observe(vec![event], AuditContext::default()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(())));
    assert_eq!(queue.jobs().len(), 1);
    assert_eq!(listener.failure_count(), 0);
}
