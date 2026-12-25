//! SPAPI-33: audit trail (`sp_audit_logs`, queue job, listener, RPC reads).

use std::sync::Arc;

use laravel::http::Method;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_api_rust::SpApiRustServiceProvider;
use sp_api_rust::auth::{
    AccessControl, AuthenticatedPrincipal, InMemoryPermissionStore, PermissionService,
};
use sp_api_rust::crud::active::ActiveRecordStore;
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

/// The audit observer is spawned, not awaited: let the runtime run it. No wall-clock wait:
/// the spawned work only awaits in-memory futures, so it finishes within a few yields on the
/// test's single-threaded runtime. Tests with a harness use `LogRecordAuditListener::flush`.
async fn settle() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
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
    let audit = app.resolve::<AuditLogService<ActiveRecordStore>>().await;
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

#[tokio::test(start_paused = true)]
async fn a_slow_or_failing_queue_never_delays_the_write() {
    let h = harness();
    let o = opts("u1", "t1");
    h.queue
        .delay_dispatch(std::time::Duration::from_millis(600));
    h.service
        .create("notes", json!({"title": "a"}), &o)
        .await
        .unwrap();
    // The write has returned while the slow queue has not accepted the entry yet (paused
    // clock: the 600 ms only passes once the test waits on the listener).
    assert!(h.queue.jobs().is_empty());
    h.listener.flush().await;
    assert_eq!(h.queue.jobs().len(), 1);
    // Failures stay contained.
    h.queue.fail_dispatch(true);
    h.queue.delay_dispatch(std::time::Duration::ZERO);
    h.service
        .create("notes", json!({"title": "b"}), &o)
        .await
        .unwrap();
    h.listener.flush().await;
    assert_eq!(h.listener.failure_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_bulk_write_is_one_spawned_task_not_n_awaits() {
    use sp_api_rust::crud::service::BatchOp;
    let h = harness();
    h.queue
        .delay_dispatch(std::time::Duration::from_millis(200));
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
    // One spawned task for all ten events: nothing was dispatched while the write returned.
    assert_eq!(h.listener.stats().pending, 1);
    assert!(h.queue.jobs().is_empty());
    h.listener.flush().await;
    assert_eq!(h.queue.jobs().len(), 10);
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
    settle().await;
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
    settle().await;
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
    let mut fut = std::pin::pin!(listener.observe(vec![event], AuditContext::default()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(())));
    assert_eq!(queue.jobs().len(), 1);
    assert_eq!(listener.failure_count(), 0);
}

// ---------------------------------------------------------------------------
// SPAPI-73 follow-ups
// ---------------------------------------------------------------------------

use sp_api_rust::auth::BoxFuture;
use sp_api_rust::error::SpApiError;
use sp_api_rust::modules::audit::{AuditLogJob, AuditQueue};

/// A queue that takes 6 s (longer than the listener's 5 s limit) and then records the job.
struct SlowQueue {
    time_boxed: bool,
    done: Arc<std::sync::atomic::AtomicUsize>,
}

impl AuditQueue for SlowQueue {
    fn dispatch(&self, _job: AuditLogJob) -> BoxFuture<'_, Result<(), SpApiError>> {
        Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_secs(6)).await;
            self.done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
    }

    fn time_boxed(&self) -> bool {
        self.time_boxed
    }
}

fn slow_harness(
    time_boxed: bool,
    settings: AuditSettings,
) -> (Harness, Arc<std::sync::atomic::AtomicUsize>) {
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    registry.register_table(audit_logs_table(IdType::Integer, Some("tenant_id")));
    let store = InMemoryRecordStore::new();
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let queue = InMemoryAuditQueue::new();
    let listener = LogRecordAuditListener::new(
        registry.clone(),
        settings.clone(),
        Arc::new(SlowQueue {
            time_boxed,
            done: done.clone(),
        }),
    );
    let audit = AuditLogService::new(store.clone(), registry.clone(), settings);
    let service =
        RecordService::new(store, registry).with_audit_observer(Arc::new(listener.clone()));
    (
        Harness {
            service,
            audit,
            queue,
            listener,
        },
        done,
    )
}

#[tokio::test(start_paused = true)]
async fn only_time_boxed_queues_are_cancelled_after_the_dispatch_limit() {
    // A queue that writes inline (like `SyncAuditQueue`) must never be cancelled mid-flight.
    let (inline, done) = slow_harness(false, AuditSettings::default());
    inline
        .service
        .create("notes", json!({"title": "a"}), &opts("u", "t"))
        .await
        .unwrap();
    inline.listener.flush().await;
    assert_eq!(done.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(inline.listener.stats().failures, 0);
    assert_eq!(inline.listener.stats().timed_out, 0);

    let (remote, done) = slow_harness(true, AuditSettings::default());
    remote
        .service
        .create("notes", json!({"title": "a"}), &opts("u", "t"))
        .await
        .unwrap();
    remote.listener.flush().await;
    assert_eq!(done.load(std::sync::atomic::Ordering::SeqCst), 0);
    let stats = remote.listener.stats();
    assert_eq!((stats.failures, stats.timed_out), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn backlog_waits_for_a_slot_then_drops_and_counts_what_never_gets_one() {
    // Two slots, 6 s per entry, 200 ms of patience: 5 batches -> 2 run, 3 are dropped.
    let settings = AuditSettings {
        max_pending: 2,
        enqueue_wait_ms: 200,
        ..AuditSettings::default()
    };
    let (h, done) = slow_harness(false, settings);
    let o = opts("u", "t");
    for i in 0..5 {
        h.service
            .create("notes", json!({"title": format!("n{i}")}), &o)
            .await
            .unwrap();
    }
    // Nothing is dropped before the wait is over: all five are accepted.
    let stats = h.listener.stats();
    assert_eq!((stats.pending, stats.dropped), (5, 0));
    h.listener.flush().await;
    assert_eq!(done.load(std::sync::atomic::Ordering::SeqCst), 2);
    let stats = h.listener.stats();
    assert_eq!((stats.pending, stats.dropped), (0, 3));
}

#[tokio::test(start_paused = true)]
async fn a_short_burst_waits_for_slots_and_loses_nothing() {
    let settings = AuditSettings {
        max_pending: 1,
        enqueue_wait_ms: 200,
        ..AuditSettings::default()
    };
    let h = {
        // Same wiring as `harness()` but with these settings and a 50 ms queue.
        let mut registry = TableRegistry::default();
        registry.register_table(notes());
        registry.register_table(audit_logs_table(IdType::Integer, Some("tenant_id")));
        let store = InMemoryRecordStore::new();
        let queue = InMemoryAuditQueue::new();
        queue.delay_dispatch(std::time::Duration::from_millis(50));
        let listener = LogRecordAuditListener::new(
            registry.clone(),
            settings.clone(),
            Arc::new(queue.clone()),
        );
        Harness {
            service: RecordService::new(store.clone(), registry.clone())
                .with_audit_observer(Arc::new(listener.clone())),
            audit: AuditLogService::new(store, registry, settings),
            queue,
            listener,
        }
    };
    for i in 0..3 {
        h.service
            .create("notes", json!({"title": format!("n{i}")}), &opts("u", "t"))
            .await
            .unwrap();
    }
    h.listener.flush().await;
    assert_eq!(h.queue.jobs().len(), 3);
    assert_eq!(h.listener.stats().dropped, 0);
}

/// An inline queue whose store never answers.
struct HungQueue;

impl AuditQueue for HungQueue {
    fn dispatch(&self, _job: AuditLogJob) -> BoxFuture<'_, Result<(), SpApiError>> {
        Box::pin(std::future::pending())
    }

    fn time_boxed(&self) -> bool {
        false
    }
}

#[tokio::test(start_paused = true)]
async fn a_hung_inline_store_frees_its_slot_and_counts_a_failure() {
    let settings = AuditSettings {
        max_pending: 1,
        enqueue_wait_ms: 100_000,
        task_timeout_secs: 30,
        ..AuditSettings::default()
    };
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    registry.register_table(audit_logs_table(IdType::Integer, Some("tenant_id")));
    let listener = LogRecordAuditListener::new(registry.clone(), settings, Arc::new(HungQueue));
    let service = RecordService::new(InMemoryRecordStore::new(), registry)
        .with_audit_observer(Arc::new(listener.clone()));
    for i in 0..3 {
        service
            .create("notes", json!({"title": format!("n{i}")}), &opts("u", "t"))
            .await
            .unwrap();
    }
    // Each hung entry is cut after 30 s and releases the single slot to the next one.
    listener.flush().await;
    let stats = listener.stats();
    assert_eq!(stats.pending, 0);
    assert_eq!(stats.timed_out, 3, "{stats:?}");
    assert_eq!(stats.failures, 3);
}

/// Runs the whole listener -> queue -> persist path for a create and an update of `body`.
async fn oversized_update_rows(
    cap: usize,
) -> (
    Vec<Value>,
    AuditLogService,
    RecordService<InMemoryRecordStore>,
) {
    let settings = AuditSettings {
        max_payload_bytes: cap,
        store_diff_only: false,
        ..AuditSettings::default()
    };
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    registry.register_table(audit_logs_table(IdType::Integer, Some("tenant_id")));
    let store = InMemoryRecordStore::new();
    let queue = InMemoryAuditQueue::new();
    let listener =
        LogRecordAuditListener::new(registry.clone(), settings.clone(), Arc::new(queue.clone()));
    let audit = AuditLogService::new(store.clone(), registry.clone(), settings);
    let service =
        RecordService::new(store, registry).with_audit_observer(Arc::new(listener.clone()));
    let o = opts("u1", "t1");
    service
        .create("notes", json!({"title": "t", "body": "a".repeat(300)}), &o)
        .await
        .unwrap();
    listener.flush().await;
    for job in queue.take_jobs() {
        audit.persist(job).await.unwrap();
    }
    service
        .update(
            "notes",
            &json!(1),
            json!({"body": "b".repeat(400)}),
            &o,
            None,
        )
        .await
        .unwrap();
    listener.flush().await;
    for job in queue.take_jobs() {
        audit.persist(job).await.unwrap();
    }
    let rows = service
        .list(
            AUDIT_LOGS_TABLE,
            &[("sortby", "id"), ("order", "asc")],
            &o,
            &Default::default(),
        )
        .await
        .unwrap()
        .rows;
    (rows, audit, service)
}

async fn assert_truncation_is_honest(cap: usize, expect_marker: bool) {
    let (rows, audit, _service) = oversized_update_rows(cap).await;
    assert_eq!(rows.len(), 2);
    let update = &rows[1];
    assert_eq!(
        update["new_data"]["_truncated"] == json!(true),
        expect_marker,
        "{update}"
    );
    assert_eq!(update["metadata"]["payload_truncated"], json!(true));
    // The real changed field, and only it; no fake fields from the marker.
    let changes = update["metadata"]["field_changes"].as_object().unwrap();
    assert_eq!(changes.keys().collect::<Vec<_>>(), ["body"], "{update}");
    assert!(changes.keys().all(|key| !key.starts_with('_')));
    let body = &changes["body"];
    assert!(body["old_value"].as_str().unwrap().starts_with("aaa"));
    assert!(body["new_value"].as_str().unwrap().starts_with("bbb"));
    assert!(
        body["new_value"]
            .as_str()
            .unwrap()
            .ends_with("...[truncated]")
    );
    assert_eq!(
        update["metadata"]["change_summary"]["total_fields_changed"],
        json!(1)
    );
    assert_eq!(update["recap"], json!("Updated Notes: Body"));
    // Timeline: the update shows up with the real (shortened) values; nothing from a marker.
    let timeline = audit
        .field_timeline("notes", "1", "body", 50, Some("t1"))
        .await
        .unwrap();
    assert_eq!(timeline.len(), 2, "{timeline:?}");
    assert!(
        timeline[0]["new_value"]
            .as_str()
            .unwrap()
            .starts_with("bbb")
    );
    for fake in ["_original_bytes", "_truncated"] {
        let none = audit
            .field_timeline("notes", "1", fake, 50, Some("t1"))
            .await
            .unwrap();
        assert!(none.is_empty(), "{fake}: {none:?}");
    }
    // The create entry's field_changes are the real columns too.
    let created = rows[0]["metadata"]["field_changes"].as_object().unwrap();
    assert!(
        created.keys().all(|key| !key.starts_with('_')),
        "{created:?}"
    );
}

#[tokio::test]
async fn a_shortened_update_snapshot_keeps_real_field_changes_recap_and_timeline() {
    // Fits after long values are shortened.
    assert_truncation_is_honest(400, false).await;
}

#[tokio::test]
async fn a_marker_snapshot_keeps_real_field_changes_recap_and_timeline() {
    // Too small even after shortening: the snapshots become markers.
    assert_truncation_is_honest(120, true).await;
}

#[tokio::test]
async fn previous_entry_is_the_newest_by_created_at_not_by_id() {
    use sp_api_rust::crud::service::RecordStore;
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    let audit_schema = audit_logs_table(IdType::Uuid, Some("tenant_id"));
    registry.register_table(audit_schema.clone());
    let store = InMemoryRecordStore::new();
    let audit = AuditLogService::new(store.clone(), registry.clone(), AuditSettings::default());
    // Two stored entries for the entity: the newer one has the *smaller* id.
    for (id, created_at, count) in [
        (
            "ffffffff-0000-4000-8000-000000000000",
            "2026-01-01T00:00:00.000000Z",
            5,
        ),
        (
            "00000000-0000-4000-8000-000000000000",
            "2026-01-02T00:00:00.000000Z",
            7,
        ),
    ] {
        let mut tx = store.begin_tx().await.unwrap();
        store
            .insert(
                &mut tx,
                &audit_schema,
                serde_json::from_value(json!({
                    "id": id,
                    "entity_type": "notes",
                    "entity_id": "1",
                    "event": "updated",
                    "user_id": "someone",
                    "tenant_id": "t1",
                    "created_at": created_at,
                    "metadata": {"field_changes": {"title": {"change_count": count}}},
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        store.commit(tx).await.unwrap();
    }
    let job = AuditLogJob {
        event: AuditEvent::Updated,
        entity_name: "notes".into(),
        entity_type: "notes".into(),
        entity_id: Some("1".into()),
        old_data: Some(json!({"id": 1, "title": "a"})),
        new_data: Some(json!({"id": 1, "title": "b"})),
        subject: None,
        recap: None,
        tenant_id: Some("t1".into()),
        user_id: Some("u1".into()),
        ip_address: None,
        user_agent: None,
        request_id: None,
        restored: false,
    };
    audit.persist(job).await.unwrap();
    let rows = RecordService::new(store, registry)
        .list(
            AUDIT_LOGS_TABLE,
            &[
                ("sortby", "created_at"),
                ("order", "desc"),
                ("per_page", "1"),
            ],
            &opts("u", "t1"),
            &Default::default(),
        )
        .await
        .unwrap()
        .rows;
    let latest = &rows[0]["metadata"]["field_changes"]["title"];
    assert_eq!(latest["change_count"], json!(8), "{latest}");
}

#[tokio::test]
async fn restore_is_not_a_change_of_every_field_and_stays_out_of_timelines() {
    let h = harness();
    let o = opts("u1", "t1");
    h.service
        .create("notes", json!({"title": "a", "body": "b"}), &o)
        .await
        .unwrap();
    h.service
        .delete("notes", &json!(1), &o, None)
        .await
        .unwrap();
    h.service.restore("notes", &json!(1), &o).await.unwrap();
    h.listener.flush().await;
    let jobs = h.queue.take_jobs();
    assert!(jobs.last().unwrap().restored);
    for job in jobs {
        h.audit.persist(job).await.unwrap();
    }
    let rows = h
        .service
        .list(AUDIT_LOGS_TABLE, &[], &o, &Default::default())
        .await
        .unwrap()
        .rows;
    let restore = rows
        .iter()
        .find(|row| row["metadata"]["restored"] == json!(true))
        .expect("restore entry");
    assert_eq!(restore["metadata"]["field_changes"], json!({}));
    assert_eq!(
        restore["metadata"]["change_summary"]["total_fields_changed"],
        json!(0)
    );
    assert_eq!(restore["recap"], json!("Restored Notes"));
    // `title` changed once (the create); the restore adds nothing to its timeline.
    let timeline = h
        .audit
        .field_timeline("notes", "1", "title", 50, Some("t1"))
        .await
        .unwrap();
    assert_eq!(
        timeline.len(),
        2,
        "create + delete snapshot only: {timeline:?}"
    );
}

#[tokio::test]
async fn field_changes_carry_change_count_previous_change_and_previous_user() {
    let h = harness();
    let first = opts("u1", "t1");
    let second = opts("u2", "t1");
    h.service
        .create("notes", json!({"title": "a"}), &first)
        .await
        .unwrap();
    h.listener.flush().await;
    for job in h.queue.take_jobs() {
        h.audit.persist(job).await.unwrap();
    }
    for (who, title) in [(&first, "b"), (&second, "c")] {
        h.service
            .update("notes", &json!(1), json!({"title": title}), who, None)
            .await
            .unwrap();
        h.listener.flush().await;
        for job in h.queue.take_jobs() {
            h.audit.persist(job).await.unwrap();
        }
    }
    let rows = h
        .service
        .list(
            AUDIT_LOGS_TABLE,
            &[("sortby", "id"), ("order", "asc")],
            &first,
            &Default::default(),
        )
        .await
        .unwrap()
        .rows;
    let change = |i: usize| rows[i]["metadata"]["field_changes"]["title"].clone();
    // Create: first entry for the field.
    assert_eq!(change(0)["change_count"], json!(1));
    assert_eq!(change(0)["previous_change"], Value::Null);
    // First update: counts on from the create entry, which was written by u1.
    assert_eq!(change(1)["change_count"], json!(2));
    assert_eq!(change(1)["previous_user"], json!("user_u1"));
    assert!(!change(1)["previous_change"].is_null());
    // Second update by u2: count 3, previous_user stays the first recorded one.
    assert_eq!(change(2)["change_count"], json!(3));
    assert_eq!(change(2)["previous_user"], json!("user_u1"));
}

#[tokio::test]
async fn user_relation_helper_embeds_only_what_the_users_schema_exposes() {
    use sp_api_rust::modules::audit::audit_logs_table_with_user;
    let users = TableSchema::new("users")
        .pms_name("user")
        .hidden(["password"])
        .column(ColumnDef::new("id", ColumnType::String).nullable(false))
        .column(ColumnDef::new("name", ColumnType::String).nullable(true))
        .column(ColumnDef::new("password", ColumnType::String).nullable(true));
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    registry.register_table(users);
    registry.register_table(audit_logs_table_with_user(
        IdType::Integer,
        Some("tenant_id"),
        "users",
    ));
    let store = InMemoryRecordStore::new();
    let settings = AuditSettings::default();
    let audit = AuditLogService::new(store.clone(), registry.clone(), settings);
    let service = RecordService::new(store, registry);
    let o = opts("u1", "t1");
    service
        .create(
            "users",
            json!({"id": "u1", "name": "Ann", "password": "pw"}),
            &WriteOptions::trusted(),
        )
        .await
        .unwrap();
    let job = AuditLogJob {
        event: AuditEvent::Created,
        entity_name: "notes".into(),
        entity_type: "notes".into(),
        entity_id: Some("1".into()),
        old_data: None,
        new_data: Some(json!({"id": 1, "title": "a"})),
        subject: None,
        recap: None,
        tenant_id: Some("t1".into()),
        user_id: Some("u1".into()),
        ip_address: None,
        user_agent: None,
        request_id: None,
        restored: false,
    };
    audit.persist(job).await.unwrap();
    let rows = service
        .list(
            AUDIT_LOGS_TABLE,
            &[("select", "*,user(id,name,password)")],
            &o,
            &Default::default(),
        )
        .await;
    let text = format!("{rows:?}");
    assert!(!text.contains("\"pw\"") && !text.contains("pw\""), "{text}");
    let rows = rows.expect("select on the user relation works").rows;
    assert_eq!(rows[0]["user"]["name"], json!("Ann"));
    assert!(rows[0]["user"].get("password").is_none());
}

#[test]
fn gated_modules_excludes_audit_when_enabled() {
    let mut cfg = laravel::config::Config::default();
    let audit = sp_api_rust::config::SpAuditConfig {
        enabled: true,
        ..Default::default()
    };
    cfg.set(audit);
    #[cfg(feature = "webhooks")]
    cfg.set(sp_api_rust::config::SpWebhooksConfig::default());
    #[cfg(feature = "attachments")]
    cfg.set(sp_api_rust::config::SpAttachmentsConfig::default());
    let gated = sp_api_rust::provider::gated_modules(&cfg, false);
    assert!(
        gated.listed.iter().all(|(name, _)| *name != "audit"),
        "audit must not be gated when it persists to PostgreSQL: {:?}",
        gated.listed
    );
}
