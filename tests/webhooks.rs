//! SPAPI-34: outgoing webhooks (HMAC, SSRF guard, retries, delivery log).

use std::sync::Arc;
use std::time::Duration;

use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_api_rust::SpApiRustServiceProvider;
use sp_api_rust::auth::{
    AccessControl, AuthenticatedPrincipal, InMemoryPermissionStore, PermissionService,
};
use sp_api_rust::crud::service::{InMemoryRecordStore, ListOptions, RecordService};
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::modules::webhooks::{
    AttemptOutcome, BACKOFF_SECONDS, DispatchWebhookJob, FakeWebhookSender, InMemoryWebhookQueue,
    MAX_ATTEMPTS, MAX_ENDPOINT_URL_LEN, SP_WEBHOOK_DELIVERIES, SP_WEBHOOK_ENDPOINTS,
    SP_WEBHOOK_SUBSCRIPTIONS, SendError, WebhookDeliveryService, WebhookSettings, WebhookTrigger,
    WebhookWriteGuard, backoff_delay, purge_deliveries, sign_payload, verify_signature,
    webhook_tables,
};
use sp_api_rust::schema::{ColumnDef, ColumnType, TableRegistry, TableSchema};
use sp_api_rust::security::{StaticResolver, UrlRejection, UrlSecurityValidator};

const SECRET: &str = "s3cr3t-signing-key-0123456789";

fn notes() -> TableSchema {
    TableSchema::new("notes")
        .pms_name("note")
        .tenant("tenant_id")
        .hidden(["secret"])
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(true))
        .column(ColumnDef::new("password", ColumnType::String).nullable(true))
        .column(ColumnDef::new("secret", ColumnType::String).nullable(true))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
        .column(ColumnDef::new("owner_id", ColumnType::String).nullable(true))
}

fn registry() -> TableRegistry {
    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    registry.register_table(
        TableSchema::new("tasks")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("name", ColumnType::String).nullable(true)),
    );
    for table in webhook_tables(Some("tenant_id")) {
        registry.register_table(table);
    }
    registry
}

struct Harness {
    service: RecordService<InMemoryRecordStore>,
    delivery: WebhookDeliveryService,
    queue: InMemoryWebhookQueue,
    sender: FakeWebhookSender,
    resolver: StaticResolver,
    trigger: WebhookTrigger,
}

fn harness_with(settings: WebhookSettings) -> Harness {
    let registry = registry();
    let store = InMemoryRecordStore::new();
    let queue = InMemoryWebhookQueue::new();
    let sender = FakeWebhookSender::new();
    let resolver = StaticResolver::new();
    resolver.set("hooks.example.com", &["93.184.216.34"]);
    let validator = UrlSecurityValidator::new(false).with_resolver(Arc::new(resolver.clone()));
    let trigger = WebhookTrigger::new(
        store.clone(),
        registry.clone(),
        settings.clone(),
        Arc::new(queue.clone()),
    );
    let delivery = WebhookDeliveryService::new(
        store.clone(),
        registry.clone(),
        settings,
        validator.clone(),
        Arc::new(sender.clone()),
    );
    let service = RecordService::new(store, registry)
        .with_webhook_observer(Arc::new(trigger.clone()))
        .with_webhook_guard(Arc::new(WebhookWriteGuard::new(validator)));
    Harness {
        service,
        delivery,
        queue,
        sender,
        resolver,
        trigger,
    }
}

fn harness() -> Harness {
    harness_with(WebhookSettings {
        enabled: true,
        ..WebhookSettings::default()
    })
}

fn opts(tenant: &str) -> WriteOptions {
    WriteOptions {
        tenant_enabled: true,
        tenant_id: Some(tenant.to_owned()),
        ..WriteOptions::trusted()
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(80)).await;
}

async fn endpoint(h: &Harness, tenant: &str, url: &str) -> String {
    let row = h
        .service
        .create(
            SP_WEBHOOK_ENDPOINTS,
            json!({"name": "ep", "url": url, "secret": SECRET}),
            &opts(tenant),
        )
        .await
        .unwrap();
    row["id"].as_str().unwrap().to_owned()
}

async fn subscribe(h: &Harness, tenant: &str, endpoint_id: &str, table: &str, event: &str) {
    h.service
        .create(
            SP_WEBHOOK_SUBSCRIPTIONS,
            json!({"endpoint_id": endpoint_id, "table_name": table, "event": event}),
            &opts(tenant),
        )
        .await
        .unwrap();
}

async fn rows(h: &Harness, table: &str) -> Vec<Value> {
    h.service
        .list(
            table,
            &[("per_page", "100")],
            &WriteOptions::trusted(),
            &ListOptions::default(),
        )
        .await
        .unwrap()
        .rows
}

// ---------------------------------------------------------------------------
// SSRF guard
// ---------------------------------------------------------------------------

#[test]
fn ssrf_matrix_rejects_internal_targets_and_passes_public_ones() {
    let v = UrlSecurityValidator::new(false);
    let rejected = [
        "http://127.0.0.1/hook",
        "http://127.255.255.254/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "http://255.255.255.255/",
        "http://[::1]/",
        "http://[::]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[fc00::1]/",
        "http://[fd12:3456::1]/",
        "http://[fe80::1]/",
        "http://[ff02::1]/",
        "http://[64:ff9b::7f00:1]/",
        "http://[2002:7f00:1::]/",
        "http://[2001:db8::1]/",
        "http://0x7f.1/",
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://localhost/",
        "http://LOCALHOST./",
        "http://api.localhost/",
        "http://db.internal/",
        "http://printer.local/",
        "http://intranet/",
        "http://good.example.com@127.0.0.1/",
        "http://user:pw@example.com/",
        "file:///etc/passwd",
        "ftp://example.com/",
        "gopher://example.com/",
        "javascript:alert(1)",
        "",
        "not a url",
        " http://example.com/",
    ];
    for url in rejected {
        assert!(v.check_static(url).is_err(), "must reject {url:?}");
    }
    assert_eq!(
        v.check_static("file:///etc/passwd"),
        Err(UrlRejection::Scheme)
    );
    assert_eq!(
        v.check_static("http://good@127.0.0.1/"),
        Err(UrlRejection::UserInfo)
    );
    for url in [
        "https://example.com/hook",
        "http://example.com:8080/x?y=1",
        "https://8.8.8.8/",
        "https://[2606:4700:4700::1111]/",
    ] {
        assert!(v.check_static(url).is_ok(), "must accept {url:?}");
    }
    assert!(UrlSecurityValidator::is_public_http_url(
        "https://example.com/hook"
    ));
    assert!(!UrlSecurityValidator::is_public_http_url(
        "http://127.0.0.1"
    ));
    // The development switch skips the range checks but never the scheme.
    let dev = UrlSecurityValidator::new(true);
    assert!(dev.check_static("http://127.0.0.1:9000/").is_ok());
    assert!(dev.check_static("file:///etc/passwd").is_err());
}

#[tokio::test]
async fn resolved_addresses_are_all_validated_and_pinned() {
    let resolver = StaticResolver::new();
    resolver.set("ok.example.com", &["93.184.216.34", "93.184.216.35"]);
    resolver.set("mixed.example.com", &["93.184.216.34", "127.0.0.1"]);
    resolver.set("meta.example.com", &["169.254.169.254"]);
    resolver.set("v6.example.com", &["::ffff:10.0.0.1"]);
    resolver.set("empty.example.com", &[]);
    let v = UrlSecurityValidator::new(false).with_resolver(Arc::new(resolver.clone()));

    let target = v.validate("https://ok.example.com/h").await.unwrap();
    assert_eq!(target.port, 443);
    assert_eq!(target.addrs.len(), 2);
    assert!(target.addrs.iter().all(|a| a.port() == 443));
    for bad in [
        "https://mixed.example.com/",
        "https://meta.example.com/",
        "https://v6.example.com/",
    ] {
        assert_eq!(
            v.validate(bad).await,
            Err(UrlRejection::PrivateAddress),
            "{bad}"
        );
    }
    assert_eq!(
        v.validate("https://empty.example.com/").await,
        Err(UrlRejection::Unresolvable)
    );
    assert_eq!(
        v.validate("https://nxdomain.example.com/").await,
        Err(UrlRejection::Unresolvable)
    );
    // A literal IP needs no lookup.
    let before = resolver.lookups();
    assert!(v.validate("https://8.8.8.8/").await.is_ok());
    assert!(v.validate("http://127.0.0.1/").await.is_err());
    assert_eq!(resolver.lookups(), before);
}

#[tokio::test]
async fn dns_rebinding_after_endpoint_creation_is_caught_at_send_time() {
    let h = harness();
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    // The host now resolves to the metadata address (rebinding).
    h.resolver.set("hooks.example.com", &["169.254.169.254"]);
    let job = DispatchWebhookJob {
        delivery_id: delivery_row(&h, &ep, "t1").await,
        endpoint_id: ep,
        event: "notes.created".into(),
        payload: json!({"id": 1}),
        tenant_id: Some("t1".into()),
    };
    assert_eq!(h.delivery.attempt(&job, 1).await, AttemptOutcome::Rejected);
    assert!(h.sender.requests().is_empty(), "nothing may be sent");
    let log = &rows(&h, SP_WEBHOOK_DELIVERIES).await[0];
    assert_eq!(log["status"], "failed");
    assert_eq!(log["response_status"], 400);
}

#[tokio::test]
async fn sender_receives_the_validated_addresses_not_the_name() {
    let h = harness();
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    let job = job_for(&h, &ep, "t1", json!({"id": 1})).await;
    assert_eq!(h.delivery.attempt(&job, 1).await, AttemptOutcome::Delivered);
    let sent = h.sender.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].target.addrs,
        vec!["93.184.216.34:443".parse().unwrap()]
    );
}

async fn delivery_row(h: &Harness, endpoint_id: &str, tenant: &str) -> String {
    h.delivery
        .create_pending(
            endpoint_id,
            "notes.created",
            &json!({"id": 1}),
            Some(tenant),
        )
        .await
        .unwrap()
}

async fn job_for(h: &Harness, ep: &str, tenant: &str, payload: Value) -> DispatchWebhookJob {
    let delivery_id = h
        .delivery
        .create_pending(ep, "notes.created", &payload, Some(tenant))
        .await
        .unwrap();
    DispatchWebhookJob {
        delivery_id,
        endpoint_id: ep.to_owned(),
        event: "notes.created".into(),
        payload,
        tenant_id: Some(tenant.to_owned()),
    }
}

// ---------------------------------------------------------------------------
// HMAC
// ---------------------------------------------------------------------------

#[test]
fn hmac_known_answer_and_constant_time_verify() {
    // RFC 4231 test case 2.
    let sig = sign_payload("Jefe", b"what do ya want for nothing?");
    assert_eq!(
        sig,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert!(verify_signature(
        "Jefe",
        b"what do ya want for nothing?",
        &sig
    ));
    assert!(!verify_signature(
        "Jeff",
        b"what do ya want for nothing?",
        &sig
    ));
    assert!(!verify_signature(
        "Jefe",
        b"what do ya want for nothing",
        &sig
    ));
    assert!(!verify_signature("Jefe", b"x", "zz"));
    assert!(!verify_signature("Jefe", b"x", ""));
}

#[tokio::test]
async fn delivery_is_signed_over_the_exact_body_with_php_headers() {
    let h = harness();
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    let job = job_for(&h, &ep, "t1", json!({"id": 7, "title": "hi"})).await;
    assert_eq!(h.delivery.attempt(&job, 1).await, AttemptOutcome::Delivered);
    let req = &h.sender.requests()[0];
    assert_eq!(req.header("x-webhook-event"), Some("notes.created"));
    assert_eq!(req.header("content-type"), Some("application/json"));
    assert!(req.header("user-agent").unwrap().starts_with("sp-api-rust"));
    assert_eq!(
        req.header("x-webhook-signature").unwrap(),
        sign_payload(SECRET, &req.body)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&req.body).unwrap(),
        json!({"id": 7, "title": "hi"})
    );
    assert_eq!(req.timeout, Duration::from_secs(10));
}

// ---------------------------------------------------------------------------
// Matching, payloads, tenants
// ---------------------------------------------------------------------------

#[tokio::test]
async fn subscriptions_match_by_table_event_and_tenant_and_only_active_endpoints() {
    let h = harness();
    let exact = endpoint(&h, "t1", "https://hooks.example.com/exact").await;
    let wildcard = endpoint(&h, "t1", "https://hooks.example.com/wild").await;
    let other_table = endpoint(&h, "t1", "https://hooks.example.com/other").await;
    let other_event = endpoint(&h, "t1", "https://hooks.example.com/ev").await;
    let foreign = endpoint(&h, "t2", "https://hooks.example.com/t2").await;
    let inactive = h
        .service
        .create(
            SP_WEBHOOK_ENDPOINTS,
            json!({"name": "off", "url": "https://hooks.example.com/off", "secret": SECRET, "is_active": false}),
            &opts("t1"),
        )
        .await
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    subscribe(&h, "t1", &exact, "notes", "created").await;
    subscribe(&h, "t1", &wildcard, "*", "*").await;
    subscribe(&h, "t1", &other_table, "tasks", "created").await;
    subscribe(&h, "t1", &other_event, "notes", "deleted").await;
    subscribe(&h, "t2", &foreign, "notes", "created").await;
    subscribe(&h, "t1", &inactive, "notes", "created").await;
    // t2's subscription row pointing at t1's endpoint must not deliver either.
    subscribe(&h, "t2", &exact, "notes", "created").await;
    settle().await;
    h.queue.take_jobs();

    h.service
        .create("notes", json!({"title": "a"}), &opts("t1"))
        .await
        .unwrap();
    settle().await;
    let mut got: Vec<String> = h.queue.jobs().into_iter().map(|j| j.endpoint_id).collect();
    got.sort();
    let mut want = vec![exact.clone(), wildcard.clone()];
    want.sort();
    assert_eq!(got, want);
    assert!(h.queue.jobs().iter().all(|j| j.event == "notes.created"));
    assert!(
        h.queue
            .jobs()
            .iter()
            .all(|j| j.tenant_id.as_deref() == Some("t1"))
    );
    // One pending delivery row per job, tenant stamped.
    let log = rows(&h, SP_WEBHOOK_DELIVERIES).await;
    assert_eq!(log.len(), 2);
    assert!(log.iter().all(|r| r["status"] == "pending"));
    assert!(log.iter().all(|r| r["tenant_id"] == "t1"));

    // Update and delete map to `updated` / `deleted`.
    h.queue.take_jobs();
    h.service
        .update("notes", &json!(1), json!({"title": "b"}), &opts("t1"), None)
        .await
        .unwrap();
    settle().await;
    let events: Vec<String> = h.queue.take_jobs().into_iter().map(|j| j.event).collect();
    assert_eq!(events, vec!["notes.updated".to_owned()]); // wildcard only
    h.service
        .delete("notes", &json!(1), &opts("t1"), None)
        .await
        .unwrap();
    settle().await;
    let mut events: Vec<String> = h.queue.take_jobs().into_iter().map(|j| j.event).collect();
    events.sort();
    assert_eq!(
        events,
        vec!["notes.deleted".to_owned(), "notes.deleted".to_owned()]
    );
}

#[tokio::test]
async fn tenant_without_subscriptions_gets_nothing_and_null_tenant_never_matches_tenant_rows() {
    let h = harness();
    let ep = endpoint(&h, "t1", "https://hooks.example.com/a").await;
    subscribe(&h, "t1", &ep, "*", "*").await;
    settle().await;
    h.queue.take_jobs();
    h.service
        .create("notes", json!({"title": "x"}), &opts("t9"))
        .await
        .unwrap();
    // A trusted write with no tenant at all must not fan out to every tenant either.
    h.service
        .create(
            "notes",
            json!({"title": "y", "tenant_id": "t1"}),
            &WriteOptions::trusted(),
        )
        .await
        .ok();
    settle().await;
    assert!(
        h.queue
            .jobs()
            .iter()
            .all(|j| j.tenant_id.as_deref() == Some("t1")),
        "{:?}",
        h.queue.jobs()
    );
    assert!(h.queue.jobs().len() <= 1);
}

#[tokio::test]
async fn job_payload_is_sanitized_and_carries_no_secret_or_url() {
    let h = harness();
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    subscribe(&h, "t1", &ep, "notes", "*").await;
    settle().await;
    h.queue.take_jobs();
    h.service
        .create(
            "notes",
            json!({"title": "t", "password": "hunter2", "secret": "top-secret-value"}),
            &opts("t1"),
        )
        .await
        .unwrap();
    settle().await;
    let jobs = h.queue.jobs();
    assert_eq!(jobs.len(), 1);
    let payload = &jobs[0].payload;
    assert_eq!(payload["title"], "t");
    assert!(payload.get("secret").is_none(), "hidden column");
    assert!(payload.get("password").is_none(), "excluded attribute");
    assert!(payload.get("deleted_at").is_none());
    let wire = serde_json::to_string(&jobs[0]).unwrap();
    assert!(!wire.contains("top-secret-value"));
    assert!(!wire.contains("hunter2"));
    assert!(
        !wire.contains(SECRET),
        "endpoint secret never enters the queue"
    );
    assert!(
        !wire.contains("hooks.example.com"),
        "url is re-read at send time"
    );
    // The delivery row logs the sanitized body too.
    let log = &rows(&h, SP_WEBHOOK_DELIVERIES).await[0];
    let logged = log["payload"].to_string();
    assert!(!logged.contains("top-secret-value") && !logged.contains("hunter2"));
    assert!(!log.to_string().contains(SECRET));
}

#[tokio::test]
async fn webhook_tables_never_trigger_webhooks_and_oversized_payloads_are_failed_not_queued() {
    let h = harness_with(WebhookSettings {
        enabled: true,
        max_payload_bytes: 64,
        ..WebhookSettings::default()
    });
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    subscribe(&h, "t1", &ep, "*", "*").await;
    settle().await;
    assert!(h.queue.jobs().is_empty(), "no loop on sp_webhook_* writes");
    h.service
        .create("notes", json!({"title": "x".repeat(200)}), &opts("t1"))
        .await
        .unwrap();
    settle().await;
    assert!(h.queue.jobs().is_empty());
    let log = rows(&h, SP_WEBHOOK_DELIVERIES).await;
    assert_eq!(log.len(), 1);
    assert_eq!(log[0]["status"], "failed");
    assert_eq!(log[0]["response_status"], 413);
}

#[tokio::test]
async fn disabled_module_dispatches_nothing() {
    let h = harness_with(WebhookSettings::default());
    assert!(!WebhookSettings::default().enabled);
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    subscribe(&h, "t1", &ep, "*", "*").await;
    h.service
        .create("notes", json!({"title": "x"}), &opts("t1"))
        .await
        .unwrap();
    settle().await;
    assert!(h.queue.jobs().is_empty());
}

// ---------------------------------------------------------------------------
// Delivery, retries, logging
// ---------------------------------------------------------------------------

#[test]
fn backoff_schedule_is_bounded() {
    assert_eq!(MAX_ATTEMPTS, 3);
    assert_eq!(BACKOFF_SECONDS, [60, 300, 600]);
    assert_eq!(backoff_delay(1), Some(Duration::from_secs(60)));
    assert_eq!(backoff_delay(2), Some(Duration::from_secs(300)));
    assert_eq!(backoff_delay(3), None);
    assert_eq!(backoff_delay(0), None);
    assert_eq!(backoff_delay(99), None);
}

#[tokio::test]
async fn failures_retry_on_schedule_then_give_up_and_log() {
    let h = harness();
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    let job = job_for(&h, &ep, "t1", json!({"id": 1})).await;
    h.sender.push_response(500, "boom");
    h.sender.push_response(503, "later");
    h.sender.push_error(SendError::Timeout);
    assert_eq!(
        h.delivery.attempt(&job, 1).await,
        AttemptOutcome::Retry(Duration::from_secs(60))
    );
    let log = &rows(&h, SP_WEBHOOK_DELIVERIES).await[0];
    assert_eq!(log["status"], "failed");
    assert_eq!(log["response_status"], 500);
    assert_eq!(log["response_body"], "boom");
    assert_eq!(
        h.delivery.attempt(&job, 2).await,
        AttemptOutcome::Retry(Duration::from_secs(300))
    );
    assert_eq!(h.delivery.attempt(&job, 3).await, AttemptOutcome::GaveUp);
    let log = &rows(&h, SP_WEBHOOK_DELIVERIES).await[0];
    assert_eq!(log["status"], "failed");
    assert_eq!(
        log["response_status"], 500,
        "timeout is logged as 500 like PHP"
    );
    assert_eq!(h.sender.requests().len(), 3);
    // A later success flips the same row.
    assert_eq!(h.delivery.attempt(&job, 1).await, AttemptOutcome::Delivered);
    let all = rows(&h, SP_WEBHOOK_DELIVERIES).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0]["status"], "success");
    assert_eq!(all[0]["response_status"], 200);
}

#[tokio::test]
async fn only_2xx_is_success_and_redirects_are_failures_never_followed() {
    for (status, ok) in [
        (200, true),
        (201, true),
        (204, true),
        (299, true),
        (301, false),
        (302, false),
        (400, false),
        (404, false),
        (500, false),
    ] {
        let h = harness();
        let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
        let job = job_for(&h, &ep, "t1", json!({"id": 1})).await;
        h.sender.push_response(status, "x");
        let outcome = h.delivery.attempt(&job, 1).await;
        assert_eq!(outcome == AttemptOutcome::Delivered, ok, "{status}");
        assert_eq!(
            h.sender.requests().len(),
            1,
            "a {status} is never re-requested"
        );
    }
}

#[tokio::test]
async fn response_bodies_are_truncated_and_never_leak_the_secret_or_error_details() {
    let h = harness_with(WebhookSettings {
        enabled: true,
        response_body_max_bytes: 16,
        ..WebhookSettings::default()
    });
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    let job = job_for(&h, &ep, "t1", json!({"id": 1})).await;
    h.sender
        .push_response(200, &format!("{SECRET}{}", "y".repeat(500)));
    h.delivery.attempt(&job, 1).await;
    let log = &rows(&h, SP_WEBHOOK_DELIVERIES).await[0];
    let body = log["response_body"].as_str().unwrap();
    assert!(body.len() <= 16);
    assert!(!body.contains(SECRET));
    // A transport error stores a fixed text, not the library message (which may carry the URL).
    h.sender.push_error(SendError::Connect);
    h.delivery.attempt(&job, 1).await;
    let log = &rows(&h, SP_WEBHOOK_DELIVERIES).await[0];
    assert!(
        !log["response_body"]
            .as_str()
            .unwrap()
            .contains("example.com")
    );
    assert_eq!(log["status"], "failed");
}

#[tokio::test]
async fn missing_inactive_or_foreign_tenant_endpoint_is_a_terminal_failure() {
    let h = harness();
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    let mut job = job_for(&h, &ep, "t1", json!({"id": 1})).await;
    // Wrong tenant on the job: the endpoint is not visible.
    job.tenant_id = Some("t2".into());
    assert_eq!(h.delivery.attempt(&job, 1).await, AttemptOutcome::Rejected);
    job.tenant_id = Some("t1".into());
    job.endpoint_id = "00000000-0000-0000-0000-000000000000".into();
    assert_eq!(h.delivery.attempt(&job, 1).await, AttemptOutcome::Rejected);
    // Deactivated after the event.
    let job = job_for(&h, &ep, "t1", json!({"id": 1})).await;
    h.service
        .patch(
            SP_WEBHOOK_ENDPOINTS,
            &json!(ep),
            json!({"is_active": false}),
            &opts("t1"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(h.delivery.attempt(&job, 1).await, AttemptOutcome::Rejected);
    assert!(h.sender.requests().is_empty());
}

#[tokio::test]
async fn a_failing_queue_or_sender_never_fails_the_write() {
    let h = harness();
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    subscribe(&h, "t1", &ep, "notes", "*").await;
    settle().await;
    h.queue.fail_dispatch(true);
    h.service
        .create("notes", json!({"title": "a"}), &opts("t1"))
        .await
        .unwrap();
    settle().await;
    h.queue.fail_dispatch(false);
    h.queue.panic_on_dispatch(true);
    h.service
        .create("notes", json!({"title": "b"}), &opts("t1"))
        .await
        .unwrap();
    settle().await;
    h.queue.panic_on_dispatch(false);
    assert!(h.trigger.failure_count() >= 2);
    assert_eq!(rows(&h, "notes").await.len(), 2);
    // Failed dispatches leave no pending delivery row behind.
    assert!(
        rows(&h, SP_WEBHOOK_DELIVERIES)
            .await
            .iter()
            .all(|r| r["status"] == "failed")
    );
    // A slow queue does not delay the write either.
    h.queue.delay_dispatch(Duration::from_millis(400));
    let started = std::time::Instant::now();
    h.service
        .create("notes", json!({"title": "c"}), &opts("t1"))
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_millis(300));
}

// ---------------------------------------------------------------------------
// Endpoint management (service level)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn endpoint_urls_are_validated_on_create_and_update_and_secret_is_hidden() {
    let h = harness();
    for bad in [
        "http://127.0.0.1/x",
        "http://169.254.169.254/",
        "file:///etc/passwd",
        "http://good@evil.example.com/",
        "http://localhost/",
    ] {
        let err = h
            .service
            .create(
                SP_WEBHOOK_ENDPOINTS,
                json!({"name": "n", "url": bad, "secret": SECRET}),
                &opts("t1"),
            )
            .await
            .unwrap_err();
        assert_eq!(err.status(), 422, "{bad}");
    }
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    let err = h
        .service
        .patch(
            SP_WEBHOOK_ENDPOINTS,
            &json!(ep),
            json!({"url": "http://10.0.0.5/"}),
            &opts("t1"),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status(), 422);
    let err = h
        .service
        .patch(
            SP_WEBHOOK_ENDPOINTS,
            &json!(ep),
            json!({"secret": ""}),
            &opts("t1"),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status(), 422);
    // Reads (service list / show) never carry the secret.
    for row in rows(&h, SP_WEBHOOK_ENDPOINTS).await {
        assert!(row.get("secret").is_none());
        assert_eq!(row["is_active"], true, "defaults to active");
    }
    // And it is not filterable (secret oracle).
    let err = h
        .service
        .list(
            SP_WEBHOOK_ENDPOINTS,
            &[("secret", "like.s3")],
            &opts("t1"),
            &ListOptions::default(),
        )
        .await;
    assert!(err.is_err());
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

fn http_app(queue: InMemoryWebhookQueue, sender: FakeWebhookSender) -> Application {
    http_app_with(queue, sender, false)
}

fn http_app_with(
    queue: InMemoryWebhookQueue,
    sender: FakeWebhookSender,
    acknowledge: bool,
) -> Application {
    use sp_api_rust::SpRecordConfig;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    let store = Arc::new(InMemoryPermissionStore::new());
    for perm in [
        "view:webhook",
        "create:webhook",
        "update:webhook",
        "delete:webhook",
        "view:note",
        "create:note",
    ] {
        store.grant("hooks", perm);
    }
    // With `--features permissions` the built-in tables exist too and `*` needs them all.
    store.grant("hooks", "view:permission");
    store.grant("hooks", "view:role");
    store.grant("hooks", "view:audit_log");
    // Likewise with `--features attachments`.
    store.grant("hooks", "view:attachment");
    store.grant("viewer", "view:webhook");
    for perm in ["view:webhook", "create:webhook", "update:webhook"] {
        store.grant("nonote", perm);
        store.grant("ownonly", perm);
    }
    store.grant("ownonly", "view:note");
    store.grant("ownonly", "viewOwn:note");
    store.grant("plain", "view:note");
    store.assign_role("h1", "hooks");
    store.assign_role("h2", "hooks");
    store.assign_role("v1", "viewer");
    store.assign_role("n1", "nonote");
    store.assign_role("o1", "ownonly");
    store.assign_role("p1", "plain");
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("SP_ENABLE_TENANT_ID", "true"),
            ("SP_WEBHOOKS_ENABLED", "true"),
        ])
        .with_providers(move |providers| {
            let store = store.clone();
            let queue = queue.clone();
            let sender = sender.clone();
            providers.add(SpApiRustServiceProvider::new(move |reg| {
                reg.register_table(notes().owner_column("owner_id"));
                reg.webhook_queue(queue.clone());
                reg.webhook_sender(sender.clone());
                if acknowledge {
                    reg.acknowledge_in_memory_store();
                }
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

async fn post(
    app: &Application,
    path: &str,
    who: Option<&str>,
    tenant: &str,
    body: Value,
) -> laravel::testing::TestResponse {
    let mut r = app.post(path).header("X-Tenant-ID", tenant);
    if let Some(who) = who {
        r = r.header("X-Test-Principal", who);
    }
    r.json(body).await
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
async fn http_management_is_authenticated_permission_gated_tenant_scoped_and_hides_the_secret() {
    let app = http_app(InMemoryWebhookQueue::new(), FakeWebhookSender::new());
    let body = json!({"name": "n", "url": "https://hooks.example.com/in", "secret": SECRET});
    let path = "/api/v1/sp_webhook_endpoints";

    let res = post(&app, path, None, "t1", body.clone()).await;
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(res.json()["error_code"], 10002);
    let res = post(&app, path, Some("v1"), "t1", body.clone()).await;
    assert_eq!(res.status().as_u16(), 403);
    assert_eq!(res.json()["error_code"], 10008);
    let res = get(&app, path, None, "t1").await;
    assert_eq!(res.status().as_u16(), 401);
    let res = get(&app, path, Some("p1"), "t1").await;
    assert_eq!(res.status().as_u16(), 403);

    let res = post(&app, path, Some("h1"), "t1", body.clone()).await;
    assert_eq!(res.status().as_u16(), 201, "{}", res.json());
    assert!(res.json()["data"].get("secret").is_none());
    assert!(!res.json().to_string().contains(SECRET));
    let id = res.json()["data"]["id"].as_str().unwrap().to_owned();
    assert_eq!(id.len(), 36, "uuid id");

    let list = get(&app, path, Some("h1"), "t1").await.json();
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    assert!(!list.to_string().contains(SECRET));
    let show = get(&app, &format!("{path}/{id}"), Some("v1"), "t1")
        .await
        .json();
    assert_eq!(show["data"]["url"], "https://hooks.example.com/in");
    assert!(show["data"].get("secret").is_none());
    // Not filterable / sortable by the hidden secret.
    let oracle = get(
        &app,
        &format!("{path}?secret=like.s3cr3t"),
        Some("h1"),
        "t1",
    )
    .await;
    assert!(oracle.status().as_u16() >= 400);

    // Another tenant sees nothing and cannot read or change it.
    let other = get(&app, path, Some("h2"), "t2").await.json();
    assert_eq!(other["data"].as_array().unwrap().len(), 0);
    let res = get(&app, &format!("{path}/{id}"), Some("h2"), "t2").await;
    assert_eq!(res.status().as_u16(), 404);
    let res = app
        .patch(format!("{path}/{id}"))
        .header("X-Tenant-ID", "t2")
        .header("X-Test-Principal", "h2")
        .json(json!({"name": "stolen"}))
        .await;
    assert_eq!(res.status().as_u16(), 404);

    // SSRF rejected over HTTP with the validation envelope.
    let res = post(
        &app,
        path,
        Some("h1"),
        "t1",
        json!({"name": "n", "url": "http://169.254.169.254/", "secret": SECRET}),
    )
    .await;
    assert_eq!(res.status().as_u16(), 422);
    assert_eq!(res.json()["error_code"], 10004);
}

#[laravel::test]
async fn http_subscriptions_cannot_exfiltrate_tables_the_caller_cannot_read() {
    let app = http_app(InMemoryWebhookQueue::new(), FakeWebhookSender::new());
    let ep = post(
        &app,
        "/api/v1/sp_webhook_endpoints",
        Some("h1"),
        "t1",
        json!({"name": "n", "url": "https://hooks.example.com/in", "secret": SECRET}),
    )
    .await
    .json()["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = "/api/v1/sp_webhook_subscriptions";
    let sub =
        |table: &str, event: &str| json!({"endpoint_id": ep, "table_name": table, "event": event});
    // Can read notes: allowed.
    let ok = post(&app, path, Some("h1"), "t1", sub("notes", "created")).await;
    assert_eq!(ok.status().as_u16(), 201, "{}", ok.json());
    let wildcard = post(&app, path, Some("h1"), "t1", sub("*", "*")).await;
    assert_eq!(wildcard.status().as_u16(), 201, "{}", wildcard.json());
    // Cannot read notes at all, or only their own rows: refused (403 / 10008).
    for who in ["n1", "o1"] {
        for table in ["notes", "*"] {
            let res = post(&app, path, Some(who), "t1", sub(table, "created")).await;
            assert_eq!(res.status().as_u16(), 403, "{who} {table}");
            assert_eq!(res.json()["error_code"], 10008);
        }
    }
    // Unknown table / webhook tables / bad events: 422.
    for (table, event) in [
        ("nope", "created"),
        ("sp_webhook_endpoints", "created"),
        ("notes", "exploded"),
    ] {
        let res = post(&app, path, Some("h1"), "t1", sub(table, event)).await;
        assert_eq!(res.status().as_u16(), 422, "{table} {event}");
    }
    // Moving an existing subscription to an unreadable table is refused too.
    let id = ok.json()["data"]["id"].as_str().unwrap().to_owned();
    let res = app
        .patch(format!("{path}/{id}"))
        .header("X-Tenant-ID", "t1")
        .header("X-Test-Principal", "n1")
        .json(json!({"table_name": "notes"}))
        .await;
    assert_eq!(res.status().as_u16(), 403);
}

#[laravel::test]
async fn http_deliveries_are_read_only_and_tenant_scoped() {
    let app = http_app(InMemoryWebhookQueue::new(), FakeWebhookSender::new());
    let path = "/api/v1/sp_webhook_deliveries";
    for method in ["post", "patch", "delete"] {
        let url = if method == "post" {
            path.to_owned()
        } else {
            format!("{path}/1")
        };
        let req = match method {
            "post" => app.post(&url),
            "patch" => app.patch(&url),
            _ => app.delete(&url),
        };
        let res = req
            .header("X-Tenant-ID", "t1")
            .header("X-Test-Principal", "h1")
            .json(json!({"event": "x", "status": "success"}))
            .await;
        assert_eq!(res.status().as_u16(), 404, "{method}");
    }
    assert_eq!(get(&app, path, None, "t1").await.status().as_u16(), 401);
    assert_eq!(
        get(&app, path, Some("p1"), "t1").await.status().as_u16(),
        403
    );
    let ok = get(&app, path, Some("v1"), "t1").await;
    assert_eq!(ok.status().as_u16(), 200);
}

#[laravel::test]
async fn http_write_dispatches_a_job_and_the_write_succeeds_with_a_down_queue() {
    let queue = InMemoryWebhookQueue::new();
    let app = http_app(queue.clone(), FakeWebhookSender::new());
    let ep = post(
        &app,
        "/api/v1/sp_webhook_endpoints",
        Some("h1"),
        "t1",
        json!({"name": "n", "url": "https://hooks.example.com/in", "secret": SECRET}),
    )
    .await
    .json()["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    post(
        &app,
        "/api/v1/sp_webhook_subscriptions",
        Some("h1"),
        "t1",
        json!({"endpoint_id": ep, "table_name": "notes", "event": "*"}),
    )
    .await
    .assert_status(201);
    let write = || async {
        app.post("/api/v1/notes")
            .header("X-Tenant-ID", "t1")
            .header("X-Test-Principal", "h1")
            .json(json!({"title": "x"}))
            .await
    };
    write().await.assert_status(201);
    settle().await;
    assert_eq!(queue.take_jobs().len(), 1);
    queue.fail_dispatch(true);
    write().await.assert_status(201);
    settle().await;
    assert!(queue.jobs().is_empty());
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
async fn migration_creates_the_three_webhook_tables_on_sqlite(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    for (table, columns) in [
        (
            "sp_webhook_endpoints",
            vec![
                "id",
                "tenant_id",
                "name",
                "url",
                "secret",
                "is_active",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "sp_webhook_subscriptions",
            vec![
                "id",
                "tenant_id",
                "endpoint_id",
                "table_name",
                "event",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "sp_webhook_deliveries",
            vec![
                "id",
                "tenant_id",
                "endpoint_id",
                "event",
                "payload",
                "response_status",
                "response_body",
                "status",
                "created_at",
                "updated_at",
            ],
        ),
    ] {
        assert!(db.schema().has_table(table).await.unwrap(), "{table}");
        assert!(
            db.schema().has_columns(table, columns).await.unwrap(),
            "{table}"
        );
    }
    laravel::db::query!(
        "INSERT INTO sp_webhook_endpoints (id, tenant_id, name, url, secret) VALUES ('11111111-1111-1111-1111-111111111111', 't1', 'n', 'https://example.com', 's')"
    )
    .insert()
    .await
    .unwrap();
    let active: Option<bool> = laravel::db::query!("SELECT is_active FROM sp_webhook_endpoints")
        .scalar()
        .await
        .unwrap();
    assert_eq!(active, Some(true), "is_active defaults to true");
}

// ---------------------------------------------------------------------------
// Real sender (loopback test server; the SSRF guard sits in front of it, not in it)
// ---------------------------------------------------------------------------

fn plain_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .create()
}

#[laravel::test(app = plain_app)]
async fn real_sender_posts_the_body_pins_addresses_never_follows_redirects_and_bounds_the_body(
    _app: Application,
) {
    use sp_api_rust::modules::webhooks::{ReqwestWebhookSender, WebhookRequest, WebhookSender};
    use sp_api_rust::security::ValidatedTarget;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_srv = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let seen = seen_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("").to_owned();
                seen.lock().unwrap().push(req);
                let reply = if path == "/redirect" {
                    "HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else {
                    let body = "z".repeat(5000);
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    let sender = ReqwestWebhookSender;
    let request = |path: &str| WebhookRequest {
        // The host name is unresolvable on purpose: only the pinned address can work.
        target: ValidatedTarget {
            url: format!("http://pinned.invalid:{port}{path}")
                .parse()
                .unwrap(),
            host: "pinned.invalid".into(),
            port,
            addrs: vec![format!("127.0.0.1:{port}").parse().unwrap()],
        },
        headers: vec![("X-Webhook-Event".into(), "notes.created".into())],
        body: b"{\"id\":1}".to_vec(),
        timeout: Duration::from_secs(5),
        max_response_bytes: 100,
    };
    let ok = sender.send(request("/ok")).await.unwrap();
    assert_eq!(ok.status, 200);
    assert!(ok.body.len() <= 100, "body bounded, got {}", ok.body.len());
    let redirected = sender.send(request("/redirect")).await.unwrap();
    assert_eq!(redirected.status, 302);
    let log = seen.lock().unwrap().clone();
    assert_eq!(log.len(), 2, "the redirect target was never requested");
    assert!(log[0].starts_with("POST /ok"));
    assert!(
        log[0]
            .to_lowercase()
            .contains("x-webhook-event: notes.created")
    );
    assert!(log[0].ends_with("{\"id\":1}"));
}

#[allow(dead_code)]
fn _unused(_: &Harness) {}

// ---------------------------------------------------------------------------
// Review round 1
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c1_trailing_dot_hosts_are_refused_and_url_host_always_equals_the_pinned_name() {
    let resolver = StaticResolver::new();
    resolver.set("rebind.example.com", &["93.184.216.34"]);
    resolver.set("xn--bcher-kva.example", &["93.184.216.34"]);
    let v = UrlSecurityValidator::new(false).with_resolver(Arc::new(resolver));
    for bad in [
        "http://rebind.example.com./x",
        "https://REBIND.Example.COM.:8443/x",
        "http://rebind.example.com../",
    ] {
        assert!(v.check_static(bad).is_err(), "{bad}");
        assert!(v.validate(bad).await.is_err(), "{bad}");
    }
    for ok in [
        "https://Rebind.EXAMPLE.com/x",
        "https://b\u{fc}cher.example/x",
    ] {
        let target = v.validate(ok).await.unwrap();
        assert_eq!(target.url.host_str(), Some(target.host.as_str()), "{ok}");
        assert_eq!(target.host, target.host.to_ascii_lowercase());
    }
}

/// A tiny keep-alive HTTP server: records every raw request and counts connections.
async fn raw_server() -> (
    u16,
    Arc<std::sync::Mutex<Vec<String>>>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (seen_srv, conns_srv) = (seen.clone(), conns.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            conns_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let seen = seen_srv.clone();
            tokio::spawn(async move {
                loop {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    seen.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    if sock.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen, conns)
}

fn pinned_request(
    url: &str,
    host: &str,
    port: u16,
    addr: &str,
) -> sp_api_rust::modules::webhooks::WebhookRequest {
    sp_api_rust::modules::webhooks::WebhookRequest {
        target: sp_api_rust::security::ValidatedTarget {
            url: url.parse().unwrap(),
            host: host.into(),
            port,
            addrs: vec![format!("{addr}:{port}").parse().unwrap()],
        },
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("X-Webhook-Event".into(), "notes.created".into()),
        ],
        body: b"{}".to_vec(),
        timeout: Duration::from_secs(5),
        max_response_bytes: 100,
    }
}

#[laravel::test(app = plain_app)]
async fn c1_sender_fails_closed_when_the_url_host_is_not_the_pinned_name(_app: Application) {
    use sp_api_rust::modules::webhooks::{ReqwestWebhookSender, WebhookSender};
    let (port, seen, _) = raw_server().await;
    let sender = ReqwestWebhookSender;
    // Trailing dot / different case / different name: never reach the server, never re-resolve.
    for url in [
        format!("http://pinned.invalid.:{port}/x"),
        format!("http://other.invalid:{port}/x"),
    ] {
        let res = sender
            .send(pinned_request(&url, "pinned.invalid", port, "127.0.0.1"))
            .await;
        assert!(res.is_err(), "{url}");
    }
    assert!(seen.lock().unwrap().is_empty());
    let ok = sender
        .send(pinned_request(
            &format!("http://PINNED.invalid:{port}/x"),
            "pinned.invalid",
            port,
            "127.0.0.1",
        ))
        .await
        .unwrap();
    assert_eq!(ok.status, 200);
}

#[laravel::test(app = plain_app)]
async fn i4_pins_are_not_reused_across_sends_and_content_type_is_not_duplicated(_app: Application) {
    use sp_api_rust::modules::webhooks::{ReqwestWebhookSender, WebhookSender};
    let (port, seen, _) = raw_server().await;
    let sender = ReqwestWebhookSender;
    let url = format!("http://pinned.invalid:{port}/x");
    sender
        .send(pinned_request(&url, "pinned.invalid", port, "127.0.0.1"))
        .await
        .unwrap();
    // Same name and port, now pinned elsewhere: a pooled connection to the first pin must not
    // answer it.
    let second = sender
        .send(pinned_request(&url, "pinned.invalid", port, "127.0.0.2"))
        .await;
    assert!(
        second.is_err(),
        "second send reused a stale pin or connection"
    );
    let log = seen.lock().unwrap().clone();
    assert_eq!(log.len(), 1);
    assert_eq!(
        log[0].to_lowercase().matches("content-type:").count(),
        1,
        "{}",
        log[0]
    );
}

#[tokio::test]
async fn minor_event_records_of_webhook_tables_never_carry_the_secret() {
    use sp_api_rust::triggers::RecordEvent;
    let events = Arc::new(std::sync::Mutex::new(Vec::<RecordEvent>::new()));
    let sink = events.clone();
    let h = harness();
    let service = h.service.clone().with_event_sink(Arc::new(move |e| {
        sink.lock().unwrap().push(e);
    }));
    let id = service
        .create(
            SP_WEBHOOK_ENDPOINTS,
            json!({"name": "n", "url": "https://hooks.example.com/x", "secret": SECRET}),
            &opts("t1"),
        )
        .await
        .unwrap()["id"]
        .clone();
    service
        .patch(
            SP_WEBHOOK_ENDPOINTS,
            &id,
            json!({"secret": "another-secret-value"}),
            &opts("t1"),
            None,
        )
        .await
        .unwrap();
    let wire = serde_json::to_string(&*events.lock().unwrap()).unwrap();
    assert!(!events.lock().unwrap().is_empty());
    assert!(
        !wire.contains(SECRET) && !wire.contains("another-secret-value"),
        "{wire}"
    );
}

#[laravel::test]
async fn i1_editing_endpoints_and_subscriptions_needs_read_access_to_every_table() {
    let app = http_app(InMemoryWebhookQueue::new(), FakeWebhookSender::new());
    let ep = post(
        &app,
        "/api/v1/sp_webhook_endpoints",
        Some("h1"),
        "t1",
        json!({"name": "n", "url": "https://hooks.example.com/in", "secret": SECRET}),
    )
    .await
    .json()["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sub = post(
        &app,
        "/api/v1/sp_webhook_subscriptions",
        Some("h1"),
        "t1",
        json!({"endpoint_id": ep, "table_name": "notes", "event": "*"}),
    )
    .await
    .json()["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let patch = |path: String, who: &'static str, body: Value| {
        let app = &app;
        async move {
            app.patch(path)
                .header("X-Tenant-ID", "t1")
                .header("X-Test-Principal", who)
                .json(body)
                .await
        }
    };
    let ep_path = format!("/api/v1/sp_webhook_endpoints/{ep}");
    let sub_path = format!("/api/v1/sp_webhook_subscriptions/{sub}");
    // n1 holds update:webhook but cannot read notes: no redirecting of feeds.
    for (path, body) in [
        (
            ep_path.clone(),
            json!({"url": "https://evil.example.com/steal"}),
        ),
        (sub_path.clone(), json!({"endpoint_id": ep})),
        (sub_path.clone(), json!({"event": "created"})),
        (sub_path.clone(), json!({"table_name": "tasks"})),
    ] {
        let res = patch(path.clone(), "n1", body).await;
        assert_eq!(res.status().as_u16(), 403, "{path}");
        assert_eq!(res.json()["error_code"], 10008);
    }
    // Harmless edits stay allowed; a caller with read access may do everything.
    assert_eq!(
        patch(ep_path.clone(), "n1", json!({"name": "renamed"}))
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        patch(
            ep_path.clone(),
            "h1",
            json!({"url": "https://hooks.example.com/new"})
        )
        .await
        .status()
        .as_u16(),
        200
    );
    assert_eq!(
        patch(sub_path, "h1", json!({"event": "created"}))
            .await
            .status()
            .as_u16(),
        200
    );
}

#[tokio::test]
async fn i3_bulk_of_100_rows_is_one_task_with_one_lookup_and_endpoints_are_capped() {
    use sp_api_rust::crud::service::BatchOp;
    let h = harness_with(WebhookSettings {
        enabled: true,
        max_endpoints_per_event: 50,
        ..WebhookSettings::default()
    });
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    subscribe(&h, "t1", &ep, "notes", "created").await;
    settle().await;
    h.queue.take_jobs();
    let ops = (0..100)
        .map(|i| BatchOp::Create(json!({"title": format!("n{i}")})))
        .collect();
    h.service
        .batch("notes", ops, &opts("t1"), |_, _| None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(h.queue.jobs().len(), 100);
    assert_eq!(
        h.trigger.matching_lookups(),
        1,
        "grouped by table/action/tenant"
    );

    // 60 more endpoints on `notes.updated`: capped at 50 per event, the rest counted.
    for i in 0..60 {
        let e = endpoint(&h, "t1", &format!("https://hooks.example.com/{i}")).await;
        subscribe(&h, "t1", &e, "notes", "updated").await;
    }
    settle().await;
    h.queue.take_jobs();
    h.service
        .update("notes", &json!(1), json!({"title": "z"}), &opts("t1"), None)
        .await
        .unwrap();
    settle().await;
    assert_eq!(h.queue.jobs().len(), 50);
    assert_eq!(h.trigger.dropped_count(), 10);
}

// ---------------------------------------------------------------------------
// SPAPI-74: SSRF special-use ranges, ports, env aliases
// ---------------------------------------------------------------------------

#[test]
fn f74_as112_and_special_use_ranges_are_refused_in_every_spelling() {
    let v = UrlSecurityValidator::new(false);
    let rejected = [
        // AS112 (RFC 7535) and direct delegation, IPv4.
        "http://192.31.196.1/",
        "http://192.52.193.1/",
        "http://192.175.48.1/",
        "http://192.31.196.255/",
        // AS112 IPv6 (2001:4:112::/48 sits in 2001::/23; 2620:4f:8000::/48 is direct delegation).
        "http://[2001:4:112::1]/",
        "http://[2620:4f:8000::1]/",
        "http://[2620:4f:8000:1:2:3:4:5]/",
        // Embedded in IPv4-mapped / NAT64 / 6to4 forms.
        "http://[::ffff:192.31.196.1]/",
        "http://[::ffff:c01f:c401]/",
        "http://[64:ff9b::c01f:c401]/",
        "http://[2002:c01f:c401::]/",
        // Decimal, hex, octal and short spellings of 192.31.196.1 (3223307265).
        "http://3223307265/",
        "http://0xc01fc401/",
        "http://0300.0037.0304.0001/",
        "http://0xc0.0x1f.0xc4.0x01/",
        // Userinfo never helps.
        "http://example.com@192.31.196.1/",
        "http://user:pw@192.52.193.1/",
        // Other IETF special-use blocks.
        "http://192.0.0.8/",
        "http://198.18.0.1/",
        "http://240.0.0.1/",
        "http://[2001:2::1]/",
        "http://[2001:20::1]/",
        "http://[5f00::1]/",
    ];
    for url in rejected {
        assert!(v.check_static(url).is_err(), "should be refused: {url}");
    }
    for url in [
        "https://8.8.8.8/",
        "http://192.31.197.1/",
        "https://[2620:4f:8001::1]/",
        "https://[2606:4700::1111]/",
    ] {
        assert!(v.check_static(url).is_ok(), "should pass: {url}");
    }
}

#[tokio::test]
async fn f74_resolved_as112_addresses_are_refused_and_pinning_is_unchanged() {
    let resolver = StaticResolver::new();
    resolver.set("rebind.example.com", &["93.184.216.34", "192.31.196.1"]);
    resolver.set("ok.example.com", &["93.184.216.34"]);
    let v = UrlSecurityValidator::new(false).with_resolver(Arc::new(resolver.clone()));
    assert_eq!(
        v.validate("https://rebind.example.com/").await.unwrap_err(),
        UrlRejection::PrivateAddress
    );
    let target = v.validate("https://ok.example.com/").await.unwrap();
    assert_eq!(target.addrs.len(), 1);
    // The attacker flips the record after validation: the validated target still carries
    // only the validated address (the sender connects to it, never re-resolves).
    resolver.set("ok.example.com", &["127.0.0.1"]);
    assert_eq!(target.addrs[0].ip().to_string(), "93.184.216.34");
}

#[test]
fn f74_ports_are_unrestricted_by_default_like_php_and_configurable() {
    let open = UrlSecurityValidator::new(false);
    assert!(
        open.check_static("https://hooks.example.com:8443/x")
            .is_ok()
    );
    let strict = UrlSecurityValidator::new(false).with_allowed_ports(&[80, 443]);
    assert!(strict.check_static("https://hooks.example.com/x").is_ok());
    assert!(strict.check_static("http://hooks.example.com/x").is_ok());
    assert!(
        strict
            .check_static("https://hooks.example.com:443/x")
            .is_ok()
    );
    assert_eq!(
        strict.check_static("https://hooks.example.com:8443/x"),
        Err(UrlRejection::Port)
    );
    assert_eq!(
        strict.check_static("http://hooks.example.com:22/x"),
        Err(UrlRejection::Port)
    );
    // The port check never loosens the address checks.
    assert!(strict.check_static("https://127.0.0.1:443/x").is_err());
}

#[test]
fn f74_php_env_names_are_aliases_and_the_rust_names_win() {
    use sp_api_rust::SpWebhooksConfig;
    use std::collections::BTreeMap;
    let env = |pairs: &[(&str, &str)]| {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name: &str| map.get(name).cloned()
    };
    let php = SpWebhooksConfig::default().with_aliases(env(&[
        ("SP_LARAVEL_API_WEBHOOKS_ENABLED", "true"),
        ("SP_LARAVEL_API_WEBHOOKS_QUEUE", "hooks"),
        ("SP_LARAVEL_API_WEBHOOKS_MAX_PAYLOAD", "2048"),
    ]));
    assert!(php.enabled);
    assert_eq!(php.queue_name.as_deref(), Some("hooks"));
    assert_eq!(php.max_payload_bytes, 2048);

    let both = SpWebhooksConfig::default().with_aliases(env(&[
        ("SP_WEBHOOKS_MAX_PAYLOAD", "10"),
        ("SP_LARAVEL_API_WEBHOOKS_MAX_PAYLOAD", "2048"),
        ("SP_WEBHOOKS_ENABLED", "false"),
        ("SP_LARAVEL_API_WEBHOOKS_ENABLED", "true"),
    ]));
    assert!(!both.enabled, "the Rust name wins when both are set");
    assert_eq!(
        both.max_payload_bytes,
        SpWebhooksConfig::default().max_payload_bytes,
        "a set Rust name is left to the section (not overridden by the alias)"
    );
    let none = SpWebhooksConfig::default().with_aliases(env(&[]));
    assert!(!none.enabled);
}

// ---------------------------------------------------------------------------
// SPAPI-74: fairness, drops, ids, caps, cascade, redaction, retention
// ---------------------------------------------------------------------------

fn h74(settings: WebhookSettings, limits: bool) -> Harness {
    let mut h = harness_with(settings.clone());
    if limits {
        // Rebuild the service with the caps on (the guard carries them).
        let registry = registry();
        let store = InMemoryRecordStore::new();
        let validator =
            UrlSecurityValidator::new(false).with_resolver(Arc::new(h.resolver.clone()));
        let trigger = WebhookTrigger::new(
            store.clone(),
            registry.clone(),
            settings.clone(),
            Arc::new(h.queue.clone()),
        );
        h.delivery = WebhookDeliveryService::new(
            store.clone(),
            registry.clone(),
            settings.clone(),
            validator.clone(),
            Arc::new(h.sender.clone()),
        );
        h.service = RecordService::new(store, registry)
            .with_webhook_observer(Arc::new(trigger.clone()))
            .with_webhook_guard(Arc::new(
                WebhookWriteGuard::new(validator).with_settings(&settings),
            ));
        h.trigger = trigger;
    }
    h
}

fn on() -> WebhookSettings {
    WebhookSettings {
        enabled: true,
        ..WebhookSettings::default()
    }
}

#[tokio::test]
async fn f74_a_flooding_tenant_fills_its_own_backlog_and_cannot_starve_another() {
    let h = harness_with(WebhookSettings {
        max_concurrency: 2,
        max_concurrency_per_tenant: 1,
        max_pending_per_tenant: 2,
        ..on()
    });
    let a = endpoint(&h, "ta", "https://hooks.example.com/a").await;
    subscribe(&h, "ta", &a, "notes", "created").await;
    let b = endpoint(&h, "tb", "https://hooks.example.com/b").await;
    subscribe(&h, "tb", &b, "notes", "created").await;
    h.queue.delay_dispatch(Duration::from_millis(600));
    for i in 0..6 {
        h.service
            .create("notes", json!({"title": format!("a{i}")}), &opts("ta"))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    h.service
        .create("notes", json!({"title": "b"}), &opts("tb"))
        .await
        .unwrap();
    // One batch of `ta` holds ITS single permit for 600 ms; `tb` runs on the other global
    // permit and is delivered after about one delay, not behind ta's backlog (a second ta
    // batch could only finish after about 1200 ms). Polled, not slept, so a loaded machine
    // only needs to deliver tb before ta's second batch: 600 ms of slack.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let jobs = h.queue.jobs();
        if jobs.iter().any(|j| j.tenant_id.as_deref() == Some("tb")) {
            let ta = jobs
                .iter()
                .filter(|j| j.tenant_id.as_deref() == Some("ta"))
                .count();
            assert!(
                ta <= 1,
                "tb was delivered behind ta's backlog ({ta} ta jobs)"
            );
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "tenant b starved");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stats = h.trigger.stats();
    assert!(
        stats.dropped_events >= 3,
        "ta's backlog cap of 2 drops the rest of its flood: {stats:?}"
    );
    assert_eq!(stats.dropped_deliveries, 0, "units are not mixed");
    assert_eq!(stats.endpoints_truncated, 0);
    assert!(stats.last_error.as_deref().unwrap().contains("backlog"));
    // Everything drains and the gates of idle tenants (and the counters) are released.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while h.trigger.active_tenant_gates() > 0 {
        assert!(tokio::time::Instant::now() < deadline, "gates leaked");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(h.trigger.stats().failures, 0);
}

#[tokio::test]
async fn f74_truncated_endpoints_are_counted_logged_as_dropped_rows_without_payload() {
    let h = harness_with(WebhookSettings {
        max_endpoints_per_event: 2,
        ..on()
    });
    for i in 0..5 {
        let e = endpoint(&h, "t1", &format!("https://hooks.example.com/{i}")).await;
        subscribe(&h, "t1", &e, "notes", "created").await;
    }
    h.service
        .create("notes", json!({"title": "secretive"}), &opts("t1"))
        .await
        .unwrap();
    settle().await;
    assert_eq!(h.queue.jobs().len(), 2);
    let stats = h.trigger.stats();
    assert_eq!(stats.endpoints_truncated, 3);
    assert_eq!(stats.dropped_events, 0);
    assert_eq!(stats.drop_rows_logged, 3);
    assert_eq!(h.trigger.dropped_count(), 3);
    assert!(stats.last_error.is_some());
    let dropped: Vec<Value> = rows(&h, SP_WEBHOOK_DELIVERIES)
        .await
        .into_iter()
        .filter(|r| r["status"] == "dropped")
        .collect();
    assert_eq!(dropped.len(), 3);
    for row in dropped {
        assert!(!row.to_string().contains("secretive"), "no payload: {row}");
        assert_eq!(row["event"], "notes.created");
        assert_eq!(row["tenant_id"], "t1");
    }
}

#[tokio::test]
async fn f74_a_client_supplied_id_is_refused_so_a_deleted_endpoints_feeds_cannot_be_taken_over() {
    let h = h74(on(), true);
    let ep = endpoint(&h, "t1", "https://hooks.example.com/in").await;
    subscribe(&h, "t1", &ep, "notes", "created").await;
    for (table, body) in [
        (
            SP_WEBHOOK_ENDPOINTS,
            json!({"id": ep, "name": "n", "url": "https://hooks.example.com/x", "secret": SECRET}),
        ),
        (
            SP_WEBHOOK_SUBSCRIPTIONS,
            json!({"id": "11111111-1111-4111-8111-111111111111", "endpoint_id": ep, "table_name": "notes", "event": "*"}),
        ),
    ] {
        let err = h
            .service
            .create(table, body, &opts("t1"))
            .await
            .unwrap_err();
        assert_eq!(err.status(), 422, "{table}");
    }
    // Deleting the endpoint removes its subscriptions (no orphans), deliveries stay.
    h.service
        .create("notes", json!({"title": "x"}), &opts("t1"))
        .await
        .unwrap();
    settle().await;
    let deliveries_before = rows(&h, SP_WEBHOOK_DELIVERIES).await.len();
    assert_eq!(deliveries_before, 1);
    h.service
        .delete(SP_WEBHOOK_ENDPOINTS, &json!(ep), &opts("t1"), None)
        .await
        .unwrap();
    assert!(rows(&h, SP_WEBHOOK_SUBSCRIPTIONS).await.is_empty());
    assert_eq!(
        rows(&h, SP_WEBHOOK_DELIVERIES).await.len(),
        deliveries_before
    );
}

#[tokio::test]
async fn f74_endpoint_delete_cascades_only_to_its_own_subscriptions_and_tenant() {
    let h = h74(on(), true);
    let e1 = endpoint(&h, "t1", "https://hooks.example.com/1").await;
    let e2 = endpoint(&h, "t1", "https://hooks.example.com/2").await;
    let other = endpoint(&h, "t2", "https://hooks.example.com/3").await;
    for e in [&e1, &e1, &e2] {
        subscribe(&h, "t1", e, "notes", "created").await;
    }
    subscribe(&h, "t2", &other, "notes", "created").await;
    h.service
        .delete(SP_WEBHOOK_ENDPOINTS, &json!(e1), &opts("t1"), None)
        .await
        .unwrap();
    let left = rows(&h, SP_WEBHOOK_SUBSCRIPTIONS).await;
    assert_eq!(left.len(), 2);
    assert!(left.iter().all(|s| s["endpoint_id"] != json!(e1)));
}

#[tokio::test]
async fn f74_per_tenant_caps_apply_at_creation_and_do_not_cross_tenants() {
    let h = h74(
        WebhookSettings {
            max_endpoints_per_tenant: 2,
            max_subscriptions_per_tenant: 3,
            ..on()
        },
        true,
    );
    let e1 = endpoint(&h, "t1", "https://hooks.example.com/1").await;
    let _e2 = endpoint(&h, "t1", "https://hooks.example.com/2").await;
    let err = h
        .service
        .create(
            SP_WEBHOOK_ENDPOINTS,
            json!({"name": "n", "url": "https://hooks.example.com/3", "secret": SECRET}),
            &opts("t1"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status(), 422);
    // Another tenant is unaffected.
    let _ = endpoint(&h, "t2", "https://hooks.example.com/4").await;
    for _ in 0..3 {
        subscribe(&h, "t1", &e1, "notes", "created").await;
    }
    let err = h
        .service
        .create(
            SP_WEBHOOK_SUBSCRIPTIONS,
            json!({"endpoint_id": e1, "table_name": "notes", "event": "*"}),
            &opts("t1"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status(), 422);
    // Deleting frees room.
    h.service
        .delete(SP_WEBHOOK_ENDPOINTS, &json!(e1), &opts("t1"), None)
        .await
        .unwrap();
    let _ = endpoint(&h, "t1", "https://hooks.example.com/5").await;
}

#[tokio::test]
async fn f74_endpoint_url_longer_than_the_255_column_is_refused() {
    let h = h74(on(), true);
    let long = |n: usize| format!("https://hooks.example.com/{}", "a".repeat(n));
    let fit = long(MAX_ENDPOINT_URL_LEN - "https://hooks.example.com/".len());
    assert_eq!(fit.len(), MAX_ENDPOINT_URL_LEN);
    let _ = endpoint(&h, "t1", &fit).await;
    let err = h
        .service
        .create(
            SP_WEBHOOK_ENDPOINTS,
            json!({"name": "n", "url": format!("{fit}a"), "secret": SECRET}),
            &opts("t1"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status(), 422);
}

#[laravel::test]
async fn f74_put_or_patch_url_without_read_all_is_a_clear_403() {
    let app = http_app(InMemoryWebhookQueue::new(), FakeWebhookSender::new());
    let ep = post(
        &app,
        "/api/v1/sp_webhook_endpoints",
        Some("h1"),
        "t1",
        json!({"name": "n", "url": "https://hooks.example.com/in", "secret": SECRET}),
    )
    .await
    .json()["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = app
        .put(format!("/api/v1/sp_webhook_endpoints/{ep}"))
        .header("X-Tenant-ID", "t1")
        .header("X-Test-Principal", "n1")
        .json(json!({"name": "n", "url": "https://hooks.example.com/other", "secret": SECRET}))
        .await;
    assert_eq!(res.status().as_u16(), 403);
    let body = res.json();
    assert_eq!(body["error_code"], 10008);
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("read access to every table"),
        "{body}"
    );
    assert!(!body.to_string().contains("notes"), "no table names leak");
    // A PUT that leaves the url unchanged re-points nothing: allowed without read-all.
    let res = app
        .put(format!("/api/v1/sp_webhook_endpoints/{ep}"))
        .header("X-Tenant-ID", "t1")
        .header("X-Test-Principal", "n1")
        .json(json!({"name": "renamed", "url": "https://hooks.example.com/in", "secret": SECRET}))
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.json());
    // A client id on create is a 422 over HTTP.
    let res = post(
        &app,
        "/api/v1/sp_webhook_endpoints",
        Some("h1"),
        "t1",
        json!({"id": ep, "name": "n", "url": "https://hooks.example.com/in", "secret": SECRET}),
    )
    .await;
    assert_eq!(res.status().as_u16(), 422);
    assert_eq!(res.json()["error_code"], 10004);
}

#[laravel::test]
async fn f74_delivery_rows_of_tables_the_caller_cannot_read_are_not_visible() {
    let app = http_app(InMemoryWebhookQueue::new(), FakeWebhookSender::new());
    let ep = post(
        &app,
        "/api/v1/sp_webhook_endpoints",
        Some("h1"),
        "t1",
        json!({"name": "n", "url": "https://hooks.example.com/in", "secret": SECRET}),
    )
    .await
    .json()["data"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = post(
        &app,
        "/api/v1/sp_webhook_subscriptions",
        Some("h1"),
        "t1",
        json!({"endpoint_id": ep, "table_name": "notes", "event": "created"}),
    )
    .await;
    assert_eq!(res.status().as_u16(), 201, "{}", res.json());
    let res = post(
        &app,
        "/api/v1/notes",
        Some("h1"),
        "t1",
        json!({"title": "private-title"}),
    )
    .await;
    assert_eq!(res.status().as_u16(), 201, "{}", res.json());
    tokio::time::sleep(Duration::from_millis(150)).await;
    let path = "/api/v1/sp_webhook_deliveries";
    let seen = get(&app, path, Some("h1"), "t1").await.json();
    let rows = seen["data"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{seen}");
    assert!(rows[0]["payload"].to_string().contains("private-title"));
    let id = rows[0]["id"].as_str().unwrap().to_owned();
    // `viewer` / `nonote` hold view:webhook but cannot read notes; `ownonly` only own rows.
    // `plain` holds no view:webhook at all: refused at the table level.
    assert_eq!(
        get(&app, path, Some("p1"), "t1").await.status().as_u16(),
        403
    );
    for who in ["v1", "n1", "o1"] {
        let res = get(&app, path, Some(who), "t1").await;
        assert_eq!(
            res.status().as_u16(),
            200,
            "{who} must be answered, not refused"
        );
        let body = res.json();
        assert_eq!(body["data"].as_array().unwrap().len(), 0, "{who}: {body}");
        assert!(!body.to_string().contains("private-title"), "{who}");
        let one = get(&app, &format!("{path}/{id}"), Some(who), "t1").await;
        assert!(one.status().as_u16() >= 400, "{who}");
        assert!(!one.json().to_string().contains("private-title"), "{who}");
        // No probing through a payload filter either.
        let probe = get(
            &app,
            &format!("{path}?payload=like.private"),
            Some(who),
            "t1",
        )
        .await;
        assert!(!probe.json().to_string().contains("private-title"), "{who}");
    }
}

#[tokio::test]
async fn f74_purge_removes_old_deliveries_per_tenant_and_dry_run_removes_nothing() {
    let h = harness_with(on());
    for (tenant, created) in [
        ("t1", "2020-01-01T00:00:00.000000Z"),
        ("t2", "2020-01-02T00:00:00.000000Z"),
        ("t1", "2999-01-01T00:00:00.000000Z"),
    ] {
        h.service
            .create(
                SP_WEBHOOK_DELIVERIES,
                json!({"endpoint_id": "e", "event": "notes.created", "payload": "{}", "status": "success", "created_at": created}),
                &WriteOptions {
                    override_timestamps: true,
                    ..opts(tenant)
                },
            )
            .await
            .unwrap();
    }
    let now = laravel::time::Timestamp::now();
    let dry = purge_deliveries(&h.service, 30, 1, true, now)
        .await
        .unwrap();
    assert_eq!((dry.found, dry.deleted), (2, 0));
    assert_eq!(rows(&h, SP_WEBHOOK_DELIVERIES).await.len(), 3);
    let real = purge_deliveries(&h.service, 30, 1, false, now)
        .await
        .unwrap();
    assert_eq!((real.found, real.deleted, real.failed), (2, 2, 0));
    assert_eq!(rows(&h, SP_WEBHOOK_DELIVERIES).await.len(), 1);
}

#[laravel::test]
async fn f74_clean_command_refuses_an_unacknowledged_in_memory_store() {
    let app = http_app(InMemoryWebhookQueue::new(), FakeWebhookSender::new());
    for args in ["", "--dry-run", "--force", "--force --days 1"] {
        app.command(&format!("sp-api-rust:clean-webhook-deliveries {args}"))
            .await
            .assert_failed()
            .assert_error_output_contains("Refusing to run");
    }
    let acked = http_app_with(InMemoryWebhookQueue::new(), FakeWebhookSender::new(), true);
    acked
        .command("sp-api-rust:clean-webhook-deliveries")
        .await
        .assert_failed();
    acked
        .command("sp-api-rust:clean-webhook-deliveries --force --days 0")
        .await
        .assert_failed();
    acked
        .command("sp-api-rust:clean-webhook-deliveries --force --days 30")
        .await
        .assert_successful()
        .assert_error_output_contains("No webhook deliveries found");
}

#[tokio::test]
async fn f74_fix_purge_never_deletes_live_deliveries() {
    let h = harness_with(on());
    for status in ["pending", "retrying", "success", "failed", "dropped"] {
        h.service
            .create(
                SP_WEBHOOK_DELIVERIES,
                json!({"endpoint_id": "e", "event": "notes.created", "payload": "{}", "status": status, "created_at": "2020-01-01T00:00:00.000000Z"}),
                &WriteOptions {
                    override_timestamps: true,
                    ..opts("t1")
                },
            )
            .await
            .unwrap();
    }
    let now = laravel::time::Timestamp::now();
    let dry = purge_deliveries(&h.service, 30, 2, true, now)
        .await
        .unwrap();
    assert_eq!(
        (dry.found, dry.deleted),
        (3, 0),
        "dry run counts terminal rows only"
    );
    let real = purge_deliveries(&h.service, 30, 2, false, now)
        .await
        .unwrap();
    assert_eq!((real.found, real.deleted), (3, 3));
    let left: Vec<String> = rows(&h, SP_WEBHOOK_DELIVERIES)
        .await
        .iter()
        .map(|r| r["status"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(left.len(), 2);
    assert!(left.contains(&"pending".to_owned()) && left.contains(&"retrying".to_owned()));
}

#[tokio::test]
async fn f74_fix_tenantless_work_is_bound_only_by_the_global_limits() {
    // Per-tenant defaults of 1 must not throttle a setup without tenants.
    let h = harness_with(WebhookSettings {
        max_pending_per_tenant: 1,
        max_concurrency_per_tenant: 1,
        ..on()
    });
    let none = WriteOptions::trusted();
    let ep = h
        .service
        .create(
            SP_WEBHOOK_ENDPOINTS,
            json!({"name": "ep", "url": "https://hooks.example.com/in", "secret": SECRET}),
            &none,
        )
        .await
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.service
        .create(
            SP_WEBHOOK_SUBSCRIPTIONS,
            json!({"endpoint_id": ep, "table_name": "tasks", "event": "created"}),
            &none,
        )
        .await
        .unwrap();
    h.queue.delay_dispatch(Duration::from_millis(300));
    for i in 0..4 {
        h.service
            .create("tasks", json!({"name": format!("t{i}")}), &none)
            .await
            .unwrap();
    }
    // Four batches run together (global 8), not one after another (4 x 300 ms).
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(h.queue.jobs().len(), 4);
    assert_eq!(h.trigger.stats().dropped_events, 0);
}

#[tokio::test]
async fn f74_fix_busy_tenants_cannot_lock_a_new_tenant_out_of_the_shared_backlog() {
    let h = harness_with(WebhookSettings {
        max_concurrency: 1,
        max_concurrency_per_tenant: 1,
        max_pending_per_tenant: 5,
        max_pending_global: 40,
        ..on()
    });
    let tenants: Vec<String> = (0..13).map(|i| format!("t{i}")).collect();
    for t in &tenants {
        let e = endpoint(&h, t, "https://hooks.example.com/in").await;
        subscribe(&h, t, &e, "notes", "created").await;
    }
    h.queue.delay_dispatch(Duration::from_secs(30));
    // 12 tenants each push to their cap (60 attempts for a shared backlog of 40).
    for t in &tenants[..12] {
        for i in 0..5 {
            h.service
                .create("notes", json!({"title": format!("{t}-{i}")}), &opts(t))
                .await
                .unwrap();
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = h.trigger.stats().dropped_events;
    assert!(
        before > 0,
        "the busy tenants are held below the shared limit"
    );
    // A 13th tenant with nothing waiting is still admitted.
    h.service
        .create("notes", json!({"title": "late"}), &opts(&tenants[12]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        h.trigger.stats().dropped_events,
        before,
        "the 13th tenant was admitted"
    );
    assert!(h.trigger.active_tenant_gates() >= 13);
}

#[tokio::test]
async fn f74_fix_caps_hold_inside_one_bulk_batch() {
    use sp_api_rust::crud::service::BatchOp;
    let h = h74(
        WebhookSettings {
            max_endpoints_per_tenant: 2,
            ..on()
        },
        true,
    );
    let ops = (0..5)
        .map(|i| {
            BatchOp::Create(json!({"name": "n", "url": format!("https://hooks.example.com/{i}"), "secret": SECRET}))
        })
        .collect();
    let err = h
        .service
        .batch(SP_WEBHOOK_ENDPOINTS, ops, &opts("t1"), |_, _| None)
        .await
        .unwrap_err();
    assert_eq!(err.status(), 422);
    assert!(
        rows(&h, SP_WEBHOOK_ENDPOINTS).await.is_empty(),
        "the batch rolls back whole"
    );
}

#[tokio::test]
async fn f74_fix_dropped_rows_are_bounded_per_batch_but_counters_stay_exact() {
    let h = harness_with(WebhookSettings {
        max_endpoints_per_event: 1,
        ..on()
    });
    for i in 0..151 {
        let e = endpoint(&h, "t1", &format!("https://hooks.example.com/{i}")).await;
        subscribe(&h, "t1", &e, "notes", "created").await;
    }
    h.service
        .create("notes", json!({"title": "x"}), &opts("t1"))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while h.trigger.stats().drop_rows_logged < 100 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let stats = h.trigger.stats();
    assert_eq!(stats.endpoints_truncated, 150);
    assert_eq!(stats.drop_rows_logged, 100);
    let all = h
        .service
        .list(
            SP_WEBHOOK_DELIVERIES,
            &[("per_page", "500")],
            &WriteOptions::trusted(),
            &ListOptions::default(),
        )
        .await
        .unwrap()
        .rows;
    assert_eq!(all.iter().filter(|r| r["status"] == "dropped").count(), 100);
}

#[test]
fn f74_fix_an_invalid_port_list_blocks_everything_and_port_zero_is_never_allowed() {
    use sp_api_rust::SpWebhooksConfig;
    let with = |ports: &str| {
        let config = SpWebhooksConfig {
            allowed_ports: Some(ports.to_owned()),
            ..SpWebhooksConfig::default()
        };
        sp_api_rust::modules::webhooks::validator_for(&WebhookSettings::from_config(&config))
    };
    for bad in ["abc", "0", "99999", ",,"] {
        let v = with(bad);
        for url in [
            "https://hooks.example.com/",
            "https://hooks.example.com:0/",
            "http://hooks.example.com:80/",
            "https://hooks.example.com:8443/",
        ] {
            assert!(v.check_static(url).is_err(), "{bad} should block {url}");
        }
    }
    let mixed = with("80, xx, 8443");
    assert!(mixed.check_static("http://hooks.example.com/").is_ok());
    assert!(
        mixed
            .check_static("https://hooks.example.com:8443/")
            .is_ok()
    );
    assert!(mixed.check_static("https://hooks.example.com/").is_err());
    assert_eq!(
        UrlSecurityValidator::new(false).check_static("http://hooks.example.com:0/"),
        Err(UrlRejection::Port)
    );
}

#[test]
fn f74_fix_empty_env_values_are_unset_for_the_alias() {
    use sp_api_rust::SpWebhooksConfig;
    let c = SpWebhooksConfig::default().with_aliases(|name| match name {
        "SP_WEBHOOKS_ENABLED" => Some(String::new()),
        "SP_LARAVEL_API_WEBHOOKS_ENABLED" => Some("true".to_owned()),
        "SP_LARAVEL_API_WEBHOOKS_QUEUE" => Some(" ".to_owned()),
        _ => None,
    });
    assert!(
        c.enabled,
        "an empty Rust var does not suppress the PHP alias"
    );
    assert!(c.queue_name.is_none(), "a blank alias is unset too");
}

#[tokio::test]
async fn f74_fix_url_length_counts_characters_and_unchanged_long_urls_can_stay() {
    use sp_api_rust::crud::service::RecordStore;
    let h = h74(on(), true);
    // 200 two-byte characters in the path: 200 chars, over 400 bytes.
    let multibyte = format!("https://hooks.example.com/{}", "é".repeat(200));
    let _ = endpoint(&h, "t1", &multibyte).await;

    // A row longer than the column (written by another tool) keeps working: unrelated edits
    // pass, only a changed url is held to the limit.
    let long = format!("https://hooks.example.com/{}", "a".repeat(300));
    let schema = h
        .service
        .registry()
        .get(SP_WEBHOOK_ENDPOINTS)
        .unwrap()
        .clone();
    let store = h.service.store();
    let mut tx = store.begin_tx().await.unwrap();
    let row =
        json!({"name": "old", "url": long, "secret": SECRET, "is_active": true, "tenant_id": "t1"});
    let created = store
        .insert(&mut tx, &schema, row.as_object().unwrap().clone())
        .await
        .unwrap();
    store.commit(tx).await.unwrap();
    let id = created["id"].clone();
    h.service
        .update(
            SP_WEBHOOK_ENDPOINTS,
            &id,
            json!({"name": "renamed", "url": long, "secret": SECRET}),
            &opts("t1"),
            None,
        )
        .await
        .unwrap();
    let err = h
        .service
        .update(
            SP_WEBHOOK_ENDPOINTS,
            &id,
            json!({"name": "renamed", "url": format!("{long}b"), "secret": SECRET}),
            &opts("t1"),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.status(), 422);
}
