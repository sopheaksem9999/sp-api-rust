//! SPAPI-37 part A: realtime `RecordMutated` broadcasting and the console commands.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sp_api_rust::config::SpRealtimeConfig;
use sp_api_rust::crud::service::{BatchOp, InMemoryRecordStore, RecordService};
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::modules::realtime::{
    BroadcastMessage, Broadcaster, MAX_MESSAGES_PER_BATCH, MAX_PAYLOAD_BYTES, PusherBroadcaster,
    RealtimeObserver, RealtimeSettings, RecordMutatedBroadcaster, RecordingBroadcaster,
    authorize_subscription, authorize_tenant_channel, channel_name,
};
use sp_api_rust::schema::{
    ColumnDef, ColumnType, RelationDef, RelationKind, TableRegistry, TableSchema,
};
use sp_api_rust::triggers::RecordEvent;

fn notes() -> TableSchema {
    TableSchema::new("notes")
        .tenant("tenant_id")
        .hidden(["secret"])
        .soft_deletes(true)
        .relation(RelationDef::new(
            "items",
            RelationKind::HasMany,
            "note_items",
            "note_id",
            "id",
        ))
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(true))
        .column(ColumnDef::new("secret", ColumnType::String).nullable(true))
        .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
}

fn registry() -> TableRegistry {
    let mut r = TableRegistry::default();
    r.register_table(notes());
    r.register_table(
        TableSchema::new("note_items")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("note_id", ColumnType::Integer).nullable(true))
            .column(ColumnDef::new("body", ColumnType::String).nullable(true)),
    );
    r.register_table(
        TableSchema::new("quiet")
            .disable_broadcast(true)
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("name", ColumnType::String).nullable(true)),
    );
    r.register_table(
        TableSchema::new("tasks")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("name", ColumnType::String).nullable(true)),
    );
    r.register_table(
        TableSchema::new("accounts")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("name", ColumnType::String).nullable(true))
            .column(ColumnDef::new("password", ColumnType::String).nullable(true))
            .column(ColumnDef::new("remember_token", ColumnType::String).nullable(true))
            .column(ColumnDef::new("api_token", ColumnType::String).nullable(true)),
    );
    r
}

struct H {
    service: RecordService<InMemoryRecordStore>,
    bc: RecordingBroadcaster,
    observer: RecordMutatedBroadcaster,
}

fn harness(enabled: bool, tables: &[&str]) -> H {
    let bc = RecordingBroadcaster::new();
    let observer = RecordMutatedBroadcaster::new(
        registry(),
        RealtimeSettings {
            enabled,
            tables: tables.iter().map(|t| (*t).to_owned()).collect(),
            excluded_attributes: vec!["api_token".to_owned()],
        },
        Arc::new(bc.clone()),
    );
    let service = RecordService::new(InMemoryRecordStore::new(), registry())
        .with_realtime_observer(Arc::new(observer.clone()));
    H {
        service,
        bc,
        observer,
    }
}

fn opts(tenant: &str) -> WriteOptions {
    WriteOptions {
        tenant_enabled: true,
        tenant_id: Some(tenant.to_owned()),
        ..WriteOptions::trusted()
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(120)).await;
}

#[tokio::test]
async fn create_update_delete_restore_broadcast_the_php_shape() {
    let h = harness(true, &[]);
    let o = opts("acme");
    let note = h
        .service
        .create("notes", json!({"title": "a", "secret": "s3"}), &o)
        .await
        .unwrap();
    let id = note["id"].clone();
    h.service
        .patch("notes", &id, json!({"title": "b"}), &o, None)
        .await
        .unwrap();
    h.service.delete("notes", &id, &o, None).await.unwrap();
    h.service.restore("notes", &id, &o).await.unwrap();
    settle().await;
    let m = h.bc.messages();
    let events: Vec<&str> = m.iter().map(|m| m.event.as_str()).collect();
    assert_eq!(
        events,
        [
            "notes.created",
            "notes.updated",
            "notes.deleted",
            "notes.restored"
        ]
    );
    for msg in &m {
        assert_eq!(msg.channel, "private-tenant.acme");
        assert_eq!(msg.payload["table"], "notes");
        assert_eq!(msg.payload["tenant_id"], "acme");
        assert!(msg.payload["timestamp"].as_str().unwrap().ends_with('Z'));
    }
    assert_eq!(m[0].payload["action"], "created");
    assert_eq!(m[0].payload["record"]["title"], "a");
    assert_eq!(m[0].payload["record"]["id"], id);
    // PHP: delete / restore carry only the counter and the id.
    assert_eq!(m[2].payload["record"], json!({"deleted": 1, "id": id}));
    assert_eq!(m[3].payload["record"], json!({"restored": 1, "id": id}));
    assert_eq!(h.observer.sent_count(), 4);
}

#[tokio::test]
async fn hidden_columns_never_reach_the_payload() {
    let h = harness(true, &[]);
    let o = opts("acme");
    h.service
        .create("notes", json!({"title": "a", "secret": "TOPSECRET"}), &o)
        .await
        .unwrap();
    settle().await;
    let text = serde_json::to_string(&h.bc.messages()).unwrap();
    assert!(
        !text.contains("TOPSECRET") && !text.contains("\"secret\""),
        "{text}"
    );
}

#[tokio::test]
async fn toggle_table_filter_and_per_table_opt_out() {
    let off = harness(false, &[]);
    off.service
        .create("tasks", json!({"name": "x"}), &WriteOptions::trusted())
        .await
        .unwrap();
    settle().await;
    assert!(off.bc.messages().is_empty());

    let only = harness(true, &["tasks"]);
    only.service
        .create("tasks", json!({"name": "x"}), &WriteOptions::trusted())
        .await
        .unwrap();
    only.service
        .create("notes", json!({"title": "n"}), &opts("a"))
        .await
        .unwrap();
    settle().await;
    let m = only.bc.messages();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].channel, "private-tenant.global");
    assert_eq!(m[0].payload["tenant_id"], Value::Null);

    let quiet = harness(true, &[]);
    quiet
        .service
        .create("quiet", json!({"name": "x"}), &WriteOptions::trusted())
        .await
        .unwrap();
    settle().await;
    assert!(quiet.bc.messages().is_empty());
}

#[tokio::test]
async fn tenants_never_share_a_channel() {
    let h = harness(true, &[]);
    h.service
        .create("notes", json!({"title": "A"}), &opts("t1"))
        .await
        .unwrap();
    h.service
        .create("notes", json!({"title": "B"}), &opts("t2"))
        .await
        .unwrap();
    settle().await;
    for msg in h.bc.messages() {
        let expected = format!(
            "private-tenant.{}",
            msg.payload["tenant_id"].as_str().unwrap()
        );
        assert_eq!(msg.channel, expected);
    }
}

#[test]
fn channel_names_follow_php_and_refuse_unsafe_tenants() {
    assert_eq!(
        channel_name(Some("acme")).as_deref(),
        Some("private-tenant.acme")
    );
    for none in [None, Some(""), Some("0")] {
        assert_eq!(channel_name(none).as_deref(), Some("private-tenant.global"));
    }
    // Reserved word, separators, wildcards, control characters, oversize: nothing published.
    for bad in [
        "global",
        "a b",
        "a:b",
        "a*",
        "a\nb",
        "x/y",
        &"z".repeat(300),
    ] {
        assert_eq!(channel_name(Some(bad)), None, "{bad}");
    }
}

#[test]
fn subscription_is_authorized_only_for_the_callers_own_channel() {
    assert!(authorize_tenant_channel(
        "private-tenant.acme",
        Some("acme")
    ));
    assert!(!authorize_tenant_channel(
        "private-tenant.other",
        Some("acme")
    ));
    assert!(!authorize_tenant_channel(
        "private-tenant.global",
        Some("acme")
    ));
    assert!(!authorize_tenant_channel("private-tenant.acme", None));
    assert!(authorize_tenant_channel("private-tenant.global", None));
    assert!(!authorize_tenant_channel("tenant.acme", Some("acme")));

    let ok = authorize_subscription("k", "sec", "1234.5678", "private-tenant.acme", Some("acme"))
        .unwrap();
    assert_eq!(
        ok["auth"],
        "k:50adbc6e8c0b931a71622d1705e4371c3f407d78dcd08d3c7e86aca4820f28d1"
    );
    assert!(
        authorize_subscription("k", "sec", "bad", "private-tenant.acme", Some("acme")).is_none()
    );
    assert!(authorize_subscription("k", "sec", "1.2", "private-tenant.x", Some("acme")).is_none());
}

#[tokio::test]
async fn broadcast_failures_never_fail_or_slow_the_write() {
    let h = harness(true, &[]);
    h.bc.delay_send(Duration::from_secs(3));
    let start = Instant::now();
    h.service
        .create("tasks", json!({"name": "x"}), &WriteOptions::trusted())
        .await
        .unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(800),
        "write waited for the broadcast"
    );

    let failing = harness(true, &[]);
    failing.bc.fail(true);
    failing
        .service
        .create("tasks", json!({"name": "x"}), &WriteOptions::trusted())
        .await
        .unwrap();
    settle().await;
    assert_eq!(failing.observer.failure_count(), 1);
    assert_eq!(failing.observer.sent_count(), 0);

    let panicking = harness(true, &[]);
    panicking.bc.panic_on_send(true);
    panicking
        .service
        .create("tasks", json!({"name": "x"}), &WriteOptions::trusted())
        .await
        .unwrap();
    settle().await;
    assert_eq!(panicking.observer.failure_count(), 1);
    // The next write still works.
    panicking.bc.panic_on_send(false);
    panicking
        .service
        .create("tasks", json!({"name": "y"}), &WriteOptions::trusted())
        .await
        .unwrap();
    settle().await;
    assert_eq!(panicking.observer.sent_count(), 1);
}

#[tokio::test]
async fn bulk_writes_broadcast_per_record_and_nested_children_are_not_broadcast() {
    let h = harness(true, &[]);
    let ops = (0..20)
        .map(|i| BatchOp::Create(json!({"name": format!("n{i}")})))
        .collect();
    h.service
        .batch("tasks", ops, &WriteOptions::trusted(), |_, _| None)
        .await
        .unwrap();
    h.service
        .create(
            "notes",
            json!({"title": "p", "items": [{"body": "c1"}, {"body": "c2"}]}),
            &opts("acme"),
        )
        .await
        .unwrap();
    settle().await;
    let m = h.bc.messages();
    assert_eq!(m.iter().filter(|m| m.event == "tasks.created").count(), 20);
    assert_eq!(m.iter().filter(|m| m.event == "notes.created").count(), 1);
    assert!(m.iter().all(|m| m.event != "note_items.created"));
}

#[tokio::test]
async fn a_huge_batch_is_capped_and_the_rest_counted() {
    let bc = RecordingBroadcaster::new();
    let observer = RecordMutatedBroadcaster::new(
        registry(),
        RealtimeSettings {
            enabled: true,
            tables: vec![],
            excluded_attributes: vec![],
        },
        Arc::new(bc.clone()),
    );
    let events: Vec<RecordEvent> = (0..MAX_MESSAGES_PER_BATCH + 25)
        .map(|i| RecordEvent::RecordUpdated {
            table: "tasks".into(),
            id: json!(i),
            record: json!({"id": i}),
            tenant_id: None,
            previous: None,
        })
        .collect();
    observer.observe(events, None).await;
    assert_eq!(bc.messages().len(), MAX_MESSAGES_PER_BATCH);
    assert_eq!(observer.dropped_count(), 25);
}

#[tokio::test]
async fn unsafe_tenant_or_unknown_table_is_dropped_not_misrouted() {
    let bc = RecordingBroadcaster::new();
    let observer = RecordMutatedBroadcaster::new(
        registry(),
        RealtimeSettings {
            enabled: true,
            tables: vec![],
            excluded_attributes: vec![],
        },
        Arc::new(bc.clone()),
    );
    let ev = |table: &str, tenant: &str| RecordEvent::RecordCreated {
        table: table.into(),
        id: json!(1),
        record: json!({"id": 1, "name": "x"}),
        tenant_id: Some(tenant.into()),
        nested: false,
    };
    observer
        .observe(
            vec![ev("tasks", "global"), ev("tasks", "a b"), ev("ghost", "t1")],
            None,
        )
        .await;
    assert!(bc.messages().is_empty());
    assert_eq!(observer.dropped_count(), 3);
}

#[tokio::test]
async fn passwords_tokens_and_audit_excluded_attributes_never_reach_the_payload() {
    let h = harness(true, &[]);
    let o = WriteOptions::trusted();
    let row = h
        .service
        .create(
            "accounts",
            json!({"name": "a", "password": "HASH1", "remember_token": "RT1", "api_token": "AT1"}),
            &o,
        )
        .await
        .unwrap();
    h.service
        .patch(
            "accounts",
            &row["id"],
            json!({"password": "HASH2", "name": "b"}),
            &o,
            None,
        )
        .await
        .unwrap();
    settle().await;
    let m = h.bc.messages();
    assert_eq!(m.len(), 2);
    let text = serde_json::to_string(&m).unwrap();
    for leaked in [
        "HASH1",
        "HASH2",
        "RT1",
        "AT1",
        "password",
        "remember_token",
        "api_token",
    ] {
        assert!(!text.contains(leaked), "{leaked} leaked: {text}");
    }
    assert_eq!(m[1].payload["record"]["name"], "b");
}

#[tokio::test]
async fn a_bulk_upsert_broadcasts_one_upserted_event_like_php() {
    let h = harness(true, &[]);
    let o = WriteOptions::trusted();
    h.service
        .create("tasks", json!({"name": "old"}), &o)
        .await
        .unwrap();
    settle().await;
    let before = h.bc.messages().len();
    let keys = vec!["name".to_owned()];
    let ops = vec![
        BatchOp::Upsert {
            payload: json!({"name": "old"}),
            conflict_keys: keys.clone(),
        },
        BatchOp::Upsert {
            payload: json!({"name": "new1"}),
            conflict_keys: keys.clone(),
        },
        BatchOp::Upsert {
            payload: json!({"name": "new2"}),
            conflict_keys: keys.clone(),
        },
    ];
    h.service
        .batch("tasks", ops, &o, |_, _| None)
        .await
        .unwrap();
    settle().await;
    let m: Vec<_> = h.bc.messages().into_iter().skip(before).collect();
    assert_eq!(m.len(), 1, "{m:?}");
    assert_eq!(m[0].event, "tasks.upserted");
    assert_eq!(m[0].channel, "private-tenant.global");
    assert_eq!(m[0].payload["action"], "upserted");
    assert_eq!(
        m[0].payload["record"],
        json!({"count": 3, "match_on": ["name"], "keys": [{"name": "old"}, {"name": "new1"}, {"name": "new2"}]})
    );
    // A mixed batch still announces its plain creates one by one.
    let ops = vec![
        BatchOp::Create(json!({"name": "c"})),
        BatchOp::Upsert {
            payload: json!({"name": "u"}),
            conflict_keys: keys,
        },
    ];
    h.service
        .batch("tasks", ops, &o, |_, _| None)
        .await
        .unwrap();
    settle().await;
    let events: Vec<String> =
        h.bc.messages()
            .into_iter()
            .skip(before + 1)
            .map(|m| m.event)
            .collect();
    assert_eq!(events, ["tasks.created", "tasks.upserted"]);
    // The single-row upsert is still created / updated.
    h.service
        .upsert("tasks", json!({"name": "solo"}), &["name".to_owned()], &o)
        .await
        .unwrap();
    settle().await;
    assert_eq!(h.bc.messages().last().unwrap().event, "tasks.created");
}

#[tokio::test]
async fn upserted_keys_are_stripped_of_hidden_columns() {
    let bc = RecordingBroadcaster::new();
    let observer = RecordMutatedBroadcaster::new(
        registry(),
        RealtimeSettings {
            enabled: true,
            tables: vec![],
            excluded_attributes: vec![],
        },
        Arc::new(bc.clone()),
    );
    observer
        .observe(
            vec![RecordEvent::RecordsUpserted {
                table: "notes".into(),
                ids: vec![json!(1)],
                match_on: vec!["title".into()],
                keys: vec![json!({"title": "t", "secret": "S3"})],
                tenant_id: Some("acme".into()),
            }],
            None,
        )
        .await;
    let m = bc.messages();
    assert_eq!(m[0].event, "notes.upserted");
    assert_eq!(m[0].channel, "private-tenant.acme");
    assert!(!serde_json::to_string(&m).unwrap().contains("S3"));
}

#[tokio::test]
async fn an_oversized_upsert_summary_is_truncated_never_lost() {
    let h = harness(true, &[]);
    let o = WriteOptions::trusted();
    let keys = vec!["name".to_owned()];
    let ops: Vec<BatchOp> = (0..600)
        .map(|i| BatchOp::Upsert {
            payload: json!({"name": format!("customer-number-{i:05}")}),
            conflict_keys: keys.clone(),
        })
        .collect();
    h.service
        .batch("tasks", ops, &o, |_, _| None)
        .await
        .unwrap();
    settle().await;
    let m = h.bc.messages();
    assert_eq!(m.len(), 1, "one upserted, no per-row events: {}", m.len());
    assert_eq!(m[0].event, "tasks.upserted");
    assert!(serde_json::to_string(&m[0].payload).unwrap().len() <= MAX_PAYLOAD_BYTES);
    let record = &m[0].payload["record"];
    assert_eq!(record["count"], 600);
    assert_eq!(record["match_on"], json!(["name"]));
    assert_eq!(record["keys_truncated"], true);
    let kept = record["keys"].as_array().unwrap().len();
    assert!(kept > 0 && kept < 600, "{kept}");
    assert_eq!(h.observer.stats().dropped_oversized, 0);
}

#[tokio::test]
async fn a_summary_that_cannot_fit_never_suppresses_the_rows() {
    let bc = RecordingBroadcaster::new();
    let observer = RecordMutatedBroadcaster::new(
        registry(),
        RealtimeSettings {
            enabled: true,
            tables: vec![],
            excluded_attributes: vec![],
        },
        Arc::new(bc.clone()),
    );
    let huge: Vec<String> = (0..20)
        .map(|i| format!("{i}{}", "c".repeat(1000)))
        .collect();
    let row = |i: i64| RecordEvent::RecordCreated {
        table: "tasks".into(),
        id: json!(i),
        record: json!({"id": i, "name": "x"}),
        tenant_id: None,
        nested: false,
    };
    observer
        .observe(
            vec![
                row(1),
                row(2),
                RecordEvent::RecordsUpserted {
                    table: "tasks".into(),
                    ids: vec![json!(1), json!(2)],
                    match_on: huge,
                    keys: vec![json!({"name": "x"})],
                    tenant_id: None,
                },
            ],
            None,
        )
        .await;
    let events: Vec<String> = bc.messages().into_iter().map(|m| m.event).collect();
    assert_eq!(events, ["tasks.created", "tasks.created"]);
    assert_eq!(observer.stats().dropped_oversized, 1);
}

#[tokio::test]
async fn column_stripping_ignores_case() {
    let mut reg = registry();
    reg.register_table(
        TableSchema::new("legacy")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("Password", ColumnType::String).nullable(true))
            .column(ColumnDef::new("REMEMBER_TOKEN", ColumnType::String).nullable(true))
            .column(ColumnDef::new("Api_Token", ColumnType::String).nullable(true))
            .column(ColumnDef::new("name", ColumnType::String).nullable(true)),
    );
    let bc = RecordingBroadcaster::new();
    let observer = RecordMutatedBroadcaster::new(
        reg.clone(),
        RealtimeSettings {
            enabled: true,
            tables: vec![],
            excluded_attributes: vec!["API_TOKEN".into()],
        },
        Arc::new(bc.clone()),
    );
    let service = RecordService::new(InMemoryRecordStore::new(), reg)
        .with_realtime_observer(Arc::new(observer));
    service
        .create(
            "legacy",
            json!({"name": "n", "Password": "P1", "REMEMBER_TOKEN": "R1", "Api_Token": "A1"}),
            &WriteOptions::trusted(),
        )
        .await
        .unwrap();
    settle().await;
    let text = serde_json::to_string(&bc.messages()).unwrap();
    for leaked in ["P1", "R1", "A1", "Password", "REMEMBER_TOKEN", "Api_Token"] {
        assert!(!text.contains(leaked), "{leaked}: {text}");
    }
    assert!(text.contains("\"name\":\"n\""));
}

#[tokio::test]
async fn mixed_conflict_keys_give_one_consistent_upserted_per_match_on() {
    let h = harness(true, &[]);
    let ops = vec![
        BatchOp::Upsert {
            payload: json!({"name": "a"}),
            conflict_keys: vec!["name".into()],
        },
        BatchOp::Upsert {
            payload: json!({"id": 77, "name": "b"}),
            conflict_keys: vec![],
        },
        BatchOp::Upsert {
            payload: json!({"name": "c"}),
            conflict_keys: vec!["name".into()],
        },
    ];
    h.service
        .batch("tasks", ops, &WriteOptions::trusted(), |_, _| None)
        .await
        .unwrap();
    settle().await;
    let m = h.bc.messages();
    assert_eq!(m.len(), 2, "{m:?}");
    let by = |match_on: Value| {
        m.iter()
            .find(|m| m.payload["record"]["match_on"] == match_on)
            .unwrap_or_else(|| panic!("no event for {match_on}"))
            .payload["record"]
            .clone()
    };
    let named = by(json!(["name"]));
    assert_eq!(named["count"], 2);
    assert_eq!(named["keys"], json!([{"name": "a"}, {"name": "c"}]));
    let by_id = by(json!(["id"]));
    assert_eq!(by_id["count"], 1);
    assert_eq!(by_id["keys"], json!([{"id": 77}]));
}

#[test]
fn a_blank_tenant_is_never_the_global_channel() {
    for blank in [" ", "  ", "\t", " 0", "0 "] {
        assert_eq!(channel_name(Some(blank)), None, "{blank:?}");
        assert!(
            !authorize_tenant_channel("private-tenant.global", Some(blank)),
            "{blank:?}"
        );
    }
}

#[tokio::test]
async fn a_blank_tenant_event_is_dropped_not_routed_to_global() {
    let bc = RecordingBroadcaster::new();
    let observer = RecordMutatedBroadcaster::new(
        registry(),
        RealtimeSettings {
            enabled: true,
            tables: vec![],
            excluded_attributes: vec![],
        },
        Arc::new(bc.clone()),
    );
    observer
        .observe(
            vec![RecordEvent::RecordCreated {
                table: "tasks".into(),
                id: json!(1),
                record: json!({"id": 1}),
                tenant_id: Some("   ".into()),
                nested: false,
            }],
            None,
        )
        .await;
    assert!(bc.messages().is_empty());
    assert_eq!(observer.stats().dropped_unroutable, 1);
}

#[tokio::test]
async fn oversized_payloads_are_dropped_and_counted_with_the_reason() {
    let h = harness(true, &[]);
    h.service
        .create(
            "tasks",
            json!({"name": "x".repeat(20_000)}),
            &WriteOptions::trusted(),
        )
        .await
        .unwrap();
    h.service
        .create("tasks", json!({"name": "small"}), &WriteOptions::trusted())
        .await
        .unwrap();
    settle().await;
    let stats = h.observer.stats();
    assert_eq!(stats.sent, 1);
    assert_eq!(stats.dropped, 1);
    assert_eq!(stats.dropped_oversized, 1);
    assert_eq!(h.bc.messages().len(), 1);
}

#[tokio::test]
async fn a_rolled_back_batch_broadcasts_nothing_and_no_summary() {
    use sp_api_rust::error::{HttpErrorCode, SpApiError};
    let h = harness(true, &[]);
    let ops = vec![
        BatchOp::Upsert {
            payload: json!({"name": "kept?"}),
            conflict_keys: vec!["name".to_owned()],
        },
        BatchOp::Create(json!({"name": "also"})),
        BatchOp::Patch {
            id: json!(987_654),
            payload: json!({"name": "ghost"}),
        },
    ];
    let result = h
        .service
        .batch("tasks", ops, &WriteOptions::trusted(), |_, _| {
            Some(SpApiError::new(
                404,
                HttpErrorCode::ResourceNotFound,
                "missing",
            ))
        })
        .await;
    assert!(result.is_err());
    settle().await;
    assert!(h.bc.messages().is_empty(), "{:?}", h.bc.messages());
    assert_eq!(h.observer.stats().sent, 0);
    assert_eq!(h.observer.stats().dropped, 0);
}

#[tokio::test]
async fn tenant_id_is_always_a_string_and_the_timestamp_has_one_precision() {
    let h = harness(true, &[]);
    for tenant in ["42", "007", "acme"] {
        h.service
            .create("notes", json!({"title": "t"}), &opts(tenant))
            .await
            .unwrap();
    }
    settle().await;
    let m = h.bc.messages();
    assert_eq!(m.len(), 3);
    for (msg, tenant) in m.iter().zip(["42", "007", "acme"]) {
        assert_eq!(msg.payload["tenant_id"], Value::String(tenant.to_owned()));
        // PHP `toISOString()`: `Y-m-d\TH:i:s.u\Z`, always six fractional digits.
        let ts = msg.payload["timestamp"].as_str().unwrap();
        assert_eq!(ts.len(), 27, "{ts}");
        assert_eq!(&ts[19..20], ".");
        assert!(ts.ends_with('Z'));
    }
}

#[tokio::test]
async fn the_last_failure_is_retrievable_without_secrets() {
    let h = harness(true, &[]);
    assert_eq!(h.observer.stats().last_error, None);
    h.bc.fail(true);
    h.service
        .create("tasks", json!({"name": "x"}), &WriteOptions::trusted())
        .await
        .unwrap();
    settle().await;
    let stats = h.observer.stats();
    assert_eq!(stats.failures, 1);
    assert_eq!(
        stats.last_error.as_deref(),
        Some("the broadcast transport failed")
    );
    h.bc.fail(false);
    h.bc.panic_on_send(true);
    h.service
        .create("tasks", json!({"name": "y"}), &WriteOptions::trusted())
        .await
        .unwrap();
    settle().await;
    assert_eq!(
        h.observer.stats().last_error.as_deref(),
        Some("the broadcast transport panicked")
    );
}

#[test]
fn pusher_request_is_signed_per_the_protocol() {
    let cfg = SpRealtimeConfig {
        tables: vec![],
        app_id: Some("42".into()),
        app_key: Some("k".into()),
        app_secret: Some("sec".into()),
        host: "reverb.internal".into(),
        port: 8080,
        scheme: "http".into(),
        timeout_seconds: 5,
    };
    let p = PusherBroadcaster::from_config(&cfg).unwrap();
    let req = p.build_request(
        &BroadcastMessage {
            channel: "private-tenant.acme".into(),
            event: "notes.created".into(),
            payload: json!({"a": 1}),
        },
        1_700_000_000,
    );
    assert_eq!(
        req.body,
        r#"{"name":"notes.created","channels":["private-tenant.acme"],"data":"{\"a\":1}"}"#
    );
    assert_eq!(
        req.url,
        "http://reverb.internal:8080/apps/42/events?auth_key=k&auth_timestamp=1700000000&auth_version=1.0&body_md5=467be5a8c4485afd56a627c43a6035b1&auth_signature=bf5032d46ab8fa17fc6ec1122e6512d81833d4b601c65e8713dc6a55f08cb38b"
    );
    // Incomplete credentials or a bad scheme: no publisher, and the secret is never printed.
    let mut missing = cfg.clone();
    missing.app_secret = None;
    assert!(PusherBroadcaster::from_config(&missing).is_none());
    let mut bad = cfg.clone();
    bad.scheme = "ftp".into();
    assert!(PusherBroadcaster::from_config(&bad).is_none());
    assert!(!format!("{cfg:?}{p:?}").contains("sec\""));
    assert!(!format!("{cfg:?}").contains("\"sec\""));
}

#[allow(dead_code)]
fn _assert_trait_object(_: &dyn Broadcaster) {}

// ---------------------------------------------------------------------------
// Provider wiring and console commands
// ---------------------------------------------------------------------------

mod wired {
    use super::*;
    use laravel::foundation::Application;
    use laravel::testing::prelude::*;
    use sp_api_rust::console::{
        ConsoleSettings, ENV_KEYS, Level, list_table_rows, rls_plan, validate,
    };
    use sp_api_rust::modules::audit::AUDIT_LOGS_TABLE;
    use sp_api_rust::{SpApiRustServiceProvider, SpAuditConfig, SpRealtimeConfig, SpRecordConfig};

    fn app_with(
        bc: Option<RecordingBroadcaster>,
        config: impl FnOnce(&mut laravel::config::Config) + 'static,
    ) -> Application {
        build(bc, true, config)
    }

    fn build(
        bc: Option<RecordingBroadcaster>,
        ack: bool,
        config: impl FnOnce(&mut laravel::config::Config) + 'static,
    ) -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(move |providers| {
                providers.add(SpApiRustServiceProvider::new(move |reg| {
                    reg.register_table(notes());
                    reg.register_table(
                        TableSchema::new("note_items")
                            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false)),
                    );
                    reg.register_table(
                        TableSchema::new("tasks")
                            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
                            .column(ColumnDef::new("name", ColumnType::String).nullable(true)),
                    );
                    if let Some(bc) = bc {
                        reg.broadcaster(bc);
                    }
                    if ack {
                        reg.acknowledge_in_memory_store();
                    }
                }));
            })
            .with_config(move |cfg, _| config(cfg))
            .create()
    }

    #[laravel::test]
    async fn the_provider_installs_the_observer_only_when_broadcast_events_is_on() {
        let bc = RecordingBroadcaster::new();
        let app = app_with(Some(bc.clone()), |c| {
            c.section_mut::<SpRecordConfig>().broadcast_events = true;
        });
        let records = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        records
            .create("tasks", json!({"name": "x"}), &WriteOptions::trusted())
            .await
            .unwrap();
        settle().await;
        assert_eq!(bc.messages().len(), 1);
        assert_eq!(bc.messages()[0].event, "tasks.created");

        let quiet = RecordingBroadcaster::new();
        let app = app_with(Some(quiet.clone()), |_| {});
        let records = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        records
            .create("tasks", json!({"name": "x"}), &WriteOptions::trusted())
            .await
            .unwrap();
        settle().await;
        assert!(quiet.messages().is_empty());
    }

    #[laravel::test]
    async fn list_tables_setup_and_cache_status_run() {
        let app = app_with(None, |_| {});
        app.command("sp-api:list-tables")
            .await
            .assert_successful()
            .assert_output_contains("notes")
            .assert_output_contains("Total:");
        app.command("sp-api:setup")
            .await
            .assert_successful()
            .assert_output_contains("needs no publish step");
        app.command("sp-api:cache:status")
            .await
            .assert_successful()
            .assert_error_output_contains("disabled");
        let rows = list_table_rows(&registry());
        assert!(rows.iter().any(|r| r[0] == "notes" && r[5] == "yes"));
        for key in ENV_KEYS {
            assert!(key.starts_with("SP_") || key.starts_with("REVERB_"));
        }
    }

    #[laravel::test]
    async fn validate_reports_problems_without_leaking_values() {
        let app = app_with(None, |c| {
            let r = c.section_mut::<SpRecordConfig>();
            r.default_per_page = 50;
            r.per_page_max = 10;
            r.broadcast_events = true;
            let rt = c.section_mut::<SpRealtimeConfig>();
            rt.app_secret = Some("SUPER-SECRET-VALUE".into());
            rt.tables = vec!["ghost".into()];
        });
        app.command("sp-api:validate")
            .await
            .assert_failed()
            .assert_error_output_contains("default_per_page")
            .assert_output_missing("SUPER-SECRET-VALUE")
            .assert_error_output_missing("SUPER-SECRET-VALUE");
        let healthy = app_with(None, |_| {});
        healthy.command("sp-api:validate").await.assert_successful();
    }

    #[test]
    fn validate_flags_bad_relations_and_redacts_nothing_it_should_not_print() {
        let mut reg = registry();
        reg.register_table(
            TableSchema::new("orphans")
                .relation(RelationDef::new(
                    "owner",
                    RelationKind::BelongsTo,
                    "missing",
                    "owner_id",
                    "id",
                ))
                .column(ColumnDef::new("id", ColumnType::Integer).nullable(false)),
        );
        let settings = ConsoleSettings {
            audit_store_acknowledged: true,
            record: serde_record(),
            pgsql: pgsql(),
            audit: audit_cfg(),
            realtime: realtime_cfg(),
            #[cfg(feature = "webhooks")]
            webhooks: Default::default(),
            mcp: mcp_cfg(),
        };
        let findings = validate(&reg, &settings);
        assert!(
            findings
                .iter()
                .any(|f| f.level == Level::Error && f.message.contains("missing"))
        );
    }

    #[laravel::test]
    async fn validate_warns_about_a_non_loopback_plain_http_realtime_endpoint() {
        let settings = |host: &str, scheme: &str| {
            let mut realtime = realtime_cfg();
            realtime.host = host.to_owned();
            realtime.scheme = scheme.to_owned();
            let mut record = serde_record();
            record.broadcast_events = true;
            ConsoleSettings {
                audit_store_acknowledged: true,
                record,
                pgsql: pgsql(),
                audit: audit_cfg(),
                realtime,
                #[cfg(feature = "webhooks")]
                webhooks: Default::default(),
                mcp: mcp_cfg(),
            }
        };
        let warns = |host: &str, scheme: &str| {
            validate(&registry(), &settings(host, scheme))
                .iter()
                .any(|f| f.level == Level::Warning && f.message.contains("plain http"))
        };
        assert!(warns("reverb.example.com", "http"));
        assert!(warns("10.0.0.5", "http"));
        assert!(!warns("reverb.example.com", "https"));
        for loopback in ["127.0.0.1", "localhost", "::1", "[::1]", "127.0.0.2"] {
            assert!(!warns(loopback, "http"), "{loopback}");
        }
        // The host name is not echoed back.
        let text = format!(
            "{:?}",
            validate(&registry(), &settings("reverb.example.com", "http"))
        );
        assert!(!text.contains("reverb.example.com"));
    }

    #[laravel::test]
    async fn purging_audit_logs_never_broadcasts() {
        let bc = RecordingBroadcaster::new();
        let app = app_with(Some(bc.clone()), |c| {
            let r = c.section_mut::<SpRecordConfig>();
            r.enable_tenant_id = true;
            r.broadcast_events = true;
            c.section_mut::<SpAuditConfig>().retention_days = 30;
        });
        let records = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        for i in 0..3 {
            audit_row(
                &records,
                "t1",
                &format!("2020-01-0{}T00:00:00.000000Z", i + 1),
            )
            .await;
        }
        app.command("sp-api:clean-audit-logs --force")
            .await
            .assert_successful()
            .assert_error_output_contains("Successfully deleted 3");
        tokio::time::sleep(Duration::from_millis(150)).await;
        let events: Vec<String> = bc.messages().into_iter().map(|m| m.event).collect();
        assert!(
            events.iter().all(|e| !e.starts_with("sp_audit_logs.")),
            "{events:?}"
        );
    }

    fn mcp_cfg() -> sp_api_rust::SpMcpConfig {
        app_with(None, |_| {})
            .config()
            .section::<sp_api_rust::SpMcpConfig>()
            .clone()
    }

    #[laravel::test]
    async fn validate_warns_when_mcp_is_enabled_without_allowed_origins() {
        let settings = |enabled: bool, origins: Vec<String>| {
            let mut mcp = mcp_cfg();
            mcp.data_enabled = enabled;
            mcp.allowed_origins = origins;
            ConsoleSettings {
                audit_store_acknowledged: true,
                record: serde_record(),
                pgsql: pgsql(),
                audit: audit_cfg(),
                realtime: realtime_cfg(),
                #[cfg(feature = "webhooks")]
                webhooks: Default::default(),
                mcp,
            }
        };
        let warns = |s: &ConsoleSettings| {
            validate(&registry(), s)
                .iter()
                .any(|f| f.level == Level::Warning && f.message.contains("SP_MCP_ALLOWED_ORIGINS"))
        };
        assert!(warns(&settings(true, vec![])));
        assert!(!warns(&settings(false, vec![])));
        assert!(!warns(&settings(
            true,
            vec!["https://app.example.com".into()]
        )));
    }

    fn serde_record() -> SpRecordConfig {
        let app = app_with(None, |_| {});
        app.config().section::<SpRecordConfig>().clone()
    }
    fn pgsql() -> sp_api_rust::SpPgsqlConfig {
        app_with(None, |_| {})
            .config()
            .section::<sp_api_rust::SpPgsqlConfig>()
            .clone()
    }
    fn audit_cfg() -> SpAuditConfig {
        app_with(None, |_| {})
            .config()
            .section::<SpAuditConfig>()
            .clone()
    }
    fn realtime_cfg() -> SpRealtimeConfig {
        app_with(None, |_| {})
            .config()
            .section::<SpRealtimeConfig>()
            .clone()
    }

    #[test]
    fn rls_plan_is_parameter_safe_idempotent_and_refuses_bad_identifiers() {
        let plan = rls_plan(&registry(), "uuid", &[]).unwrap();
        assert_eq!(plan.statements.len(), 1, "only `notes` is tenant scoped");
        let (table, sql) = &plan.statements[0];
        assert_eq!(table, "notes");
        assert!(sql[0].starts_with("ALTER TABLE notes ENABLE ROW LEVEL SECURITY"));
        assert!(sql[1].starts_with("DROP POLICY IF EXISTS tenant_isolation ON notes"));
        assert!(sql[2].contains("::uuid"));
        let only = rls_plan(&registry(), "string", &["tasks".into(), "nope".into()]).unwrap();
        assert!(only.statements.is_empty());
        assert_eq!(only.unknown, ["tasks", "nope"]);

        let mut evil = TableRegistry::default();
        evil.register_table(
            TableSchema::new("x; DROP TABLE users")
                .tenant("tenant_id")
                .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true)),
        );
        assert!(rls_plan(&evil, "string", &[]).is_err());
        let mut evil_col = TableRegistry::default();
        evil_col.register_table(
            TableSchema::new("ok")
                .tenant("t\"; DROP")
                .column(ColumnDef::new("id", ColumnType::Integer).nullable(false)),
        );
        assert!(rls_plan(&evil_col, "string", &[]).is_err());
    }

    #[test]
    fn rls_refuses_every_non_postgres_driver() {
        use laravel::db::Driver;
        assert!(sp_api_rust::console::refuse_unless_postgres(Driver::Postgres).is_ok());
        for d in [Driver::MySql, Driver::MariaDb, Driver::Sqlite] {
            assert_eq!(
                sp_api_rust::console::refuse_unless_postgres(d),
                Err("This command only supports PostgreSQL.")
            );
        }
    }

    #[laravel::test]
    async fn enable_pgsql_rls_executes_nothing_without_a_postgres_connection() {
        let app = app_with(None, |_| {});
        // No database is configured in the test app: the command fails closed.
        app.command("sp-api:enable-pgsql-rls --dry-run")
            .await
            .assert_failed();
    }

    async fn audit_row(
        records: &RecordService<sp_api_rust::crud::active::ActiveRecordStore>,
        tenant: &str,
        created_at: &str,
    ) {
        records
            .create(
                AUDIT_LOGS_TABLE,
                json!({"entity_name": "n", "event": "created", "created_at": created_at}),
                &WriteOptions {
                    override_timestamps: true,
                    ..opts(tenant)
                },
            )
            .await
            .unwrap();
    }

    async fn audit_count(
        records: &RecordService<sp_api_rust::crud::active::ActiveRecordStore>,
    ) -> usize {
        records
            .list(
                AUDIT_LOGS_TABLE,
                &[("per_page", "500"), ("skip_total", "true")],
                &WriteOptions::trusted(),
                &Default::default(),
            )
            .await
            .unwrap()
            .rows
            .len()
    }

    #[laravel::test]
    async fn clean_audit_logs_follows_the_retention_and_is_tenant_safe() {
        let app = app_with(None, |c| {
            let r = c.section_mut::<SpRecordConfig>();
            r.enable_tenant_id = true;
            c.section_mut::<SpAuditConfig>().retention_days = 30;
        });
        let records = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        for tenant in ["t1", "t2"] {
            for i in 0..3 {
                audit_row(
                    &records,
                    tenant,
                    &format!("2020-01-0{}T00:00:00.000000Z", i + 1),
                )
                .await;
            }
            audit_row(&records, tenant, "2999-01-01T00:00:00.000000Z").await;
        }
        assert_eq!(audit_count(&records).await, 8);

        // Never deletes without --force or --dry-run; bad options fail.
        app.command("sp-api:clean-audit-logs").await.assert_failed();
        app.command("sp-api:clean-audit-logs --force --days 0")
            .await
            .assert_failed();
        app.command("sp-api:clean-audit-logs --force --batch-size 0")
            .await
            .assert_failed();
        assert_eq!(audit_count(&records).await, 8);

        app.command("sp-api:clean-audit-logs --dry-run --batch-size 2")
            .await
            .assert_successful()
            .assert_error_output_contains("Would delete 6");
        assert_eq!(audit_count(&records).await, 8);

        app.command("sp-api:clean-audit-logs --force --batch-size 2")
            .await
            .assert_successful()
            .assert_error_output_contains("Successfully deleted 6");
        assert_eq!(
            audit_count(&records).await,
            2,
            "only the recent rows of both tenants remain"
        );
        app.command("sp-api:clean-audit-logs --force")
            .await
            .assert_successful()
            .assert_error_output_contains("No audit logs found");
    }

    #[laravel::test]
    async fn clean_audit_logs_refuses_a_store_it_cannot_really_prune() {
        let app = build(None, false, |c| {
            c.section_mut::<SpAuditConfig>().retention_days = 30;
        });
        for args in ["", "--dry-run", "--force", "--force --days 1"] {
            app.command(&format!("sp-api:clean-audit-logs {args}"))
                .await
                .assert_failed()
                .assert_error_output_contains("Refusing to run")
                .assert_error_output_missing("No audit logs found");
        }
    }

    #[laravel::test]
    async fn clean_audit_logs_needs_a_retention() {
        let app = app_with(None, |c| {
            c.section_mut::<SpAuditConfig>().retention_days = 0;
        });
        app.command("sp-api:clean-audit-logs --force")
            .await
            .assert_failed()
            .assert_error_output_contains("No retention period");
    }

    #[laravel::test]
    async fn rpc_publish_event_broadcasts_fires_webhooks_invalidates_cache_and_can_skip_audit() {
        use std::sync::{Arc, Mutex};

        use laravel::testing::prelude::*;
        use sp_api_rust::crud::service::RecordStore;
        use sp_api_rust::http::router::register_api_routes;
        use sp_api_rust::modules::audit::{AuditLogJob, AuditQueue};
        use sp_api_rust::modules::rpc::RpcFunction;
        use sp_api_rust::modules::webhooks::{
            DispatchWebhookJob, SendError, WebhookQueue, WebhookRequest, WebhookResponse,
            WebhookSender,
        };
        use sp_api_rust::triggers::PublishAction;

        #[derive(Clone, Default)]
        struct RecordingAuditQueue(Arc<Mutex<Vec<AuditLogJob>>>);
        impl AuditQueue for RecordingAuditQueue {
            fn dispatch(
                &self,
                job: AuditLogJob,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<(), sp_api_rust::error::SpApiError>>
                        + Send
                        + '_,
                >,
            > {
                Box::pin(async move {
                    self.0.lock().unwrap().push(job);
                    Ok(())
                })
            }
        }

        #[derive(Clone, Default)]
        struct RecordingWebhookQueue(Arc<Mutex<Vec<DispatchWebhookJob>>>);
        impl WebhookQueue for RecordingWebhookQueue {
            fn dispatch(
                &self,
                job: DispatchWebhookJob,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<(), sp_api_rust::error::SpApiError>>
                        + Send
                        + '_,
                >,
            > {
                Box::pin(async move {
                    self.0.lock().unwrap().push(job);
                    Ok(())
                })
            }
        }

        struct NoopWebhookSender;
        impl WebhookSender for NoopWebhookSender {
            fn send(
                &self,
                _request: WebhookRequest,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<WebhookResponse, SendError>>
                        + Send
                        + '_,
                >,
            > {
                Box::pin(async move {
                    Ok(WebhookResponse {
                        status: 200,
                        body: String::new(),
                    })
                })
            }
        }

        let bc = RecordingBroadcaster::new();

        struct TestAuthMiddleware;
        impl laravel::http::Middleware for TestAuthMiddleware {
            async fn handle(
                &self,
                mut request: laravel::http::Request,
                next: laravel::http::Next,
            ) -> laravel::Result<laravel::http::Response> {
                request
                    .extensions_mut()
                    .insert(sp_api_rust::auth::AuthenticatedPrincipal {
                        id: "user-1".into(),
                    });
                Ok(next.run(request).await)
            }
        }
        let audit_q = RecordingAuditQueue::default();
        let webhook_q = RecordingWebhookQueue::default();

        let notes_schema = TableSchema::new("notes")
            .tenant("tenant_id")
            .auth_read(false)
            .auth_write(false)
            .hidden(["secret_note"])
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String).nullable(false))
            .column(ColumnDef::new("secret_note", ColumnType::String).nullable(true));

        let app = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_config({
                let bc = bc.clone();
                let audit_q = audit_q.clone();
                let webhook_q = webhook_q.clone();
                move |config, _| {
                    let r = config.section_mut::<SpRecordConfig>();
                    r.enable_tenant_id = true;
                    r.broadcast_events = true;
                    config.section_mut::<SpAuditConfig>().enabled = true;
                    config
                        .section_mut::<sp_api_rust::config::SpWebhooksConfig>()
                        .enabled = true;
                    config
                        .section_mut::<sp_api_rust::config::SpCacheConfig>()
                        .enabled = true;
                    let _ = (&bc, &audit_q, &webhook_q);
                }
            })
            .with_providers({
                let bc = bc.clone();
                let audit_q = audit_q.clone();
                let webhook_q = webhook_q.clone();
                let notes_schema = notes_schema.clone();
                move |providers| {
                    providers.add(SpApiRustServiceProvider::new(move |reg| {
                        reg.acknowledge_in_memory_store()
                            .register_table(notes_schema)
                            .broadcaster(bc)
                            .audit_queue(audit_q)
                            .webhook_queue(webhook_q)
                            .webhook_sender(NoopWebhookSender)
                            .register_table_fn(
                                "notes",
                                "publish_custom",
                                RpcFunction::new(|ctx| {
                                    Box::pin(async move {
                                        let opts = ctx.write_options();
                                        let skip_audit = ctx
                                            .input("skip_audit")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(false);
                                        let before = json!({
                                            "id": 10,
                                            "tenant_id": "t-1",
                                            "title": "Draft",
                                            "secret_note": "top-secret"
                                        });
                                        let after = json!({
                                            "id": 10,
                                            "tenant_id": "t-1",
                                            "title": "Active",
                                            "secret_note": "top-secret"
                                        });
                                        if skip_audit {
                                            ctx.records()
                                                .publish_event_without_audit(
                                                    "notes",
                                                    PublishAction::Updated,
                                                    Some(before),
                                                    Some(after),
                                                    &opts,
                                                )
                                                .await?;
                                        } else {
                                            ctx.records()
                                                .publish_event(
                                                    "notes",
                                                    PublishAction::Updated,
                                                    Some(before),
                                                    Some(after),
                                                    &opts,
                                                )
                                                .await?;
                                        }
                                        Ok(json!({"ok": true}))
                                    })
                                }),
                            );
                    }));
                }
            })
            .with_middleware(|middleware, _| {
                middleware.append(TestAuthMiddleware);
            })
            .with_routing(|routing, config| {
                let sp_cfg = config.section::<SpRecordConfig>().clone();
                routing.routes(move |route| {
                    register_api_routes(route, &sp_cfg);
                });
            })
            .create();

        // Seed a webhook subscription for `notes.updated` and warm the query cache for `notes`.
        let records = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        let admin_opts = WriteOptions::trusted();
        let ep = records
            .create(
                "sp_webhook_endpoints",
                json!({
                    "name": "Hook",
                    "url": "https://hooks.example.test/events",
                    "secret": "whsec_test",
                    "is_active": true,
                    "tenant_id": "t-1"
                }),
                &WriteOptions {
                    tenant_id: Some("t-1".into()),
                    ..admin_opts.clone()
                },
            )
            .await
            .unwrap();
        records
            .create(
                "sp_webhook_subscriptions",
                json!({
                    "endpoint_id": ep["id"],
                    "table_name": "notes",
                    "event": "updated",
                    "tenant_id": "t-1"
                }),
                &WriteOptions {
                    tenant_id: Some("t-1".into()),
                    ..admin_opts
                },
            )
            .await
            .unwrap();

        // Warm the query cache with an empty list, then insert a row directly into the store
        // bypassing RecordService so only cache invalidation can reveal it.
        let cached_empty = app.get("/api/v1/notes").header("X-Tenant-ID", "t-1").await;
        cached_empty.assert_status(200);
        assert_eq!(cached_empty.json()["data"], json!([]));

        let mut tx = records.store().begin_tx().await.unwrap();
        let mut row = serde_json::Map::new();
        row.insert("tenant_id".into(), json!("t-1"));
        row.insert("title".into(), json!("FromRawStore"));
        records
            .store()
            .insert(&mut tx, &notes_schema, row)
            .await
            .unwrap();
        records.store().commit(tx).await.unwrap();

        // 1. Call RPC with skip_audit = false -> broadcasts, queues webhook (redacted), invalidates cache, audits.
        app.post("/api/v1/notes/rpc/publish_custom")
            .header("X-Tenant-ID", "t-1")
            .json(json!({"skip_audit": false}))
            .await
            .assert_status(200);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let after_invalidate = app.get("/api/v1/notes").header("X-Tenant-ID", "t-1").await;
        after_invalidate.assert_status(200);
        assert_eq!(
            after_invalidate.json()["data"].as_array().unwrap().len(),
            1,
            "query cache must be invalidated by publish_event"
        );
        let msgs = bc.messages();
        assert!(
            msgs.iter().any(|m| {
                m.event == "notes.updated"
                    && m.channel.contains("t-1")
                    && m.payload.get("secret_note").is_none()
            }),
            "expected notes.updated on tenant channel with hidden column stripped: {msgs:?}"
        );
        assert_eq!(webhook_q.0.lock().unwrap().len(), 1);
        let audit_count_after_first = audit_q.0.lock().unwrap().len();
        assert!(audit_count_after_first >= 1);

        // 2. Call RPC with skip_audit = true -> broadcasts & webhooks fire, audit observer is skipped.
        app.post("/api/v1/notes/rpc/publish_custom")
            .header("X-Tenant-ID", "t-1")
            .json(json!({"skip_audit": true}))
            .await
            .assert_status(200);
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert_eq!(webhook_q.0.lock().unwrap().len(), 2);
        assert_eq!(
            audit_q.0.lock().unwrap().len(),
            audit_count_after_first,
            "skip_audit must not invoke the audit observer"
        );
    }
}
