#![cfg(all(feature = "mcp", feature = "attachments"))]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use laravel::axum::body::Bytes;
use laravel::time::Timestamp;
use serde_json::{Map, Value, json};

use sp_api_rust::auth::{
    AccessControl, Action, AuthenticatedPrincipal, InMemoryPermissionStore, PermissionService,
};
use sp_api_rust::config::{SpAttachmentsConfig, SpMcpConfig, SpRecordConfig};
use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::modules::attachments::security::{UploadTokenClaims, issue_upload_token};
use sp_api_rust::modules::attachments::storage::{
    AttachmentStorage, InMemoryStorage, StorageFuture, generate_key,
};
use sp_api_rust::modules::attachments::{
    AttachmentAccess, AttachmentAuthorizer, AttachmentRuntime, AttachmentSettings,
    FakeDirectDriver, ObjectMeta, SP_ATTACHMENT_FOLDERS, SP_ATTACHMENT_LINKS, SP_ATTACHMENTS,
    TargetAction, attachment_tables, attachment_tables_with,
};
use sp_api_rust::modules::mcp::attachment_tools::{decode_bounded, encode_base64};
use sp_api_rust::modules::mcp::{
    ExposureMode, McpCaller, McpPrincipal, McpRuntime, McpServer, McpSettings, McpTenant,
};
use sp_api_rust::query::datetime::format_instant;
use sp_api_rust::schema::{ColumnDef, ColumnType, TableRegistry, TableSchema};

const FIXTURE_JSON: &str = include_str!("fixtures/mcp-attachment-vectors.json");

struct VectorEnv {
    fixture: Value,
    clock: Arc<AtomicI64>,
    storage: Arc<InMemoryStorage>,
    sp_attachments_schema: TableSchema,
    record_cfg: SpRecordConfig,
    mcp_settings: McpSettings,
    att_settings: AttachmentSettings,
    direct_disks: Vec<String>,
    service: RecordService<InMemoryRecordStore>,
    user_id: Option<String>,
    tenant: Option<String>,
    principal_scopes: Option<Vec<String>>,
    granted: Vec<Action>,
    view_own: bool,
    refs: HashMap<String, Value>,
}

impl VectorEnv {
    fn new(fixture: Value) -> Self {
        let s = &fixture["settings"];
        // 2026-06-01T12:00:00Z
        let clock = Arc::new(AtomicI64::new(1_780_315_200));
        let storage = Arc::new(InMemoryStorage::new());

        let record_cfg = SpRecordConfig {
            enable_tenant_id: s["tenancy_enabled"].as_bool().unwrap_or(true),
            ..Default::default()
        };

        let att_cfg = SpAttachmentsConfig {
            enabled: true,
            max_upload_kb: s["max_upload_size_kb"].as_u64().unwrap_or(4),
            preview_url_enabled: s["preview_url_enabled"].as_bool().unwrap_or(true),
            direct_upload_enabled: s["direct_upload_enabled"].as_bool().unwrap_or(true),
            presign_ttl_seconds: s["direct_upload_presign_ttl_seconds"]
                .as_u64()
                .unwrap_or(1800),
            ..Default::default()
        };

        let att_settings = AttachmentSettings::from_config(
            &att_cfg,
            &record_cfg,
            "http://localhost",
            Some("test-signing-key-at-least-32-bytes-long"),
        );

        let mcp_cfg = SpMcpConfig {
            data_enabled: true,
            max_body_bytes: 16 * 1024 * 1024,
            read_only: s["read_only"].as_bool().unwrap_or(false),
            mode: "all".to_owned(),
            attachments_enabled: s["attachments_mcp_enabled"].as_bool().unwrap_or(true),
            attachments_max_inline_read_bytes: s["max_inline_read_bytes"].as_u64().unwrap_or(1024),
            attachments_max_inline_upload_bytes: s["max_inline_upload_bytes"]
                .as_u64()
                .unwrap_or(1024),
            attachments_read_scope: s["scopes"]["read"]
                .as_str()
                .unwrap_or("attachment:read")
                .to_owned(),
            attachments_write_scope: s["scopes"]["write"]
                .as_str()
                .unwrap_or("attachment:write")
                .to_owned(),
            ..Default::default()
        };
        let mcp_settings = McpSettings::from_config(&mcp_cfg);

        let mut tables = attachment_tables(Some("tenant_id"));
        tables[0].mcp = Some(true);
        tables[0].mcp_attachment_tools = None;
        tables[0].userstamps = false;
        tables[0].owner_column = None;
        tables[0].columns.retain(|name, _| name != "created_by");
        let sp_attachments_schema = tables[0].clone();

        let granted = vec![Action::Read, Action::Create, Action::Delete];
        let service = Self::build_service(
            &sp_attachments_schema,
            &granted,
            false,
            "7",
            InMemoryRecordStore::default(),
        );

        Self {
            fixture,
            clock,
            storage,
            sp_attachments_schema,
            record_cfg,
            mcp_settings,
            att_settings,
            direct_disks: vec!["local".to_owned(), "public".to_owned()],
            service,
            user_id: Some("7".to_owned()),
            tenant: Some("tenant-a".to_owned()),
            principal_scopes: None,
            granted,
            view_own: false,
            refs: HashMap::new(),
        }
    }

    fn build_service(
        att_schema: &TableSchema,
        granted: &[Action],
        view_own: bool,
        user_id: &str,
        store: InMemoryRecordStore,
    ) -> RecordService<InMemoryRecordStore> {
        let mut reg = TableRegistry::default();
        let mut tables = attachment_tables(Some("tenant_id"));
        tables[0] = att_schema.clone();
        for t in tables {
            reg.register_table(t);
        }
        let perm_store = Arc::new(InMemoryPermissionStore::new());
        for action in granted {
            let perm = match action {
                Action::Read => "view:attachment",
                Action::Create => "create:attachment",
                Action::Update => "update:attachment",
                Action::Delete => "delete:attachment",
                _ => continue,
            };
            perm_store.grant("tester", perm);
        }
        if view_own {
            perm_store.grant("tester", "viewOwn:attachment");
        }
        perm_store.assign_role(user_id, "tester");
        let ac = AccessControl::new().with_permission_service(PermissionService::new(perm_store));
        RecordService::new(store, reg).with_access_control(ac)
    }

    fn rebuild_service(&mut self) {
        let store = self.service.store().clone();
        let uid = self.user_id.as_deref().unwrap_or("7");
        self.service = Self::build_service(
            &self.sp_attachments_schema,
            &self.granted,
            self.view_own,
            uid,
            store,
        );
    }

    fn make_driver(storage: Arc<InMemoryStorage>, disks: &[String]) -> Arc<FakeDirectDriver> {
        let refs: Vec<&str> = disks.iter().map(String::as_str).collect();
        Arc::new(FakeDirectDriver::new((*storage).clone(), &refs))
    }

    fn caller(&self) -> McpCaller {
        let principal = self
            .user_id
            .as_ref()
            .map(|id| AuthenticatedPrincipal { id: id.clone() });
        let scopes = self
            .principal_scopes
            .as_ref()
            .map(|s| McpPrincipal::new(s.clone()).rate_limit_key("key-1"));
        McpCaller::new(principal, self.tenant.clone()).with_scopes(scopes)
    }

    fn bytes_from_spec(spec: &Value) -> Vec<u8> {
        if let Some(s) = spec.get("utf8").and_then(Value::as_str) {
            return s.as_bytes().to_vec();
        }
        if let Some(b64) = spec.get("base64").and_then(Value::as_str) {
            return decode_bounded(b64, 16 * 1024 * 1024).unwrap_or_default();
        }
        if let Some(rep) = spec.get("repeat").and_then(Value::as_str) {
            let times = spec.get("times").and_then(Value::as_u64).unwrap_or(0) as usize;
            return rep.repeat(times).into_bytes();
        }
        Vec::new()
    }

    async fn call_tool(
        &self,
        att_rt: &Arc<AttachmentRuntime>,
        tool: &str,
        arguments: Value,
    ) -> Value {
        let mcp_rt = McpRuntime::new(self.mcp_settings.clone(), self.record_cfg.clone())
            .with_attachments(att_rt.clone());
        let server = McpServer::new(&self.service, &mcp_rt, false);
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": arguments,
            }
        });
        let outcome = server
            .handle_body(body.to_string().as_bytes(), &self.caller())
            .await;
        outcome.body.unwrap_or(Value::Null)
    }

    fn resolve(&self, val: &Value) -> Value {
        if let Some(obj) = val.as_object() {
            if let Some(rep) = obj.get("$repeat").and_then(Value::as_str) {
                let times = obj.get("times").and_then(Value::as_u64).unwrap_or(0) as usize;
                let suffix = obj.get("suffix").and_then(Value::as_str).unwrap_or("");
                return Value::String(format!("{}{suffix}", rep.repeat(times)));
            }
            let mut out = Map::new();
            for (k, v) in obj {
                out.insert(k.clone(), self.resolve(v));
            }
            return Value::Object(out);
        }
        if let Some(arr) = val.as_array() {
            return Value::Array(arr.iter().map(|v| self.resolve(v)).collect());
        }
        if let Some(s) = val.as_str()
            && let Some(rest) = s.strip_prefix('$')
        {
            if let Some((name, field)) = rest.split_once('.') {
                if let Some(ref_val) = self.refs.get(name) {
                    return ref_val.get(field).cloned().unwrap_or(Value::Null);
                }
                panic!("Unknown reference: {s}");
            }
            if let Some(att_id) = self.fixture["setup_vocabulary"]["attachments"]
                .get(rest)
                .and_then(|a| a.get("id"))
                .cloned()
            {
                return att_id;
            }
            if let Some(folder_id) = self.fixture["setup_vocabulary"]["folders"]
                .get(rest)
                .and_then(|f| f.get("id"))
                .cloned()
            {
                return folder_id;
            }
            panic!("Unknown attachment ref: {s}");
        }
        val.clone()
    }
}

fn at_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = val;
    for part in path.split('.') {
        if let Ok(idx) = part.parse::<usize>() {
            cur = cur.get(idx)?;
        } else {
            cur = cur.get(part)?;
        }
    }
    Some(cur)
}

async fn run_vector(fixture: &Value, name: &str, vector: &Value) {
    let mut env = VectorEnv::new(fixture.clone());
    let clock = env.clock.clone();
    let mut att_rt = Arc::new(
        AttachmentRuntime::new(env.att_settings.clone(), env.storage.clone())
            .with_direct_driver(VectorEnv::make_driver(
                env.storage.clone(),
                &env.direct_disks,
            ))
            .with_clock(Arc::new(move || clock.load(Ordering::SeqCst))),
    );

    if let Some(steps) = vector.get("setup").and_then(Value::as_array) {
        for step_val in steps {
            let step = step_val.as_str().expect("step string");
            if let Some(folder) = step.strip_prefix("folder:") {
                let spec = &fixture["setup_vocabulary"]["folders"][folder];
                assert!(!spec.is_null(), "Unknown folder: {folder}");
                let tenant = spec["tenant"].as_str().unwrap();
                let mut opts = WriteOptions::trusted();
                opts.tenant_enabled = true;
                opts.tenant_id = Some(tenant.to_owned());
                let row = json!({"id": spec["id"], "tenant_id": tenant, "name": spec["name"],
                    "scope": "internal", "visibility": "private"});
                env.service
                    .create(SP_ATTACHMENT_FOLDERS, row, &opts)
                    .await
                    .expect("insert folder");
            } else if step == "permissions:grant:update" {
                env.granted.push(Action::Update);
                env.rebuild_service();
            } else if let Some(rest) = step.strip_prefix("upload:into_folder:") {
                let parts: Vec<&str> = rest.split(':').collect();
                let folder = &fixture["setup_vocabulary"]["folders"][parts[0]]["id"];
                let resp = env
                    .call_tool(
                        &att_rt,
                        "attachment_upload",
                        json!({"file_name": parts[1], "content_base64": "aGVsbG8=",
                            "folder_id": folder,
                            "replace_old": parts.get(2) == Some(&"replace_old")}),
                    )
                    .await;
                assert_eq!(
                    resp["result"]["structuredContent"]["file_name"], parts[1],
                    "{name}: setup upload failed: {resp}"
                );
            } else if let Some(att_name) = step.strip_prefix("attachment:") {
                let spec = &fixture["setup_vocabulary"]["attachments"][att_name];
                assert!(!spec.is_null(), "Unknown attachment: {att_name}");
                let bytes = VectorEnv::bytes_from_spec(&spec["content"]);
                let id = spec["id"].as_str().unwrap();
                let tenant = spec["tenant"].as_str().unwrap();
                let path = format!("attachments/private/{id}.bin");
                env.storage
                    .put("local", &path, Bytes::from(bytes.clone()), None)
                    .await
                    .unwrap();
                let timeout = spec
                    .get("temp_timeout_seconds_from_clock")
                    .and_then(Value::as_i64)
                    .map(|delta| {
                        format_instant(
                            Timestamp::from_second(env.clock.load(Ordering::SeqCst) + delta)
                                .unwrap(),
                        )
                    });
                let mut row = json!({
                    "id": id,
                    "tenant_id": tenant,
                    "title": spec["title"],
                    "disk": "local",
                    "path": path,
                    "filename": spec["file_name"],
                    "mime_type": spec["mime_type"],
                    "size": bytes.len() as u64,
                    "visibility": spec["visibility"],
                    "temp_timeout": timeout,
                });
                if let Some(map) = row.as_object_mut() {
                    map.insert("created_at".into(), json!("2026-01-01T10:00:00Z"));
                }
                let opts = WriteOptions {
                    override_timestamps: true,
                    ..WriteOptions::trusted()
                };
                let mut opts_t = opts;
                opts_t.tenant_enabled = true;
                opts_t.tenant_id = Some(tenant.to_owned());
                env.service
                    .create(SP_ATTACHMENTS, row, &opts_t)
                    .await
                    .expect("insert attachment");
                if let Some(link) = spec.get("link").and_then(Value::as_object) {
                    let mut l = link.clone();
                    l.insert("attachment_id".into(), json!(id));
                    env.service
                        .create(SP_ATTACHMENT_LINKS, Value::Object(l), &opts_t)
                        .await
                        .expect("insert link");
                }
            } else if step == "config:flag_off" {
                env.mcp_settings.attachments.enabled = false;
            } else if step == "config:read_only" {
                env.mcp_settings.read_only = true;
            } else if step == "config:direct_upload_off" {
                env.att_settings.direct_upload_enabled = false;
                let clock = env.clock.clone();
                att_rt = Arc::new(
                    AttachmentRuntime::new(env.att_settings.clone(), env.storage.clone())
                        .with_direct_driver(VectorEnv::make_driver(
                            env.storage.clone(),
                            &env.direct_disks,
                        ))
                        .with_clock(Arc::new(move || clock.load(Ordering::SeqCst))),
                );
            } else if step == "config:preview_url_off" {
                env.att_settings.preview_url_enabled = false;
                let clock = env.clock.clone();
                att_rt = Arc::new(
                    AttachmentRuntime::new(env.att_settings.clone(), env.storage.clone())
                        .with_direct_driver(VectorEnv::make_driver(
                            env.storage.clone(),
                            &env.direct_disks,
                        ))
                        .with_clock(Arc::new(move || clock.load(Ordering::SeqCst))),
                );
            } else if let Some(perm) = step.strip_prefix("permissions:revoke:") {
                let act = match perm {
                    "view" => Action::Read,
                    "create" => Action::Create,
                    "delete" => Action::Delete,
                    _ => panic!("Unknown permission: {perm}"),
                };
                env.granted.retain(|a| *a != act);
                env.rebuild_service();
            } else if let Some(scopes_str) = step.strip_prefix("principal:scopes=") {
                let scopes = if scopes_str.is_empty() {
                    Vec::new()
                } else {
                    scopes_str.split(',').map(str::to_owned).collect()
                };
                env.principal_scopes = Some(scopes);
            } else if step == "caller:none" {
                env.user_id = None;
            } else if let Some(uid) = step.strip_prefix("caller:user:") {
                env.user_id = Some(uid.to_owned());
                env.rebuild_service();
            } else if let Some(tid) = step.strip_prefix("tenant:") {
                env.tenant = Some(tid.to_owned());
            } else if let Some(secs_str) = step.strip_prefix("clock:advance_seconds:") {
                let secs: i64 = secs_str.parse().unwrap();
                env.clock.fetch_add(secs, Ordering::SeqCst);
            } else if let Some(how) = step.strip_prefix("exposure:") {
                if how == "hidden" {
                    env.sp_attachments_schema.mcp = Some(false);
                } else if how == "allowlist" {
                    env.mcp_settings.mode = ExposureMode::Allowlist;
                    env.sp_attachments_schema.mcp = None;
                } else if how == "allowlist_opt_in" {
                    env.mcp_settings.mode = ExposureMode::Allowlist;
                    env.sp_attachments_schema.mcp = Some(true);
                } else if let Some(acts) = how.strip_prefix("actions=") {
                    env.sp_attachments_schema.mcp_actions =
                        Some(acts.split(',').map(str::to_owned).collect());
                } else {
                    panic!("Unknown exposure step: {how}");
                }
                env.rebuild_service();
            } else if step == "storage:private_disk_unavailable" {
                env.direct_disks.retain(|d| d != "local");
                let clock = env.clock.clone();
                att_rt = Arc::new(
                    AttachmentRuntime::new(env.att_settings.clone(), env.storage.clone())
                        .with_direct_driver(VectorEnv::make_driver(
                            env.storage.clone(),
                            &env.direct_disks,
                        ))
                        .with_clock(Arc::new(move || clock.load(Ordering::SeqCst))),
                );
            } else if let Some(rest) = step.strip_prefix("upload:") {
                let parts: Vec<&str> = rest.split(':').collect();
                let kind = parts[0];
                let ref_name = parts[1];
                let bytes = parts.get(2).map(|content_key| {
                    VectorEnv::bytes_from_spec(
                        &fixture["setup_vocabulary"]["upload_contents"][*content_key],
                    )
                });
                if kind == "put_again" {
                    let key = env.refs[ref_name]["key"].as_str().unwrap();
                    env.storage
                        .put("local", key, Bytes::from(bytes.unwrap()), None)
                        .await
                        .unwrap();
                } else if kind == "complete_attempt" {
                    let issued = env.refs[ref_name].clone();
                    let _ = env
                        .call_tool(
                            &att_rt,
                            "attachment_complete_upload",
                            json!({
                                "key": issued["key"],
                                "upload_token": issued["upload_token"],
                                "expires_at": issued["expires_at"],
                            }),
                        )
                        .await;
                } else if kind == "completed" {
                    let issued = env.refs[ref_name].clone();
                    let resp = env
                        .call_tool(
                            &att_rt,
                            "attachment_complete_upload",
                            json!({
                                "key": issued["key"],
                                "upload_token": issued["upload_token"],
                                "expires_at": issued["expires_at"],
                            }),
                        )
                        .await;
                    assert!(
                        !resp["result"]["isError"].as_bool().unwrap_or(false),
                        "{name}: setup completion failed: {resp}"
                    );
                } else {
                    let mut issued = if kind == "issued_http" {
                        let secs = env.clock.load(Ordering::SeqCst);
                        let key = generate_key(
                            &env.att_settings.storage_prefix,
                            false,
                            env.tenant.as_deref(),
                            att_rt.ymd(secs),
                            Some("txt"),
                        );
                        let expires = secs + 1800;
                        let token = issue_upload_token(
                            &env.att_settings.signing_key,
                            &UploadTokenClaims {
                                tenant: env.tenant.as_deref().unwrap_or(""),
                                user: env.user_id.as_deref().unwrap_or(""),
                                key: &key,
                                disk: "local",
                                upload_id: "",
                                max_bytes: env.att_settings.max_upload_bytes,
                                expires,
                            },
                        );
                        json!({
                            "key": key,
                            "expires_at": expires,
                            "upload_token": token,
                        })
                    } else {
                        let resp = env
                            .call_tool(
                                &att_rt,
                                "attachment_create_upload_url",
                                json!({
                                    "file_name": "upload.txt",
                                    "content_type": "text/plain",
                                    "size": 1,
                                }),
                            )
                            .await;
                        resp["result"]["structuredContent"].clone()
                    };
                    if kind != "issued_without_put" {
                        let key = issued["key"].as_str().unwrap();
                        env.storage
                            .put("local", key, Bytes::from(bytes.unwrap()), None)
                            .await
                            .unwrap();
                    }
                    let token = issued["upload_token"].as_str().unwrap().to_owned();
                    let tampered = format!(
                        "{}{}",
                        &token[..token.len() - 1],
                        if token.ends_with('A') { 'B' } else { 'A' }
                    );
                    let exp_plus_1 = issued["expires_at"].as_i64().unwrap() + 1;
                    if let Some(map) = issued.as_object_mut() {
                        map.insert("upload_token_tampered".into(), json!(tampered));
                        map.insert("expires_at_plus_1".into(), json!(exp_plus_1));
                    }
                    env.refs.insert(ref_name.to_owned(), issued);
                }
            } else {
                panic!("Unknown setup step: {step}");
            }
        }
    }

    let tool = vector["tool"].as_str().unwrap();
    let args = env.resolve(&vector["arguments"]);
    let response = env.call_tool(&att_rt, tool, args).await;
    let expect = &vector["expect"];

    if let Some(code) = expect.get("error_code").and_then(Value::as_i64) {
        assert!(
            response.get("result").is_none(),
            "{name}: expected error_code {code}, got {response}"
        );
        assert_eq!(
            response["error"]["code"].as_i64(),
            Some(code),
            "{name}: {response}"
        );
        if let Some(sub) = expect.get("error_message_contains").and_then(Value::as_str) {
            let msg = response["error"]["message"].as_str().unwrap_or("");
            assert!(msg.contains(sub), "{name}: expected '{sub}' in '{msg}'");
        }
        return;
    }

    assert!(
        response.get("error").is_none(),
        "{name}: unexpected JSON-RPC error: {response}"
    );

    if expect.get("is_error").and_then(Value::as_bool) == Some(true) {
        assert_eq!(
            response["result"]["isError"].as_bool(),
            Some(true),
            "{name}: expected isError, got {response}"
        );
        assert_eq!(
            response["result"]["content"][0]["text"].as_str(),
            expect.get("error_text").and_then(Value::as_str),
            "{name}: {response}"
        );
        return;
    }

    assert!(
        !response["result"]["isError"].as_bool().unwrap_or(false),
        "{name}: unexpected isError: {response}"
    );
    let result = &response["result"]["structuredContent"];
    let mut keys: Vec<String> = result
        .as_object()
        .expect("structuredContent object")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    let expected_keys: Vec<String> = expect["result_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(keys, expected_keys, "{name}: keys mismatch in {result}");

    if let Some(vals) = expect.get("result_values").and_then(Value::as_object) {
        for (path, want) in vals {
            let resolved_want = env.resolve(want);
            let got = at_path(result, path)
                .unwrap_or_else(|| panic!("{name}: missing path {path} in {result}"));
            assert_eq!(got, &resolved_want, "{name} at {path} in {result}");
        }
    }
    if let Some(lens) = expect.get("result_lengths").and_then(Value::as_object) {
        for (path, want) in lens {
            let arr = at_path(result, path)
                .and_then(Value::as_array)
                .unwrap_or_else(|| panic!("{name}: missing array path {path} in {result}"));
            assert_eq!(
                arr.len(),
                want.as_u64().unwrap() as usize,
                "{name} length at {path}"
            );
        }
    }
}

#[tokio::test]
async fn mcp_attachment_vectors_replay_all_cases() {
    let fixture: Value = serde_json::from_str(FIXTURE_JSON).expect("parse fixture");
    let vectors = fixture["vectors"].as_array().expect("vectors array");
    let mut count = 0usize;
    for vector in vectors {
        if let Some(cases) = vector.get("cases").and_then(Value::as_array) {
            for case in cases {
                let name = format!(
                    "{}/{}",
                    vector["name"].as_str().unwrap(),
                    case["label"].as_str().unwrap()
                );
                let mut args = vector["base_arguments"]
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
                if let Some(case_args) = case["arguments"].as_object() {
                    for (k, v) in case_args {
                        args.insert(k.clone(), v.clone());
                    }
                }
                let expanded = json!({
                    "name": name,
                    "tool": vector["tool"],
                    "setup": vector.get("setup").cloned().unwrap_or_else(|| json!([])),
                    "arguments": Value::Object(args),
                    "expect": case["expect"],
                });
                run_vector(&fixture, &name, &expanded).await;
                count += 1;
            }
        } else {
            let name = vector["name"].as_str().unwrap();
            run_vector(&fixture, name, vector).await;
            count += 1;
        }
    }
    assert_eq!(count, 317, "vector case count");
}

#[test]
fn attachment_mcp_settings_validation_rejects_invalid_caps_and_disabled_module() {
    let cfg = SpMcpConfig {
        attachments_enabled: true,
        ..Default::default()
    };
    let s = sp_api_rust::modules::mcp::AttachmentMcpSettings::from_config(&cfg);
    assert!(s.validate(10_485_760, false).is_err());
    assert!(s.validate(10_485_760, true).is_ok());

    let mut bad_low = s.clone();
    bad_low.max_inline_read_bytes = 512;
    assert!(bad_low.validate(10_485_760, true).is_err());

    let mut bad_high = s;
    bad_high.max_inline_upload_bytes = 20_000_000;
    assert!(bad_high.validate(10_485_760, true).is_err());
}

#[test]
fn base64_encode_decode_roundtrip() {
    let raw = b"hello world\x00\xff";
    let b64 = encode_base64(raw);
    assert_eq!(decode_bounded(&b64, 64).unwrap(), raw);
}

#[tokio::test]
async fn tools_list_and_stdio_and_rate_limit_work_for_attachment_tools() {
    use sp_api_rust::modules::mcp::stdio::serve;
    use std::io::Cursor;

    let fixture: Value = serde_json::from_str(FIXTURE_JSON).expect("parse fixture");
    let mut env = VectorEnv::new(fixture);
    env.mcp_settings.rate_limit_per_minute = 2;
    let clock = env.clock.clone();
    let att_rt = Arc::new(
        AttachmentRuntime::new(env.att_settings.clone(), env.storage.clone())
            .with_direct_driver(VectorEnv::make_driver(
                env.storage.clone(),
                &env.direct_disks,
            ))
            .with_clock(Arc::new(move || clock.load(Ordering::SeqCst))),
    );
    let mcp_rt = McpRuntime::new(env.mcp_settings.clone(), env.record_cfg.clone())
        .with_attachments(att_rt.clone());
    let server = McpServer::new(&env.service, &mcp_rt, false);
    let caller = env.caller();

    // tools/list includes all 10 attachment tools when SP_MCP_ATTACHMENTS=true
    let list_req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
    let list_out = server
        .handle_body(list_req.to_string().as_bytes(), &caller)
        .await;
    let names: Vec<String> = list_out.body.unwrap()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    for expected in [
        "attachment_list",
        "attachment_get",
        "attachment_read",
        "attachment_upload",
        "attachment_create_upload_url",
        "attachment_complete_upload",
        "attachment_folder_list",
        "attachment_folder_create",
        "attachment_move",
        "attachment_delete",
    ] {
        assert!(names.contains(&expected.to_owned()), "missing {expected}");
    }

    // stdio transport roundtrip: upload then read
    let upload_line = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "attachment_upload",
            "arguments": {
                "file_name": "hello.txt",
                "content_base64": encode_base64(b"hi from stdio"),
            }
        }
    });
    let mut out = Vec::new();
    serve(
        &server,
        &caller,
        Cursor::new(format!("{upload_line}\n").into_bytes()),
        &mut out,
        64 * 1024,
    )
    .await
    .unwrap();
    let resp: Value = serde_json::from_slice(&out).unwrap();
    let uploaded_id = resp["result"]["structuredContent"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3rd request hits rate_limit_per_minute = 2 (HTTP 429)
    let read_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "attachment_get",
            "arguments": { "id": uploaded_id }
        }
    });
    let rate_out = server
        .handle_body(read_req.to_string().as_bytes(), &caller)
        .await;
    assert_eq!(rate_out.status, 429);

    // Off by default: tools absent from tools/list
    let mut off_settings = env.mcp_settings.clone();
    off_settings.attachments.enabled = false;
    let off_rt = McpRuntime::new(off_settings, env.record_cfg.clone()).with_attachments(att_rt);
    let off_server = McpServer::new(&env.service, &off_rt, false);
    let off_list = off_server
        .handle_body(list_req.to_string().as_bytes(), &caller)
        .await;
    let off_names: Vec<String> = off_list.body.unwrap()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(!off_names.iter().any(|n| n.starts_with("attachment_")));
}

/// SPAPI-177: attachment tools run in the tenant picked from the principal's granted set.
#[laravel::test]
async fn attachment_tools_run_in_the_selected_tenant() {
    let fixture: Value = serde_json::from_str(FIXTURE_JSON).expect("parse fixture");
    let env = VectorEnv::new(fixture);
    let att_rt = Arc::new(AttachmentRuntime::new(
        env.att_settings.clone(),
        env.storage.clone(),
    ));
    let mcp_rt =
        McpRuntime::new(env.mcp_settings.clone(), env.record_cfg.clone()).with_attachments(att_rt);
    let server = McpServer::new(&env.service, &mcp_rt, false);
    let principal = McpPrincipal::new([
        "mcp:read",
        "mcp:write",
        "attachment:read",
        "attachment:write",
    ])
    .tenants([
        McpTenant::new("tenant-a", "Alpha"),
        McpTenant::new("tenant-b", "Beta"),
    ]);
    let caller = McpCaller::new(Some(AuthenticatedPrincipal { id: "7".to_owned() }), None)
        .with_scopes(Some(principal));
    let send = async |tool: &str, args: Value| {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": args}});
        server
            .handle_body(body.to_string().as_bytes(), &caller)
            .await
            .body
            .unwrap_or(Value::Null)
    };

    let none = send("attachment_list", json!({})).await;
    assert_eq!(none["error"]["code"], -32001, "{none}");
    let uploaded = send(
        "attachment_upload",
        json!({"tenantId": "Alpha", "file_name": "a.txt", "content_base64": "aGVsbG8="}),
    )
    .await;
    let id = uploaded["result"]["structuredContent"]["id"].clone();
    assert!(id.is_string(), "{uploaded}");
    let own = send("attachment_get", json!({"tenantId": "tenant-a", "id": id})).await;
    assert!(own["result"]["isError"].is_null(), "{own}");
    let other = send("attachment_get", json!({"tenantId": "Beta", "id": id})).await;
    assert_eq!(other["result"]["isError"], true, "{other}");
}

const MINE: &str = "11111111-1111-4111-8111-111111111111";
const THEIRS: &str = "22222222-2222-4222-8222-222222222222";

/// Two attachments of tenant-a, `MINE` and `THEIRS`, each with a file and a link.
async fn managed(env: &mut VectorEnv) -> Arc<AttachmentRuntime> {
    env.granted = vec![Action::Read, Action::Create, Action::Update, Action::Delete];
    env.rebuild_service();
    let mut opts = WriteOptions::trusted();
    opts.tenant_enabled = true;
    opts.tenant_id = Some("tenant-a".to_owned());
    for (id, owner) in [(MINE, "7"), (THEIRS, "8")] {
        env.storage
            .put("local", id, Bytes::from_static(b"x"), None)
            .await
            .unwrap();
        let row = json!({"id": id, "tenant_id": "tenant-a", "disk": "local", "path": id,
            "filename": "a.txt", "mime_type": "text/plain", "size": 1, "visibility": "private"});
        // `created_by` is stamped from the actor; a table without the column ignores it.
        opts.actor_id = Some(owner.to_owned());
        env.service
            .create(SP_ATTACHMENTS, row, &opts)
            .await
            .expect("insert attachment");
        env.service
            .create(
                SP_ATTACHMENT_LINKS,
                json!({"attachment_id": id, "record_type": "orders", "record_id": owner}),
                &opts,
            )
            .await
            .expect("insert link");
    }
    Arc::new(AttachmentRuntime::new(
        env.att_settings.clone(),
        env.storage.clone(),
    ))
}

async fn link_count(env: &VectorEnv, attachment: &str) -> usize {
    let mut opts = WriteOptions::trusted();
    opts.tenant_enabled = true;
    opts.tenant_id = Some("tenant-a".to_owned());
    env.service
        .list(
            SP_ATTACHMENT_LINKS,
            &[("attachment_id", &format!("eq.{attachment}"))],
            &opts,
            &Default::default(),
        )
        .await
        .unwrap()
        .rows
        .len()
}

#[tokio::test]
async fn attachment_delete_removes_the_links() {
    let mut env = VectorEnv::new(serde_json::from_str(FIXTURE_JSON).unwrap());
    let rt = managed(&mut env).await;
    let out = env
        .call_tool(&rt, "attachment_delete", json!({"id": MINE}))
        .await;
    assert_eq!(out["result"]["structuredContent"]["deleted"], true, "{out}");
    assert_eq!(link_count(&env, MINE).await, 0);
    assert_eq!(link_count(&env, THEIRS).await, 1);
}

#[tokio::test]
async fn attachment_delete_trashes_with_soft_deletes_and_keeps_links() {
    let mut env = VectorEnv::new(serde_json::from_str(FIXTURE_JSON).unwrap());
    let mut table = attachment_tables_with(Some("tenant_id"), true)[0].clone();
    table.mcp = Some(true);
    table.mcp_attachment_tools = None;
    table.userstamps = false;
    table.owner_column = None;
    table.columns.retain(|name, _| name != "created_by");
    env.sp_attachments_schema = table;
    let rt = managed(&mut env).await;
    let out = env
        .call_tool(&rt, "attachment_delete", json!({"id": MINE}))
        .await;
    assert_eq!(out["result"]["structuredContent"]["deleted"], true, "{out}");
    assert_eq!(link_count(&env, MINE).await, 1);
    let again = env
        .call_tool(&rt, "attachment_delete", json!({"id": MINE}))
        .await;
    assert_eq!(
        again["result"]["content"][0]["text"], "Attachment not found",
        "{again}"
    );
}

#[tokio::test]
async fn attachment_move_and_delete_stay_in_the_callers_own_records() {
    let mut env = VectorEnv::new(serde_json::from_str(FIXTURE_JSON).unwrap());
    let table = attachment_tables(Some("tenant_id"))[0].clone();
    env.sp_attachments_schema.owner_column = Some("created_by".to_owned());
    env.sp_attachments_schema
        .columns
        .insert("created_by".to_owned(), table.columns["created_by"].clone());
    env.view_own = true;
    let rt = managed(&mut env).await;
    for (tool, args) in [
        ("attachment_delete", json!({"id": THEIRS})),
        ("attachment_move", json!({"id": THEIRS, "folder_id": null})),
    ] {
        let out = env.call_tool(&rt, tool, args).await;
        assert_eq!(
            out["result"]["content"][0]["text"], "Attachment not found",
            "{tool}: {out}"
        );
    }
    let out = env
        .call_tool(&rt, "attachment_delete", json!({"id": MINE}))
        .await;
    assert_eq!(out["result"]["structuredContent"]["deleted"], true, "{out}");
    assert_eq!(link_count(&env, THEIRS).await, 1);
}

const FOLDER: &str = "70000000-0000-4000-8000-000000000001";
const RIVAL: &str = "33333333-3333-4333-8333-333333333333";

/// Storage on which another upload of `a.txt` lands while the caller's file is being stored.
struct Rival {
    inner: Arc<InMemoryStorage>,
    records: InMemoryRecordStore,
    schema: TableSchema,
}

impl AttachmentStorage for Rival {
    fn put<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        data: Bytes,
        content_type: Option<&'a str>,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let service =
                VectorEnv::build_service(&self.schema, &[], false, "7", self.records.clone());
            let mut opts = WriteOptions::trusted();
            opts.tenant_enabled = true;
            opts.tenant_id = Some("tenant-a".to_owned());
            let row = json!({"id": RIVAL, "tenant_id": "tenant-a", "folder_id": FOLDER,
                "disk": "local", "path": "rival", "filename": "a.txt",
                "mime_type": "text/plain", "size": 1, "visibility": "private"});
            service
                .create(SP_ATTACHMENTS, row, &opts)
                .await
                .expect("insert rival");
            self.inner.put(disk, key, data, content_type).await
        })
    }
    fn get<'a>(&'a self, disk: &'a str, key: &'a str, max: u64) -> StorageFuture<'a, Bytes> {
        self.inner.get(disk, key, max)
    }
    fn read_prefix<'a>(
        &'a self,
        disk: &'a str,
        key: &'a str,
        n: usize,
    ) -> StorageFuture<'a, Bytes> {
        self.inner.read_prefix(disk, key, n)
    }
    fn head<'a>(&'a self, disk: &'a str, key: &'a str) -> StorageFuture<'a, Option<ObjectMeta>> {
        self.inner.head(disk, key)
    }
    fn delete<'a>(&'a self, disk: &'a str, key: &'a str) -> StorageFuture<'a, ()> {
        self.inner.delete(disk, key)
    }
}

#[tokio::test]
async fn attachment_folder_replace_keeps_a_copy_stored_meanwhile() {
    let mut env = VectorEnv::new(serde_json::from_str(FIXTURE_JSON).unwrap());
    managed(&mut env).await;
    let mut opts = WriteOptions::trusted();
    opts.tenant_enabled = true;
    opts.tenant_id = Some("tenant-a".to_owned());
    env.service
        .create(
            SP_ATTACHMENT_FOLDERS,
            json!({"id": FOLDER, "tenant_id": "tenant-a", "name": "Spec",
                "scope": "internal", "visibility": "private"}),
            &opts,
        )
        .await
        .unwrap();
    let old = "44444444-4444-4444-8444-444444444444";
    env.service
        .create(
            SP_ATTACHMENTS,
            json!({"id": old, "tenant_id": "tenant-a", "folder_id": FOLDER, "disk": "local",
                "path": "old", "filename": "a.txt", "mime_type": "text/plain", "size": 1,
                "visibility": "private"}),
            &opts,
        )
        .await
        .unwrap();
    let rt = Arc::new(AttachmentRuntime::new(
        env.att_settings.clone(),
        Arc::new(Rival {
            inner: env.storage.clone(),
            records: env.service.store().clone(),
            schema: env.sp_attachments_schema.clone(),
        }),
    ));
    let out = env
        .call_tool(
            &rt,
            "attachment_upload",
            json!({"file_name": "a.txt", "content_base64": "aGVsbG8=",
                "folder_id": FOLDER, "replace_old": true}),
        )
        .await;
    assert!(out["result"]["isError"].is_null(), "{out}");
    let left = env
        .service
        .list(
            SP_ATTACHMENTS,
            &[("folder_id", &format!("eq.{FOLDER}"))],
            &opts,
            &Default::default(),
        )
        .await
        .unwrap()
        .rows;
    let ids: Vec<&str> = left.iter().filter_map(|r| r["id"].as_str()).collect();
    assert!(
        !ids.contains(&old),
        "the older copy must be replaced: {ids:?}"
    );
    assert!(
        ids.contains(&RIVAL),
        "a copy stored meanwhile must stay: {ids:?}"
    );
}

/// Refuses unlinking from the record `locked` while `on`.
struct Lock {
    on: std::sync::atomic::AtomicBool,
}

impl AttachmentAuthorizer for Lock {
    fn authorize(&self, access: &AttachmentAccess<'_>) -> bool {
        !(self.on.load(Ordering::SeqCst)
            && access.action == TargetAction::Unlink
            && access.record_id == "locked")
    }
}

#[tokio::test]
async fn attachment_delete_needs_unlink_access_to_every_linked_record() {
    let mut env = VectorEnv::new(serde_json::from_str(FIXTURE_JSON).unwrap());
    managed(&mut env).await;
    let mut opts = WriteOptions::trusted();
    opts.tenant_enabled = true;
    opts.tenant_id = Some("tenant-a".to_owned());
    env.service
        .create(
            SP_ATTACHMENT_LINKS,
            json!({"attachment_id": MINE, "record_type": "orders", "record_id": "locked"}),
            &opts,
        )
        .await
        .unwrap();
    let lock = Arc::new(Lock {
        on: std::sync::atomic::AtomicBool::new(true),
    });
    let rt = Arc::new(
        AttachmentRuntime::new(env.att_settings.clone(), env.storage.clone())
            .with_authorizer(lock.clone()),
    );
    let out = env
        .call_tool(&rt, "attachment_delete", json!({"id": MINE}))
        .await;
    assert_eq!(
        out["error"]["message"], "Forbidden: no unlink access to a linked record",
        "{out}"
    );
    assert_eq!(link_count(&env, MINE).await, 2);
    lock.on.store(false, Ordering::SeqCst);
    let out = env
        .call_tool(&rt, "attachment_delete", json!({"id": MINE}))
        .await;
    assert_eq!(out["result"]["structuredContent"]["deleted"], true, "{out}");
}

/// The built-in attachment table as a host overrides it to keep the deleter (SPAPI-184).
fn trashing_table_with_deleter() -> TableSchema {
    let mut table = attachment_tables_with(Some("tenant_id"), true)[0]
        .clone()
        .deleted_by_column(ColumnDef::new("deleted_by_id", ColumnType::String));
    table.mcp = Some(true);
    table.mcp_attachment_tools = None;
    table.owner_column = None;
    table.columns.retain(|name, _| name != "created_by");
    table
}

async fn trashed_by(env: &VectorEnv, id: &str) -> Value {
    let mut opts = WriteOptions::trusted();
    opts.tenant_enabled = true;
    opts.tenant_id = Some("tenant-a".to_owned());
    env.service
        .show(SP_ATTACHMENTS, &json!(id), &opts, true)
        .await
        .unwrap()["deleted_by_id"]
        .clone()
}

#[tokio::test]
async fn attachment_delete_records_who_trashed_the_file() {
    let mut env = VectorEnv::new(serde_json::from_str(FIXTURE_JSON).unwrap());
    env.sp_attachments_schema = trashing_table_with_deleter();
    let rt = managed(&mut env).await;
    let out = env
        .call_tool(&rt, "attachment_delete", json!({"id": MINE}))
        .await;
    assert_eq!(out["result"]["structuredContent"]["deleted"], true, "{out}");
    assert_eq!(trashed_by(&env, MINE).await, "7");
}

#[tokio::test]
async fn attachment_folder_replace_old_records_who_trashed_the_copy() {
    let mut env = VectorEnv::new(serde_json::from_str(FIXTURE_JSON).unwrap());
    env.sp_attachments_schema = trashing_table_with_deleter();
    let rt = managed(&mut env).await;
    let upload = json!({"file_name": "a.txt", "content_base64": "aGVsbG8=",
        "folder_id": FOLDER, "replace_old": true});
    let mut opts = WriteOptions::trusted();
    opts.tenant_enabled = true;
    opts.tenant_id = Some("tenant-a".to_owned());
    env.service
        .create(
            SP_ATTACHMENT_FOLDERS,
            json!({"id": FOLDER, "name": "docs", "scope": "internal", "visibility": "private"}),
            &opts,
        )
        .await
        .unwrap();
    let first = env
        .call_tool(&rt, "attachment_upload", upload.clone())
        .await;
    let old = first["result"]["structuredContent"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{first}"))
        .to_owned();
    let second = env.call_tool(&rt, "attachment_upload", upload).await;
    assert!(second["result"]["isError"].is_null(), "{second}");
    assert_eq!(trashed_by(&env, &old).await, "7");
}
