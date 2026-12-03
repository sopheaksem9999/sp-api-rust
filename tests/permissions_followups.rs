//! SPAPI-70: PHP `Role` model rules on the built-in `sp_roles` table (default guard, unique
//! slug key, system roles cannot be deleted) and the permission-cache flush after any
//! committed role / permission write.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use serde_json::{Value, json};
use sp_api_rust::auth::{
    AccessControl, BoxFuture, PermissionService, PermissionStore, RolePermissionMap, builtin,
};
use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
use sp_api_rust::crud::validation::WriteOptions;
use sp_api_rust::error::SpApiError;
use sp_api_rust::schema::{ColumnDef, ColumnType, IdType, TableRegistry, TableSchema};

fn service(tenant: Option<&str>) -> RecordService<InMemoryRecordStore> {
    let mut registry = TableRegistry::default();
    for table in builtin::permission_tables(IdType::Integer, tenant) {
        registry.register_table(table);
    }
    registry.register_table(
        TableSchema::new("notes")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String)),
    );
    RecordService::new(InMemoryRecordStore::new(), registry)
}

fn trusted() -> WriteOptions {
    WriteOptions::trusted()
}

fn tenant_opts(tenant: &str) -> WriteOptions {
    WriteOptions {
        tenant_enabled: true,
        tenant_id: Some(tenant.to_owned()),
        ..WriteOptions::trusted()
    }
}

#[tokio::test]
async fn role_create_defaults_guard_name_to_api_and_keeps_an_explicit_one() {
    let service = service(None);
    let role = service
        .create("sp_roles", json!({"name": "Editor"}), &trusted())
        .await
        .unwrap();
    assert_eq!(role["guard_name"], "api");
    let role = service
        .create(
            "sp_roles",
            json!({"name": "Web", "guard_name": "web"}),
            &trusted(),
        )
        .await
        .unwrap();
    assert_eq!(role["guard_name"], "web");
}

#[tokio::test]
async fn role_create_generates_a_unique_slug_key() {
    let service = service(None);
    let a = service
        .create("sp_roles", json!({"name": "Super Admin"}), &trusted())
        .await
        .unwrap();
    assert_eq!(a["key"], "super-admin");
    let b = service
        .create("sp_roles", json!({"name": "Super Admin"}), &trusted())
        .await
        .unwrap();
    assert_eq!(b["key"], "super-admin-1");
    let c = service
        .create("sp_roles", json!({"name": "super admin"}), &trusted())
        .await
        .unwrap();
    assert_eq!(c["key"], "super-admin-2");
    let explicit = service
        .create(
            "sp_roles",
            json!({"name": "X", "key": "custom-key"}),
            &trusted(),
        )
        .await
        .unwrap();
    assert_eq!(explicit["key"], "custom-key", "an explicit key is kept");
}

#[tokio::test]
async fn role_slug_is_unique_per_tenant_only() {
    let service = service(Some("tenant_id"));
    let a = service
        .create("sp_roles", json!({"name": "Clerk"}), &tenant_opts("t-1"))
        .await
        .unwrap();
    let b = service
        .create("sp_roles", json!({"name": "Clerk"}), &tenant_opts("t-2"))
        .await
        .unwrap();
    let c = service
        .create("sp_roles", json!({"name": "Clerk"}), &tenant_opts("t-1"))
        .await
        .unwrap();
    assert_eq!(a["key"], "clerk");
    assert_eq!(b["key"], "clerk", "another tenant may reuse the slug");
    assert_eq!(c["key"], "clerk-1");
}

#[tokio::test]
async fn system_roles_cannot_be_deleted_but_others_can() {
    let service = service(None);
    let system = service
        .create(
            "sp_roles",
            json!({"name": "superadmin", "is_system": true}),
            &trusted(),
        )
        .await
        .unwrap();
    let plain = service
        .create("sp_roles", json!({"name": "temp"}), &trusted())
        .await
        .unwrap();

    let err = service
        .delete("sp_roles", &system["id"], &trusted(), None)
        .await
        .expect_err("system role is protected");
    assert_eq!(err.status_code(), 403);
    assert!(err.to_string().contains("superadmin"), "{err}");
    service
        .show("sp_roles", &system["id"], &trusted(), false)
        .await
        .expect("still there");

    service
        .delete("sp_roles", &plain["id"], &trusted(), None)
        .await
        .expect("non-system role deletes");
}

/// A store that cannot track changes: `version()` is constant, so only an explicit flush
/// drops the service cache.
struct UntrackedStore {
    roles: RwLock<RolePermissionMap>,
}

impl PermissionStore for UntrackedStore {
    fn role_permissions(&self) -> BoxFuture<'_, Result<RolePermissionMap, SpApiError>> {
        let roles = self.roles.read().unwrap().clone();
        Box::pin(async move { Ok(roles) })
    }
    fn principal_roles<'a>(
        &'a self,
        _id: &'a str,
        _tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
        Box::pin(async { Ok(vec!["editor".to_owned()]) })
    }
    fn principal_permissions<'a>(
        &'a self,
        _id: &'a str,
        _tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn version(&self) -> u64 {
        0
    }
}

async fn can_view(permissions: &PermissionService) -> bool {
    permissions
        .has_any("u-1", None, &["view:note".to_owned()])
        .await
        .unwrap()
}

fn grant_view(store: &UntrackedStore, on: bool) {
    let mut roles = BTreeMap::new();
    roles.insert(
        "editor".to_owned(),
        if on {
            BTreeSet::from(["view:note".to_owned()])
        } else {
            BTreeSet::new()
        },
    );
    *store.roles.write().unwrap() = roles;
}

#[tokio::test]
async fn committed_role_and_permission_writes_flush_the_permission_cache() {
    let store = Arc::new(UntrackedStore {
        roles: RwLock::default(),
    });
    let permissions = PermissionService::new(store.clone());
    let service = service(None)
        .with_access_control(AccessControl::new().with_permission_service(permissions.clone()));

    // Warm the cache with "no grant", then change the grants behind the service's back.
    assert!(!can_view(&permissions).await);
    grant_view(&store, true);
    assert!(
        !can_view(&permissions).await,
        "cache still serves the old set"
    );

    // A write to an unrelated table leaves the cache alone.
    service
        .create("notes", json!({"title": "x"}), &trusted())
        .await
        .unwrap();
    assert!(!can_view(&permissions).await);

    // A role create flushes it (PHP `Role::saved`).
    let role = service
        .create("sp_roles", json!({"name": "Editor"}), &trusted())
        .await
        .unwrap();
    assert!(can_view(&permissions).await, "role save flushed the cache");

    // A role update flushes it.
    grant_view(&store, false);
    assert!(can_view(&permissions).await, "stale until a role write");
    service
        .patch(
            "sp_roles",
            &role["id"],
            json!({"description": "d"}),
            &trusted(),
            None,
        )
        .await
        .unwrap();
    assert!(
        !can_view(&permissions).await,
        "role update flushed the cache"
    );

    // A role delete flushes it (PHP `Role::deleted`).
    grant_view(&store, true);
    service
        .delete("sp_roles", &role["id"], &trusted(), None)
        .await
        .unwrap();
    assert!(
        can_view(&permissions).await,
        "role delete flushed the cache"
    );

    // A permission write flushes it too.
    grant_view(&store, false);
    assert!(
        can_view(&permissions).await,
        "stale until a permission write"
    );
    service
        .create(
            "sp_permissions",
            json!({"name": "view:note", "guard_name": "api"}),
            &trusted(),
        )
        .await
        .unwrap();
    assert!(
        !can_view(&permissions).await,
        "permission write flushed the cache"
    );
}

/// Fails after the transaction opened and the row was inserted: a real rollback.
struct FailAfterCreate;

impl sp_api_rust::triggers::RecordTrigger for FailAfterCreate {
    fn after_create<'a>(
        &'a self,
        _table: &'a str,
        _record: &'a Value,
    ) -> sp_api_rust::triggers::TriggerFuture<'a> {
        Box::pin(async {
            Err(SpApiError::new(
                500,
                sp_api_rust::error::HttpErrorCode::InternalServerError,
                "boom",
            ))
        })
    }
}

#[tokio::test]
async fn a_rolled_back_role_write_does_not_flush() {
    let store = Arc::new(UntrackedStore {
        roles: RwLock::default(),
    });
    let permissions = PermissionService::new(store.clone());
    let mut service = service(None)
        .with_access_control(AccessControl::new().with_permission_service(permissions.clone()));
    service.register_trigger("sp_roles", Arc::new(FailAfterCreate));
    assert!(!can_view(&permissions).await);
    grant_view(&store, true);
    let _ = service
        .create("sp_roles", json!({"name": "Editor"}), &trusted())
        .await
        .expect_err("trigger fails after the insert");
    assert_eq!(service.store().count("sp_roles").await, 0, "rolled back");
    assert!(
        !can_view(&permissions).await,
        "nothing committed, cache kept"
    );
}

#[cfg(feature = "permissions")]
#[laravel::test]
async fn the_registry_instance_lists_the_built_in_tables() {
    use laravel::container::Inject;
    use laravel::testing::prelude::*;
    use sp_api_rust::envelope::ApiResponse;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::{SpApiRegistry, SpApiRustServiceProvider, SpRecordConfig};

    async fn names(reg: Inject<SpApiRegistry>) -> ApiResponse<Value> {
        ApiResponse::ok(
            json!({
                "names": reg.table_names(),
                "has_roles": reg.table_registry().get("sp_roles").is_ok(),
            }),
            "req-1",
        )
    }

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                reg.register_table(TableSchema::new("notes").auth_read(false));
            }));
        })
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| {
                route.get("/_test/names", names);
                register_api_routes(route, &cfg);
            });
        })
        .create();
    let body = app.get("/_test/names").await.json();
    let names = body["data"]["names"].as_array().unwrap();
    assert!(names.iter().any(|n| n == "notes"));
    assert!(names.iter().any(|n| n == "sp_roles"), "{body}");
    assert!(names.iter().any(|n| n == "sp_permissions"), "{body}");
    assert_eq!(body["data"]["has_roles"], true);
}

// ---------------------------------------------------------------------------
// Minors: read checks on relation targets, mixed bulk upsert, bulk update oracle
// ---------------------------------------------------------------------------

use sp_api_rust::crud::service::ListOptions;
use sp_api_rust::schema::{RelationDef, RelationKind};

fn docs() -> TableSchema {
    TableSchema::new("docs")
        .pms_name("doc")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String))
        .relation(RelationDef::new(
            "comments",
            RelationKind::HasMany,
            "comments",
            "doc_id",
            "id",
        ))
}

fn comments(can_read: bool) -> TableSchema {
    TableSchema::new("comments")
        .pms_name("comment")
        .can_read(can_read)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("doc_id", ColumnType::Integer))
        .column(ColumnDef::new("body", ColumnType::String))
}

fn reader_service(comments_can_read: bool, grants: &[&str]) -> RecordService<InMemoryRecordStore> {
    let store = Arc::new(sp_api_rust::auth::InMemoryPermissionStore::new());
    for grant in grants {
        store.give_permission("u-1", *grant);
    }
    let mut registry = TableRegistry::default();
    registry.register_table(docs());
    registry.register_table(comments(comments_can_read));
    RecordService::new(InMemoryRecordStore::new(), registry).with_access_control(
        AccessControl::new().with_permission_service(PermissionService::new(store)),
    )
}

fn caller() -> WriteOptions {
    WriteOptions {
        actor_id: Some("u-1".to_owned()),
        ..WriteOptions::default()
    }
}

#[tokio::test]
async fn a_relation_filter_needs_read_on_the_target_table() {
    let params = [("comments.body", "eq.secret")];
    let list = ListOptions::default();

    let denied = reader_service(true, &["view:doc"])
        .list("docs", &params, &caller(), &list)
        .await
        .expect_err("no view:comment");
    assert_eq!(denied.status_code(), 403, "{denied}");

    // Past the read check the in-memory store cannot evaluate relation filters (a SQL store
    // can): anything but the 403 shows the check passed.
    let allowed = reader_service(true, &["view:doc", "view:comment"])
        .list("docs", &params, &caller(), &list)
        .await
        .expect_err("the in-memory store has no relation filters");
    assert_eq!(allowed.status_code(), 422, "{allowed}");
}

#[tokio::test]
async fn includes_and_relation_filters_refuse_a_table_whose_reads_are_disabled() {
    let list = ListOptions::default();
    let service = reader_service(false, &["view:doc", "view:comment"]);

    let include = service
        .list("docs", &[("select", "*,comments(*)")], &caller(), &list)
        .await
        .expect_err("can_read is off on comments");
    assert_eq!(include.status_code(), 403, "{include}");

    let filter = service
        .list("docs", &[("comments.body", "eq.x")], &caller(), &list)
        .await
        .expect_err("can_read is off on comments");
    assert_eq!(filter.status_code(), 403, "{filter}");

    // A trusted call (seeders, jobs) is unaffected.
    service
        .list(
            "docs",
            &[("select", "*,comments(*)")],
            &WriteOptions::trusted(),
            &list,
        )
        .await
        .expect("trusted");
}

#[tokio::test]
async fn a_mixed_bulk_upsert_respects_can_upsert() {
    use sp_api_rust::modules::bulk::BulkService;

    let mut registry = TableRegistry::default();
    registry.register_table(
        TableSchema::new("things")
            .can_upsert(false)
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("name", ColumnType::String)),
    );
    let service = RecordService::new(InMemoryRecordStore::new(), registry);
    let bulk = BulkService::new(&service, 100);
    let err = bulk
        .mixed(
            "things",
            json!([{"operation": "create", "name": "a"}, {"operation": "upsert", "id": 1, "name": "b"}]),
            &WriteOptions::trusted(),
        )
        .await
        .expect_err("upsert is disabled on this table");
    assert_eq!(err.status_code(), 404, "{err}");
    assert_eq!(
        service.store().count("things").await,
        0,
        "the whole batch is refused"
    );
}

#[tokio::test]
async fn bulk_update_does_not_tell_a_foreign_row_from_a_missing_one() {
    use sp_api_rust::modules::bulk::BulkService;

    let store = Arc::new(sp_api_rust::auth::InMemoryPermissionStore::new());
    store.give_permission("u-1", "viewOwn:task");
    let mut registry = TableRegistry::default();
    registry.register_table(
        TableSchema::new("tasks")
            .pms_name("task")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String))
            .column(ColumnDef::new("created_by_id", ColumnType::String)),
    );
    let service = RecordService::new(InMemoryRecordStore::new(), registry).with_access_control(
        AccessControl::new().with_permission_service(PermissionService::new(store)),
    );
    let theirs = service
        .create(
            "tasks",
            json!({"title": "theirs"}),
            &WriteOptions {
                actor_id: Some("u-2".to_owned()),
                ..WriteOptions::trusted()
            },
        )
        .await
        .unwrap();
    let bulk = BulkService::new(&service, 100);
    let probe = |id: Value| {
        let bulk = &bulk;
        let opts = caller();
        async move {
            bulk.update("tasks", json!([{"id": id, "title": "x"}]), &opts)
                .await
                .expect_err("not reachable")
        }
    };
    let foreign = probe(theirs["id"].clone()).await;
    let missing = probe(json!(9999)).await;
    assert_eq!(foreign.status_code(), missing.status_code());
    // Only the echoed id differs: the same message shape, no extra signal.
    assert_eq!(
        foreign.to_string().replace(&theirs["id"].to_string(), "N"),
        missing.to_string().replace("9999", "N")
    );
}

#[test]
fn transaction_statement_is_local_even_for_an_off_context() {
    use sp_api_rust::http::middleware::pg_tenant::{
        PgTenantContext, PgTenantContextMode, tenant_context_statement,
    };
    // `off` never yields a context from the middleware; a hand-built one still gets the
    // transaction-local statement, so a store cannot run a query without a tenant setting.
    let context = PgTenantContext {
        mode: PgTenantContextMode::Off,
        tenant_id: Some("t-1".to_owned()),
        statement: tenant_context_statement(PgTenantContextMode::Session, Some("t-1")).unwrap(),
    };
    let statement = context.transaction_statement();
    assert!(statement.sql.ends_with("true)"), "{}", statement.sql);
    assert_eq!(context.reset_statement(), None);
}

// ---------------------------------------------------------------------------
// Review fixes
// ---------------------------------------------------------------------------

/// A store whose role read can be paused mid-flight.
struct GatedStore {
    roles: RwLock<RolePermissionMap>,
    gated: std::sync::atomic::AtomicBool,
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl PermissionStore for GatedStore {
    fn role_permissions(&self) -> BoxFuture<'_, Result<RolePermissionMap, SpApiError>> {
        let snapshot = self.roles.read().unwrap().clone();
        Box::pin(async move {
            if self.gated.load(std::sync::atomic::Ordering::SeqCst) {
                self.started.notify_one();
                self.release.notified().await;
            }
            Ok(snapshot)
        })
    }
    fn principal_roles<'a>(
        &'a self,
        _id: &'a str,
        _tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
        Box::pin(async { Ok(vec!["editor".to_owned()]) })
    }
    fn principal_permissions<'a>(
        &'a self,
        _id: &'a str,
        _tenant: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, SpApiError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn version(&self) -> u64 {
        0
    }
}

#[tokio::test]
async fn a_load_in_flight_during_a_flush_is_not_cached() {
    let mut roles = BTreeMap::new();
    roles.insert(
        "editor".to_owned(),
        BTreeSet::from(["view:note".to_owned()]),
    );
    let store = Arc::new(GatedStore {
        roles: RwLock::new(roles),
        gated: std::sync::atomic::AtomicBool::new(true),
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    let permissions = PermissionService::new(store.clone());

    let loader = permissions.clone();
    let load = tokio::spawn(async move { can_view(&loader).await });
    store.started.notified().await;

    // The revoke commits and flushes while the load still holds the old snapshot.
    store.roles.write().unwrap().clear();
    store
        .gated
        .store(false, std::sync::atomic::Ordering::SeqCst);
    permissions.flush();
    store.release.notify_one();
    assert!(load.await.unwrap(), "the in-flight request saw the old set");

    assert!(
        !can_view(&permissions).await,
        "the stale result must not have been cached after the flush"
    );
}

#[tokio::test]
async fn relation_target_read_is_checked_before_any_filter_or_include_shape_error() {
    let list = ListOptions::default();
    let service = reader_service(true, &["view:doc"]);
    for params in [
        vec![("comments.no_such_column", "eq.x")],
        vec![("comments.body", "eq.x"), ("comments.also_missing", "eq.y")],
        vec![("select", "*,comments(no_such_column)")],
    ] {
        let err = service
            .list("docs", &params, &caller(), &list)
            .await
            .expect_err("no view:comment");
        assert_eq!(err.status_code(), 403, "{params:?}: {err}");
    }
}

#[tokio::test]
async fn system_role_403_comes_before_the_if_match_check() {
    let service = service(None);
    let system = service
        .create(
            "sp_roles",
            json!({"name": "root", "is_system": true}),
            &trusted(),
        )
        .await
        .unwrap();
    let err = service
        .delete("sp_roles", &system["id"], &trusted(), Some("\"99\""))
        .await
        .expect_err("protected");
    assert_eq!(err.status_code(), 403, "{err}");
}

#[tokio::test]
async fn an_empty_slug_is_an_empty_key_like_php() {
    let service = service(None);
    let a = service
        .create("sp_roles", json!({"name": "!!!"}), &trusted())
        .await
        .unwrap();
    assert_eq!(a["key"], "");
    let b = service
        .create("sp_roles", json!({"name": "???"}), &trusted())
        .await
        .unwrap();
    assert_eq!(b["key"], "-1");
}

#[tokio::test]
async fn many_same_name_roles_get_consecutive_suffixes() {
    let service = service(None);
    let mut keys = Vec::new();
    for _ in 0..6 {
        let role = service
            .create("sp_roles", json!({"name": "Ops"}), &trusted())
            .await
            .unwrap();
        keys.push(role["key"].as_str().unwrap().to_owned());
    }
    assert_eq!(keys, ["ops", "ops-1", "ops-2", "ops-3", "ops-4", "ops-5"]);
}

#[cfg(feature = "permissions")]
#[laravel::test]
async fn only_update_role_may_flip_is_system_on_a_system_role() {
    use laravel::testing::prelude::*;
    use sp_api_rust::auth::AuthenticatedPrincipal;
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

    struct Auth;
    impl laravel::http::Middleware for Auth {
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

    let store = Arc::new(sp_api_rust::auth::InMemoryPermissionStore::new());
    store.give_permission("admin", "update:role");
    store.give_permission("admin", "delete:role");
    store.give_permission("admin", "create:role");
    store.give_permission("viewer", "view:role");
    let access = AccessControl::new().with_permission_service(PermissionService::new(store));
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(move |providers| {
            providers.add(SpApiRustServiceProvider::new(move |reg| {
                reg.access_control(access.clone());
            }));
        })
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(Auth);
            middleware.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| register_api_routes(route, &cfg));
        })
        .create();

    let created = app
        .post("/api/v1/sp_roles")
        .header("X-Test-Principal", "admin")
        .json(json!({"name": "Root", "is_system": true}))
        .await;
    created.assert_status(201);
    let id = created.json()["data"]["id"].as_i64().unwrap();

    // Without update:role the flip is refused.
    let denied = app
        .patch(format!("/api/v1/sp_roles/{id}"))
        .header("X-Test-Principal", "viewer")
        .json(json!({"is_system": false}))
        .await;
    assert_eq!(denied.status().as_u16(), 403, "{}", denied.json());
    // The system role cannot be deleted while the flag stands, even by an admin.
    let del = app
        .delete(format!("/api/v1/sp_roles/{id}"))
        .header("X-Test-Principal", "admin")
        .await;
    assert_eq!(del.status().as_u16(), 403, "{}", del.json());
    // With update:role the flag is client-settable (PHP `$fillable` parity), then delete works.
    app.patch(format!("/api/v1/sp_roles/{id}"))
        .header("X-Test-Principal", "admin")
        .json(json!({"is_system": false}))
        .await
        .assert_ok();
    let del = app
        .delete(format!("/api/v1/sp_roles/{id}"))
        .header("X-Test-Principal", "admin")
        .await;
    assert!(del.status().is_success(), "{}", del.json());
}
