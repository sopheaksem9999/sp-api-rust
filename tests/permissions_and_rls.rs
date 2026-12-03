//! SPAPI-31 Task 1: built-in `sp_permissions` / `sp_roles` tables, the cached
//! `PermissionService`, and the 5-step `authorize_action` pipeline wired into the
//! record, bulk and RPC handlers.
//!
//! Pipeline (PHP `PermissionUtils::actionDecision`):
//! 1. table auth flags (`auth_read` / `auth_write` off => public action);
//! 2. user resolution (no principal => `401` / `10002`);
//! 3. permission map (per-table `permissions[action]`, else `{verb}:{pms_name}`; no
//!    `pms_name` => allowed), super-admin bypass;
//! 4. custom `Authorizer` (PHP `record.authorization`), which alone decides when set;
//! 5. otherwise the `PermissionService` (roles + direct permissions) or the table's
//!    policy hook; nothing granting => `403` / `10008`.

use std::sync::Arc;

use laravel::http::Method;
use laravel::testing::prelude::*;
use serde_json::json;
use sp_api_rust::auth::{
    AccessControl, Action, AuthenticatedPrincipal, Decision, InMemoryPermissionStore,
    PermissionService, builtin,
};
use sp_api_rust::error::HttpErrorCode;
use sp_api_rust::modules::rpc::{RpcContext, RpcFunction};
use sp_api_rust::schema::{ColumnDef, ColumnType, IdType, RelationDef, RelationKind, TableSchema};

// ---------------------------------------------------------------------------
// Built-in tables and migration
// ---------------------------------------------------------------------------

#[test]
fn sp_permissions_table_matches_php_config() {
    let table = builtin::sp_permissions_table(IdType::Integer);
    assert_eq!(table.name, "sp_permissions");
    assert_eq!(table.pms_name, vec!["permission".to_owned()]);
    assert!(table.can_read);
    assert!(
        !table.can_create,
        "sp_permissions is auto-registered, never created"
    );
    assert!(table.can_update);
    assert!(!table.can_delete);
    assert!(!table.can_upsert);
    assert!(table.auth_read && table.auth_write);
    assert!(!table.soft_deletes);
    assert_eq!(table.tenant_column, None);
    for col in [
        "id",
        "name",
        "group",
        "guard_name",
        "description",
        "created_at",
        "updated_at",
    ] {
        assert!(table.columns.contains_key(col), "missing column {col}");
    }
    let roles = &table.relations["roles"];
    assert_eq!(roles.kind, RelationKind::BelongsToMany);
    assert_eq!(roles.target_table, "sp_roles");
    let pivot = roles.pivot.as_ref().expect("pivot");
    assert_eq!(pivot.table, "sp_role_permissions");
    assert_eq!(pivot.foreign_pivot_key, "permission_id");
    assert_eq!(pivot.related_pivot_key, "role_id");

    assert_eq!(
        builtin::sp_permissions_table(IdType::Uuid).id_type,
        IdType::Uuid
    );
    assert_eq!(
        builtin::sp_permissions_table(IdType::Uuid).columns["id"].col_type,
        ColumnType::Uuid
    );
}

#[test]
fn sp_roles_table_matches_php_config() {
    let table = builtin::sp_roles_table(IdType::Integer, None);
    assert_eq!(table.name, "sp_roles");
    assert_eq!(table.pms_name, vec!["role".to_owned()]);
    assert!(table.can_read && table.can_create && table.can_update && table.can_delete);
    assert!(!table.can_upsert);
    assert!(table.auth_read && table.auth_write);
    for col in [
        "id",
        "name",
        "key",
        "guard_name",
        "description",
        "is_system",
        "is_master",
        "is_default",
        "created_at",
        "updated_at",
    ] {
        assert!(table.columns.contains_key(col), "missing column {col}");
    }
    assert_eq!(table.tenant_column, None);
    let perms = &table.relations["permissions"];
    assert_eq!(perms.kind, RelationKind::BelongsToMany);
    assert_eq!(perms.target_table, "sp_permissions");
    let pivot = perms.pivot.as_ref().expect("pivot");
    assert_eq!(pivot.table, "sp_role_permissions");
    assert_eq!(pivot.foreign_pivot_key, "role_id");
    assert_eq!(pivot.related_pivot_key, "permission_id");

    let tenanted = builtin::sp_roles_table(IdType::Uuid, Some("tenant_id"));
    assert_eq!(tenanted.tenant_column.as_deref(), Some("tenant_id"));
    assert!(tenanted.columns.contains_key("tenant_id"));
    assert_eq!(tenanted.columns["id"].col_type, ColumnType::Uuid);
}

fn migrated_app() -> Application {
    use sp_api_rust::SpApiRustServiceProvider;
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
        .refresh_database()
        .create()
}

/// The provider registers `database/migrations`; `refresh_database` runs them on SQLite.
#[laravel::test(app = migrated_app)]
async fn migration_creates_permission_tables_and_pivots_on_sqlite(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    for table in [
        "sp_permissions",
        "sp_roles",
        "sp_role_permissions",
        "sp_model_has_roles",
        "sp_model_permissions",
    ] {
        assert!(
            db.schema().has_table(table).await.unwrap(),
            "{table} created"
        );
    }
    assert!(
        db.schema()
            .has_columns(
                "sp_roles",
                [
                    "name",
                    "key",
                    "guard_name",
                    "description",
                    "is_system",
                    "is_master",
                    "is_default"
                ],
            )
            .await
            .unwrap()
    );
    assert!(
        db.schema()
            .has_unique("sp_roles", "sp_roles_key_unique")
            .await
            .unwrap()
    );
    assert!(
        db.schema()
            .has_unique("sp_role_permissions", "sp_role_permissions_unique")
            .await
            .unwrap()
    );
    assert!(
        db.schema()
            .has_unique("sp_model_has_roles", "sp_model_has_roles_unique")
            .await
            .unwrap()
    );
    assert!(
        db.schema()
            .has_unique("sp_model_permissions", "sp_model_permissions_unique")
            .await
            .unwrap()
    );
    let fks = db
        .schema()
        .foreign_keys("sp_role_permissions")
        .await
        .unwrap();
    assert_eq!(fks.len(), 2, "{fks:?}");

    // Deleting a role cascades to its grants.
    laravel::db::query!("INSERT INTO sp_roles (name, guard_name) VALUES ('admin', 'api')")
        .insert()
        .await
        .unwrap();
    laravel::db::query!(
        "INSERT INTO sp_permissions (name, guard_name) VALUES ('view:invoice', 'api')"
    )
    .insert()
    .await
    .unwrap();
    laravel::db::query!("INSERT INTO sp_role_permissions (role_id, permission_id) VALUES (1, 1)")
        .insert()
        .await
        .unwrap();
    laravel::db::query!("DELETE FROM sp_roles")
        .delete()
        .await
        .unwrap();
    let left: Option<i64> = laravel::db::query!("SELECT COUNT(*) FROM sp_role_permissions")
        .scalar()
        .await
        .unwrap();
    assert_eq!(left, Some(0));
}

fn migrated_uuid_tenant_app() -> Application {
    use sp_api_rust::SpApiRustServiceProvider;
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", "sqlite::memory:"),
            ("SP_ID_TYPE", "uuid"),
            ("SP_ENABLE_TENANT_ID", "true"),
        ])
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::default());
        })
        .refresh_database()
        .create()
}

/// `SP_ID_TYPE=uuid` and tenancy on: the PHP `MigrationIdHelper` / tenant layout.
#[laravel::test(app = migrated_uuid_tenant_app)]
async fn migration_follows_id_type_and_tenancy(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    assert!(
        db.schema()
            .has_column("sp_roles", "tenant_id")
            .await
            .unwrap()
    );
    assert!(
        !db.schema()
            .has_column("sp_permissions", "tenant_id")
            .await
            .unwrap()
    );
    for pivot in [
        "sp_role_permissions",
        "sp_model_has_roles",
        "sp_model_permissions",
    ] {
        assert!(
            db.schema().has_column(pivot, "tenant_id").await.unwrap(),
            "{pivot}"
        );
    }
    assert!(
        db.schema()
            .has_unique("sp_roles", "sp_roles_key_tenant_unique")
            .await
            .unwrap()
    );
    assert!(
        !db.schema()
            .has_unique("sp_roles", "sp_roles_key_unique")
            .await
            .unwrap()
    );
    // UUID keys: a client-chosen uuid is stored as the id.
    laravel::db::query!(
        "INSERT INTO sp_roles (id, name, guard_name) VALUES ('0193a9b2-7c1e-7000-8000-000000000001', 'a', 'api')"
    )
    .insert()
    .await
    .unwrap();
    let id: Option<String> = laravel::db::query!("SELECT id FROM sp_roles")
        .scalar()
        .await
        .unwrap();
    assert_eq!(id.as_deref(), Some("0193a9b2-7c1e-7000-8000-000000000001"));
}

// ---------------------------------------------------------------------------
// PermissionService
// ---------------------------------------------------------------------------

#[laravel::test]
async fn permission_service_unions_roles_and_direct_permissions_and_caches_the_role_map() {
    let store = Arc::new(InMemoryPermissionStore::new());
    store.grant("accountant", "view:invoice");
    store.grant("accountant", "create:invoice");
    store.assign_role("u-1", "accountant");
    store.give_permission("u-1", "export:invoice");
    let service = PermissionService::new(store.clone());

    let perms = service.permissions_for("u-1", None).await.unwrap();
    assert!(perms.contains("view:invoice"));
    assert!(perms.contains("create:invoice"));
    assert!(perms.contains("export:invoice"));
    assert!(!perms.contains("delete:invoice"));
    assert!(
        service
            .has_any(
                "u-1",
                None,
                &["delete:invoice".into(), "view:invoice".into()]
            )
            .await
            .unwrap()
    );
    assert!(
        !service
            .has_any("u-2", None, &["view:invoice".into()])
            .await
            .unwrap()
    );

    // I2: every store change invalidates the cache (PHP `forgetAllCachedPermissions`).
    store.grant("accountant", "delete:invoice");
    let map = service.role_permission_map().await.unwrap();
    assert!(map["accountant"].contains("delete:invoice"));
    assert!(
        service
            .has_any("u-1", None, &["delete:invoice".into()])
            .await
            .unwrap()
    );
    store.revoke("accountant", "delete:invoice");
    assert!(
        !service
            .has_any("u-1", None, &["delete:invoice".into()])
            .await
            .unwrap(),
        "a revoked role permission is gone at once"
    );
    store.give_permission("u-2", "view:invoice");
    assert!(
        service
            .has_any("u-2", None, &["view:invoice".into()])
            .await
            .unwrap(),
        "a direct grant is visible at once"
    );
    store.assign_role("u-2", "accountant");
    assert!(
        service
            .has_any("u-2", None, &["create:invoice".into()])
            .await
            .unwrap(),
        "a role assignment is visible at once"
    );
    // flush() still works for stores that cannot version themselves.
    service.flush();
    assert!(
        service
            .has_any("u-1", None, &["view:invoice".into()])
            .await
            .unwrap()
    );
}

// ---------------------------------------------------------------------------
// Pipeline (unit level)
// ---------------------------------------------------------------------------

fn principal(id: &str) -> AuthenticatedPrincipal {
    AuthenticatedPrincipal { id: id.to_owned() }
}

fn invoices() -> TableSchema {
    TableSchema::new("invoices")
        .pms_name("invoice")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(true))
}

#[laravel::test]
async fn pipeline_steps_in_php_order() {
    let schema = invoices();
    let access = AccessControl::new();

    // Step 1: a public action is allowed without a principal.
    let public = invoices().auth_read(false);
    assert_eq!(
        access
            .decide(&public, Action::Read, None, None)
            .await
            .unwrap(),
        Decision::Allowed
    );
    assert_eq!(
        access
            .decide(&public, Action::Create, None, None)
            .await
            .unwrap(),
        Decision::Unauthenticated
    );

    // Step 2: no principal => unauthenticated.
    assert_eq!(
        access
            .decide(&schema, Action::Read, None, None)
            .await
            .unwrap(),
        Decision::Unauthenticated
    );

    // Step 3: no pms_name => authentication is enough.
    let plain = TableSchema::new("notes");
    let user = principal("u-1");
    assert_eq!(
        access
            .decide(&plain, Action::Delete, Some(&user), None)
            .await
            .unwrap(),
        Decision::Allowed
    );

    // pms_name without any grant source => forbidden (an ability nobody defines denies).
    assert_eq!(
        access
            .decide(&schema, Action::Read, Some(&user), None)
            .await
            .unwrap(),
        Decision::Forbidden
    );

    // Permission names follow `{verb}:{pms_name}` (read => view).
    assert_eq!(
        AccessControl::permissions_for_action(&schema, Action::Read, ":"),
        Some(vec!["view:invoice".to_owned()])
    );
    assert_eq!(
        AccessControl::permissions_for_action(&schema, Action::ForceDelete, ":"),
        Some(vec!["force_delete:invoice".to_owned()])
    );
    let mapped = invoices().permission("read", ["reports.view", "invoices.view"]);
    assert_eq!(
        AccessControl::permissions_for_action(&mapped, Action::Read, ":"),
        Some(vec!["reports.view".to_owned(), "invoices.view".to_owned()])
    );
    assert_eq!(
        AccessControl::permissions_for_action(&plain, Action::Read, ":"),
        None
    );

    // Super admin bypass.
    let admin = AccessControl::new().with_super_admin(|p: &AuthenticatedPrincipal| p.id == "root");
    assert_eq!(
        admin
            .decide(&schema, Action::Delete, Some(&principal("root")), None)
            .await
            .unwrap(),
        Decision::Allowed
    );
    assert_eq!(
        admin
            .decide(&schema, Action::Delete, Some(&user), None)
            .await
            .unwrap(),
        Decision::Forbidden
    );

    // Step 4: a custom Authorizer decides alone (the PermissionService is not consulted).
    let store = Arc::new(InMemoryPermissionStore::new());
    store.give_permission("u-1", "create:invoice");
    let custom = AccessControl::new()
        .with_permission_service(PermissionService::new(store.clone()))
        .with_authorizer(
            |_p: &AuthenticatedPrincipal, perm: &str, _t: &str, _a: Action| perm == "view:invoice",
        );
    assert_eq!(
        custom
            .decide(&schema, Action::Read, Some(&user), None)
            .await
            .unwrap(),
        Decision::Allowed
    );
    assert_eq!(
        custom
            .decide(&schema, Action::Create, Some(&user), None)
            .await
            .unwrap(),
        Decision::Forbidden
    );

    // Step 5: PermissionService, then the table's policy hook.
    let gate = AccessControl::new()
        .with_permission_service(PermissionService::new(store))
        .with_policy(
            "invoices",
            |p: &AuthenticatedPrincipal, _perm: &str, _t: &str, a: Action| {
                p.id == "owner" && a == Action::Update
            },
        );
    assert_eq!(
        gate.decide(&schema, Action::Create, Some(&user), None)
            .await
            .unwrap(),
        Decision::Allowed
    );
    assert_eq!(
        gate.decide(&schema, Action::Read, Some(&user), None)
            .await
            .unwrap(),
        Decision::Forbidden
    );
    assert_eq!(
        gate.decide(&schema, Action::Update, Some(&principal("owner")), None)
            .await
            .unwrap(),
        Decision::Allowed
    );

    // Decisions render as the JS-client error contract.
    let err = Decision::Unauthenticated.into_result().unwrap_err();
    assert_eq!(
        (err.status_code(), err.error_code()),
        (401, HttpErrorCode::InvalidAccess)
    );
    let err = Decision::Forbidden.into_result().unwrap_err();
    assert_eq!(
        (err.status_code(), err.error_code()),
        (403, HttpErrorCode::PermissionDenied)
    );
    assert!(Decision::Allowed.into_result().is_ok());
}

/// M1: a blank `pms_name` falls back to the singular snake table name (PHP
/// `PermissionUtils::normalizeResources`), it never fails open.
#[laravel::test]
async fn blank_pms_name_falls_back_to_the_table_name() {
    let blank = TableSchema::new("invoices").pms_name("  ");
    assert_eq!(
        AccessControl::permissions_for_action(&blank, Action::Read, ":"),
        Some(vec!["view:invoice".to_owned()])
    );
    let blanks = TableSchema::new("categories").pms_names(["", " "]);
    assert_eq!(
        AccessControl::permissions_for_action(&blanks, Action::Create, ":"),
        Some(vec!["create:category".to_owned()])
    );
    let user = principal("u-1");
    assert_eq!(
        AccessControl::new()
            .decide(&blank, Action::Read, Some(&user), None)
            .await
            .unwrap(),
        Decision::Forbidden
    );
}

// ---------------------------------------------------------------------------
// HTTP level
// ---------------------------------------------------------------------------

const PRINCIPAL_HEADER: &str = "x-test-principal";

/// Stands in for a real auth layer: `X-Test-Principal: <id>` => authenticated principal.
struct TestAuthMiddleware;

impl laravel::http::Middleware for TestAuthMiddleware {
    async fn handle(
        &self,
        mut request: laravel::http::Request,
        next: laravel::http::Next,
    ) -> laravel::Result<laravel::http::Response> {
        if let Some(id) = request.header(PRINCIPAL_HEADER).map(str::to_owned) {
            request
                .extensions_mut()
                .insert(AuthenticatedPrincipal { id });
        }
        Ok(next.run(request).await)
    }
}

fn notes() -> TableSchema {
    TableSchema::new("notes")
        .soft_deletes(true)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(true))
        .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
        .relation(RelationDef::new(
            "secrets",
            RelationKind::HasMany,
            "secrets",
            "note_id",
            "id",
        ))
        // C1: a relation named like a bulk envelope key.
        .relation(RelationDef::new(
            "items",
            RelationKind::HasMany,
            "secrets",
            "note_id",
            "id",
        ))
        .relation(RelationDef::new(
            "attachments",
            RelationKind::HasMany,
            "frozen",
            "note_id",
            "id",
        ))
}

/// A child table nobody may create rows in.
fn frozen() -> TableSchema {
    TableSchema::new("frozen")
        .can_create(false)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("note_id", ColumnType::Integer).nullable(true))
        .column(ColumnDef::new("body", ColumnType::String).nullable(true))
}

fn secrets() -> TableSchema {
    TableSchema::new("secrets")
        .pms_name("secret")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("note_id", ColumnType::Integer).nullable(true))
        .column(ColumnDef::new("body", ColumnType::String).nullable(true))
}

fn bulletins() -> TableSchema {
    TableSchema::new("bulletins")
        .auth_read(false)
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("title", ColumnType::String).nullable(true))
}

fn app(access: AccessControl) -> Application {
    use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
    use sp_api_rust::http::middleware::RequestIdMiddleware;
    use sp_api_rust::http::router::register_api_routes;
    use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(move |providers| {
            providers.add(SpApiRustServiceProvider::new(move |reg| {
                reg.register_table(notes());
                reg.register_table(secrets());
                reg.register_table(frozen());
                reg.register_table(bulletins());
                reg.register_table(
                    invoices()
                        .soft_deletes(true)
                        .column(ColumnDef::new("deleted_at", ColumnType::DateTime)),
                );
                reg.register_table(builtin::sp_permissions_table(IdType::Integer));
                reg.register_table_fn(
                    "invoices",
                    "export",
                    RpcFunction::new(|_ctx: RpcContext| async move { Ok(json!("exported")) })
                        .methods([Method::GET])
                        .pms_name(["export:invoice"]),
                );
                reg.access_control(access);
            }));
        })
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(TestAuthMiddleware);
            middleware.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let cfg = config.section::<SpRecordConfig>().clone();
            routing.routes(move |route| register_api_routes(route, &cfg));
        })
        .create()
}

fn assert_error(res: &laravel::testing::TestResponse, status: u16, code: u64) {
    let body = res.json();
    assert_eq!(res.status().as_u16(), status, "{body}");
    assert_eq!(body["success"], false, "{body}");
    assert_eq!(body["error_code"], code, "{body}");
    assert!(body["meta"]["request_id"].is_string(), "{body}");
}

fn accountant_access() -> AccessControl {
    let store = Arc::new(InMemoryPermissionStore::new());
    store.grant("viewer", "view:invoice");
    store.grant("clerk", "view:invoice");
    store.grant("clerk", "create:invoice");
    store.grant("clerk", "update:invoice");
    store.assign_role("v-1", "viewer");
    store.assign_role("c-1", "clerk");
    AccessControl::new().with_permission_service(PermissionService::new(store))
}

#[laravel::test]
async fn anonymous_callers_get_401_on_every_auth_table_route() {
    let app = app(AccessControl::new());
    let seeded = app
        .post("/api/v1/notes")
        .header("X-Test-Principal", "u-1")
        .json(json!({"title": "n"}))
        .await;
    seeded.assert_status(201);

    // Reads: the CRM security follow-up (auth_read was never enforced).
    assert_error(&app.get("/api/v1/notes").await, 401, 10002);
    assert_error(&app.get("/api/v1/notes/1").await, 401, 10002);
    // Writes.
    assert_error(
        &app.post("/api/v1/notes").json(json!({"title": "x"})).await,
        401,
        10002,
    );
    assert_error(
        &app.put("/api/v1/notes/1").json(json!({"title": "x"})).await,
        401,
        10002,
    );
    assert_error(
        &app.patch("/api/v1/notes/1")
            .json(json!({"title": "x"}))
            .await,
        401,
        10002,
    );
    assert_error(&app.delete("/api/v1/notes/1").await, 401, 10002);
    assert_error(&app.post("/api/v1/notes/1/restore").await, 401, 10002);
    assert_error(&app.delete("/api/v1/notes/1/force").await, 401, 10002);
    assert_error(
        &app.post("/api/v1/notes/upsert")
            .json(json!({"title": "x"}))
            .await,
        401,
        10002,
    );

    // Authenticated: no pms_name, so authentication is enough.
    let res = app
        .get("/api/v1/notes")
        .header("X-Test-Principal", "u-1")
        .await;
    res.assert_ok();
    assert_eq!(res.json()["data"].as_array().map(Vec::len), Some(1));
    app.get("/api/v1/notes/1")
        .header("X-Test-Principal", "u-1")
        .await
        .assert_ok();

    // Unknown table: still the 404 (schema resolution comes first, as in PHP).
    assert_error(&app.get("/api/v1/nope").await, 404, 10009);
}

#[laravel::test]
async fn auth_read_off_makes_reads_public_but_not_writes() {
    let app = app(AccessControl::new());
    app.get("/api/v1/bulletins").await.assert_ok();
    assert_error(
        &app.post("/api/v1/bulletins")
            .json(json!({"title": "x"}))
            .await,
        401,
        10002,
    );
    app.post("/api/v1/bulletins")
        .header("X-Test-Principal", "u-1")
        .json(json!({"title": "x"}))
        .await
        .assert_status(201);
    app.get("/api/v1/bulletins/1").await.assert_ok();
}

#[laravel::test]
async fn permission_failures_are_403_and_roles_grant_actions() {
    let app = app(accountant_access());

    // Authenticated without any role.
    assert_error(
        &app.get("/api/v1/invoices")
            .header("X-Test-Principal", "nobody")
            .await,
        403,
        10008,
    );
    // viewer: read only.
    app.get("/api/v1/invoices")
        .header("X-Test-Principal", "v-1")
        .await
        .assert_ok();
    assert_error(
        &app.post("/api/v1/invoices")
            .header("X-Test-Principal", "v-1")
            .json(json!({"title": "x"}))
            .await,
        403,
        10008,
    );
    // clerk: create + update, not delete.
    app.post("/api/v1/invoices")
        .header("X-Test-Principal", "c-1")
        .json(json!({"title": "x"}))
        .await
        .assert_status(201);
    app.patch("/api/v1/invoices/1")
        .header("X-Test-Principal", "c-1")
        .json(json!({"title": "y"}))
        .await
        .assert_ok();
    assert_error(
        &app.delete("/api/v1/invoices/1")
            .header("X-Test-Principal", "c-1")
            .await,
        403,
        10008,
    );
    // Upsert needs create AND update; restore needs `restore:invoice`.
    assert_error(
        &app.post("/api/v1/invoices/upsert")
            .header("X-Test-Principal", "v-1")
            .json(json!({"title": "z"}))
            .await,
        403,
        10008,
    );
    assert_error(
        &app.post("/api/v1/invoices/1/restore")
            .header("X-Test-Principal", "c-1")
            .await,
        403,
        10008,
    );
}

#[laravel::test]
async fn disabled_endpoints_answer_404_before_authorization() {
    let app =
        app(AccessControl::new().with_super_admin(|p: &AuthenticatedPrincipal| p.id == "root"));

    // sp_permissions: canCreate = false, canDelete = false.
    let res = app
        .post("/api/v1/sp_permissions")
        .header("X-Test-Principal", "root")
        .json(json!({"name": "view:x", "guard_name": "api"}))
        .await;
    assert_error(&res, 404, 10009);
    assert_eq!(res.json()["message"], "Resource not available");
    // Anonymous: still 404, the enabled check comes first (PHP order).
    assert_error(
        &app.post("/api/v1/sp_permissions")
            .json(json!({"name": "x"}))
            .await,
        404,
        10009,
    );
    assert_error(
        &app.delete("/api/v1/sp_permissions/1")
            .header("X-Test-Principal", "root")
            .await,
        404,
        10009,
    );
    // Reads are enabled but authenticated and permission-gated.
    assert_error(&app.get("/api/v1/sp_permissions").await, 401, 10002);
    assert_error(
        &app.get("/api/v1/sp_permissions")
            .header("X-Test-Principal", "u-1")
            .await,
        403,
        10008,
    );
    app.get("/api/v1/sp_permissions")
        .header("X-Test-Principal", "root")
        .await
        .assert_ok();
}

#[laravel::test]
async fn nested_children_are_authorized_like_their_own_table() {
    let app = app(AccessControl::new());
    // notes needs only authentication, but its `secrets` child needs `create:secret`.
    assert_error(
        &app.post("/api/v1/notes")
            .header("X-Test-Principal", "u-1")
            .json(json!({"title": "n", "secrets": [{"body": "s"}]}))
            .await,
        403,
        10008,
    );
    let res = app
        .get("/api/v1/notes")
        .header("X-Test-Principal", "u-1")
        .await;
    assert_eq!(res.json()["data"], json!([]), "nothing was written");
}

#[laravel::test]
async fn host_write_authorizer_callback_still_denies_with_403() {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    use sp_api_rust::crud::validation::WriteOptions;
    use sp_api_rust::schema::TableRegistry;

    let mut registry = TableRegistry::default();
    registry.register_table(notes());
    registry.register_table(secrets());
    let service = RecordService::new(InMemoryRecordStore::new(), registry)
        .with_authorizer(Arc::new(|table: &str, _: &WriteOptions| table != "notes"));
    let err = service
        .create("notes", json!({"title": "x"}), &WriteOptions::default())
        .await
        .expect_err("callback denies");
    assert_eq!(
        (err.status_code(), err.error_code()),
        (403, HttpErrorCode::PermissionDenied)
    );
}

#[laravel::test]
async fn rpc_functions_with_pms_name_need_the_permission() {
    let store = Arc::new(InMemoryPermissionStore::new());
    store.give_permission("exporter", "export:invoice");
    let app = app(AccessControl::new().with_permission_service(PermissionService::new(store)));

    assert_error(&app.get("/api/v1/invoices/rpc/export").await, 401, 10002);
    let denied = app
        .get("/api/v1/invoices/rpc/export")
        .header("X-Test-Principal", "u-1")
        .await;
    assert_error(&denied, 403, 10008);
    // PHP RecordService RPC dispatch: `Insufficient permissions`.
    assert_eq!(
        denied.json()["message"],
        "Insufficient permissions",
        "{}",
        denied.json()
    );
    let res = app
        .get("/api/v1/invoices/rpc/export")
        .header("X-Test-Principal", "exporter")
        .await;
    res.assert_ok();
    assert_eq!(res.json()["data"], "exported");
}

#[cfg(feature = "bulk")]
#[laravel::test]
async fn bulk_routes_run_the_pipeline_for_each_action() {
    let app = app(accountant_access());
    assert_error(
        &app.post("/api/v1/notes/bulk/create")
            .json(json!([{"title": "a"}]))
            .await,
        401,
        10002,
    );
    app.post("/api/v1/notes/bulk/create")
        .header("X-Test-Principal", "u-1")
        .json(json!([{"title": "a"}]))
        .await
        .assert_ok();
    // viewer may not create invoices in bulk; clerk may, but not delete.
    assert_error(
        &app.post("/api/v1/invoices/bulk/create")
            .header("X-Test-Principal", "v-1")
            .json(json!([{"title": "a"}]))
            .await,
        403,
        10008,
    );
    app.post("/api/v1/invoices/bulk/create")
        .header("X-Test-Principal", "c-1")
        .json(json!([{"title": "a"}]))
        .await
        .assert_ok();
    assert_error(
        &app.post("/api/v1/invoices/bulk/delete")
            .header("X-Test-Principal", "c-1")
            .json(json!([1]))
            .await,
        403,
        10008,
    );
    // Mixed needs create + update + delete.
    assert_error(
        &app.post("/api/v1/invoices/bulk")
            .header("X-Test-Principal", "c-1")
            .json(json!([{"title": "b"}]))
            .await,
        403,
        10008,
    );
    // Nested children inside bulk items are authorized too.
    assert_error(
        &app.post("/api/v1/notes/bulk/create")
            .header("X-Test-Principal", "u-1")
            .json(json!([{"title": "a", "secrets": [{"body": "s"}]}]))
            .await,
        403,
        10008,
    );
}

#[laravel::test]
async fn contract_harness_reads_need_the_bearer_token() {
    use sp_api_rust::testing::{contract_app, seed_contract_data};
    let app = contract_app();
    seed_contract_data(&app).await;
    assert_error(&app.get("/customers").await, 401, 10002);
    let res = app
        .get("/customers")
        .header("Authorization", "Bearer test")
        .await;
    res.assert_ok();
    assert!(
        res.json()["data"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    );
}

#[cfg(feature = "permissions")]
#[laravel::test]
async fn provider_registers_builtin_permission_tables_with_the_permissions_feature() {
    use sp_api_rust::schema::TableRegistry;
    let app = app(AccessControl::new());
    let registry = app.resolve::<TableRegistry>().await;
    assert!(
        !registry
            .get("sp_roles")
            .expect("sp_roles registered")
            .can_upsert
    );
    assert!(
        !registry
            .get("sp_permissions")
            .expect("registered")
            .can_create
    );
}

async fn row_count(app: &Application, table: &str) -> usize {
    use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
    let service = app.resolve::<RecordService<InMemoryRecordStore>>().await;
    service.store().count(table).await
}

/// C1 (review): a relation named `items` / `data` must not let bulk bodies skip the nested
/// authorization. The check runs on exactly the rows the service writes.
#[cfg(feature = "bulk")]
#[laravel::test]
async fn bulk_nested_children_are_authorized_whatever_the_relation_is_named() {
    let app = app(AccessControl::new());
    let as_user = |req: laravel::testing::TestRequest| req.header("X-Test-Principal", "u-1");

    // Single create: the reference behaviour.
    assert_error(
        &as_user(app.post("/api/v1/notes"))
            .json(json!({"title": "n", "items": [{"body": "s"}]}))
            .await,
        403,
        10008,
    );
    // bulk/create with an object body that holds a relation called `items`.
    assert_error(
        &as_user(app.post("/api/v1/notes/bulk/create"))
            .json(json!({"title": "n", "items": [{"body": "s"}]}))
            .await,
        403,
        10008,
    );
    // ... and as an array row.
    assert_error(
        &as_user(app.post("/api/v1/notes/bulk/create"))
            .json(json!([{"title": "n", "items": [{"body": "s"}]}]))
            .await,
        403,
        10008,
    );
    // Mixed bulk: a top-level `items` list is always the item list (PHP `bulkRecord`), so
    // its rows are notes (here an unknown `body` column, 422); never secrets.
    assert_error(
        &as_user(app.post("/api/v1/notes/bulk"))
            .json(json!({"title": "n", "items": [{"body": "s"}]}))
            .await,
        422,
        10004,
    );
    // ... and a note row inside the envelope carrying the `items` relation is checked.
    assert_error(
        &as_user(app.post("/api/v1/notes/bulk"))
            .json(json!({"items": [{"title": "n", "items": [{"body": "s"}]}]}))
            .await,
        403,
        10008,
    );
    // `data` envelope (notes has no `data` column).
    assert_error(
        &as_user(app.post("/api/v1/notes/bulk"))
            .json(json!({"data": [{"title": "n", "items": [{"body": "s"}]}]}))
            .await,
        403,
        10008,
    );
    // can_create = false on the child is refused (422), not skipped.
    let res = as_user(app.post("/api/v1/notes/bulk/create"))
        .json(json!({"title": "n", "attachments": [{"body": "s"}]}))
        .await;
    assert_error(&res, 422, 10004);

    // bulk/update and bulk/upsert on an existing note.
    as_user(app.post("/api/v1/notes"))
        .json(json!({"title": "base"}))
        .await
        .assert_status(201);
    assert_error(
        &as_user(app.post("/api/v1/notes/bulk/update"))
            .json(json!({"id": 1, "title": "x", "items": [{"body": "s"}]}))
            .await,
        403,
        10008,
    );
    let upsert = as_user(app.post("/api/v1/notes/bulk/upsert"))
        .json(json!({"id": 1, "title": "x", "items": [{"body": "s"}]}))
        .await;
    assert!(
        upsert.status().as_u16() >= 400 || row_count(&app, "secrets").await == 0,
        "upsert never writes unauthorized children: {}",
        upsert.json()
    );

    assert_eq!(row_count(&app, "secrets").await, 0, "no secret was written");
    assert_eq!(
        row_count(&app, "frozen").await,
        0,
        "no frozen row was written"
    );
}

/// I1: an included relation needs `read` on its own table (stricter than PHP, which never
/// checks includes).
#[laravel::test]
async fn included_relations_need_read_on_their_table() {
    async fn seeded(access: AccessControl) -> Application {
        use sp_api_rust::crud::service::{InMemoryRecordStore, RecordService};
        use sp_api_rust::crud::validation::WriteOptions;
        let app = app(access);
        let service = app.resolve::<RecordService<InMemoryRecordStore>>().await;
        service
            .create(
                "notes",
                json!({"title": "n", "secrets": [{"body": "classified"}]}),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        app
    }

    let app = seeded(AccessControl::new()).await;
    assert_error(
        &app.get("/api/v1/secrets")
            .header("X-Test-Principal", "u-1")
            .await,
        403,
        10008,
    );
    for url in [
        "/api/v1/notes?select=*,items(*)",
        "/api/v1/notes?select=*,secrets(*)",
        "/api/v1/notes?with=secrets",
    ] {
        let res = app.get(url).header("X-Test-Principal", "u-1").await;
        assert_error(&res, 403, 10008);
        assert!(!res.text().contains("classified"), "{url}");
    }
    // Without the include, the note itself is readable.
    app.get("/api/v1/notes")
        .header("X-Test-Principal", "u-1")
        .await
        .assert_ok();

    // A caller who may read secrets gets them through the include.
    let app =
        seeded(AccessControl::new().with_super_admin(|p: &AuthenticatedPrincipal| p.id == "root"))
            .await;
    let res = app
        .get("/api/v1/notes?select=*,secrets(*)")
        .header("X-Test-Principal", "root")
        .await;
    res.assert_ok();
    assert!(res.text().contains("classified"));
}
