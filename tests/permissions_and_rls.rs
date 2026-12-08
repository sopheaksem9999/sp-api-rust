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
        .create("notes", json!({"title": "x"}), &WriteOptions::trusted())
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
    use sp_api_rust::crud::service::RecordService;
    let service = app
        .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
        .await;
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
        use sp_api_rust::crud::service::RecordService;
        use sp_api_rust::crud::validation::WriteOptions;
        let app = app(access);
        let service = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        service
            .create(
                "notes",
                json!({"title": "n", "secrets": [{"body": "classified"}]}),
                &WriteOptions::trusted(),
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

// ===========================================================================
// SPAPI-31 Task 2: own-records scope (`viewOwn:{pms_name}`), PostgreSQL tenant context
// and the RLS inspector.
// ===========================================================================

mod own_records_and_rls {
    use super::*;

    use sp_api_rust::auth::own_records::{
        OwnRecordsConfig, OwnRecordsScope, OwnRecordsScopes, resolve_owner_column,
        view_own_permissions,
    };
    use sp_api_rust::auth::rls::{PgRlsInspector, TENANT_ISOLATION_POLICY};
    use sp_api_rust::helpers::paginate_query_scoped;
    use sp_api_rust::http::middleware::pg_tenant::{
        PgTenantContext, PgTenantContextMiddleware, PgTenantContextMode, PgTenantContextOutcome,
        PgTenantContextState, prepare_tenant_context, tenant_context_statement,
    };
    use sp_api_rust::query::aggregates::compile_aggregate_select;
    use sp_api_rust::query::catalog::DbDialect;
    use sp_api_rust::query::compiler::BindValue;
    use sp_api_rust::query::cursor::CursorOptions;
    use sp_api_rust::query::relations::RelationLoader;
    use sp_api_rust::query::select::SelectTree;
    use sp_api_rust::schema::TableRegistry;

    fn tasks() -> TableSchema {
        TableSchema::new("tasks")
            .pms_name("task")
            .soft_deletes(true)
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("title", ColumnType::String).nullable(true))
            .column(ColumnDef::new("project_id", ColumnType::Integer).nullable(true))
            .column(ColumnDef::new("created_by", ColumnType::String).nullable(true))
            .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
    }

    fn projects() -> TableSchema {
        TableSchema::new("projects")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("name", ColumnType::String).nullable(true))
            .relation(RelationDef::new(
                "tasks",
                RelationKind::HasMany,
                "tasks",
                "project_id",
                "id",
            ))
    }

    /// A tenant-scoped table whose owner column is `created_by_id`.
    pub(super) fn tenant_tasks() -> TableSchema {
        TableSchema::new("tenant_tasks")
            .pms_name("task")
            .soft_deletes(true)
            .tenant("tenant_id")
            .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
            .column(ColumnDef::new("tenant_id", ColumnType::String).nullable(true))
            .column(ColumnDef::new("title", ColumnType::String).nullable(true))
            .column(ColumnDef::new("note", ColumnType::String).nullable(true))
            .column(ColumnDef::new("created_by_id", ColumnType::String).nullable(true))
            .column(ColumnDef::new("deleted_at", ColumnType::DateTime).nullable(true))
    }

    fn registry() -> TableRegistry {
        let mut reg = TableRegistry::default();
        reg.register_table(tasks());
        reg.register_table(projects());
        reg
    }

    const TASK_ACTIONS: [&str; 6] = [
        "view:task",
        "create:task",
        "update:task",
        "delete:task",
        "restore:task",
        "force_delete:task",
    ];

    /// `member` may do everything on tasks but only on its own rows (`viewOwn:task`);
    /// `boss` may do everything on every row.
    pub(super) fn task_access() -> AccessControl {
        let store = Arc::new(InMemoryPermissionStore::new());
        for perm in TASK_ACTIONS {
            store.grant("member", perm);
            store.grant("boss", perm);
        }
        store.grant("member", "viewOwn:task");
        store.assign_role("u-1", "member");
        store.assign_role("u-2", "member");
        store.assign_role("boss", "boss");
        AccessControl::new().with_permission_service(PermissionService::new(store))
    }

    // -----------------------------------------------------------------------
    // Pure resolution
    // -----------------------------------------------------------------------

    #[test]
    fn owner_column_resolution_follows_php_order() {
        let defaults = OwnRecordsConfig::default();
        assert_eq!(defaults.permission_prefix, "viewOwn");
        assert_eq!(defaults.owner_columns, vec!["created_by_id", "created_by"]);

        // Fallback list: the first column the table declares.
        assert_eq!(
            resolve_owner_column(&tasks(), &defaults.owner_columns).as_deref(),
            Some("created_by")
        );
        let both = tasks().column(ColumnDef::new("created_by_id", ColumnType::String));
        assert_eq!(
            resolve_owner_column(&both, &defaults.owner_columns).as_deref(),
            Some("created_by_id")
        );
        // The table's explicit owner column wins, when declared.
        let explicit = tasks()
            .column(ColumnDef::new("user_id", ColumnType::BigInt))
            .owner_column("user_id");
        assert_eq!(
            resolve_owner_column(&explicit, &defaults.owner_columns).as_deref(),
            Some("user_id")
        );
        // An undeclared or blank explicit column falls through to the list.
        let undeclared = tasks().owner_column("missing");
        assert_eq!(
            resolve_owner_column(&undeclared, &defaults.owner_columns).as_deref(),
            Some("created_by")
        );
        let blank = tasks().owner_column("  ");
        assert_eq!(
            resolve_owner_column(&blank, &defaults.owner_columns).as_deref(),
            Some("created_by")
        );
        // Nothing declared: no restriction.
        assert_eq!(
            resolve_owner_column(&invoices(), &defaults.owner_columns),
            None
        );

        assert_eq!(
            view_own_permissions(&tasks(), "viewOwn", ":"),
            vec!["viewOwn:task".to_owned()]
        );
        assert_eq!(
            view_own_permissions(&tasks().pms_names(["task", " ", "job "]), "viewOwn", "_"),
            vec!["viewOwn_task".to_owned(), "viewOwn_job".to_owned()]
        );
        assert!(view_own_permissions(&projects(), "viewOwn", ":").is_empty());
        assert!(view_own_permissions(&tasks(), "", ":").is_empty());
    }

    #[laravel::test]
    async fn view_own_permission_restricts_and_super_admin_bypasses() {
        let access = task_access();
        let schema = tasks();
        let u1 = principal("u-1");

        let scope = access
            .own_records_scope(&schema, Some(&u1), None)
            .await
            .unwrap()
            .expect("member holds viewOwn:task");
        assert_eq!(scope.table, "tasks");
        assert_eq!(scope.column, "created_by");
        assert_eq!(scope.owner_id, "u-1");

        // Holding the full permission alone does not restrict.
        assert_eq!(
            access
                .own_records_scope(&schema, Some(&principal("boss")), None)
                .await
                .unwrap(),
            None
        );
        // Anonymous callers and tables without pms_name are never restricted.
        assert_eq!(
            access.own_records_scope(&schema, None, None).await.unwrap(),
            None
        );
        assert_eq!(
            access
                .own_records_scope(&projects(), Some(&u1), None)
                .await
                .unwrap(),
            None
        );
        // A table that declares no owner column is not restricted.
        assert_eq!(
            access
                .own_records_scope(&invoices().pms_name("task"), Some(&u1), None)
                .await
                .unwrap(),
            None
        );
        // A super admin is never restricted.
        let admin = task_access().with_super_admin(|p: &AuthenticatedPrincipal| p.id == "u-1");
        assert_eq!(
            admin
                .own_records_scope(&schema, Some(&u1), None)
                .await
                .unwrap(),
            None
        );
        // An empty prefix switches the feature off.
        let off = task_access().with_own_records(OwnRecordsConfig {
            permission_prefix: String::new(),
            ..OwnRecordsConfig::default()
        });
        assert_eq!(
            off.own_records_scope(&schema, Some(&u1), None)
                .await
                .unwrap(),
            None
        );

        // A custom authorizer is asked with the `view_own` action; the permission service
        // and policies are consulted too (viewOwn only narrows, PHP ORs Gate in).
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let custom = AccessControl::new().with_authorizer(
            move |_p: &AuthenticatedPrincipal, perm: &str, _t: &str, action: Action| {
                log.lock().unwrap().push((perm.to_owned(), action));
                perm == "viewOwn:task"
            },
        );
        assert!(
            custom
                .own_records_scope(&schema, Some(&u1), None)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[("viewOwn:task".to_owned(), Action::ViewOwn)]
        );
        let via_policy = AccessControl::new()
            .with_authorizer(|_: &AuthenticatedPrincipal, _: &str, _: &str, _: Action| false)
            .with_policy(
                "tasks",
                |_: &AuthenticatedPrincipal, perm: &str, _: &str, _: Action| perm == "viewOwn:task",
            );
        assert!(
            via_policy
                .own_records_scope(&schema, Some(&u1), None)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn scope_matches_rows_and_binds_typed_owner_values() {
        let scope = OwnRecordsScope::new("tasks", "created_by", "u-1", Some(ColumnType::String));
        assert!(scope.matches(&json!({"created_by": "u-1"})));
        assert!(!scope.matches(&json!({"created_by": "u-2"})));
        assert!(!scope.matches(&json!({"created_by": null})));
        assert!(!scope.matches(&json!({"title": "no owner"})));
        assert_eq!(scope.bind_value(), BindValue::String("u-1".into()));
        assert_eq!(scope.owner_value(), json!("u-1"));

        let numeric = OwnRecordsScope::new("tasks", "user_id", "7", Some(ColumnType::BigInt));
        assert!(numeric.matches(&json!({"user_id": 7})));
        assert!(numeric.matches(&json!({"user_id": "7"})));
        assert!(!numeric.matches(&json!({"user_id": 8})));
        assert_eq!(numeric.bind_value(), BindValue::Int(7));
        assert_eq!(numeric.owner_value(), json!(7));

        let pg = numeric.sql_condition(Some("t"), DbDialect::Postgres, 2);
        assert_eq!(pg.sql, "t.user_id = $3");
        assert_eq!(pg.binds, vec![BindValue::Int(7)]);
        let lite = scope.sql_condition(None, DbDialect::Sqlite, 0);
        assert_eq!(lite.sql, "created_by = ?");
    }

    #[test]
    fn scope_compiles_into_list_aggregate_relation_filter_and_include_sql() {
        let reg = registry();
        let mut scopes = OwnRecordsScopes::default();
        scopes.insert(OwnRecordsScope::new(
            "tasks",
            "created_by",
            "u-1",
            Some(ColumnType::String),
        ));

        // The list read of an owner-scoped table: the owner clause is ANDed after the
        // request filter, its placeholder renumbered.
        let plan = paginate_query_scoped(
            &[("title", "eq.a"), ("aggregate", "count")],
            &tasks(),
            Some(&reg),
            DbDialect::Postgres,
            3,
            false,
            None,
            &CursorOptions::default(),
            Some(&scopes),
        )
        .unwrap();
        let list_where = plan.list_query.where_clause.as_ref().unwrap();
        assert!(
            list_where.sql.contains("tasks.created_by = $2"),
            "{}",
            list_where.sql
        );
        assert_eq!(list_where.binds[1], BindValue::String("u-1".into()));
        assert_eq!(
            plan.list_query
                .own_records
                .as_ref()
                .map(|s| s.column.as_str()),
            Some("created_by")
        );
        let full = plan.where_clause.as_ref().unwrap();
        assert!(full.sql.contains("created_by = $2"), "{}", full.sql);

        // Aggregates read through the same WHERE.
        let agg = compile_aggregate_select(
            plan.list_query.aggregate.as_ref().unwrap(),
            "tasks",
            plan.list_query.where_clause.as_ref(),
            DbDialect::Postgres,
        );
        assert!(agg.sql.contains("created_by = $2"), "{}", agg.sql);

        // A relation filter into an owner-scoped table sees only the caller's rows.
        let plan = paginate_query_scoped(
            &[("tasks.title", "eq.a")],
            &projects(),
            Some(&reg),
            DbDialect::Postgres,
            3,
            false,
            None,
            &CursorOptions::default(),
            Some(&scopes),
        )
        .unwrap();
        let sql = &plan.list_query.where_clause.as_ref().unwrap().sql;
        assert!(
            sql.contains("EXISTS (SELECT 1 FROM tasks AS _rel_tasks"),
            "{sql}"
        );
        assert!(sql.contains("_rel_tasks.created_by = $2"), "{sql}");
        assert_eq!(
            plan.list_query.own_records, None,
            "projects is unrestricted"
        );

        // Unscoped callers keep the exact SQL they had before.
        let plain = paginate_query_scoped(
            &[("title", "eq.a")],
            &tasks(),
            Some(&reg),
            DbDialect::Postgres,
            3,
            false,
            None,
            &CursorOptions::default(),
            None,
        )
        .unwrap();
        assert!(
            !plain
                .list_query
                .where_clause
                .as_ref()
                .unwrap()
                .sql
                .contains("created_by")
        );

        // Included rows of an owner-scoped table.
        let rel = &projects().relations["tasks"];
        let tree = SelectTree {
            include_all: true,
            ..SelectTree::default()
        };
        let batch = RelationLoader::compile_batch_query_scoped(
            rel,
            &tasks(),
            &tree,
            &[BindValue::Int(1), BindValue::Int(2)],
            DbDialect::Postgres,
            None,
            scopes.get("tasks"),
        )
        .unwrap();
        assert!(batch.sql.contains("created_by = $3"), "{}", batch.sql);
        assert_eq!(batch.binds[2], BindValue::String("u-1".into()));
    }

    // -----------------------------------------------------------------------
    // HTTP (in-memory store)
    // -----------------------------------------------------------------------

    pub(super) fn own_app(access: AccessControl) -> Application {
        use sp_api_rust::http::PackageEnvelopeErrorMiddleware;
        use sp_api_rust::http::middleware::RequestIdMiddleware;
        use sp_api_rust::http::router::register_api_routes;
        use sp_api_rust::{SpApiRustServiceProvider, SpRecordConfig};

        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(move |providers| {
                providers.add(SpApiRustServiceProvider::new(move |reg| {
                    reg.register_table(tasks());
                    reg.register_table(projects());
                    reg.register_table(tenant_tasks());
                    // Fix round 1 (C2): a record function handing back the preloaded row.
                    reg.register_table_fn(
                        "tasks",
                        "peek",
                        RpcFunction::new(|ctx: RpcContext| async move {
                            Ok(ctx.record.unwrap_or(serde_json::Value::Null))
                        })
                        .methods([Method::GET]),
                    );
                    // Final review I1: host functions reading through `ctx.write_options()`.
                    reg.register_table_fn(
                        "tasks",
                        "mine",
                        RpcFunction::new(|ctx: RpcContext| async move {
                            use sp_api_rust::crud::service::ListOptions;
                            let page = ctx
                                .records()
                                .list("tasks", &[], &ctx.write_options(), &ListOptions::default())
                                .await?;
                            Ok(json!(
                                page.rows
                                    .iter()
                                    .map(|r| r["id"].clone())
                                    .collect::<Vec<_>>()
                            ))
                        })
                        .methods([Method::GET]),
                    );
                    reg.register_table_fn(
                        "tasks",
                        "fetch",
                        RpcFunction::new(|ctx: RpcContext| async move {
                            let id = ctx.input("id").unwrap_or(serde_json::Value::Null);
                            let id = id
                                .as_str()
                                .and_then(|s| s.parse::<i64>().ok())
                                .map_or(id.clone(), |n| json!(n));
                            ctx.records()
                                .show("tasks", &id, &ctx.write_options(), false)
                                .await
                        })
                        .methods([Method::GET]),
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

    pub(super) async fn create_task(app: &Application, who: &str, body: serde_json::Value) -> i64 {
        let res = app
            .post("/api/v1/tasks")
            .header("X-Test-Principal", who)
            .json(body)
            .await;
        res.assert_status(201);
        res.json()["data"]["id"].as_i64().expect("id")
    }

    fn ids(res: &laravel::testing::TestResponse) -> Vec<i64> {
        let body = res.json();
        let mut out: Vec<i64> = body["data"]
            .as_array()
            .unwrap_or_else(|| panic!("{body}"))
            .iter()
            .filter_map(|r| r["id"].as_i64())
            .collect();
        out.sort_unstable();
        out
    }

    async fn task_title(app: &Application, id: i64) -> serde_json::Value {
        let res = app
            .get(format!("/api/v1/tasks?trashed=with&id=eq.{id}"))
            .header("X-Test-Principal", "boss")
            .await;
        res.json()["data"][0]["title"].clone()
    }

    #[laravel::test]
    async fn view_own_callers_only_reach_their_own_rows_on_every_record_route() {
        let app = own_app(task_access());
        // Creates stamp the owner column with the caller (created_by is not client data).
        let mine = create_task(&app, "u-1", json!({"title": "mine", "created_by": "u-2"})).await;
        let theirs = create_task(&app, "u-2", json!({"title": "theirs"})).await;
        let res = app
            .get(format!("/api/v1/tasks/{mine}"))
            .header("X-Test-Principal", "boss")
            .await;
        res.assert_ok();
        assert_eq!(res.json()["data"]["created_by"], "u-1");

        // List, total and every filter only ever see the caller's rows.
        for url in [
            "/api/v1/tasks".to_owned(),
            "/api/v1/tasks?created_by=eq.u-2".to_owned(),
            format!("/api/v1/tasks?id=eq.{theirs}"),
            "/api/v1/tasks?or=(title.eq.theirs,title.eq.mine)".to_owned(),
            "/api/v1/tasks?trashed=with&total=1".to_owned(),
            "/api/v1/tasks?per_page=1&cursor=0".to_owned(),
        ] {
            let res = app.get(&url).header("X-Test-Principal", "u-1").await;
            assert_eq!(res.status().as_u16(), 200, "{url}: {}", res.json());
            let got = ids(&res);
            assert!(!got.contains(&theirs), "{url}: {}", res.json());
        }
        let res = app
            .get("/api/v1/tasks?total=1")
            .header("X-Test-Principal", "u-1")
            .await;
        assert_eq!(ids(&res), vec![mine]);
        assert_eq!(res.json()["meta"]["total"], 1, "{}", res.json());
        // A cursor taken from an unrestricted page cannot reach a foreign row either way.
        let page = app
            .get("/api/v1/tasks?per_page=1")
            .header("X-Test-Principal", "boss")
            .await
            .json();
        let cursor = page["meta"]["next_cursor"]
            .as_str()
            .expect("next cursor")
            .to_owned();
        for direction in ["next", "prev"] {
            let res = app
                .get(format!(
                    "/api/v1/tasks?per_page=5&direction={direction}&cursor={cursor}"
                ))
                .header("X-Test-Principal", "u-1")
                .await;
            assert_eq!(res.status().as_u16(), 200, "{}", res.json());
            assert!(!ids(&res).contains(&theirs), "{}", res.json());
        }

        // The unrestricted caller sees both.
        let res = app
            .get("/api/v1/tasks")
            .header("X-Test-Principal", "boss")
            .await;
        assert_eq!(ids(&res), {
            let mut v = vec![mine, theirs];
            v.sort_unstable();
            v
        });

        // By-id reads and writes on a foreign row answer 404, as if it did not exist.
        let foreign = format!("/api/v1/tasks/{theirs}");
        assert_error(
            &app.get(&foreign).header("X-Test-Principal", "u-1").await,
            404,
            10009,
        );
        assert_error(
            &app.put(&foreign)
                .header("X-Test-Principal", "u-1")
                .json(json!({"title": "hijacked"}))
                .await,
            404,
            10009,
        );
        assert_error(
            &app.patch(&foreign)
                .header("X-Test-Principal", "u-1")
                .json(json!({"title": "hijacked"}))
                .await,
            404,
            10009,
        );
        assert_error(
            &app.delete(&foreign).header("X-Test-Principal", "u-1").await,
            404,
            10009,
        );
        assert_eq!(task_title(&app, theirs).await, "theirs");

        // Restore and force-delete of a foreign trashed row: 404 too.
        app.delete(&foreign)
            .header("X-Test-Principal", "boss")
            .await
            .assert_ok();
        assert_error(
            &app.post(format!("{foreign}/restore"))
                .header("X-Test-Principal", "u-1")
                .await,
            404,
            10009,
        );
        assert_error(
            &app.delete(format!("{foreign}/force"))
                .header("X-Test-Principal", "u-1")
                .await,
            404,
            10009,
        );
        assert_eq!(task_title(&app, theirs).await, "theirs", "still there");

        // The caller's own row works on every route.
        let own = format!("/api/v1/tasks/{mine}");
        app.get(&own)
            .header("X-Test-Principal", "u-1")
            .await
            .assert_ok();
        app.patch(&own)
            .header("X-Test-Principal", "u-1")
            .json(json!({"title": "mine 2"}))
            .await
            .assert_ok();
        app.delete(&own)
            .header("X-Test-Principal", "u-1")
            .await
            .assert_ok();
        app.post(format!("{own}/restore"))
            .header("X-Test-Principal", "u-1")
            .await
            .assert_ok();
    }

    #[laravel::test]
    async fn upsert_cannot_take_over_a_foreign_row() {
        let app = own_app(task_access());
        let mine = create_task(&app, "u-1", json!({"title": "mine"})).await;
        let theirs = create_task(&app, "u-2", json!({"title": "theirs"})).await;

        // Matching a foreign row by primary key: 403, nothing written.
        assert_error(
            &app.post("/api/v1/tasks/upsert")
                .header("X-Test-Principal", "u-1")
                .json(json!({"id": theirs, "title": "hijacked"}))
                .await,
            403,
            10008,
        );
        // Matching on another unique key (conflict_keys) is probed too.
        assert_error(
            &app.post("/api/v1/tasks/upsert")
                .header("X-Test-Principal", "u-1")
                .json(json!({
                    "records": [{"title": "theirs", "project_id": 5}],
                    "conflict_keys": ["title"]
                }))
                .await,
            403,
            10008,
        );
        assert_eq!(task_title(&app, theirs).await, "theirs");

        // The caller's own row upserts; a new row is created and stamped.
        let res = app
            .post("/api/v1/tasks/upsert")
            .header("X-Test-Principal", "u-1")
            .json(json!([{"id": mine, "title": "mine 2"}, {"title": "fresh"}]))
            .await;
        res.assert_ok();
        assert_eq!(task_title(&app, mine).await, "mine 2");
        let fresh = res.json()["data"][1]["id"].as_i64().unwrap();
        let res = app
            .get(format!("/api/v1/tasks/{fresh}"))
            .header("X-Test-Principal", "u-1")
            .await;
        res.assert_ok();
        assert_eq!(res.json()["data"]["created_by"], "u-1");

        // The unrestricted caller may upsert any row.
        app.post("/api/v1/tasks/upsert")
            .header("X-Test-Principal", "boss")
            .json(json!({"id": theirs, "title": "boss edit"}))
            .await
            .assert_ok();
        assert_eq!(task_title(&app, theirs).await, "boss edit");
    }

    #[cfg(feature = "bulk")]
    #[laravel::test]
    async fn bulk_routes_only_touch_the_callers_rows() {
        let app = own_app(task_access());
        let mine = create_task(&app, "u-1", json!({"title": "mine"})).await;
        let theirs = create_task(&app, "u-2", json!({"title": "theirs"})).await;

        // bulk/update on a foreign id fails the batch as a missing record.
        let res = app
            .post("/api/v1/tasks/bulk/update")
            .header("X-Test-Principal", "u-1")
            .json(json!([{"id": mine, "title": "m"}, {"id": theirs, "title": "x"}]))
            .await;
        assert_error(&res, 422, 10004);
        assert_eq!(task_title(&app, theirs).await, "theirs");
        assert_eq!(task_title(&app, mine).await, "mine", "rolled back");

        // bulk/delete skips foreign ids.
        let res = app
            .post("/api/v1/tasks/bulk/delete")
            .header("X-Test-Principal", "u-1")
            .json(json!([theirs]))
            .await;
        res.assert_ok();
        assert_eq!(res.json()["meta"]["affected"], 0, "{}", res.json());
        assert_eq!(task_title(&app, theirs).await, "theirs");

        // bulk/upsert matching a foreign row: 403.
        assert_error(
            &app.post("/api/v1/tasks/bulk/upsert?match_on=title")
                .header("X-Test-Principal", "u-1")
                .json(json!([{"title": "theirs", "project_id": 1}]))
                .await,
            403,
            10008,
        );

        // Mixed bulk: a foreign update is a missing record (skipped), nothing written.
        let res = app
            .post("/api/v1/tasks/bulk")
            .header("X-Test-Principal", "u-1")
            .json(json!([{"id": theirs, "title": "x"}]))
            .await;
        assert_eq!(res.json()["meta"]["affected"], 0, "{}", res.json());
        assert_eq!(task_title(&app, theirs).await, "theirs");

        // bulk/create stamps the owner column.
        let res = app
            .post("/api/v1/tasks/bulk/create")
            .header("X-Test-Principal", "u-1")
            .json(json!([{"title": "b1"}]))
            .await;
        res.assert_ok();
        let res = app
            .get("/api/v1/tasks?title=eq.b1")
            .header("X-Test-Principal", "u-1")
            .await;
        assert_eq!(res.json()["data"][0]["created_by"], "u-1", "{}", res.json());
    }

    #[laravel::test]
    async fn included_rows_of_an_owner_scoped_table_are_scoped_too() {
        let app = own_app(task_access());
        let res = app
            .post("/api/v1/projects")
            .header("X-Test-Principal", "boss")
            .json(json!({"name": "p"}))
            .await;
        res.assert_status(201);
        let project = res.json()["data"]["id"].as_i64().unwrap();
        let mine = create_task(&app, "u-1", json!({"title": "mine", "project_id": project})).await;
        let theirs = create_task(
            &app,
            "u-2",
            json!({"title": "theirs", "project_id": project}),
        )
        .await;

        for url in [
            "/api/v1/projects?select=*,tasks(*)",
            "/api/v1/projects?with=tasks",
        ] {
            let res = app.get(url).header("X-Test-Principal", "u-1").await;
            res.assert_ok();
            let tasks: Vec<i64> = res.json()["data"][0]["tasks"]
                .as_array()
                .unwrap_or_else(|| panic!("{}", res.json()))
                .iter()
                .filter_map(|t| t["id"].as_i64())
                .collect();
            assert_eq!(tasks, vec![mine], "{url}");
            assert!(!res.text().contains("theirs"), "{url}");
        }
        let res = app
            .get("/api/v1/projects?select=*,tasks(*)")
            .header("X-Test-Principal", "boss")
            .await;
        assert_eq!(res.json()["data"][0]["tasks"].as_array().unwrap().len(), 2);
        let _ = theirs;
    }

    #[laravel::test]
    async fn trusted_service_calls_are_not_owner_scoped() {
        use sp_api_rust::crud::service::{ListOptions, RecordService};
        use sp_api_rust::crud::validation::WriteOptions;
        let app = own_app(task_access());
        let theirs = create_task(&app, "u-2", json!({"title": "theirs"})).await;
        let service = app
            .resolve::<RecordService<sp_api_rust::crud::active::ActiveRecordStore>>()
            .await;
        // Explicitly trusted calls (seeders, internal jobs) are unscoped...
        let trusted = WriteOptions {
            actor_id: Some("u-1".into()),
            ..WriteOptions::trusted()
        };
        service
            .show("tasks", &json!(theirs), &trusted, false)
            .await
            .expect("trusted reads are unscoped");
        let page = service
            .list("tasks", &[], &trusted, &ListOptions::default())
            .await
            .unwrap();
        assert_eq!(page.rows.len(), 1);
        // ...but the default fails closed: the actor is owner-scoped.
        let default = WriteOptions {
            actor_id: Some("u-1".into()),
            ..WriteOptions::default()
        };
        let err = service
            .show("tasks", &json!(theirs), &default, false)
            .await
            .expect_err("default options are scoped");
        assert_eq!(err.status_code(), 404);
    }

    // -----------------------------------------------------------------------
    // PostgreSQL tenant context
    // -----------------------------------------------------------------------

    #[test]
    fn tenant_context_modes_and_statements_follow_php() {
        assert_eq!(
            PgTenantContextMode::parse("session"),
            PgTenantContextMode::Session
        );
        assert_eq!(
            PgTenantContextMode::parse("session_once"),
            PgTenantContextMode::SessionOnce
        );
        assert_eq!(
            PgTenantContextMode::parse("transaction_local"),
            PgTenantContextMode::TransactionLocal
        );
        assert_eq!(PgTenantContextMode::parse("off"), PgTenantContextMode::Off);
        // Unknown values fall back to `session`, as PHP does.
        assert_eq!(
            PgTenantContextMode::parse("bogus"),
            PgTenantContextMode::TransactionLocal,
            "unknown modes fall back to the pool-safe default"
        );
        assert_eq!(
            PgTenantContextMode::default(),
            PgTenantContextMode::TransactionLocal
        );

        let local =
            tenant_context_statement(PgTenantContextMode::TransactionLocal, Some("t-1")).unwrap();
        assert_eq!(local.sql, "SELECT set_config($1, $2, true)");
        assert_eq!(
            local.binds,
            vec![
                BindValue::String("app.tenant_id".into()),
                BindValue::String("t-1".into())
            ]
        );
        let local_none =
            tenant_context_statement(PgTenantContextMode::TransactionLocal, None).unwrap();
        assert_eq!(local_none.binds[1], BindValue::Null);

        for mode in [
            PgTenantContextMode::Session,
            PgTenantContextMode::SessionOnce,
        ] {
            let session = tenant_context_statement(mode, Some("t-1")).unwrap();
            assert_eq!(session.sql, "SELECT set_config($1, $2, false)");
            assert_eq!(session.binds[1], BindValue::String("t-1".into()));
            // No tenant clears the setting (PHP `SET SESSION app.tenant_id = NULL`).
            let cleared = tenant_context_statement(mode, Some("")).unwrap();
            assert_eq!(cleared.binds[1], BindValue::Null);
        }
        assert_eq!(
            tenant_context_statement(PgTenantContextMode::Off, Some("t")),
            None
        );
    }

    #[test]
    fn prepare_tenant_context_skips_off_other_drivers_and_duplicates() {
        let mut state = PgTenantContextState::default();
        assert_eq!(
            prepare_tenant_context(
                PgTenantContextMode::Off,
                DbDialect::Postgres,
                Some("t-1"),
                &mut state
            ),
            PgTenantContextOutcome::SkippedOff
        );
        assert_eq!(
            prepare_tenant_context(
                PgTenantContextMode::Session,
                DbDialect::Sqlite,
                Some("t-1"),
                &mut state
            ),
            PgTenantContextOutcome::SkippedDriver
        );
        let PgTenantContextOutcome::Set(ctx) = prepare_tenant_context(
            PgTenantContextMode::SessionOnce,
            DbDialect::Postgres,
            Some("t-1"),
            &mut state,
        ) else {
            panic!("expected a context");
        };
        assert_eq!(ctx.tenant_id.as_deref(), Some("t-1"));
        assert_eq!(ctx.mode, PgTenantContextMode::SessionOnce);
        assert_eq!(
            prepare_tenant_context(
                PgTenantContextMode::SessionOnce,
                DbDialect::Postgres,
                Some("t-1"),
                &mut state
            ),
            PgTenantContextOutcome::SkippedDuplicate
        );
        // `session` mode re-applies every time (PHP only dedupes session_once and
        // transaction_local); another tenant is a new context.
        assert!(matches!(
            prepare_tenant_context(
                PgTenantContextMode::Session,
                DbDialect::Postgres,
                Some("t-1"),
                &mut state
            ),
            PgTenantContextOutcome::Set(_)
        ));
        assert!(matches!(
            prepare_tenant_context(
                PgTenantContextMode::Session,
                DbDialect::Postgres,
                Some("t-1"),
                &mut state
            ),
            PgTenantContextOutcome::Set(_)
        ));
        assert!(matches!(
            prepare_tenant_context(
                PgTenantContextMode::SessionOnce,
                DbDialect::Postgres,
                Some("t-2"),
                &mut state
            ),
            PgTenantContextOutcome::Set(_)
        ));
        assert_eq!(state.stats.get("skipped_off"), Some(&1));
        assert_eq!(state.stats.get("skipped_driver"), Some(&1));
        assert_eq!(state.stats.get("skipped_duplicate"), Some(&1));
        assert_eq!(state.stats.get("set"), Some(&4));
    }

    fn pg_app(middlewares: Vec<PgTenantContextMiddleware>) -> Application {
        use laravel::http::Request;
        use sp_api_rust::envelope::ApiResponse;

        async fn echo(request: Request) -> ApiResponse<serde_json::Value> {
            let ctx = request.extension::<PgTenantContext>().map(|c| {
                json!({
                    "mode": c.mode.as_str(),
                    "tenant": c.tenant_id,
                    "sql": c.statement.sql,
                })
            });
            let stats = request
                .extension::<PgTenantContextState>()
                .map(|s| json!(s.stats))
                .unwrap_or(json!(null));
            ApiResponse::ok(json!({"ctx": ctx, "stats": stats}), String::new())
        }

        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_middleware(move |middleware, _| {
                for mw in middlewares {
                    middleware.append(mw);
                }
            })
            .with_routing(|routing, _| {
                routing.api(|route| {
                    route.get("/ctx", echo);
                });
            })
            .create()
    }

    #[laravel::test]
    async fn tenant_context_middleware_attaches_the_statement_for_postgres_only() {
        let pg = |mode| PgTenantContextMiddleware::new(mode, DbDialect::Postgres, "X-Tenant-ID");

        let app = pg_app(vec![pg(PgTenantContextMode::TransactionLocal)]);
        let body = app
            .get("/api/ctx")
            .header("X-Tenant-ID", "t-9")
            .await
            .json();
        assert_eq!(body["data"]["ctx"]["tenant"], "t-9", "{body}");
        assert_eq!(body["data"]["ctx"]["mode"], "transaction_local");
        assert_eq!(
            body["data"]["ctx"]["sql"],
            "SELECT set_config($1, $2, true)"
        );
        assert_eq!(body["data"]["stats"]["set"], 1);

        // No tenant header: the context clears the setting.
        let body = app.get("/api/ctx").await.json();
        assert_eq!(
            body["data"]["ctx"]["tenant"],
            serde_json::Value::Null,
            "{body}"
        );

        // Registered twice (global + route): applied once per request and mode.
        let app = pg_app(vec![
            pg(PgTenantContextMode::SessionOnce),
            pg(PgTenantContextMode::SessionOnce),
        ]);
        let body = app
            .get("/api/ctx")
            .header("X-Tenant-ID", "t-9")
            .await
            .json();
        assert_eq!(body["data"]["stats"]["set"], 1, "{body}");
        assert_eq!(body["data"]["stats"]["skipped_duplicate"], 1, "{body}");

        // Off, or not Postgres: no context.
        for mw in [
            pg(PgTenantContextMode::Off),
            PgTenantContextMiddleware::new(
                PgTenantContextMode::Session,
                DbDialect::Sqlite,
                "X-Tenant-ID",
            ),
        ] {
            let app = pg_app(vec![mw]);
            let body = app
                .get("/api/ctx")
                .header("X-Tenant-ID", "t-9")
                .await
                .json();
            assert_eq!(body["data"]["ctx"], serde_json::Value::Null, "{body}");
        }
    }

    // -----------------------------------------------------------------------
    // RLS inspector (`enable-pgsql-rls` / `validate`)
    // -----------------------------------------------------------------------

    #[test]
    fn rls_inspector_builds_php_policies_and_reads_inspection_rows() {
        assert_eq!(TENANT_ISOLATION_POLICY, "tenant_isolation");
        assert_eq!(PgRlsInspector::cast_type("integer"), "bigint");
        assert_eq!(PgRlsInspector::cast_type("bigint"), "bigint");
        assert_eq!(PgRlsInspector::cast_type("uuid"), "uuid");
        assert_eq!(PgRlsInspector::cast_type("string"), "text");
        assert_eq!(PgRlsInspector::cast_type("anything"), "text");

        assert_eq!(
            PgRlsInspector::enable_statements("orders", "tenant_id", "uuid").unwrap(),
            vec![
                "ALTER TABLE orders ENABLE ROW LEVEL SECURITY;".to_owned(),
                "DROP POLICY IF EXISTS tenant_isolation ON orders;".to_owned(),
                "CREATE POLICY tenant_isolation ON orders USING (NULLIF(current_setting('app.tenant_id', true), '') IS NULL OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);".to_owned(),
            ]
        );
        // PostgreSQL reads the setting back as '' (not NULL) once it has been set or reset on a
        // connection, so the policy treats '' and unset alike and never casts the raw setting.
        for cast in ["bigint", "uuid", "text"] {
            let policy = PgRlsInspector::enable_statements("orders", "tenant_id", cast)
                .unwrap()
                .remove(2);
            assert!(
                policy.contains("NULLIF(current_setting('app.tenant_id', true), '') IS NULL"),
                "{policy}"
            );
            assert!(
                !policy.contains("current_setting('app.tenant_id', true)::"),
                "the raw setting must not be cast: {policy}"
            );
        }
        // Identifiers are never spliced unchecked.
        assert!(
            PgRlsInspector::enable_statements("orders; DROP TABLE x", "tenant_id", "text").is_err()
        );
        assert!(PgRlsInspector::enable_statements("orders", "tenant_id\"", "text").is_err());
        assert!(PgRlsInspector::enable_statements("orders", "tenant_id", "text; --").is_err());
        assert!(PgRlsInspector::enable_statements("public.orders", "tenant_id", "text").is_ok());

        // Tenant tables: tables with a tenant column; one missing it in the DB is skipped.
        let a = TableSchema::new("zeta").tenant("tenant_id");
        let b = TableSchema::new("alpha").tenant("tenant_id");
        let c = TableSchema::new("plain");
        let d = TableSchema::new("ghost").tenant("tenant_id");
        let has_column = |table: &str, column: &str| table != "ghost" && column == "tenant_id";
        let resolved = PgRlsInspector::resolve([&a, &b, &c, &d], &[], has_column);
        assert_eq!(resolved.tables, vec!["alpha", "zeta"]);
        assert_eq!(resolved.skipped, vec!["ghost"]);
        let only = PgRlsInspector::resolve([&a, &b, &c, &d], &["zeta".to_owned()], has_column);
        assert_eq!(only.tables, vec!["zeta"]);
        assert!(only.skipped.is_empty());

        // The coverage query (PHP `coveredTables`), Postgres placeholders.
        let query =
            PgRlsInspector::covered_tables_query(&["alpha".into(), "zeta".into()]).expect("query");
        assert_eq!(
            query.sql,
            "SELECT v.name FROM (VALUES ($1::text), ($2::text)) AS v(name) JOIN pg_class c ON c.oid = to_regclass(v.name) WHERE c.relkind IN ('r', 'p') AND c.relrowsecurity AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = $3)"
        );
        assert_eq!(
            query.binds,
            vec![
                BindValue::String("alpha".into()),
                BindValue::String("zeta".into()),
                BindValue::String("tenant_isolation".into()),
            ]
        );
        assert_eq!(PgRlsInspector::covered_tables_query(&[]), None);

        let covered = PgRlsInspector::parse_covered_rows(&[
            json!({"name": "zeta"}),
            json!({"name": "alpha"}),
        ])
        .unwrap();
        assert_eq!(covered, vec!["alpha", "zeta"]);
        assert!(PgRlsInspector::parse_covered_rows(&[json!({"nom": "x"})]).is_err());
        assert_eq!(
            PgRlsInspector::uncovered(&["alpha".into(), "beta".into(), "zeta".into()], &covered),
            vec!["beta"]
        );
    }
}

// ===========================================================================
// SPAPI-31 Task 2, fix round 1: upsert ownership (C1, I2, M1), record RPC preload (C2),
// pool-safe tenant context (I1).
// ===========================================================================

mod own_records_fix_round_1 {
    use super::own_records_and_rls::*;
    use super::*;

    use sp_api_rust::config::SpPgsqlConfig;
    use sp_api_rust::http::middleware::pg_tenant::{
        PgTenantContextMode, PgTenantContextOutcome, PgTenantContextState, prepare_tenant_context,
    };
    use sp_api_rust::query::catalog::DbDialect;
    use sp_api_rust::query::compiler::BindValue;

    pub(super) async fn upsert_in(
        app: &Application,
        who: &str,
        tenant: &str,
        body: serde_json::Value,
    ) -> laravel::testing::TestResponse {
        app.post("/api/v1/tenant_tasks/upsert")
            .header("X-Test-Principal", who)
            .header("X-Tenant-ID", tenant)
            .json(body)
            .await
    }

    pub(super) async fn create_in(
        app: &Application,
        who: &str,
        tenant: &str,
        body: serde_json::Value,
    ) -> i64 {
        let res = app
            .post("/api/v1/tenant_tasks")
            .header("X-Test-Principal", who)
            .header("X-Tenant-ID", tenant)
            .json(body)
            .await;
        res.assert_status(201);
        res.json()["data"]["id"].as_i64().expect("id")
    }

    pub(super) async fn row(app: &Application, tenant: &str, id: i64) -> serde_json::Value {
        let res = app
            .get(format!("/api/v1/tenant_tasks?trashed=with&id=eq.{id}"))
            .header("X-Test-Principal", "boss")
            .header("X-Tenant-ID", tenant)
            .await;
        res.json()["data"][0].clone()
    }

    /// C1: u-1 owns `title = X` in tenant A, u-2 owns `title = X` in tenant B. u-1
    /// upserting `X` in tenant B must not take over u-2's row, whichever match the probe
    /// sees first.
    #[laravel::test]
    async fn upsert_cannot_overwrite_a_foreign_row_shadowed_by_an_own_row_in_another_tenant() {
        let app = own_app(task_access());
        create_in(&app, "u-1", "A", json!({"title": "X", "note": "mine"})).await;
        let theirs = create_in(&app, "u-2", "B", json!({"title": "X", "note": "secret"})).await;

        let res = upsert_in(
            &app,
            "u-1",
            "B",
            json!({"records": [{"title": "X", "note": "hijacked"}], "conflict_keys": ["title"]}),
        )
        .await;
        assert_error(&res, 403, 10008);
        assert!(!res.text().contains("secret"));
        assert_eq!(row(&app, "B", theirs).await["note"], "secret");

        #[cfg(feature = "bulk")]
        {
            let res = app
                .post("/api/v1/tenant_tasks/bulk/upsert?match_on=title")
                .header("X-Test-Principal", "u-1")
                .header("X-Tenant-ID", "B")
                .json(json!([{"title": "X", "note": "hijacked"}]))
                .await;
            assert_error(&res, 403, 10008);
            assert_eq!(row(&app, "B", theirs).await["note"], "secret");
        }

        // Like PHP, the probe is not tenant-filtered: a collision with any foreign row fails
        // closed, so u-2 cannot upsert `X` by title either (u-1 owns an `X` in tenant A)...
        assert_error(
            &upsert_in(
                &app,
                "u-2",
                "B",
                json!({"records": [{"title": "X", "note": "edited"}], "conflict_keys": ["title"]}),
            )
            .await,
            403,
            10008,
        );
        // ...but still upserts its own row by primary key.
        upsert_in(&app, "u-2", "B", json!({"id": theirs, "note": "edited"}))
            .await
            .assert_ok();
        assert_eq!(row(&app, "B", theirs).await["note"], "edited");
    }

    /// I2: the conflict-key probe includes soft-deleted rows (PHP probes the raw table).
    #[laravel::test]
    async fn upsert_conflict_probe_sees_trashed_foreign_rows() {
        let app = own_app(task_access());
        let theirs = create_in(&app, "u-2", "A", json!({"title": "gone"})).await;
        app.delete(format!("/api/v1/tenant_tasks/{theirs}"))
            .header("X-Test-Principal", "boss")
            .header("X-Tenant-ID", "A")
            .await
            .assert_ok();

        let res = upsert_in(
            &app,
            "u-1",
            "A",
            json!({"records": [{"title": "gone", "note": "x"}], "conflict_keys": ["title"]}),
        )
        .await;
        assert_error(&res, 403, 10008);
    }

    /// M1: the upsert update branch never rewrites `created_by_id` (PHP excludes every
    /// create-audit column from the update columns).
    #[laravel::test]
    async fn upsert_update_keeps_the_owner_audit_column() {
        let app = own_app(task_access());
        let mine = create_in(&app, "u-1", "A", json!({"title": "own"})).await;
        assert_eq!(row(&app, "A", mine).await["created_by_id"], "u-1");
        upsert_in(
            &app,
            "u-1",
            "A",
            json!({"id": mine, "title": "own 2", "created_by_id": "u-2"}),
        )
        .await
        .assert_ok();
        let stored = row(&app, "A", mine).await;
        assert_eq!(stored["title"], "own 2");
        assert_eq!(stored["created_by_id"], "u-1", "{stored}");
    }

    /// C2: a record RPC preloads the row as the caller: a foreign row is a 404, exactly like
    /// a missing one, and never reaches the handler.
    #[laravel::test]
    async fn record_rpc_preload_is_owner_scoped() {
        let app = own_app(task_access());
        let mine = create_task(&app, "u-1", json!({"title": "mine"})).await;
        let theirs = create_task(&app, "u-2", json!({"title": "theirs"})).await;

        let res = app
            .get(format!("/api/v1/tasks/{theirs}/rpc/peek"))
            .header("X-Test-Principal", "u-1")
            .await;
        assert_error(&res, 404, 10009);
        assert!(!res.text().contains("theirs"));
        let missing = app
            .get("/api/v1/tasks/999999/rpc/peek")
            .header("X-Test-Principal", "u-1")
            .await;
        assert_error(&missing, 404, 10009);
        assert_eq!(
            res.json()["message"],
            missing.json()["message"]
                .as_str()
                .map(|m| m.replace("999999", &theirs.to_string()))
                .unwrap_or_default()
        );

        let res = app
            .get(format!("/api/v1/tasks/{mine}/rpc/peek"))
            .header("X-Test-Principal", "u-1")
            .await;
        res.assert_ok();
        assert_eq!(res.json()["data"]["title"], "mine");
        app.get(format!("/api/v1/tasks/{theirs}/rpc/peek"))
            .header("X-Test-Principal", "boss")
            .await
            .assert_ok();
    }

    /// I1: the default mode is `transaction_local`; every context also carries the
    /// transaction-scoped statement a store runs inside the request transaction, and session
    /// modes carry the reset a pooled connection needs before it is returned.
    #[test]
    fn tenant_context_defaults_to_the_pool_safe_transaction_local_mode() {
        let defaults = SpPgsqlConfig::from_env(&laravel::config::Env::from_process());
        assert_eq!(defaults.tenant_context_mode, "transaction_local");
        assert!(PgTenantContextMode::TransactionLocal.is_pool_safe());
        assert!(PgTenantContextMode::Off.is_pool_safe());
        assert!(!PgTenantContextMode::Session.is_pool_safe());
        assert!(!PgTenantContextMode::SessionOnce.is_pool_safe());

        let mut state = PgTenantContextState::default();
        let PgTenantContextOutcome::Set(local) = prepare_tenant_context(
            PgTenantContextMode::default(),
            DbDialect::Postgres,
            Some("t-1"),
            &mut state,
        ) else {
            panic!("context expected");
        };
        assert_eq!(local.statement.sql, "SELECT set_config($1, $2, true)");
        assert_eq!(local.transaction_statement(), local.statement);
        assert_eq!(
            local.reset_statement(),
            None,
            "nothing outlives the transaction"
        );

        let PgTenantContextOutcome::Set(session) = prepare_tenant_context(
            PgTenantContextMode::Session,
            DbDialect::Postgres,
            Some("t-1"),
            &mut state,
        ) else {
            panic!("context expected");
        };
        assert_eq!(session.statement.sql, "SELECT set_config($1, $2, false)");
        let tx = session.transaction_statement();
        assert_eq!(tx.sql, "SELECT set_config($1, $2, true)");
        assert_eq!(tx.binds[1], BindValue::String("t-1".into()));
        let reset = session
            .reset_statement()
            .expect("session settings must be reset");
        assert_eq!(reset.sql, "SELECT set_config($1, $2, false)");
        assert_eq!(
            reset.binds,
            vec![BindValue::String("app.tenant_id".into()), BindValue::Null]
        );
    }
}

// ===========================================================================
// SPAPI-31 final review fixes: RPC handlers are owner-scoped (I1), create-audit
// columns always come from the actor (I2), fail-closed `WriteOptions` with one HTTP
// constructor (N1).
// ===========================================================================

mod final_review_fixes {
    use super::own_records_and_rls::*;
    use super::own_records_fix_round_1::{create_in, row, upsert_in};
    use super::*;

    use sp_api_rust::crud::validation::WriteOptions;

    /// I1: PHP applies `OwnRecordsScope` to every RecordService query of the logged-in
    /// user, so a host function reading through `ctx.write_options()` is scoped too.
    #[laravel::test]
    async fn rpc_handlers_reading_through_write_options_are_owner_scoped() {
        let app = own_app(task_access());
        let mine = create_task(&app, "u-1", json!({"title": "mine"})).await;
        let theirs = create_task(&app, "u-2", json!({"title": "theirs"})).await;

        let res = app
            .get("/api/v1/tasks/rpc/mine")
            .header("X-Test-Principal", "u-1")
            .await;
        res.assert_ok();
        assert_eq!(res.json()["data"], json!([mine]), "{}", res.json());

        assert_error(
            &app.get(format!("/api/v1/tasks/rpc/fetch?id={theirs}"))
                .header("X-Test-Principal", "u-1")
                .await,
            404,
            10009,
        );
        app.get(format!("/api/v1/tasks/rpc/fetch?id={mine}"))
            .header("X-Test-Principal", "u-1")
            .await
            .assert_ok();

        // An unrestricted caller's function sees everything.
        let res = app
            .get("/api/v1/tasks/rpc/mine")
            .header("X-Test-Principal", "boss")
            .await;
        assert_eq!(res.json()["data"].as_array().unwrap().len(), 2);
    }

    /// I2: `created_by` / `created_by_id` are the actor's on every HTTP create and upsert
    /// insert, whatever the client sends (PHP `CREATE_AUDIT_COLUMNS`), restricted or not.
    #[laravel::test]
    async fn create_audit_columns_are_stamped_with_the_actor_on_every_create() {
        let app = own_app(task_access());

        // `boss` holds no viewOwn: still stamped.
        let id = create_in(
            &app,
            "boss",
            "A",
            json!({"title": "forged", "created_by_id": "victim"}),
        )
        .await;
        assert_eq!(row(&app, "A", id).await["created_by_id"], "boss");

        let res = app
            .post("/api/v1/tasks")
            .header("X-Test-Principal", "boss")
            .json(json!({"title": "forged", "created_by": "victim"}))
            .await;
        res.assert_status(201);
        assert_eq!(res.json()["data"]["created_by"], "boss", "{}", res.json());

        // Upsert insert branch.
        let res = upsert_in(
            &app,
            "boss",
            "A",
            json!({"title": "fresh", "created_by_id": "victim"}),
        )
        .await;
        res.assert_ok();
        let fresh = res.json()["data"][0]["id"].as_i64().unwrap();
        assert_eq!(row(&app, "A", fresh).await["created_by_id"], "boss");

        // Bulk create.
        #[cfg(feature = "bulk")]
        {
            let res = app
                .post("/api/v1/tenant_tasks/bulk/create")
                .header("X-Test-Principal", "boss")
                .header("X-Tenant-ID", "A")
                .json(json!([{"title": "bulk", "created_by_id": "victim"}]))
                .await;
            res.assert_ok();
            let res = app
                .get("/api/v1/tenant_tasks?title=eq.bulk")
                .header("X-Test-Principal", "boss")
                .header("X-Tenant-ID", "A")
                .await;
            assert_eq!(
                res.json()["data"][0]["created_by_id"],
                "boss",
                "{}",
                res.json()
            );
        }

        // The victim does not see the forged rows as its own.
        let res = app
            .get("/api/v1/tenant_tasks")
            .header("X-Test-Principal", "u-1")
            .header("X-Tenant-ID", "A")
            .await;
        assert_eq!(res.json()["data"], json!([]), "{}", res.json());
    }

    /// N1: `WriteOptions` fails closed; `trusted()` is the explicit opt-out and
    /// `for_http(..)` the one HTTP constructor.
    #[test]
    fn write_options_fail_closed_and_http_options_enforce_everything() {
        let default = WriteOptions::default();
        assert!(default.enforce_access, "default enforces access");
        assert!(default.scope_own_records, "default scopes own records");

        let trusted = WriteOptions::trusted();
        assert!(!trusted.enforce_access && !trusted.scope_own_records);

        let http = WriteOptions::for_http(true, Some("t-1".into()), Some("u-1".into()));
        assert!(http.enforce_access && http.scope_own_records);
        assert!(http.tenant_enabled);
        assert_eq!(http.tenant_id.as_deref(), Some("t-1"));
        assert_eq!(http.actor_id.as_deref(), Some("u-1"));
        assert!(!http.override_timestamps);
        // A tenant header switches tenancy on even when the config does not.
        assert!(WriteOptions::for_http(false, Some("t".into()), None).tenant_enabled);
        assert!(!WriteOptions::for_http(false, None, None).tenant_enabled);
    }

    /// N1: every HTTP route runs with enforcement. `outsider` holds no permission on
    /// tasks (nested-child and include authorization: `enforce_access`); `u-1` holds
    /// `viewOwn:task` (owner scoping: `scope_own_records`).
    #[laravel::test]
    async fn every_http_route_runs_with_enforcement() {
        let app = own_app(task_access());
        let theirs = create_task(&app, "u-2", json!({"title": "theirs"})).await;
        let res = app
            .post("/api/v1/projects")
            .header("X-Test-Principal", "boss")
            .json(json!({"name": "p"}))
            .await;
        res.assert_status(201);
        let project = res.json()["data"]["id"].as_i64().unwrap();
        let nested = json!({"name": "n", "tasks": [{"title": "child"}]});
        let t = |path: &str| format!("/api/v1{path}");

        struct Case {
            route: &'static str,
            method: &'static str,
            path: String,
            who: &'static str,
            body: Option<serde_json::Value>,
            status: u16,
        }
        let mut cases = vec![
            // Reads.
            Case {
                route: "index (scope)",
                method: "GET",
                path: t(&format!("/tasks?id=eq.{theirs}")),
                who: "u-1",
                body: None,
                status: 200,
            },
            Case {
                route: "show (scope)",
                method: "GET",
                path: t(&format!("/tasks/{theirs}")),
                who: "u-1",
                body: None,
                status: 404,
            },
            Case {
                route: "index include (enforce)",
                method: "GET",
                path: t("/projects?select=*,tasks(*)"),
                who: "outsider",
                body: None,
                status: 403,
            },
            // Writes with nested children (enforce).
            Case {
                route: "create",
                method: "POST",
                path: t("/projects"),
                who: "outsider",
                body: Some(nested.clone()),
                status: 403,
            },
            Case {
                route: "update",
                method: "PUT",
                path: t(&format!("/projects/{project}")),
                who: "outsider",
                body: Some(nested.clone()),
                status: 403,
            },
            Case {
                route: "patch",
                method: "PATCH",
                path: t(&format!("/projects/{project}")),
                who: "outsider",
                body: Some(nested.clone()),
                status: 403,
            },
            // By-id writes on a foreign row (scope).
            Case {
                route: "update (scope)",
                method: "PUT",
                path: t(&format!("/tasks/{theirs}")),
                who: "u-1",
                body: Some(json!({"title": "x"})),
                status: 404,
            },
            Case {
                route: "patch (scope)",
                method: "PATCH",
                path: t(&format!("/tasks/{theirs}")),
                who: "u-1",
                body: Some(json!({"title": "x"})),
                status: 404,
            },
            Case {
                route: "delete (scope)",
                method: "DELETE",
                path: t(&format!("/tasks/{theirs}")),
                who: "u-1",
                body: None,
                status: 404,
            },
            Case {
                route: "restore (scope)",
                method: "POST",
                path: t(&format!("/tasks/{theirs}/restore")),
                who: "u-1",
                body: None,
                status: 404,
            },
            Case {
                route: "force (scope)",
                method: "DELETE",
                path: t(&format!("/tasks/{theirs}/force")),
                who: "u-1",
                body: None,
                status: 404,
            },
            Case {
                route: "upsert (scope)",
                method: "POST",
                path: t("/tasks/upsert"),
                who: "u-1",
                body: Some(json!({"id": theirs, "title": "x"})),
                status: 403,
            },
            // Record RPC preload (scope).
            Case {
                route: "record rpc",
                method: "GET",
                path: t(&format!("/tasks/{theirs}/rpc/peek")),
                who: "u-1",
                body: None,
                status: 404,
            },
        ];
        if cfg!(feature = "bulk") {
            cases.extend([
                Case {
                    route: "bulk/create",
                    method: "POST",
                    path: t("/projects/bulk/create"),
                    who: "outsider",
                    body: Some(json!([nested.clone()])),
                    status: 403,
                },
                Case {
                    route: "bulk/update",
                    method: "POST",
                    path: t("/projects/bulk/update"),
                    who: "outsider",
                    body: Some(json!([{"id": project, "tasks": [{"title": "c"}]}])),
                    status: 403,
                },
                Case {
                    route: "bulk (mixed)",
                    method: "POST",
                    path: t("/projects/bulk"),
                    who: "outsider",
                    body: Some(json!([nested.clone()])),
                    status: 403,
                },
                Case {
                    route: "bulk/upsert (scope)",
                    method: "POST",
                    path: t("/tasks/bulk/upsert?match_on=title"),
                    who: "u-1",
                    body: Some(json!([{"title": "theirs"}])),
                    status: 403,
                },
                Case {
                    route: "bulk/delete (scope)",
                    method: "POST",
                    path: t("/tasks/bulk/delete"),
                    who: "u-1",
                    body: Some(json!([theirs])),
                    status: 200,
                },
            ]);
        }

        for case in cases {
            let req = match case.method {
                "GET" => app.get(&case.path),
                "POST" => app.post(&case.path),
                "PUT" => app.put(&case.path),
                "PATCH" => app.patch(&case.path),
                _ => app.delete(&case.path),
            }
            .header("X-Test-Principal", case.who);
            let res = match case.body {
                Some(body) => req.json(body).await,
                None => req.await,
            };
            assert_eq!(
                res.status().as_u16(),
                case.status,
                "{}: {}",
                case.route,
                res.json()
            );
            assert!(
                !res.text().contains("\"theirs\"") || case.route == "bulk/upsert (scope)",
                "{}: {}",
                case.route,
                res.json()
            );
        }
        // Nothing foreign was touched, and no nested child was written.
        let res = app
            .get(format!("/api/v1/tasks/{theirs}"))
            .header("X-Test-Principal", "boss")
            .await;
        assert_eq!(res.json()["data"]["title"], "theirs");
        let res = app
            .get("/api/v1/tasks")
            .header("X-Test-Principal", "boss")
            .await;
        assert_eq!(
            res.json()["data"].as_array().unwrap().len(),
            1,
            "{}",
            res.json()
        );
    }
}
