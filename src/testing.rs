// projects/sp-api-rust/src/testing.rs
//! Contract harness shared by `examples/contract_server.rs` and the crate's tests.
//!
//! Only compiled with the `testing` feature (the crate's own tests and examples enable it through
//! a dev-dependency on itself). Not for production: any `Authorization: Bearer <token>` is a
//! signed-in principal and the store is in memory.
//!
//! The app mounts [`register_api_routes`] with an empty `api_prefix` (routes at `/{table}`),
//! default `rpc_prefix` (`rpc`), tenancy off, and one table, `customers` (`id`, `name`, `total`),
//! seeded by [`seed_contract_data`] as `projects/sp-nodejs/contract/seed/README.md` asks.

use laravel::foundation::Application;
use serde_json::json;

use crate::crud::active::ActiveRecordStore;

use crate::crud::service::RecordService;
use crate::crud::validation::WriteOptions;
use crate::http::PackageEnvelopeErrorMiddleware;
use crate::http::handlers::records::AuthenticatedPrincipal;
use crate::http::middleware::RequestIdMiddleware;
use crate::http::router::register_api_routes;
use crate::schema::{ColumnDef, ColumnType, TableSchema};
use crate::{SpApiRustServiceProvider, SpRecordConfig};

/// Principal id given to every bearer caller.
pub const CONTRACT_PRINCIPAL: &str = "contract";

/// `customers` seed rows `(name, total)`: more than 2 and fewer than 1000 rows, one named
/// `Acme, Inc.`, totals both inside and outside `[100, 500)`.
pub const CONTRACT_SEED: [(&str, i64); 6] = [
    ("Acme, Inc.", 250),
    ("Globex", 50),
    ("Initech", 120),
    ("Umbrella", 750),
    ("Hooli", 499),
    ("Stark", 1000),
];

/// TEST/EXAMPLE ONLY: accepts any Bearer token as a signed-in user. Never mount in production.
///
/// Treats any non-empty `Authorization: Bearer <token>` as the principal [`CONTRACT_PRINCIPAL`].
/// Requests without one pass through unauthenticated: `customers` keeps the default
/// `auth_read` / `auth_write`, so they answer `401` / `10002` (as non-public RPC does).
#[derive(Debug, Clone, Copy, Default)]
pub struct InsecureAnyBearer;

impl laravel::http::Middleware for InsecureAnyBearer {
    async fn handle(
        &self,
        mut request: laravel::http::Request,
        next: laravel::http::Next,
    ) -> laravel::Result<laravel::http::Response> {
        let has_bearer = request
            .header("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|token| !token.trim().is_empty());
        if has_bearer {
            request.extensions_mut().insert(AuthenticatedPrincipal {
                id: CONTRACT_PRINCIPAL.to_owned(),
            });
        }
        Ok(next.run(request).await)
    }
}

/// The `customers` table the core contract suites use (`SP_CONTRACT_TABLE` default).
pub fn contract_customers() -> TableSchema {
    TableSchema::new("customers")
        .column(ColumnDef::new("id", ColumnType::Integer).nullable(false))
        .column(ColumnDef::new("name", ColumnType::String).nullable(false))
        .column(ColumnDef::new("total", ColumnType::Decimal).nullable(true))
        .column(ColumnDef::new("created_at", ColumnType::DateTime).nullable(true))
        .column(ColumnDef::new("updated_at", ColumnType::DateTime).nullable(true))
}

/// The harness application (not yet seeded: call [`seed_contract_data`]).
pub fn contract_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(SpApiRustServiceProvider::new(|reg| {
                reg.register_table(contract_customers());
            }));
        })
        .with_middleware(|middleware, _| {
            middleware.append(RequestIdMiddleware);
            middleware.append(InsecureAnyBearer);
            middleware.append(PackageEnvelopeErrorMiddleware);
        })
        .with_routing(|routing, config| {
            let mut cfg = config.section::<SpRecordConfig>().clone();
            cfg.api_prefix = String::new();
            routing.routes(move |route| register_api_routes(route, &cfg));
        })
        .create()
}

/// Inserts [`CONTRACT_SEED`] into `customers` through the record service.
///
/// # Panics
///
/// When a seed row is rejected (a harness bug).
pub async fn seed_contract_data(app: &Application) {
    let service = app.resolve::<RecordService<ActiveRecordStore>>().await;
    let opts = WriteOptions::trusted();
    for (name, total) in CONTRACT_SEED {
        service
            .create("customers", json!({ "name": name, "total": total }), &opts)
            .await
            .unwrap_or_else(|e| panic!("seed customer `{name}`: {e:?}"));
    }
}
