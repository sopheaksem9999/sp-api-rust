//! Contract harness server for the client SDK contract suites.
//!
//! ```text
//! cargo run --example contract_server -- --port 18000
//! ```
//!
//! Serves `sp_api_rust::testing::contract_app()` on `127.0.0.1` only: routes at the root
//! (empty `api_prefix`), an in-memory store, `customers` seeded per
//! `projects/sp-nodejs/contract/seed/README.md`, and any `Authorization: Bearer <token>` as a
//! signed-in principal. Then, for example:
//!
//! ```text
//! cd projects/sp-nodejs/sp-laravel-api-js
//! SP_CONTRACT_URL=http://127.0.0.1:18000 SP_CONTRACT_TOKEN=test \
//!     pnpm vitest run test/core/core.contract.test.ts
//! ```
//!
//! Test-only: never expose it beyond localhost.

use sp_api_rust::testing::{contract_app, seed_contract_data};

const DEFAULT_PORT: u16 = 18000;
const USAGE: &str = "usage: contract_server [--port <port>]";

fn parse_port(args: impl IntoIterator<Item = String>) -> Result<u16, String> {
    let mut port = DEFAULT_PORT;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let value = match arg.as_str() {
            "--port" | "-p" => args.next().ok_or_else(|| USAGE.to_owned())?,
            "--help" | "-h" => return Err(USAGE.to_owned()),
            other => match other.strip_prefix("--port=") {
                Some(v) => v.to_owned(),
                None => return Err(format!("unknown argument `{other}`\n{USAGE}")),
            },
        };
        port = value
            .parse()
            .map_err(|_| format!("invalid port `{value}`\n{USAGE}"))?;
    }
    Ok(port)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let port = match parse_port(std::env::args().skip(1)) {
        Ok(port) => port,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };

    let app = contract_app();
    seed_contract_data(&app).await;
    println!("listening on http://127.0.0.1:{port}");
    app.serve(("127.0.0.1", port)).await
}
