//! The stdio MCP server (`sp-api:mcp`, PHP `McpServerCommand`): one JSON-RPC message
//! per line on stdin, one response per line on stdout.
//!
//! A console process has no request, so who it runs as is stated once, explicitly, by the
//! operator: `--principal <id>` (required for the data server; there is no ambient admin,
//! the id goes through the same permission pipeline as an HTTP caller) and `--tenant <id>`.
//! Neither can be changed by a tool argument. Stdout carries protocol messages only;
//! diagnostics go to stderr.

use std::io::{BufRead, Read, Write};

use laravel::console::{Console, clap};
use laravel::container::Inject;

use crate::auth::AuthenticatedPrincipal;
use crate::crud::active::ActiveRecordStore;
use crate::crud::service::{RecordService, RecordStore};

use super::server::{McpRuntime, McpServer, error_response};
use super::tool::McpCaller;

/// Longest line (message) the stdio server reads.
pub const MAX_LINE_BYTES: usize = 1_048_576;

enum Line {
    Text(Vec<u8>),
    TooLong,
}

/// Reads one line without ever holding more than `max` bytes; the rest of an oversized
/// line is discarded.
fn read_line<R: BufRead>(reader: &mut R, max: usize) -> std::io::Result<Option<Line>> {
    let mut buf = Vec::new();
    let read = reader
        .by_ref()
        .take(max as u64 + 1)
        .read_until(b'\n', &mut buf)?;
    if read == 0 {
        return Ok(None);
    }
    if buf.ends_with(b"\n") {
        return Ok(Some(Line::Text(buf)));
    }
    if buf.len() <= max {
        // The last line, without a newline.
        return Ok(Some(Line::Text(buf)));
    }
    // Too long: discard through the next newline in bounded chunks.
    loop {
        let mut sink = Vec::new();
        let n = reader.by_ref().take(8192).read_until(b'\n', &mut sink)?;
        if n == 0 || sink.ends_with(b"\n") {
            break;
        }
    }
    Ok(Some(Line::TooLong))
}

/// Serves `reader` to `writer` until the input closes. The (blocking) reads happen on
/// their own thread, so waiting for the next line never stalls an async worker; one line
/// is in flight at a time.
pub async fn serve<S, R, W>(
    server: &McpServer<'_, S>,
    caller: &McpCaller,
    reader: R,
    mut writer: W,
    max_line: usize,
) -> std::io::Result<()>
where
    S: RecordStore,
    R: BufRead + Send + 'static,
    W: Write,
{
    let (tx, mut rx) = tokio::sync::mpsc::channel::<std::io::Result<Line>>(1);
    std::thread::spawn(move || {
        let mut reader = reader;
        loop {
            let item = match read_line(&mut reader, max_line) {
                Ok(Some(line)) => Ok(line),
                Ok(None) => break,
                Err(error) => Err(error),
            };
            let failed = item.is_err();
            if tx.blocking_send(item).is_err() || failed {
                break;
            }
        }
    });
    while let Some(line) = rx.recv().await {
        let response = match line? {
            Line::TooLong => Some(error_response(
                &serde_json::Value::Null,
                -32600,
                "Request too large",
            )),
            Line::Text(bytes) => {
                let trimmed = bytes.trim_ascii();
                if trimmed.is_empty() {
                    continue;
                }
                server.handle_body(trimmed, caller).await.body
            }
        };
        if let Some(response) = response {
            // A response that cannot be encoded is answered, never written as an empty
            // line (which a client would read as a protocol error).
            let line = serde_json::to_string(&response).unwrap_or_else(|_| {
                serde_json::to_string(&error_response(
                    &serde_json::Value::Null,
                    -32603,
                    "Internal error",
                ))
                .unwrap_or_else(|_| {
                    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}".to_owned()
                })
            });
            writeln!(writer, "{line}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

/// A principal id the operator may state: 1-128 printable, non-whitespace characters. The id
/// still goes through the permission pipeline; this only refuses garbage (control characters,
/// a pasted sentence) so it never becomes a rate-limit key, audit actor or log line.
pub fn valid_principal(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= 128
        && id.chars().all(|c| !c.is_whitespace() && !c.is_control())
}

/// Run the MCP stdio server.
#[derive(clap::Parser)]
#[command(name = "sp-api:mcp", aliases = ["sp-laravel-api:mcp"])]
pub(crate) struct McpServe {
    /// The user every call runs as (required unless --schema-only). Their permissions
    /// apply exactly as over HTTP.
    #[arg(long)]
    principal: Option<String>,
    /// Tenant id to scope every data tool call to. Required for tenant-scoped tables.
    #[arg(long)]
    tenant: Option<String>,
    /// Serve the schema discovery tools only.
    #[arg(long)]
    schema_only: bool,
}

#[laravel::console::command]
impl McpServe {
    async fn handle(
        self,
        _console: &mut Console,
        runtime: Inject<McpRuntime>,
        service: Inject<RecordService<ActiveRecordStore>>,
    ) -> laravel::Result<u8> {
        let enabled = if self.schema_only {
            runtime.settings.schema_enabled
        } else {
            runtime.settings.data_enabled
        };
        if !enabled {
            eprintln!(
                "The MCP server is not enabled: set {}.",
                if self.schema_only {
                    "SP_API_MCP_ENABLED"
                } else {
                    "SP_RECORD_MCP_ENABLED"
                }
            );
            return Ok(1);
        }
        let principal = self
            .principal
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty());
        if !self.schema_only && principal.is_none() {
            eprintln!(
                "Refusing to start: --principal <id> is required. The stdio server never runs as an ambient admin."
            );
            return Ok(1);
        }
        if principal.is_some_and(|id| !valid_principal(id)) {
            eprintln!(
                "Refusing to start: --principal is not a valid user id (1-128 printable characters, no whitespace or control characters)."
            );
            return Ok(1);
        }
        let caller = McpCaller::new(
            principal.map(|id| AuthenticatedPrincipal { id: id.to_owned() }),
            self.tenant.clone(),
        );
        let server = McpServer::new(&service, &runtime, self.schema_only);
        // Not the `lock()` guards: they are not `Send`, and the command future must be.
        let stdin = std::io::BufReader::new(std::io::stdin());
        let stdout = std::io::stdout();
        if let Err(error) = serve(&server, &caller, stdin, stdout, MAX_LINE_BYTES).await {
            eprintln!("MCP stdio stopped: {}", error.kind());
            return Ok(1);
        }
        Ok(0)
    }
}
