//! `sp-api:export-openapi` (PHP `sp-laravel-api:export-openapi`).

use std::path::{Path, PathBuf};

use laravel::console::{Console, clap};
use laravel::container::Inject;
use serde_json::Value;

use super::OpenApiService;
use super::fs::write_single_file;

/// Export the OpenAPI 3.1 specification generated from the registered tables.
#[derive(clap::Parser)]
#[command(name = "sp-api:export-openapi", aliases = ["sp-laravel-api:export-openapi"])]
pub(crate) struct ExportOpenApi {
    /// Output file (relative to the project root). Defaults to `SP_LARAVEL_API_OPENAPI_OUTPUT`.
    #[arg(long)]
    output: Option<String>,
    /// Output format: json or yaml.
    #[arg(long, default_value = "json")]
    format: String,
    /// Pretty-print JSON output (ignored for YAML).
    #[arg(long)]
    pretty: bool,
}

#[laravel::console::command]
impl ExportOpenApi {
    async fn handle(
        self,
        console: &mut Console,
        service: Inject<OpenApiService>,
    ) -> laravel::Result<u8> {
        let format = self.format.to_ascii_lowercase();
        if !matches!(format.as_str(), "json" | "yaml" | "yml") {
            console.error(format!(
                "Invalid format \"{format}\". Supported values: json, yaml"
            ));
            return Ok(1);
        }
        let spec = match service.generate() {
            Ok(spec) => spec,
            Err(error) => {
                console.error(format!("Failed to generate OpenAPI specification: {error}"));
                return Ok(1);
            }
        };
        let output = self
            .output
            .filter(|o| !o.trim().is_empty())
            .unwrap_or_else(|| service.settings().export_output.clone());
        let mut path = resolve_output(&output);
        // Auto-fix the extension when the format does not match the path (PHP).
        let yaml = format != "json";
        match (yaml, path.extension().and_then(|e| e.to_str())) {
            (true, Some("json")) => path.set_extension("yaml"),
            (false, Some("yaml" | "yml")) => path.set_extension("json"),
            _ => false,
        };
        let content = if yaml {
            to_yaml(&spec)
        } else if self.pretty {
            serde_json::to_string_pretty(&spec).unwrap_or_default()
        } else {
            serde_json::to_string(&spec).unwrap_or_default()
        };
        if let Err(error) = write_single_file(&path, content.as_bytes()) {
            console.error(format!("Failed to write file: {error}"));
            return Ok(1);
        }
        let paths = spec
            .get("paths")
            .and_then(Value::as_object)
            .map_or(0, serde_json::Map::len);
        console.info("OpenAPI specification exported successfully.");
        console.line(format!("  Output : {}", path.display()));
        console.line(format!("  Format : {}", if yaml { "YAML" } else { "JSON" }));
        console.line(format!("  Paths  : {paths} path(s)"));
        console.line(format!(
            "  Version: {}",
            spec.get("openapi").and_then(Value::as_str).unwrap_or("n/a")
        ));
        Ok(0)
    }
}

/// An absolute path as is; a relative one against the application's base path (PHP `base_path`).
pub(crate) fn resolve_output(output: &str) -> PathBuf {
    let path = Path::new(output);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        laravel::config().app.base_path.join(path)
    }
}

/// YAML for the document. Every string is a double-quoted scalar and every key is quoted, so
/// the output is unambiguous YAML (JSON string escapes are valid YAML escapes).
pub fn to_yaml(value: &Value) -> String {
    let mut out = String::new();
    yaml_node(value, 0, &mut out);
    out.push('\n');
    out
}

fn scalar(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_default(),
        _ => String::new(),
    }
}

fn yaml_node(value: &Value, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (index, (key, nested)) in map.iter().enumerate() {
                if index > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push_str(&serde_json::to_string(key).unwrap_or_default());
                out.push(':');
                yaml_child(nested, indent, out);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (index, nested) in items.iter().enumerate() {
                if index > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push('-');
                yaml_child(nested, indent, out);
            }
        }
        Value::Object(_) => {
            out.push_str(&pad);
            out.push_str("{}");
        }
        Value::Array(_) => {
            out.push_str(&pad);
            out.push_str("[]");
        }
        other => {
            out.push_str(&pad);
            out.push_str(&scalar(other));
        }
    }
}

fn yaml_child(value: &Value, indent: usize, out: &mut String) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            out.push('\n');
            yaml_node(value, indent + 1, out);
        }
        Value::Array(items) if !items.is_empty() => {
            out.push('\n');
            yaml_node(value, indent + 1, out);
        }
        Value::Object(_) => out.push_str(" {}"),
        Value::Array(_) => out.push_str(" []"),
        other => {
            out.push(' ');
            out.push_str(&scalar(other));
        }
    }
}
