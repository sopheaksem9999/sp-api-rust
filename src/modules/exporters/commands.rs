//! `sp-api:export-bruno` and `sp-api:export-postman` (PHP `sp-laravel-api:export-*`).
//!
//! Output defaults: `api-client/bruno` (a folder) and `api-client/postman/collection.json`,
//! relative to the project root. Options (PHP): `--output`, `--regen=a,b|all`, `--force`,
//! `--dry-run`. Exit codes: `0` success, `1` failure, `2` invalid options.

use std::collections::BTreeSet;
use std::path::Path;

use laravel::console::{Console, clap};
use laravel::container::Inject;
use serde_json::Value;

use super::bruno::BrunoExisting;
use super::fs::{load_existing_directory_checked, write_files_guarded, write_single_file};
use super::{
    ApiClientEmitter, ApiClientExportService, BrunoEmitter, ExportResult, ExportSettings,
    PostmanEmitter,
};
use crate::modules::openapi::OpenApiService;
use crate::modules::openapi::commands::resolve_output;

/// Export the OpenAPI spec to a Bruno collection folder with a sub-folder per table.
#[derive(clap::Parser)]
#[command(name = "sp-api:export-bruno", aliases = ["sp-laravel-api:export-bruno"])]
pub(crate) struct ExportBruno {
    /// Output folder. Defaults to api-client/bruno (relative to the project root).
    #[arg(long)]
    output: Option<String>,
    /// Comma-separated table keys to regenerate, or "all". Tables not listed are skipped when
    /// already in the collection.
    #[arg(long)]
    regen: Option<String>,
    /// Regenerate all package-generated requests and collection support files.
    #[arg(long)]
    force: bool,
    /// Print the diff summary; do not write files.
    #[arg(long)]
    dry_run: bool,
}

#[laravel::console::command]
impl ExportBruno {
    async fn handle(
        self,
        console: &mut Console,
        service: Inject<OpenApiService>,
    ) -> laravel::Result<u8> {
        let options = Options {
            output: self.output,
            regen: self.regen,
            force: self.force,
            dry_run: self.dry_run,
        };
        Ok(run(
            console,
            &service,
            &BrunoEmitter,
            "api-client/bruno",
            &options,
        ))
    }
}

/// Export the OpenAPI spec to a Postman v2.1 collection file.
#[derive(clap::Parser)]
#[command(name = "sp-api:export-postman", aliases = ["sp-laravel-api:export-postman"])]
pub(crate) struct ExportPostman {
    /// Output file. Defaults to api-client/postman/collection.json (relative to the project root).
    #[arg(long)]
    output: Option<String>,
    /// Comma-separated table keys to regenerate, or "all". Tables not listed are skipped when
    /// already in the collection.
    #[arg(long)]
    regen: Option<String>,
    /// Regenerate all package-generated requests and collection metadata.
    #[arg(long)]
    force: bool,
    /// Print the diff summary; do not write the file.
    #[arg(long)]
    dry_run: bool,
}

#[laravel::console::command]
impl ExportPostman {
    async fn handle(
        self,
        console: &mut Console,
        service: Inject<OpenApiService>,
    ) -> laravel::Result<u8> {
        let options = Options {
            output: self.output,
            regen: self.regen,
            force: self.force,
            dry_run: self.dry_run,
        };
        Ok(run(
            console,
            &service,
            &PostmanEmitter,
            "api-client/postman/collection.json",
            &options,
        ))
    }
}

pub(crate) struct Options {
    pub output: Option<String>,
    pub regen: Option<String>,
    pub force: bool,
    pub dry_run: bool,
}

/// A collection format on disk.
pub(crate) trait Collection: ApiClientEmitter {
    const NAME: &'static str;
    fn load(&self, path: &Path) -> Result<Option<Self::Existing>, String>;
    fn write(
        &self,
        path: &Path,
        output: &Self::Output,
        result: &ExportResult,
        existing: Option<&Self::Existing>,
        force: bool,
    ) -> Result<Vec<String>, String>;
    /// Request names (`added`/`regenerated` in the plan) whose file was left alone at write
    /// time, as `(folder, name)`; the report moves them to "skipped".
    fn left_alone(
        &self,
        _result: &ExportResult,
        _output: &Self::Output,
        _written: &[String],
    ) -> Vec<(String, String)> {
        Vec::new()
    }
    /// True when writing `output` would change nothing (so the file is not rewritten).
    fn unchanged(&self, _existing: Option<&Self::Existing>, _output: &Self::Output) -> bool {
        false
    }
}

impl Collection for BrunoEmitter {
    const NAME: &'static str = "Bruno";

    fn load(&self, path: &Path) -> Result<Option<Self::Existing>, String> {
        if path.is_file() {
            return Err(format!(
                "{} is a file; the Bruno export needs a folder.",
                path.display()
            ));
        }
        if !path.is_dir() {
            return Ok(None);
        }
        let (files, truncated) = load_existing_directory_checked(path);
        let files = BrunoExisting::new(files).with_truncated(truncated);
        Ok((!files.is_empty()).then_some(files))
    }

    fn write(
        &self,
        path: &Path,
        output: &Self::Output,
        result: &ExportResult,
        existing: Option<&Self::Existing>,
        force: bool,
    ) -> Result<Vec<String>, String> {
        // Only regenerated folders (or --force) may replace a file; everything else is
        // create-only, so a file that appeared since it was read is never overwritten. The
        // environment file is topped up in place only when it was actually read.
        write_files_guarded(path, output, |relative| {
            BrunoEmitter::may_replace(relative, result, existing, force)
        })
        .map_err(|e| e.to_string())
    }

    fn left_alone(
        &self,
        result: &ExportResult,
        output: &Self::Output,
        written: &[String],
    ) -> Vec<(String, String)> {
        let written: BTreeSet<&str> = written.iter().map(String::as_str).collect();
        let mut out = Vec::new();
        for folder in &result.folders {
            for request in &folder.requests {
                let path = BrunoEmitter::request_path(&folder.name, &request.name);
                if output.contains_key(&path) && !written.contains(path.as_str()) {
                    out.push((folder.name.clone(), request.name.clone()));
                }
            }
        }
        out
    }
}

impl Collection for PostmanEmitter {
    const NAME: &'static str = "Postman";

    fn load(&self, path: &Path) -> Result<Option<Self::Existing>, String> {
        if path.is_dir() {
            return Err(format!(
                "{} is a folder; the Postman export needs a file.",
                path.display()
            ));
        }
        if !path.is_file() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(path)
            .map_err(|_| "could not read the existing file".to_owned())?;
        if raw.is_empty() {
            return Ok(None);
        }
        match serde_json::from_str::<Value>(&raw) {
            Ok(value @ Value::Object(_)) => Ok(Some(value)),
            _ => Err(format!(
                "Existing file at {} is not valid JSON.",
                path.display()
            )),
        }
    }

    fn unchanged(&self, existing: Option<&Self::Existing>, output: &Self::Output) -> bool {
        existing == Some(output)
    }

    fn write(
        &self,
        path: &Path,
        output: &Self::Output,
        _result: &ExportResult,
        _existing: Option<&Self::Existing>,
        _force: bool,
    ) -> Result<Vec<String>, String> {
        let json = serde_json::to_string_pretty(output).map_err(|e| e.to_string())?;
        write_single_file(path, json.as_bytes()).map_err(|e| e.to_string())?;
        Ok(vec![path.display().to_string()])
    }
}

pub(crate) fn run<E: Collection>(
    console: &mut Console,
    service: &OpenApiService,
    emitter: &E,
    default_output: &str,
    options: &Options,
) -> u8 {
    let output = options
        .output
        .as_deref()
        .filter(|o| !o.trim().is_empty())
        .unwrap_or(default_output);
    let path = resolve_output(output);
    let mut regen = parse_regen(options.regen.as_deref());
    if options.force && regen.is_some() {
        console.error("The --force and --regen options cannot be used together.");
        return 2;
    }
    if options.force {
        regen = Some(vec!["all".to_owned()]);
    }
    let spec = match service.generate() {
        Ok(spec) => spec,
        Err(error) => {
            console.error(format!("Failed to generate OpenAPI specification: {error}"));
            return 1;
        }
    };
    if let Some(keys) = &regen {
        let available = collect_tags(&spec);
        let invalid: Vec<&String> = keys
            .iter()
            .filter(|k| *k != "all" && !available.contains(&k.to_lowercase()))
            .collect();
        if !invalid.is_empty() {
            console.error(format!(
                "Invalid --regen value(s): {}",
                invalid
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            console.line(format!(
                "Available tables: {}",
                available.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
            return 2;
        }
    }
    let existing = match emitter.load(&path) {
        Ok(existing) => existing,
        Err(message) => {
            console.error(message);
            return 1;
        }
    };
    let settings = ExportSettings::new(
        &service.settings().app_name,
        &service.settings().server_url,
        &service.settings().api_prefix,
        &service.settings().login_api,
        &service.settings().access_token_key,
    );
    let mut result = ApiClientExportService::new(settings).build(
        &spec,
        existing.as_ref(),
        regen.as_deref(),
        emitter,
    );
    let rendered = emitter.render(&result, existing.as_ref(), options.force);
    if options.dry_run {
        print_summary(console, &spec, &path, &result);
        print_warnings(console, emitter, &result, existing.as_ref());
        return 0;
    }
    if emitter.unchanged(existing.as_ref(), &rendered) {
        print_summary(console, &spec, &path, &result);
        print_warnings(console, emitter, &result, existing.as_ref());
        console.line("");
        console.line("Nothing to change.");
        return 0;
    }
    let written = match emitter.write(&path, &rendered, &result, existing.as_ref(), options.force) {
        Ok(written) => written,
        Err(message) => {
            print_summary(console, &spec, &path, &result);
            console.error(format!("Failed to write {} collection: {message}", E::NAME));
            return 1;
        }
    };
    // A file that appeared (or differs only in letter case) between the read and the write was
    // left alone: report it as skipped, not added.
    for (folder, name) in emitter.left_alone(&result, &rendered, &written) {
        result.mark_skipped(&folder, &name);
    }
    print_summary(console, &spec, &path, &result);
    print_warnings(console, emitter, &result, existing.as_ref());
    print_summary(console, &spec, &path, &result);
    console.line("");
    console.line("Done. Run with --regen=all to regenerate the full collection.");
    0
}

fn print_warnings<E: Collection>(
    console: &mut Console,
    emitter: &E,
    result: &ExportResult,
    existing: Option<&E::Existing>,
) {
    for warning in emitter.warnings(result, existing) {
        console.line(format!("! {warning}"));
    }
}

fn parse_regen(raw: Option<&str>) -> Option<Vec<String>> {
    let raw = raw.map(str::trim).filter(|r| !r.is_empty())?;
    Some(
        raw.split(',')
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

fn collect_tags(spec: &Value) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    for item in spec
        .get("paths")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|p| p.values())
    {
        for op in item.as_object().into_iter().flat_map(|i| i.values()) {
            for tag in op
                .get("tags")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(tag) = tag.as_str() {
                    tags.insert(tag.to_lowercase());
                }
            }
        }
    }
    tags
}

fn print_summary(console: &mut Console, spec: &Value, path: &Path, result: &ExportResult) {
    let paths = spec
        .get("paths")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    console.line(format!(
        "OpenAPI spec loaded: {paths} paths, {} tags",
        collect_tags(spec).len()
    ));
    console.line(format!("Collection: {}", path.display()));
    console.line("");
    let line = |symbol: &str, label: &str, names: &[String]| {
        format!("{symbol} {label} ({})  {}", names.len(), names.join(", "))
    };
    console.line(line("+", "Added      ", &result.added));
    console.line(line("~", "Regenerated", &result.regenerated));
    console.line(line("-", "Skipped    ", &result.skipped));
    console.line(line("?", "Suggestions", &result.suggestions));
}
