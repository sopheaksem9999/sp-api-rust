//! Confined, atomic file output for the exporters.
//!
//! Nothing a table, request or user-supplied name contains can steer a write out of the output
//! directory: file names are sanitised ([`sanitize_file_name`]), relative paths are validated
//! component by component ([`confined_path`]: no `..`, no root, no separator tricks), no path
//! element on the way may be a symlink, and a file is written to a temporary name and renamed
//! into place so a crash never leaves a half-written collection.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

const MAX_NAME_LEN: usize = 120;
/// Most files read back from an existing Bruno collection.
const MAX_EXISTING_FILES: usize = 20_000;
/// Largest existing file read back (a hand-edited request is never this large).
const MAX_EXISTING_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("unsafe output path: {0}")]
    UnsafePath(String),
    #[error("{0}")]
    Io(String),
}

fn io_err(context: &str, error: &std::io::Error) -> ExportError {
    ExportError::Io(format!("{context}: {}", error.kind()))
}

/// A file or folder name safe on every platform: separators, drive/reserved characters and
/// control characters become `_`; a name made only of dots, or starting with one, gets a `_`
/// prefix; empty names become `_`; the length is capped. Deterministic.
pub fn sanitize_file_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    out = out.trim().to_owned();
    if out.chars().count() > MAX_NAME_LEN {
        out = out.chars().take(MAX_NAME_LEN).collect();
    }
    if out.is_empty() {
        return "_".to_owned();
    }
    if out.starts_with('.') {
        out.insert(0, '_');
    }
    // Windows strips trailing dots and spaces.
    while out.ends_with('.') || out.ends_with(' ') {
        out.pop();
        out.push('_');
    }
    out
}

fn safe_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && !component.starts_with('.')
        && !component.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
}

/// `root` + `relative` (`a/b.bru`), refused when any component is not a plain file name.
pub fn confined_path(root: &Path, relative: &str) -> Result<PathBuf, ExportError> {
    if relative.is_empty() || relative.starts_with('/') {
        return Err(ExportError::UnsafePath(relative.to_owned()));
    }
    let mut path = root.to_path_buf();
    for component in relative.split('/') {
        // `bruno.json` and friends are fine; hidden names and traversal are not.
        if !safe_component(component) {
            return Err(ExportError::UnsafePath(relative.to_owned()));
        }
        path.push(component);
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(ExportError::UnsafePath(relative.to_owned()));
    }
    Ok(path)
}

/// Refuses a symlink anywhere between `root` (inclusive) and `path`.
fn ensure_no_symlinks(root: &Path, path: &Path) -> Result<(), ExportError> {
    let mut current = root.to_path_buf();
    let relative = path
        .strip_prefix(root)
        .map_err(|_| ExportError::UnsafePath(path.display().to_string()))?;
    let check = |p: &Path| -> Result<(), ExportError> {
        match fs::symlink_metadata(p) {
            Ok(meta) if meta.file_type().is_symlink() => Err(ExportError::UnsafePath(format!(
                "{} is a symlink",
                p.display()
            ))),
            _ => Ok(()),
        }
    };
    check(&current)?;
    for component in relative.components() {
        current.push(component);
        check(&current)?;
    }
    Ok(())
}

/// Creates `dir` (and parents) below `root`, one level at a time, refusing symlinks.
fn create_dirs(root: &Path, dir: &Path) -> Result<(), ExportError> {
    ensure_no_symlinks(root, dir)?;
    fs::create_dir_all(dir).map_err(|e| io_err("could not create directory", &e))?;
    ensure_no_symlinks(root, dir)
}

/// Writes `bytes` to `path` atomically (temporary file in the same directory, then rename).
/// An existing target must be a regular file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ExportError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(ExportError::UnsafePath(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| ExportError::UnsafePath(path.display().to_string()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ExportError::UnsafePath(path.display().to_string()))?;
    let temp = parent.join(format!(".{file_name}.{}.tmp", laravel::str::uuid()));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|e| io_err("could not create file", &e))?;
        file.write_all(bytes)
            .map_err(|e| io_err("could not write file", &e))?;
        file.sync_all()
            .map_err(|e| io_err("could not write file", &e))?;
        fs::rename(&temp, path).map_err(|e| io_err("could not replace file", &e))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Writes `files` (`relative path -> content`) below `root`. Every path is validated before
/// anything is written; returns the written relative paths, in order.
pub fn write_files(
    root: &Path,
    files: &BTreeMap<String, String>,
) -> Result<Vec<String>, ExportError> {
    let mut planned = Vec::with_capacity(files.len());
    for relative in files.keys() {
        planned.push((relative.clone(), confined_path(root, relative)?));
    }
    if planned.is_empty() {
        return Ok(Vec::new());
    }
    create_dirs(root, root)?;
    let mut written = Vec::new();
    for (relative, path) in planned {
        if let Some(parent) = path.parent() {
            create_dirs(root, parent)?;
        }
        ensure_no_symlinks(root, &path)?;
        write_atomic(&path, files[&relative].as_bytes())?;
        written.push(relative);
    }
    Ok(written)
}

/// Writes one file (Postman collection, OpenAPI export) at the operator-chosen `path`,
/// creating its directory; refuses an existing non-regular target.
pub fn write_single_file(path: &Path, bytes: &[u8]) -> Result<(), ExportError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| io_err("could not create directory", &e))?;
    }
    write_atomic(path, bytes)
}

/// Reads the `.bru` files and `bruno.json` of an existing collection (`relative path ->
/// content`). Symlinks are skipped, counts and sizes are bounded.
pub fn load_existing_directory(root: &Path) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if file_type.is_symlink() || name.starts_with('.') {
                continue;
            }
            let relative = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if file_type.is_dir() {
                if name != "node_modules" {
                    stack.push((entry.path(), relative));
                }
            } else if file_type.is_file()
                && (name.ends_with(".bru") || name == "bruno.json")
                && files.len() < MAX_EXISTING_FILES
                && entry
                    .metadata()
                    .is_ok_and(|m| m.len() <= MAX_EXISTING_BYTES)
                && let Ok(content) = fs::read_to_string(entry.path())
            {
                files.insert(relative, content);
            }
        }
    }
    files
}
