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

/// Longest sanitised file or folder name, in UTF-8 bytes (not characters: Khmer or CJK text
/// takes 3 bytes a character and a file name may not exceed 255 bytes). Leaves room for the
/// `.bru` extension, a ` (n)` de-duplication suffix and the hidden temporary-file decoration.
const MAX_NAME_BYTES: usize = 120;
/// Longest request name the de-duplicator starts from, so its suffix is never cut off.
pub const MAX_BASE_NAME_BYTES: usize = 100;
/// Most files read back from an existing Bruno collection.
pub const MAX_EXISTING_FILES: usize = 20_000;
/// Most directories walked in an existing collection.
pub const MAX_EXISTING_DIRS: usize = 5_000;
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
            if c.is_control()
                || is_format_char(c)
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    out = out.trim().to_owned();
    if out.len() > MAX_NAME_BYTES {
        out = truncate_bytes(&out, MAX_NAME_BYTES).to_owned();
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
    if is_reserved_device_name(&out) || is_support_name(&out) {
        out.insert(0, '_');
    }
    out
}

/// Names the Bruno layout owns: the `environments` folder (a table tagged `environments` with a
/// request `Local` would write over `environments/Local.bru`), `node_modules` (the loader
/// ignores it, so such a folder would be rewritten on every run) and the two root files (a
/// folder of that name could not be created). Matched whole, in any case.
fn is_support_name(name: &str) -> bool {
    [
        "environments",
        "node_modules",
        "bruno.json",
        "collection.bru",
    ]
    .iter()
    .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

/// Unicode format characters (bidi overrides and isolates, zero-width, BOM, soft hyphen,
/// line/paragraph separators): invisible, and they let a file name read as something else.
fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM0-9`, `LPT0-9` (also the
/// superscript digits `COM¹ ² ³`, which Windows reserves too), with or without an extension
/// (Windows treats `nul.txt` as the device too), in any case.
fn is_reserved_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) {
        return true;
    }
    let Some(digit) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut chars = digit.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}'), None)
    )
}

fn safe_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && !component.starts_with('.')
        && !is_reserved_device_name(component)
        && !component.chars().any(|c| {
            c.is_control()
                || is_format_char(c)
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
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

fn make_dirs(dir: &Path) -> Result<(), ExportError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o755);
    }
    builder
        .create(dir)
        .map_err(|e| io_err("could not create directory", &e))
}

/// Creates `dir` (and parents) below `root`, one level at a time, refusing symlinks.
fn create_dirs(root: &Path, dir: &Path) -> Result<(), ExportError> {
    ensure_no_symlinks(root, dir)?;
    make_dirs(dir)?;
    ensure_no_symlinks(root, dir)
}

/// Writes `bytes` to `path` atomically (temporary file in the same directory, then rename).
/// An existing target must be a regular file and keeps its permissions; a new file is
/// created `0644` (never wider, whatever the umask).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ExportError> {
    write_atomic_with(path, bytes, true).map(|_| ())
}

/// `replace == false`: the file is only created when nothing (in any letter case) is at
/// `path`; `Ok(false)` means it already existed and was left alone.
fn write_atomic_with(path: &Path, bytes: &[u8], replace: bool) -> Result<bool, ExportError> {
    let existing = fs::symlink_metadata(path).ok();
    if let Some(meta) = &existing
        && !meta.file_type().is_file()
    {
        return Err(ExportError::UnsafePath(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if !replace && (existing.is_some() || exists_ignoring_case(path)) {
        return Ok(false);
    }
    let parent = path
        .parent()
        .ok_or_else(|| ExportError::UnsafePath(path.display().to_string()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ExportError::UnsafePath(path.display().to_string()))?;
    // Keep the temporary name well below NAME_MAX whatever the target's length in bytes.
    let temp = parent.join(format!(
        ".{}.{}.tmp",
        truncate_bytes(file_name, 80),
        laravel::str::uuid()
    ));
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            // Created with the final mode from the first byte: a replaced 0600 file (a
            // `Local.bru` that may hold a real token) is never readable through a 0644 temp.
            let mode = match (&existing, replace) {
                (Some(meta), true) => meta.mode() & 0o777,
                _ => 0o644,
            };
            options.mode(mode);
        }
        let mut file = options
            .open(&temp)
            .map_err(|e| io_err("could not create file", &e))?;
        file.write_all(bytes)
            .map_err(|e| io_err("could not write file", &e))?;
        file.sync_all()
            .map_err(|e| io_err("could not write file", &e))?;
        drop(file);
        if replace {
            if let Some(meta) = &existing {
                let _ = fs::set_permissions(&temp, meta.permissions());
            }
            fs::rename(&temp, path).map_err(|e| io_err("could not replace file", &e))?;
            return Ok(true);
        }
        // Exclusive create: a hard link fails when something appeared at `path` meanwhile.
        match fs::hard_link(&temp, path) {
            Ok(()) => {
                let _ = fs::remove_file(&temp);
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&temp);
                Ok(false)
            }
            Err(e) if hard_link_unsupported(&e) => {
                // No hard links here: last check, then rename.
                if fs::symlink_metadata(path).is_ok() || exists_ignoring_case(path) {
                    let _ = fs::remove_file(&temp);
                    return Ok(false);
                }
                fs::rename(&temp, path).map_err(|e| io_err("could not create file", &e))?;
                Ok(true)
            }
            // Anything else (EACCES, ENOSPC, EIO, ...) is a failure, not a licence to
            // check-then-rename over a file that may have appeared in the gap.
            Err(e) => Err(io_err("could not create file", &e)),
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Link errors that mean "this file system cannot hard-link" (FAT/exFAT, some network and FUSE
/// mounts): `ENOSYS`/`ENOTSUP`/`EOPNOTSUPP` (`Unsupported`), `EXDEV` (`CrossesDevices`),
/// `EMLINK` (`TooManyLinks`) and `EPERM` (raw 1; `EACCES` is *not* in the list).
fn hard_link_unsupported(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::Unsupported | ErrorKind::CrossesDevices | ErrorKind::TooManyLinks
    ) || error.raw_os_error() == Some(1)
}

/// `text` cut to at most `max` bytes at a character boundary.
pub fn truncate_bytes(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// True when the directory of `path` holds an entry whose name equals the file name of
/// `path` in any letter case (macOS and Windows file systems treat those as one file).
fn exists_ignoring_case(path: &Path) -> bool {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return false;
    };
    let wanted = name.to_lowercase();
    fs::read_dir(parent).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|e| e.file_name().to_string_lossy().to_lowercase() == wanted)
    })
}

/// Writes `files` (`relative path -> content`) below `root`. Every path is validated before
/// anything is written; returns the written relative paths, in order.
///
/// Not transactional: each file is written atomically, but a failure part-way (disk full, a
/// permission error, a directory swapped for a symlink mid-run) leaves the files written so
/// far in place. A re-run is idempotent and finishes the job.
pub fn write_files(
    root: &Path,
    files: &BTreeMap<String, String>,
) -> Result<Vec<String>, ExportError> {
    write_files_guarded(root, files, |_| true)
}

/// Like [`write_files`], but a path for which `may_replace` is false is only ever created:
/// when anything is already there (checked case-insensitively and again at the moment of
/// writing) it is left untouched and not reported as written.
pub fn write_files_guarded(
    root: &Path,
    files: &BTreeMap<String, String>,
    may_replace: impl Fn(&str) -> bool,
) -> Result<Vec<String>, ExportError> {
    let mut planned = Vec::with_capacity(files.len());
    for relative in files.keys() {
        planned.push((relative.clone(), confined_path(root, relative)?));
    }
    if planned.is_empty() {
        return Ok(Vec::new());
    }
    // Validate every target before the first byte is written (symlinked directories, a
    // non-regular file in the way), so the avoidable failures abort a run that has changed
    // nothing. I/O errors and races during the write loop cannot be foreseen: see below.
    for (_, path) in &planned {
        ensure_no_symlinks(root, path)?;
        if let Ok(meta) = fs::symlink_metadata(path)
            && !meta.file_type().is_file()
        {
            return Err(ExportError::UnsafePath(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
    }
    create_dirs(root, root)?;
    let mut written = Vec::new();
    for (relative, path) in planned {
        if let Some(parent) = path.parent() {
            create_dirs(root, parent)?;
        }
        ensure_no_symlinks(root, &path)?;
        if write_atomic_with(&path, files[&relative].as_bytes(), may_replace(&relative))? {
            written.push(relative);
        }
    }
    Ok(written)
}

/// Writes one file (Postman collection, OpenAPI export) at the operator-chosen `path`,
/// creating its directory; refuses an existing non-regular target.
pub fn write_single_file(path: &Path, bytes: &[u8]) -> Result<(), ExportError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        make_dirs(parent)?;
    }
    write_atomic(path, bytes)
}

/// Reads the `.bru` files and `bruno.json` of an existing collection (`relative path ->
/// content`). Symlinks are skipped; the walk stops at [`MAX_EXISTING_FILES`] entries and
/// [`MAX_EXISTING_DIRS`] directories, so a pathological tree cannot grow the map. A file past
/// the cap is not in the map. [`load_existing_directory_checked`] says so; the exporters then
/// warn, and every write that is not a regeneration (the environment file included) is
/// create-only and checks the disk at the moment of writing, so such a file is still never
/// overwritten (the run reports it as skipped).
pub fn load_existing_directory(root: &Path) -> BTreeMap<String, String> {
    load_existing_directory_checked(root).0
}

/// [`load_existing_directory`] plus whether the walk was cut short by a cap (the map is then
/// incomplete: callers must say so and keep treating everything they write as create-only).
pub fn load_existing_directory_checked(root: &Path) -> (BTreeMap<String, String>, bool) {
    let mut truncated = false;
    let mut files = BTreeMap::new();
    let mut dirs_seen = 0usize;
    let mut stack = vec![(root.to_path_buf(), String::new())];
    'walk: while let Some((dir, prefix)) = stack.pop() {
        dirs_seen += 1;
        if dirs_seen > MAX_EXISTING_DIRS {
            truncated = true;
            break;
        }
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
            } else if file_type.is_file() && (name.ends_with(".bru") || name == "bruno.json") {
                if files.len() >= MAX_EXISTING_FILES {
                    truncated = true;
                    break 'walk;
                }
                // A file that cannot be read back (too large, not UTF-8) still *exists*: it
                // is recorded with empty content so it is skipped, never regenerated over.
                let content = if entry
                    .metadata()
                    .is_ok_and(|m| m.len() <= MAX_EXISTING_BYTES)
                {
                    fs::read(entry.path())
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                files.insert(relative, content);
            }
        }
    }
    (files, truncated)
}

#[cfg(test)]
mod tests {
    use super::hard_link_unsupported;
    use std::io::{Error, ErrorKind};

    #[test]
    fn only_unsupported_style_link_errors_fall_back() {
        for kind in [
            ErrorKind::Unsupported,
            ErrorKind::CrossesDevices,
            ErrorKind::TooManyLinks,
        ] {
            assert!(hard_link_unsupported(&Error::from(kind)), "{kind:?}");
        }
        assert!(hard_link_unsupported(&Error::from_raw_os_error(1)), "EPERM");
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::StorageFull,
            ErrorKind::NotFound,
            ErrorKind::Other,
        ] {
            assert!(!hard_link_unsupported(&Error::from(kind)), "{kind:?}");
        }
    }
}
