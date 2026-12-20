//! CodeShield Desktop Tauri backend.
//!
//! Responsibilities:
//! - Store refresh token strictly in the OS secure keychain (`keyring`).
//! - Safely pick and ZIP a local folder (excluding vendor dirs & symlinks, enforcing limits).
//! - Apply approved fixes ONLY after creating an automatic backup inside `.codeshield-backups/`.
//! - Talks to the same local CodeShield backend API (`http://localhost:8000` by default).

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use keyring::Entry;
use serde::Serialize;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const KEYRING_SERVICE: &str = "codeshield-desktop";
const KEYRING_USER: &str = "refresh-token";
const MAX_FILES: usize = 10_000;
const MAX_TOTAL_BYTES: u64 = 150 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "target",
    "dist",
    "build",
    ".next",
    ".codeshield-backups",
];

#[derive(Serialize)]
struct DesktopZipResult {
    project_name: String,
    folder_path: String,
    archive_base64: String,
    file_count: usize,
}

#[derive(Serialize)]
struct ApplyFixResult {
    backup_path: String,
    target_path: String,
}

#[tauri::command]
fn keychain_set_refresh_token(token: String) -> Result<(), String> {
    let entry = Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| e.to_string())?;
    entry.set_password(&token).map_err(|e| e.to_string())
}

#[tauri::command]
fn keychain_get_refresh_token() -> Result<Option<String>, String> {
    let entry = Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| e.to_string())?;
    match entry.get_password() {
        Ok(pw) => Ok(Some(pw)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn keychain_delete_refresh_token() -> Result<(), String> {
    let entry = Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| e.to_string())?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn should_skip_dir(name: &str) -> bool {
    SKIP_DIRS.iter().any(|s| *s == name)
}

#[tauri::command]
fn pick_and_zip_folder() -> Result<Option<DesktopZipResult>, String> {
    let folder = match rfd::FileDialog::new().pick_folder() {
        Some(f) => f,
        None => return Ok(None),
    };
    let root = fs::canonicalize(&folder).map_err(|e| e.to_string())?;
    let project_name = root
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "local-project".to_string());

    let mut buffer = Cursor::new(Vec::<u8>::new());
    let mut file_count = 0usize;
    let mut total_bytes = 0u64;

    {
        let mut zip = ZipWriter::new(&mut buffer);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let walker = WalkDir::new(&root).follow_links(false).into_iter().filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_symlink() {
                return false;
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                return !should_skip_dir(&name);
            }
            true
        });

        for entry_res in walker {
            let entry = entry_res.map_err(|e| e.to_string())?;
            if !entry.file_type().is_file() {
                continue;
            }
            let meta = entry.metadata().map_err(|e| e.to_string())?;
            if meta.len() > MAX_FILE_BYTES {
                continue;
            }
            file_count += 1;
            if file_count > MAX_FILES {
                return Err("Selected folder exceeds maximum file limit (10,000 files).".to_string());
            }
            total_bytes += meta.len();
            if total_bytes > MAX_TOTAL_BYTES {
                return Err("Selected folder exceeds maximum uncompressed size limit (150 MB).".to_string());
            }

            let rel = entry
                .path()
                .strip_prefix(&root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");

            zip.start_file(&rel, options).map_err(|e| e.to_string())?;
            let mut f = File::open(entry.path()).map_err(|e| e.to_string())?;
            let mut chunk = [0u8; 32768];
            loop {
                let n = f.read(&mut chunk).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                zip.write_all(&chunk[..n]).map_err(|e| e.to_string())?;
            }
        }
        zip.finish().map_err(|e| e.to_string())?;
    }

    let archive_bytes = buffer.into_inner();
    Ok(Some(DesktopZipResult {
        project_name,
        folder_path: root.to_string_lossy().to_string(),
        archive_base64: BASE64.encode(archive_bytes),
        file_count,
    }))
}

fn validate_safe_relative(rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err("Absolute paths are not allowed.".to_string());
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            _ => return Err("Unsafe relative path rejected.".to_string()),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("Empty path rejected.".to_string());
    }
    Ok(clean)
}

#[tauri::command]
fn apply_fix_with_backup(
    folder_path: String,
    relative_path: String,
    original_snippet: String,
    proposed_snippet: String,
) -> Result<ApplyFixResult, String> {
    let root = fs::canonicalize(&folder_path).map_err(|e| format!("Invalid folder path: {}", e))?;
    let rel = validate_safe_relative(&relative_path)?;
    let target = fs::canonicalize(root.join(&rel))
        .map_err(|e| format!("Target file not found: {}", e))?;

    if !target.starts_with(&root) {
        return Err("Resolved target path escaped project folder.".to_string());
    }

    let content = fs::read_to_string(&target).map_err(|e| e.to_string())?;
    if !content.contains(&original_snippet) {
        return Err("Original code snippet no longer matches file contents. Apply manually.".to_string());
    }

    // Create automatic backup BEFORE writing any change
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let backup_root = root.join(".codeshield-backups").join(ts.to_string());
    let backup_path = backup_root.join(&rel);
    if let Some(parent) = backup_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&backup_path, &content).map_err(|e| format!("Failed to create backup: {}", e))?;

    let updated = content.replacen(&original_snippet, &proposed_snippet, 1);
    fs::write(&target, updated).map_err(|e| format!("Failed to write updated file: {}", e))?;

    Ok(ApplyFixResult {
        backup_path: backup_path.to_string_lossy().to_string(),
        target_path: target.to_string_lossy().to_string(),
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            keychain_set_refresh_token,
            keychain_get_refresh_token,
            keychain_delete_refresh_token,
            pick_and_zip_folder,
            apply_fix_with_backup
        ])
        .run(tauri::generate_context!())
        .expect("error while running CodeShield desktop application");
}
