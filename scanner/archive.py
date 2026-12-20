"""Defense-in-depth archive validation and safe extraction inside the scanner sandbox."""

import os
import posixpath
import shutil
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

DANGEROUS_EXTENSIONS = frozenset({
    ".exe", ".dll", ".so", ".dylib", ".msi", ".com", ".scr", ".pif",
    ".sys", ".drv", ".cpl", ".ocx", ".lnk", ".hta",
})

SKIP_DIRS = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target", ".next",
})


class ScannerArchiveError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ArchiveLimits:
    max_entries: int = 10000
    max_uncompressed_bytes: int = 200 * 1024 * 1024
    max_single_file_bytes: int = 10 * 1024 * 1024
    max_compression_ratio: int = 100
    max_depth: int = 15


@dataclass
class ExtractionSummary:
    extracted_files: list[str] = field(default_factory=list)
    skipped_files: list[dict[str, str]] = field(default_factory=list)


def sanitize_entry_path(raw_name: str, max_depth: int) -> str:
    if not raw_name or "\x00" in raw_name:
        raise ScannerArchiveError("invalid_path", "Empty or null-byte path rejected.")
    if len(raw_name) >= 2 and raw_name[1] == ":" and raw_name[0].isalpha():
        raise ScannerArchiveError("absolute_path", "Windows drive path rejected.")
    if raw_name.startswith(("/", "\\")):
        raise ScannerArchiveError("absolute_path", "Absolute path rejected.")

    normalized = raw_name.replace("\\", "/")
    if any(part == ".." for part in normalized.split("/")):
        raise ScannerArchiveError("path_traversal", "Path traversal entry rejected.")

    cleaned = posixpath.normpath(normalized)
    if cleaned in ("", "."):
        return ""
    if cleaned.startswith("/") or cleaned.startswith("..") or "/../" in f"/{cleaned}/":
        raise ScannerArchiveError("path_traversal", "Unsafe normalized path rejected.")

    parts = [p for p in cleaned.split("/") if p and p != "."]
    if len(parts) > max_depth:
        raise ScannerArchiveError("excessive_depth", f"Nesting depth exceeds {max_depth}.")
    return cleaned


def _verify_unix_mode(info: zipfile.ZipInfo) -> None:
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    if unix_mode == 0:
        return
    file_type = stat.S_IFMT(unix_mode)
    if file_type == stat.S_IFLNK:
        raise ScannerArchiveError("symlink_rejected", "Symlink entry rejected.")
    if file_type in (stat.S_IFBLK, stat.S_IFCHR, stat.S_IFIFO, stat.S_IFSOCK):
        raise ScannerArchiveError("special_file_rejected", "Device/special file rejected.")


def safe_extract_zip(archive_path: Path, dest_dir: Path, limits: ArchiveLimits) -> ExtractionSummary:
    """Validate and safely extract a ZIP archive into dest_dir using realpath containment."""
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    summary = ExtractionSummary()

    if not zipfile.is_zipfile(archive_path):
        raise ScannerArchiveError("invalid_zip", "Input is not a valid ZIP archive.")

    total_written = 0
    seen_lower: set[str] = set()

    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) == 0:
            raise ScannerArchiveError("empty_archive", "Archive is empty.")
        if len(infos) > limits.max_entries:
            raise ScannerArchiveError("too_many_entries", "Archive entry limit exceeded.")

        for info in infos:
            _verify_unix_mode(info)
            cleaned = sanitize_entry_path(info.filename, limits.max_depth)
            if not cleaned or info.is_dir():
                continue
            if info.flag_bits & 0x1:
                raise ScannerArchiveError("encrypted_entry", "Encrypted entry rejected.")

            lower_key = cleaned.lower()
            if lower_key in seen_lower:
                raise ScannerArchiveError("duplicate_entry", "Duplicate entry rejected.")
            seen_lower.add(lower_key)

            ext = os.path.splitext(cleaned)[1].lower()
            if ext in DANGEROUS_EXTENSIONS:
                raise ScannerArchiveError("dangerous_file_type", f"Dangerous file type rejected: {ext}")

            if info.file_size > limits.max_single_file_bytes:
                raise ScannerArchiveError("file_too_large", "Single file size limit exceeded.")
            if info.file_size > 1024:
                ratio = info.file_size / max(info.compress_size, 1)
                if ratio > limits.max_compression_ratio:
                    raise ScannerArchiveError("zip_bomb_detected", "Compression ratio limit exceeded.")

            # Skip bulky vendor/build directories from scanning
            parts = cleaned.split("/")
            if any(p in SKIP_DIRS for p in parts[:-1]):
                summary.skipped_files.append({"path": cleaned, "reason": "vendor_or_build_dir"})
                continue

            target_path = (dest_root / cleaned).resolve()
            if not str(target_path).startswith(str(dest_root) + os.sep):
                raise ScannerArchiveError("path_traversal", "Resolved extraction path escaped sandbox root.")

            target_path.parent.mkdir(parents=True, exist_ok=True)
            bytes_for_file = 0
            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    bytes_for_file += len(chunk)
                    total_written += len(chunk)
                    if bytes_for_file > limits.max_single_file_bytes:
                        raise ScannerArchiveError("file_too_large", "Extracted file exceeded size limit.")
                    if total_written > limits.max_uncompressed_bytes:
                        raise ScannerArchiveError("uncompressed_too_large", "Total extracted size exceeded limit.")
                    dst.write(chunk)
            # Strip execute bits on extracted files
            os.chmod(target_path, 0o600)
            summary.extracted_files.append(cleaned)

    return summary


def secure_cleanup_dir(directory: Path) -> None:
    """Remove temporary scan workspace cleanly (best-effort wipe of file contents)."""
    if not directory.exists():
        return
    for root, _dirs, files in os.walk(directory, topdown=False):
        for fname in files:
            fpath = Path(root) / fname
            try:
                os.chmod(fpath, 0o600)
                size = fpath.stat().st_size
                if 0 < size <= 1024 * 1024:
                    with fpath.open("wb") as fh:
                        fh.write(b"\x00" * min(size, 65536))
                fpath.unlink(missing_ok=True)
            except OSError:
                pass
    shutil.rmtree(directory, ignore_errors=True)
