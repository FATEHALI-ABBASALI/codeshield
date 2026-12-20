"""Pre-extraction ZIP archive validator (defense in depth; scanner re-validates on extract).

Rejects:
- Invalid / corrupt ZIP files
- Path traversal ('..'), absolute paths, drive letters, UNC paths, null bytes
- Symlinks, FIFOs, sockets, block/character device files
- Zip bombs (compression ratio, total uncompressed size, single-file size, entry count)
- Excessive nesting depth
- Dangerous binary/executable file types
"""

import os
import posixpath
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from app.config import Settings, get_settings

DANGEROUS_EXTENSIONS = frozenset({
    ".exe", ".dll", ".so", ".dylib", ".msi", ".com", ".scr", ".pif",
    ".sys", ".drv", ".cpl", ".ocx", ".lnk", ".hta",
})

ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


class ArchiveValidationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ArchiveValidationResult:
    entry_count: int
    total_uncompressed_bytes: int
    total_compressed_bytes: int
    max_depth: int
    files: list[str] = field(default_factory=list)
    skipped_dangerous_files: list[dict[str, str]] = field(default_factory=list)


def sanitize_archive_path(raw_name: str, max_depth: int = 15) -> str:
    """Validate and normalize a single archive entry path.

    Raises ArchiveValidationError on any unsafe path.
    """
    if not raw_name or "\x00" in raw_name:
        raise ArchiveValidationError("invalid_path", "Archive contains an empty or null-byte path.")

    # Reject Windows drive letters and UNC prefixes before normalization
    if len(raw_name) >= 2 and raw_name[1] == ":" and raw_name[0].isalpha():
        raise ArchiveValidationError("absolute_path", f"Absolute Windows path rejected: {raw_name[:80]}")
    if raw_name.startswith(("/", "\\")):
        raise ArchiveValidationError("absolute_path", f"Absolute path rejected: {raw_name[:80]}")

    # Normalize separators to POSIX forward slashes
    normalized = raw_name.replace("\\", "/")
    parts = normalized.split("/")
    for part in parts:
        if part == "..":
            raise ArchiveValidationError("path_traversal", f"Path traversal entry rejected: {raw_name[:80]}")

    cleaned = posixpath.normpath(normalized)
    if cleaned in ("", "."):
        return ""
    if cleaned.startswith("/") or cleaned.startswith("..") or "/../" in f"/{cleaned}/":
        raise ArchiveValidationError("path_traversal", f"Unsafe normalized path rejected: {raw_name[:80]}")

    depth = len([p for p in cleaned.split("/") if p and p != "."])
    if depth > max_depth:
        raise ArchiveValidationError(
            "excessive_depth",
            f"Archive nesting depth ({depth}) exceeds maximum allowed ({max_depth}).",
        )
    return cleaned


def _check_unix_mode(info: zipfile.ZipInfo) -> None:
    """Reject symlinks, FIFOs, sockets, and block/character device files."""
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    if unix_mode == 0:
        return
    file_type = stat.S_IFMT(unix_mode)
    if file_type == stat.S_IFLNK:
        raise ArchiveValidationError("symlink_rejected", f"Symlink entry rejected: {info.filename[:80]}")
    if file_type in (stat.S_IFBLK, stat.S_IFCHR, stat.S_IFIFO, stat.S_IFSOCK):
        raise ArchiveValidationError(
            "special_file_rejected",
            f"Special/device file entry rejected: {info.filename[:80]}",
        )


def validate_zip_archive(
    archive_path: Path | str,
    settings: Optional[Settings] = None,
    reject_dangerous_files: bool = True,
) -> ArchiveValidationResult:
    """Validate a ZIP archive strictly without extracting any file to disk."""
    cfg = settings or get_settings()
    path = Path(archive_path)
    if not path.is_file():
        raise ArchiveValidationError("file_missing", "Uploaded archive file does not exist.")

    file_size = path.stat().st_size
    if file_size == 0:
        raise ArchiveValidationError("empty_archive", "Uploaded archive is empty.")
    if file_size > cfg.max_upload_bytes:
        raise ArchiveValidationError(
            "archive_too_large",
            f"Archive size exceeds limit of {cfg.MAX_UPLOAD_MB} MB.",
        )

    with path.open("rb") as fh:
        magic = fh.read(4)
    if not any(magic.startswith(prefix) for prefix in ZIP_MAGIC_PREFIXES):
        raise ArchiveValidationError("invalid_zip", "File is not a valid ZIP archive.")

    try:
        zf = zipfile.ZipFile(path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveValidationError("corrupt_zip", "Archive is corrupted or cannot be read.") from exc

    total_uncompressed = 0
    total_compressed = 0
    max_depth = 0
    safe_files: list[str] = []
    skipped_dangerous: list[dict[str, str]] = []
    seen_paths: set[str] = set()

    with zf:
        infos = zf.infolist()
        if len(infos) == 0:
            raise ArchiveValidationError("empty_archive", "Archive contains no entries.")
        if len(infos) > cfg.MAX_ARCHIVE_ENTRIES:
            raise ArchiveValidationError(
                "too_many_entries",
                f"Archive entry count ({len(infos)}) exceeds maximum ({cfg.MAX_ARCHIVE_ENTRIES}).",
            )

        for info in infos:
            _check_unix_mode(info)
            cleaned = sanitize_archive_path(info.filename, max_depth=cfg.MAX_ARCHIVE_DEPTH)
            if not cleaned:
                continue

            if info.is_dir():
                depth = len([p for p in cleaned.split("/") if p])
                max_depth = max(max_depth, depth)
                continue

            # Reject encrypted entries (cannot be safely inspected offline)
            if info.flag_bits & 0x1:
                raise ArchiveValidationError(
                    "encrypted_entry",
                    f"Encrypted archive entry rejected: {cleaned[:80]}",
                )

            # Reject duplicate paths that could cause overwrite surprises
            lower_key = cleaned.lower()
            if lower_key in seen_paths:
                raise ArchiveValidationError("duplicate_entry", f"Duplicate archive path rejected: {cleaned[:80]}")
            seen_paths.add(lower_key)

            if info.file_size < 0 or info.compress_size < 0:
                raise ArchiveValidationError("invalid_sizes", "Archive reports invalid entry sizes.")
            if info.file_size > cfg.max_single_file_bytes:
                raise ArchiveValidationError(
                    "file_too_large",
                    f"Single file '{cleaned[:80]}' exceeds limit of {cfg.MAX_SINGLE_FILE_MB} MB.",
                )

            # Compression ratio check (zip bomb defense)
            if info.file_size > 1024:  # ignore tiny files where header overhead skews ratio
                comp = max(info.compress_size, 1)
                ratio = info.file_size / comp
                if ratio > cfg.MAX_COMPRESSION_RATIO:
                    raise ArchiveValidationError(
                        "zip_bomb_detected",
                        f"Excessive compression ratio ({ratio:.1f}x) detected in '{cleaned[:80]}'.",
                    )

            total_uncompressed += info.file_size
            total_compressed += info.compress_size
            if total_uncompressed > cfg.max_archive_uncompressed_bytes:
                raise ArchiveValidationError(
                    "uncompressed_too_large",
                    f"Total uncompressed size exceeds limit of {cfg.MAX_ARCHIVE_UNCOMPRESSED_MB} MB.",
                )

            depth = len([p for p in cleaned.split("/") if p])
            max_depth = max(max_depth, depth)

            ext = os.path.splitext(cleaned)[1].lower()
            if ext in DANGEROUS_EXTENSIONS:
                if reject_dangerous_files:
                    raise ArchiveValidationError(
                        "dangerous_file_type",
                        f"Dangerous executable/binary file rejected: {cleaned[:80]}",
                    )
                skipped_dangerous.append({"path": cleaned, "reason": f"dangerous_extension:{ext}"})
                continue

            safe_files.append(cleaned)

    # Check overall ratio as well
    if total_uncompressed > 1024 * 1024 and total_compressed > 0:
        overall_ratio = total_uncompressed / total_compressed
        if overall_ratio > cfg.MAX_COMPRESSION_RATIO:
            raise ArchiveValidationError(
                "zip_bomb_detected",
                f"Overall archive compression ratio ({overall_ratio:.1f}x) exceeds limit.",
            )

    return ArchiveValidationResult(
        entry_count=len(safe_files),
        total_uncompressed_bytes=total_uncompressed,
        total_compressed_bytes=total_compressed,
        max_depth=max_depth,
        files=safe_files,
        skipped_dangerous_files=skipped_dangerous,
    )
