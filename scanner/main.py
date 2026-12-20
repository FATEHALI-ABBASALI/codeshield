"""Isolated scanner service daemon.

Communicates strictly through shared inbox (:ro) and outbox (:rw) volumes.
- NO network access
- NO Docker socket
- ONE job at a time
- Strict archive re-validation and realpath containment
- Atomic outbox result writes
- Guaranteed workspace cleanup on completion, failure, or timeout
"""

import json
import os
import signal
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from scanner.archive import ArchiveLimits, ScannerArchiveError, safe_extract_zip, secure_cleanup_dir
from scanner.guards import evaluate_guard_for_finding
from scanner.metrics import compute_quality_metrics, detect_languages_and_skipped
from scanner.parsers import parse_all_manifests
from scanner.runners import (
    RULE_PACK_VERSION,
    get_tool_versions,
    run_bandit,
    run_eslint_security,
    run_gitleaks,
    run_semgrep,
)
from scanner.self_check import run_self_check

HEARTBEAT_FILE = Path("/tmp/scanner_heartbeat")
SELFCHECK_OK_FILE = Path("/tmp/scanner_selfcheck_ok")
_RUNNING = True


def _handle_stop(signum: int, _frame: Any) -> None:
    global _RUNNING
    _RUNNING = False


def _touch_heartbeat() -> None:
    try:
        HEARTBEAT_FILE.write_text(str(int(time.time())), encoding="utf-8")
    except OSError:
        pass


def _write_result_atomic(outbox_dir: Path, job_id: str, payload: dict[str, Any]) -> None:
    job_out = outbox_dir / job_id
    job_out.mkdir(parents=True, exist_ok=True)
    tmp_path = job_out / "result.json.tmp"
    final_path = job_out / "result.json"
    tmp_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, final_path)


def _cleanup_expired_outbox(outbox_dir: Path, ttl_seconds: int) -> None:
    now = time.time()
    if not outbox_dir.exists():
        return
    for entry in outbox_dir.iterdir():
        if not entry.is_dir():
            continue
        try:
            age = now - entry.stat().st_mtime
            if age > ttl_seconds:
                secure_cleanup_dir(entry)
        except OSError:
            pass


def process_job(job_dir: Path, outbox_dir: Path, work_base: Path, limits: ArchiveLimits, timeout_seconds: int) -> None:
    job_id = job_dir.name
    # Validate job_id is a strict UUID to prevent path traversal via directory name
    try:
        uuid.UUID(job_id)
    except ValueError:
        return

    out_result = outbox_dir / job_id / "result.json"
    if out_result.exists():
        return

    spec_path = job_dir / "job.json"
    archive_path = job_dir / "archive.zip"
    if not spec_path.is_file():
        return

    started = time.monotonic()
    unique_work = work_base / f"job_{job_id}_{os.getpid()}"
    try:
        if not archive_path.is_file():
            raise ScannerArchiveError("archive_missing", "Scan archive not found in inbox.")

        extract_dir = unique_work / "src"
        extraction = safe_extract_zip(archive_path, extract_dir, limits)
        deps = parse_all_manifests(extract_dir, extraction.extracted_files)
        supported_langs, unsupported_langs, lang_skipped, frameworks = detect_languages_and_skipped(
            extraction.extracted_files, deps
        )

        # Split overall timeout across deterministic offline tools and track explicit status
        per_tool_timeout = max(20, min(90, timeout_seconds // 4))
        raw_findings: list[dict[str, Any]] = []
        tool_statuses: list[dict[str, Any]] = []
        versions = get_tool_versions()

        for runner_fn, args in (
            (run_semgrep, (extract_dir, per_tool_timeout, supported_langs)),
            (run_bandit, (extract_dir, per_tool_timeout, supported_langs)),
            (run_gitleaks, (extract_dir, per_tool_timeout)),
            (run_eslint_security, (extract_dir, per_tool_timeout, supported_langs)),
        ):
            t_findings, t_status = runner_fn(*args)
            t_name = t_status.get("tool", "")
            if not t_status.get("version") and t_name in versions:
                t_status["version"] = versions[t_name]
            elif not t_status.get("version") and t_name == "eslint-security" and "eslint" in versions:
                t_status["version"] = versions["eslint"]
            raw_findings.extend(t_findings)
            tool_statuses.append(t_status)

        # Guard-aware taint filtering: suppress strong dominating guards (and record them under
        # "Checked, validation found"), cap weak guards as Possible / Medium.
        filtered_findings: list[dict[str, Any]] = []
        checked_validations: list[dict[str, Any]] = []
        seen_validations: set[tuple[str, int, str]] = set()
        for rf in raw_findings:
            fp_abs = extract_dir / str(rf.get("file_path", ""))
            cwes = list(rf.get("cwe_ids", []))
            guard = evaluate_guard_for_finding(fp_abs, int(rf.get("start_line", 1)), cwes)
            if guard["status"] == "strong":
                dedupe_key = (str(rf.get("file_path", "")).lower(), int(rf.get("start_line", 1)), ",".join(sorted(cwes)))
                if dedupe_key not in seen_validations:
                    seen_validations.add(dedupe_key)
                    checked_validations.append({
                        "file_path": rf.get("file_path", ""),
                        "line": int(rf.get("start_line", 1)),
                        "guard_line": guard.get("guard_line") or int(rf.get("start_line", 1)),
                        "guard_code": str(guard.get("guard_code", ""))[:200],
                        "rule_id": rf.get("rule_id", ""),
                        "cwe_ids": cwes,
                        "reason": guard["reason"],
                    })
                continue
            if guard["status"] == "weak":
                rf["guard_status"] = "weak"
                rf["guard_reason"] = guard["reason"]
                rf["has_taint_proof"] = False
                rf["confidence"] = "possible"
            filtered_findings.append(rf)

        raw_findings = filtered_findings

        if time.monotonic() - started > timeout_seconds:
            raise TimeoutError("Scan exceeded maximum execution time limit.")

        # Determine complete vs partial based on required tool statuses
        failed_required = [
            ts for ts in tool_statuses
            if ts.get("required") and ts.get("status") in ("failed", "timed_out")
        ]
        scan_status = "partial" if failed_required else "completed"
        partial_reason = None
        if failed_required:
            names = ", ".join(ts["tool"] for ts in failed_required)
            partial_reason = (
                f"{names} did not run ({failed_required[0].get('reason', 'unknown error')}), "
                "so XSS, path traversal, SSTI, and SSRF taint coverage is missing."
            )

        quality_metrics = compute_quality_metrics(extract_dir, extraction.extracted_files)
        quality_metrics["frameworks_detected"] = frameworks

        result_payload: dict[str, Any] = {
            "job_id": job_id,
            "status": scan_status,
            "partial_reason": partial_reason,
            "duration_seconds": round(time.monotonic() - started, 2),
            "rule_pack_version": RULE_PACK_VERSION,
            "tools_versions": versions,
            "tool_statuses": tool_statuses,
            "checked_validations": checked_validations[:200],
            "languages_detected": supported_langs,
            "unsupported_languages": unsupported_langs,
            "skipped_files": (extraction.skipped_files + lang_skipped)[:300],
            "quality_metrics": quality_metrics,
            "dependencies": deps[:2000],
            "raw_findings": raw_findings[:5000],
            "error_code": None,
            "error_message": None,
        }
        _write_result_atomic(outbox_dir, job_id, result_payload)

    except ScannerArchiveError as exc:
        _write_result_atomic(outbox_dir, job_id, {
            "job_id": job_id,
            "status": "failed",
            "duration_seconds": round(time.monotonic() - started, 2),
            "rule_pack_version": RULE_PACK_VERSION,
            "tools_versions": {},
            "languages_detected": [],
            "unsupported_languages": [],
            "skipped_files": [],
            "quality_metrics": {},
            "dependencies": [],
            "raw_findings": [],
            "error_code": exc.code,
            "error_message": exc.message,
        })
    except TimeoutError:
        _write_result_atomic(outbox_dir, job_id, {
            "job_id": job_id,
            "status": "failed",
            "duration_seconds": round(time.monotonic() - started, 2),
            "rule_pack_version": RULE_PACK_VERSION,
            "tools_versions": {},
            "languages_detected": [],
            "unsupported_languages": [],
            "skipped_files": [],
            "quality_metrics": {},
            "dependencies": [],
            "raw_findings": [],
            "error_code": "scan_timeout",
            "error_message": "Scan timed out before completion. Workspace was cleaned up.",
        })
    except Exception:
        _write_result_atomic(outbox_dir, job_id, {
            "job_id": job_id,
            "status": "failed",
            "duration_seconds": round(time.monotonic() - started, 2),
            "rule_pack_version": RULE_PACK_VERSION,
            "tools_versions": {},
            "languages_detected": [],
            "unsupported_languages": [],
            "skipped_files": [],
            "quality_metrics": {},
            "dependencies": [],
            "raw_findings": [],
            "error_code": "scanner_error",
            "error_message": "Scanner encountered an internal error while analyzing the project.",
        })
    finally:
        secure_cleanup_dir(unique_work)
        _touch_heartbeat()


def main() -> int:
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    inbox_dir = Path(os.environ.get("SCANNER_INBOX_DIR", "/inbox"))
    outbox_dir = Path(os.environ.get("SCANNER_OUTBOX_DIR", "/outbox"))
    work_dir = Path(os.environ.get("SCANNER_WORK_DIR", "/work"))
    poll_interval = float(os.environ.get("SCANNER_POLL_INTERVAL", "1.0"))
    timeout_seconds = int(os.environ.get("SCAN_TIMEOUT_SECONDS", "300"))
    outbox_ttl = int(os.environ.get("OUTBOX_TTL_SECONDS", "3600"))

    limits = ArchiveLimits(
        max_entries=int(os.environ.get("MAX_ARCHIVE_ENTRIES", "10000")),
        max_uncompressed_bytes=int(os.environ.get("MAX_ARCHIVE_UNCOMPRESSED_MB", "200")) * 1024 * 1024,
        max_single_file_bytes=int(os.environ.get("MAX_SINGLE_FILE_MB", "10")) * 1024 * 1024,
        max_compression_ratio=int(os.environ.get("MAX_COMPRESSION_RATIO", "100")),
        max_depth=int(os.environ.get("MAX_ARCHIVE_DEPTH", "15")),
    )

    outbox_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    home_dir = Path(os.environ.get("HOME", "/tmp/scanner_home"))
    home_dir.mkdir(parents=True, exist_ok=True)

    # Mandatory startup self-check so broken tools fail healthchecks loudly
    ok, check_results = run_self_check()
    if ok:
        SELFCHECK_OK_FILE.write_text(json.dumps(check_results), encoding="utf-8")
    else:
        SELFCHECK_OK_FILE.unlink(missing_ok=True)
        print("SCANNER SELF-CHECK FAILED:", json.dumps(check_results), file=sys.stderr, flush=True)

    last_cleanup = 0.0

    while _RUNNING:
        _touch_heartbeat()
        now = time.monotonic()
        if now - last_cleanup > 300:
            _cleanup_expired_outbox(outbox_dir, outbox_ttl)
            last_cleanup = now

        if inbox_dir.exists():
            try:
                candidates = sorted(
                    (p for p in inbox_dir.iterdir() if p.is_dir() and (p / "job.json").is_file()),
                    key=lambda p: p.stat().st_mtime,
                )
            except OSError:
                candidates = []

            for job_dir in candidates:
                if not _RUNNING:
                    break
                process_job(job_dir, outbox_dir, work_dir, limits, timeout_seconds)

        time.sleep(poll_interval)
    return 0


if __name__ == "__main__":
    sys.exit(main())
