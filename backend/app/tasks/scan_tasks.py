"""Celery background orchestration for isolated scanner inbox/outbox + trusted OSV/NVD intel.

The worker NEVER mounts the Docker socket and NEVER launches containers.
It validates the ZIP, writes atomically to scanner_inbox, waits for scanner_outbox/result.json
with a strict watchdog timeout, validates output schema, runs trusted OSV/NVD enrichment,
normalizes findings, computes scores, and deletes source archives immediately afterwards.
"""

import asyncio
import json
import logging
import os
import shutil
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select

from app.config import get_settings
from app.database import get_session_factory, reset_engine
from app.models import Dependency, Finding, Scan, SuppressedFinding, utcnow
from app.services.archive_validator import ArchiveValidationError, validate_zip_archive
from app.services.coverage import compute_not_checked_for_languages
from app.services.intel import aggregate_package_advisories, query_osv_package
from app.services.normalizer import (
    ScannerOutputValidationError,
    annotate_tool_raw_final_counts,
    normalize_and_deduplicate_findings,
    validate_scanner_output,
)
from app.services.remediation import compare_scan_findings
from app.services.scoring import compute_scores_and_summary
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)


def _secure_remove_path(path: Path) -> None:
    if not path.exists():
        return
    try:
        if path.is_file():
            path.unlink(missing_ok=True)
        elif path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def _write_inbox_job(inbox_dir: Path, scan_id: str, archive_src: Path) -> Path:
    job_dir = inbox_dir / scan_id
    job_dir.mkdir(parents=True, exist_ok=True)
    tmp_zip = job_dir / "archive.zip.tmp"
    final_zip = job_dir / "archive.zip"
    shutil.copy2(archive_src, tmp_zip)
    os.chmod(tmp_zip, 0o644)
    os.replace(tmp_zip, final_zip)

    # Write job.json LAST so scanner sees archive.zip already in place
    tmp_spec = job_dir / "job.json.tmp"
    final_spec = job_dir / "job.json"
    tmp_spec.write_text(json.dumps({"job_id": scan_id, "created_at": utcnow().isoformat()}), encoding="utf-8")
    os.chmod(tmp_spec, 0o644)
    os.replace(tmp_spec, final_spec)
    return job_dir


async def _execute_scan_pipeline(scan_id_str: str) -> None:
    settings = get_settings()
    scan_uuid = uuid.UUID(scan_id_str)
    inbox_dir = Path(settings.SCANNER_INBOX_DIR)
    outbox_dir = Path(settings.SCANNER_OUTBOX_DIR)
    job_inbox_dir = inbox_dir / scan_id_str
    result_path = outbox_dir / scan_id_str / "result.json"

    factory = get_session_factory()
    async with factory() as db:
        res = await db.execute(select(Scan).where(Scan.id == scan_uuid))
        scan = res.scalar_one_or_none()
        if scan is None or scan.status == "deleted":
            return

        archive_path = Path(scan.archive_path) if scan.archive_path else None
        try:
            scan.status = "validating"
            scan.started_at = utcnow()
            await db.commit()

            if archive_path is None or not archive_path.is_file():
                raise ArchiveValidationError("archive_missing", "Uploaded archive is missing or expired.")

            # Pre-validate archive without extracting
            validate_zip_archive(archive_path, settings)

            # Dispatch to isolated scanner via shared inbox volume
            scan.status = "scanning"
            await db.commit()
            _write_inbox_job(inbox_dir, scan_id_str, archive_path)

            # Watchdog poll waiting for scanner outbox result
            deadline = time.monotonic() + settings.SCAN_TIMEOUT_SECONDS + 30
            while not result_path.is_file():
                if time.monotonic() > deadline:
                    raise TimeoutError("Scanner watchdog timeout reached.")
                await asyncio.sleep(settings.SCAN_POLL_INTERVAL_SECONDS)

            size_bytes = result_path.stat().st_size
            if size_bytes > settings.max_scanner_output_bytes:
                raise ScannerOutputValidationError("Scanner output exceeded maximum allowed size.")

            raw_text = result_path.read_text(encoding="utf-8")
            parsed_output = validate_scanner_output(json.loads(raw_text))

            if parsed_output["status"] == "failed":
                scan.status = "failed"
                scan.error_message = str(parsed_output.get("error_message") or "Scan failed in isolated scanner.")[:500]
                scan.completed_at = utcnow()
                await db.commit()
                return

            # Trusted backend enrichment: OSV + NVD lookups (never send source code)
            scan.status = "enriching"
            await db.commit()

            dep_records: list[dict[str, Any]] = []
            extra_vuln_findings: list[dict[str, Any]] = []
            intel_ts = utcnow().isoformat()
            for dep in parsed_output.get("dependencies", []):
                eco = str(dep.get("ecosystem", ""))
                pkg_name = str(dep.get("package_name", ""))
                pkg_ver = str(dep.get("package_version", ""))
                line_num = max(1, int(dep.get("line_number", 1) or 1))
                is_direct = bool(dep.get("is_direct", True))
                resolved = bool(dep.get("version_resolved", True))
                unres_reason = dep.get("unresolved_reason") or (None if resolved else "unpinned_range")

                if not resolved:
                    # Never guess unpinned ranges, bare names, latest, VCS/URL, or workspace paths
                    db.add(
                        Dependency(
                            scan_id=scan.id,
                            user_id=scan.user_id,
                            manifest_file=str(dep.get("manifest_file", "")),
                            ecosystem=eco,
                            package_name=pkg_name,
                            package_version=pkg_ver,
                            line_number=line_num,
                            unresolved_reason=str(unres_reason)[:80],
                            is_direct=is_direct,
                            intel_status="unpinned",
                            vulnerabilities=[],
                        )
                    )
                    dep_records.append({
                        "manifest_file": dep.get("manifest_file", ""),
                        "ecosystem": eco,
                        "package_name": pkg_name,
                        "package_version": pkg_ver,
                        "line_number": line_num,
                        "unresolved_reason": unres_reason,
                        "is_direct": is_direct,
                        "intel_status": "unpinned",
                        "vulnerabilities": [],
                    })
                    continue

                intel = await query_osv_package(db, eco, pkg_name, pkg_ver, settings)
                intel_status = intel.get("status", "unavailable")
                vulns = intel.get("vulnerabilities", []) if intel_status == "ok" else []

                db.add(
                    Dependency(
                        scan_id=scan.id,
                        user_id=scan.user_id,
                        manifest_file=str(dep.get("manifest_file", "")),
                        ecosystem=eco,
                        package_name=pkg_name,
                        package_version=pkg_ver,
                        line_number=line_num,
                        unresolved_reason=None,
                        is_direct=is_direct,
                        intel_status=intel_status,
                        vulnerabilities=vulns,
                    )
                )
                dep_records.append({
                    "manifest_file": dep.get("manifest_file", ""),
                    "ecosystem": eco,
                    "package_name": pkg_name,
                    "package_version": pkg_ver,
                    "line_number": line_num,
                    "unresolved_reason": None,
                    "is_direct": is_direct,
                    "intel_status": intel_status,
                    "partial_intelligence": bool(intel.get("partial_intelligence", False)),
                    "intelligence_timestamp": intel_ts if intel_status == "ok" else None,
                    "vulnerabilities": vulns,
                })

                # Emit EXACTLY ONE finding per vulnerable package (all advisories aggregated)
                if vulns:
                    extra_vuln_findings.append(
                        aggregate_package_advisories(
                            manifest_file=str(dep.get("manifest_file", "dependencies")),
                            ecosystem=eco,
                            package_name=pkg_name,
                            package_version=pkg_ver,
                            line_number=line_num,
                            is_direct=is_direct,
                            vulns=vulns,
                            intel_timestamp=intel_ts,
                        )
                    )

            combined_raw = list(parsed_output.get("raw_findings", [])) + extra_vuln_findings
            normalized = normalize_and_deduplicate_findings(combined_raw)

            # Apply per-project false-positive suppressions transparently
            sup_res = await db.execute(
                select(SuppressedFinding).where(
                    SuppressedFinding.project_id == scan.project_id,
                    SuppressedFinding.user_id == scan.user_id,
                )
            )
            sup_map = {sf.fingerprint: sf.reason for sf in sup_res.scalars().all()}
            for nf in normalized:
                if nf["fingerprint"] in sup_map:
                    nf["status"] = "false_positive"
                    nf["suppression_reason"] = sup_map[nf["fingerprint"]]

            created_findings: list[Finding] = []
            for nf in normalized:
                f_row = Finding(scan_id=scan.id, user_id=scan.user_id, **nf)
                db.add(f_row)
                created_findings.append(f_row)
            await db.flush()
            for nf, f_row in zip(normalized, created_findings):
                nf["id"] = str(f_row.id)

            risk_score, risk_level, risk_grade, quality_score, breakdown, summary = compute_scores_and_summary(
                normalized,
                parsed_output.get("quality_metrics", {}),
                dep_records,
            )

            # Re-scan comparison if this scan has a parent scan
            if scan.parent_scan_id:
                parent_res = await db.execute(
                    select(Finding).where(Finding.scan_id == scan.parent_scan_id, Finding.user_id == scan.user_id)
                )
                parent_findings = [
                    {
                        "fingerprint": f.fingerprint,
                        "rule_id": f.rule_id,
                        "file_path": f.file_path,
                        "start_line": f.start_line,
                    }
                    for f in parent_res.scalars().all()
                ]
                scan.rescan_comparison = compare_scan_findings(parent_findings, normalized)

            langs_detected = parsed_output.get("languages_detected", [])
            scan.languages_detected = langs_detected
            scan.unsupported_languages = parsed_output.get("unsupported_languages", [])
            scan.skipped_files = parsed_output.get("skipped_files", [])
            scan.tools_versions = parsed_output.get("tools_versions", {})
            scan.tool_statuses = annotate_tool_raw_final_counts(
                parsed_output.get("tool_statuses", []),
                combined_raw,
                normalized,
            )
            scan.checked_validations = parsed_output.get("checked_validations", [])
            scan.not_checked_classes = compute_not_checked_for_languages(langs_detected)
            scan.partial_reason = parsed_output.get("partial_reason")
            scan.rule_pack_version = str(parsed_output.get("rule_pack_version", "6.0.0"))
            scan.quality_metrics = parsed_output.get("quality_metrics", {})
            scan.risk_score = risk_score
            scan.risk_level = risk_level
            scan.risk_grade = risk_grade
            scan.quality_score = quality_score
            scan.score_breakdown = breakdown
            scan.summary = summary
            # Preserve "partial" status when a required tool failed/timed out!
            scan.status = "partial" if parsed_output.get("status") == "partial" else "completed"
            scan.completed_at = utcnow()
            await db.commit()

        except ArchiveValidationError as exc:
            scan.status = "failed"
            scan.error_message = exc.message[:500]
            scan.completed_at = utcnow()
            await db.commit()
        except TimeoutError:
            scan.status = "failed"
            scan.error_message = "Scan timed out before completion. Temporary files were cleaned up."
            scan.completed_at = utcnow()
            await db.commit()
        except (ScannerOutputValidationError, json.JSONDecodeError):
            scan.status = "failed"
            scan.error_message = "Scanner produced malformed or oversized output. Result rejected safely."
            scan.completed_at = utcnow()
            await db.commit()
        except Exception:
            logger.exception("Scan pipeline failed", extra={"scan_id": scan_id_str})
            scan.status = "failed"
            scan.error_message = "An internal error occurred while processing the scan."
            scan.completed_at = utcnow()
            await db.commit()
        finally:
            # Mandatory privacy cleanup: remove inbox job & uploaded archive immediately
            _secure_remove_path(job_inbox_dir)
            if archive_path is not None:
                _secure_remove_path(archive_path)
            scan.archive_path = None
            scan.source_deleted_at = utcnow()
            await db.commit()


@celery_app.task(name="app.tasks.scan_tasks.run_scan_job")
def run_scan_job(scan_id: str) -> None:
    reset_engine()
    asyncio.run(_execute_scan_pipeline(scan_id))


async def _cleanup_expired_async() -> dict[str, int]:
    settings = get_settings()
    cutoff = utcnow() - timedelta(hours=settings.SOURCE_RETENTION_HOURS)
    removed_files = 0
    factory = get_session_factory()
    async with factory() as db:
        res = await db.execute(
            select(Scan).where(Scan.archive_path.is_not(None), Scan.created_at < cutoff)
        )
        for scan in res.scalars().all():
            if scan.archive_path:
                _secure_remove_path(Path(scan.archive_path))
                removed_files += 1
            scan.archive_path = None
            scan.source_deleted_at = utcnow()
        await db.commit()

    # Clean orphaned inbox directories older than retention window
    inbox_dir = Path(settings.SCANNER_INBOX_DIR)
    now_ts = time.time()
    max_age = settings.SOURCE_RETENTION_HOURS * 3600
    if inbox_dir.exists():
        for entry in inbox_dir.iterdir():
            if entry.is_dir() and (now_ts - entry.stat().st_mtime) > max_age:
                _secure_remove_path(entry)
                removed_files += 1

    uploads_dir = Path(settings.UPLOADS_DIR)
    if uploads_dir.exists():
        for entry in uploads_dir.iterdir():
            if entry.is_file() and (now_ts - entry.stat().st_mtime) > max_age:
                _secure_remove_path(entry)
                removed_files += 1

    return {"removed": removed_files}


@celery_app.task(name="app.tasks.scan_tasks.cleanup_expired_artifacts")
def cleanup_expired_artifacts() -> dict[str, int]:
    reset_engine()
    return asyncio.run(_cleanup_expired_async())
