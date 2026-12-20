"""Protected scan, findings, remediation, rescan, dashboard, and report routes.

ALL routes in this router enforce:
1. `require_access_unlocked` (LinkedIn self-confirmed, or owner).
2. Strict user ownership scoping (`Model.user_id == user.id`) using UUIDs to prevent IDOR.
"""

import hashlib
import shutil
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_access_unlocked
from app.config import get_settings
from app.database import get_db
from app.models import (
    Dependency,
    Finding,
    Project,
    RemediationProposal,
    Report,
    Scan,
    SuppressedFinding,
    User,
    utcnow,
)
from app.services.archive_validator import ArchiveValidationError, validate_zip_archive
from app.services.audit import record_audit
from app.services.remediation import (
    compare_scan_findings,
    generate_remediation_proposal,
    write_backup_and_patched_copy,
)
from app.services.reports import (
    build_report_payload,
    generate_json_report,
    generate_pdf_report,
)
from app.services.scoring import compute_scores_and_summary
from app.services.security import rate_limiter

router = APIRouter(tags=["scans"])

SUPPORTED_LANGUAGES = ["Python", "JavaScript", "TypeScript", "Java", "PHP", "Go"]


class ApproveProposalRequest(BaseModel):
    confirm: bool = Field(..., description="Explicit user confirmation required before creating patched copy.")


class UpdateFindingStatusRequest(BaseModel):
    status: str = Field(..., pattern="^(open|fixed|false_positive)$")
    reason: str = Field(default="", max_length=500)


def _serialize_scan(scan: Scan, project_name: str = "") -> dict:
    return {
        "id": str(scan.id),
        "project_id": str(scan.project_id),
        "project_name": project_name,
        "parent_scan_id": str(scan.parent_scan_id) if scan.parent_scan_id else None,
        "status": scan.status,
        "languages_detected": scan.languages_detected,
        "supported_languages": SUPPORTED_LANGUAGES,
        "unsupported_languages": scan.unsupported_languages,
        "skipped_files": scan.skipped_files,
        "tools_versions": scan.tools_versions,
        "tool_statuses": scan.tool_statuses or [],
        "checked_validations": scan.checked_validations or [],
        "not_checked_classes": scan.not_checked_classes or {},
        "partial_reason": scan.partial_reason,
        "rule_pack_version": scan.rule_pack_version,
        "quality_metrics": scan.quality_metrics,
        "risk_score": scan.risk_score,
        "risk_level": scan.risk_level,
        "risk_grade": scan.risk_grade,
        "quality_score": scan.quality_score,
        "score_breakdown": scan.score_breakdown,
        "summary": scan.summary,
        "rescan_comparison": scan.rescan_comparison,
        "error_message": scan.error_message,
        "source_deleted_at": scan.source_deleted_at.isoformat() if scan.source_deleted_at else None,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "created_at": scan.created_at.isoformat(),
    }


def _serialize_finding(f: Finding) -> dict:
    return {
        "id": str(f.id),
        "scan_id": str(f.scan_id),
        "fingerprint": f.fingerprint,
        "group_key": f.group_key or "",
        "rule_id": f.rule_id,
        "rule_ids": f.rule_ids or [f.rule_id],
        "tool": f.tool,
        "detecting_tools": f.detecting_tools or [f.tool],
        "file_path": f.file_path,
        "start_line": f.start_line,
        "end_line": f.end_line,
        "evidence": f.evidence,
        "evidence_context": f.evidence_context or f.evidence,
        "severity": f.severity,
        "severity_reason": f.severity_reason or "",
        "impact_class": f.impact_class or "insecure_config",
        "confidence": f.confidence,
        "confidence_reason": f.confidence_reason,
        "dataflow_trace": f.dataflow_trace or [],
        "related_notes": f.related_notes or [],
        "attack_type": f.attack_type,
        "title": f.title,
        "beginner_explanation": f.beginner_explanation or f.why_it_exists,
        "why_it_exists": f.why_it_exists,
        "how_to_abuse": f.how_to_abuse,
        "possible_damage": f.possible_damage,
        "how_to_prevent": f.how_to_prevent,
        "secure_coding_approach": f.secure_coding_approach,
        "code_examples": f.code_examples or {},
        "language_remediation": f.language_remediation,
        "cwe_ids": f.cwe_ids,
        "owasp_categories": f.owasp_categories,
        "mapping_provenance": f.mapping_provenance or [],
        "cve_ids": f.cve_ids,
        "cvss_score": f.cvss_score,
        "cvss_vector": f.cvss_vector,
        "dependency_meta": f.dependency_meta,
        "attack_techniques": f.attack_techniques,
        "mapping_status": f.mapping_status,
        "mapping_note": f.mapping_note,
        "is_secret": f.is_secret,
        "status": f.status or "open",
        "suppression_reason": f.suppression_reason,
        "created_at": f.created_at.isoformat(),
    }


def _serialize_proposal(p: RemediationProposal) -> dict:
    return {
        "id": str(p.id),
        "finding_id": str(p.finding_id),
        "scan_id": str(p.scan_id),
        "template_id": p.template_id,
        "language": p.language,
        "strategy": p.strategy,
        "manual_fix_required": p.manual_fix_required,
        "original_code": p.original_code,
        "proposed_code": p.proposed_code,
        "unified_diff": p.unified_diff,
        "explanation": p.explanation,
        "validation_status": p.validation_status,
        "validation_details": p.validation_details,
        "status": p.status,
        "approved_at": p.approved_at.isoformat() if p.approved_at else None,
        "has_backup": bool(p.backup_reference),
        "has_patched_copy": bool(p.patched_file_path),
        "created_at": p.created_at.isoformat(),
    }


def _dispatch_scan_task(scan_id: str) -> bool:
    """Enqueue Celery scan job; returns False if broker is unavailable."""
    try:
        from app.tasks.scan_tasks import run_scan_job
        run_scan_job.delay(scan_id)
        return True
    except Exception:
        return False


async def _save_and_validate_upload(upload: UploadFile, scan_id: str) -> tuple[Path, str]:
    cfg = get_settings()
    uploads_dir = Path(cfg.UPLOADS_DIR)
    uploads_dir.mkdir(parents=True, exist_ok=True)
    dest = uploads_dir / f"{scan_id}.zip"

    hasher = hashlib.sha256()
    total_bytes = 0
    try:
        with dest.open("wb") as fh:
            while True:
                chunk = await upload.read(65536)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > cfg.max_upload_bytes:
                    raise ArchiveValidationError(
                        "archive_too_large",
                        f"Upload exceeds limit of {cfg.MAX_UPLOAD_MB} MB.",
                    )
                hasher.update(chunk)
                fh.write(chunk)

        # Pre-validate archive without extracting
        validate_zip_archive(dest, cfg)
        return dest, hasher.hexdigest()
    except ArchiveValidationError:
        dest.unlink(missing_ok=True)
        raise
    except Exception:
        dest.unlink(missing_ok=True)
        raise


@router.get("/dashboard")
async def get_dashboard(
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Scan, Project.name)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.user_id == user.id)
        .order_by(desc(Scan.created_at))
        .limit(20)
    )
    rows = res.all()
    recent_scans = [_serialize_scan(s, pname) for s, pname in rows]
    completed = [s for s in recent_scans if s["status"] in ("completed", "partial")]
    latest = completed[0] if completed else None

    trend = [
        {
            "scan_id": s["id"],
            "project_name": s["project_name"],
            "date": s["completed_at"] or s["created_at"],
            "risk_score": s["risk_score"],
            "risk_level": s["risk_level"],
            "risk_grade": s["risk_grade"],
            "quality_score": s["quality_score"],
            "total_findings": (s["summary"] or {}).get("total_findings", 0),
        }
        for s in reversed(completed[:10])
    ]

    return {
        "total_scans": len(recent_scans),
        "completed_scans": len(completed),
        "supported_languages": SUPPORTED_LANGUAGES,
        "latest_scan": latest,
        "recent_scans": recent_scans[:10],
        "trends": trend,
    }


@router.post("/scans", status_code=status.HTTP_201_CREATED)
async def create_scan(
    request: Request,
    file: UploadFile = File(...),
    project_name: str = Form(..., min_length=1, max_length=200),
    source_type: str = Form(default="zip", pattern="^(zip|desktop)$"),
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    cfg = get_settings()
    rate_limiter.check(f"scan:{user.id}", cfg.RATE_LIMIT_SCAN_PER_MIN)

    scan_id = uuid.uuid4()
    try:
        dest, archive_sha256 = await _save_and_validate_upload(file, str(scan_id))
    except ArchiveValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    clean_name = project_name.strip()[:200] or "Unnamed Project"
    project = Project(user_id=user.id, name=clean_name, source_type=source_type)
    db.add(project)
    await db.flush()

    scan = Scan(
        id=scan_id,
        project_id=project.id,
        user_id=user.id,
        status="queued",
        archive_path=str(dest),
        archive_sha256=archive_sha256,
        languages_detected=[],
        unsupported_languages=[],
        skipped_files=[],
        tools_versions={},
        quality_metrics={},
        score_breakdown={},
        summary={},
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    dispatched = _dispatch_scan_task(str(scan.id))
    if not dispatched:
        scan.status = "queued"
        scan.error_message = "Scan queued; start the worker and scanner services with docker compose up."
        await db.commit()

    await record_audit(
        db,
        action="scan.created",
        user_id=user.id,
        resource_type="scan",
        resource_id=str(scan.id),
        details={"source_type": source_type, "archive_sha256": archive_sha256, "dispatched": dispatched},
    )
    return _serialize_scan(scan, project.name)


@router.get("/scans")
async def list_scans(
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Scan, Project.name)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.user_id == user.id)
        .order_by(desc(Scan.created_at))
        .limit(100)
    )
    return {"items": [_serialize_scan(s, pname) for s, pname in res.all()]}


@router.get("/scans/{scan_id}")
async def get_scan(
    scan_id: uuid.UUID,
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Scan, Project.name)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.id == scan_id, Scan.user_id == user.id)
    )
    row = res.first()
    if row is None:
        raise HTTPException(status_code=404, detail={"code": "scan_not_found", "message": "Scan not found."})
    scan, pname = row
    deps_res = await db.execute(
        select(Dependency).where(Dependency.scan_id == scan.id, Dependency.user_id == user.id)
    )
    deps = [
        {
            "id": str(d.id),
            "manifest_file": d.manifest_file,
            "ecosystem": d.ecosystem,
            "package_name": d.package_name,
            "package_version": d.package_version,
            "line_number": d.line_number or 1,
            "unresolved_reason": d.unresolved_reason,
            "is_direct": d.is_direct,
            "intel_status": d.intel_status,
            "vulnerabilities": d.vulnerabilities,
        }
        for d in deps_res.scalars().all()
    ]
    data = _serialize_scan(scan, pname)
    data["dependencies"] = deps
    return data


@router.delete("/scans/{scan_id}")
async def delete_scan(
    scan_id: uuid.UUID,
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    scan = res.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail={"code": "scan_not_found", "message": "Scan not found."})

    cfg = get_settings()
    if scan.archive_path:
        Path(scan.archive_path).unlink(missing_ok=True)
    shutil.rmtree(Path(cfg.REPORTS_DIR) / str(scan.id), ignore_errors=True)
    shutil.rmtree(Path(cfg.BACKUPS_DIR) / str(scan.id), ignore_errors=True)
    shutil.rmtree(Path(cfg.SCANNER_INBOX_DIR) / str(scan.id), ignore_errors=True)

    await db.delete(scan)
    await db.commit()
    await record_audit(db, action="scan.deleted", user_id=user.id, resource_type="scan", resource_id=str(scan_id))
    return {"status": "deleted", "scan_id": str(scan_id)}


@router.get("/scans/{scan_id}/findings")
async def list_scan_findings(
    scan_id: uuid.UUID,
    severity: Optional[str] = Query(default=None),
    confidence: Optional[str] = Query(default=None),
    tool: Optional[str] = Query(default=None),
    finding_status: Optional[str] = Query(default=None, alias="status"),
    search: Optional[str] = Query(default=None, max_length=120),
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    scan_res = await db.execute(select(Scan.id).where(Scan.id == scan_id, Scan.user_id == user.id))
    if scan_res.first() is None:
        raise HTTPException(status_code=404, detail={"code": "scan_not_found", "message": "Scan not found."})

    query = select(Finding).where(Finding.scan_id == scan_id, Finding.user_id == user.id)
    if severity:
        query = query.where(Finding.severity == severity.lower())
    if confidence:
        query = query.where(Finding.confidence == confidence.lower())
    if finding_status:
        query = query.where(Finding.status == finding_status.lower())

    res = await db.execute(query)
    items = [_serialize_finding(f) for f in res.scalars().all()]
    if tool:
        tl = tool.lower()
        items = [f for f in items if tl in [t.lower() for t in f["detecting_tools"]] or f["tool"].lower() == tl]
    if search:
        needle = search.lower()
        items = [
            f for f in items
            if needle in f["title"].lower()
            or needle in f["file_path"].lower()
            or needle in f["rule_id"].lower()
            or needle in f["attack_type"].lower()
        ]
    sev_ord = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    conf_ord = {"confirmed": 3, "likely": 2, "possible": 1}
    items.sort(key=lambda f: (-sev_ord.get(f["severity"], 0), -conf_ord.get(f["confidence"], 0), f["file_path"], f["start_line"]))
    return {"scan_id": str(scan_id), "total": len(items), "items": items}


@router.get("/findings/{finding_id}")
async def get_finding(
    finding_id: uuid.UUID,
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Finding).where(Finding.id == finding_id, Finding.user_id == user.id))
    finding = res.scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail={"code": "finding_not_found", "message": "Finding not found."})
    return _serialize_finding(finding)


@router.post("/findings/{finding_id}/proposal")
async def create_or_get_proposal(
    finding_id: uuid.UUID,
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Finding).where(Finding.id == finding_id, Finding.user_id == user.id))
    finding = res.scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail={"code": "finding_not_found", "message": "Finding not found."})

    existing_res = await db.execute(
        select(RemediationProposal).where(
            RemediationProposal.finding_id == finding.id,
            RemediationProposal.user_id == user.id,
        )
    )
    existing = existing_res.scalar_one_or_none()
    if existing is not None:
        return _serialize_proposal(existing)

    proposal_data = generate_remediation_proposal(
        rule_id=finding.rule_id,
        cwe_ids=list(finding.cwe_ids or []),
        file_path=finding.file_path,
        original_code=finding.evidence,
        is_secret=finding.is_secret,
    )
    proposal = RemediationProposal(
        finding_id=finding.id,
        scan_id=finding.scan_id,
        user_id=user.id,
        **proposal_data,
    )
    db.add(proposal)
    await db.commit()
    await db.refresh(proposal)
    return _serialize_proposal(proposal)


@router.post("/findings/{finding_id}/approve")
async def approve_proposal(
    finding_id: uuid.UUID,
    body: ApproveProposalRequest,
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    if not body.confirm:
        raise HTTPException(
            status_code=400,
            detail={"code": "explicit_confirmation_required", "message": "Explicit confirmation is required."},
        )

    res = await db.execute(select(Finding).where(Finding.id == finding_id, Finding.user_id == user.id))
    finding = res.scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail={"code": "finding_not_found", "message": "Finding not found."})

    prop_res = await db.execute(
        select(RemediationProposal).where(
            RemediationProposal.finding_id == finding.id,
            RemediationProposal.user_id == user.id,
        )
    )
    proposal = prop_res.scalar_one_or_none()
    if proposal is None:
        # Generate first if user approves directly
        pdata = generate_remediation_proposal(
            rule_id=finding.rule_id,
            cwe_ids=list(finding.cwe_ids or []),
            file_path=finding.file_path,
            original_code=finding.evidence,
            is_secret=finding.is_secret,
        )
        proposal = RemediationProposal(
            finding_id=finding.id,
            scan_id=finding.scan_id,
            user_id=user.id,
            **pdata,
        )
        db.add(proposal)
        await db.flush()

    cfg = get_settings()
    backup_ref, patched_path = write_backup_and_patched_copy(
        Path(cfg.BACKUPS_DIR),
        str(finding.scan_id),
        str(proposal.id),
        finding.file_path,
        proposal.original_code,
        proposal.proposed_code,
    )
    proposal.backup_reference = backup_ref
    proposal.patched_file_path = patched_path
    proposal.status = "approved"
    proposal.approved_at = utcnow()
    await db.commit()
    await db.refresh(proposal)

    await record_audit(
        db,
        action="remediation.approved",
        user_id=user.id,
        resource_type="remediation_proposal",
        resource_id=str(proposal.id),
        details={"finding_id": str(finding.id), "strategy": proposal.strategy},
    )
    return {
        **_serialize_proposal(proposal),
        "note": (
            "Backup created and patched copy generated (original uploaded files were never overwritten). "
            "Upload your modified project via Re-scan to check whether the rule still triggers."
        ),
    }


@router.get("/findings/{finding_id}/patch")
async def download_patch(
    finding_id: uuid.UUID,
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    prop_res = await db.execute(
        select(RemediationProposal).where(
            RemediationProposal.finding_id == finding_id,
            RemediationProposal.user_id == user.id,
        )
    )
    proposal = prop_res.scalar_one_or_none()
    if proposal is None or not proposal.patched_file_path:
        raise HTTPException(status_code=404, detail={"code": "patch_not_found", "message": "Approve a proposal first."})
    path = Path(proposal.patched_file_path)
    if not path.is_file():
        raise HTTPException(status_code=404, detail={"code": "patch_missing", "message": "Patched copy not found."})
    return FileResponse(path=str(path), media_type="text/plain", filename=f"codeshield-{finding_id}.patch")


@router.post("/scans/{scan_id}/rescan", status_code=status.HTTP_201_CREATED)
async def rescan_project(
    scan_id: uuid.UUID,
    file: UploadFile = File(...),
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    parent_res = await db.execute(
        select(Scan, Project.name)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.id == scan_id, Scan.user_id == user.id)
    )
    row = parent_res.first()
    if row is None:
        raise HTTPException(status_code=404, detail={"code": "scan_not_found", "message": "Parent scan not found."})
    parent_scan, project_name = row

    new_scan_id = uuid.uuid4()
    try:
        dest, archive_sha256 = await _save_and_validate_upload(file, str(new_scan_id))
    except ArchiveValidationError as exc:
        raise HTTPException(status_code=400, detail={"code": exc.code, "message": exc.message}) from exc

    new_scan = Scan(
        id=new_scan_id,
        project_id=parent_scan.project_id,
        user_id=user.id,
        parent_scan_id=parent_scan.id,
        status="queued",
        archive_path=str(dest),
        archive_sha256=archive_sha256,
        languages_detected=[],
        unsupported_languages=[],
        skipped_files=[],
        tools_versions={},
        quality_metrics={},
        score_breakdown={},
        summary={},
    )
    db.add(new_scan)
    await db.commit()
    await db.refresh(new_scan)
    _dispatch_scan_task(str(new_scan.id))

    await record_audit(
        db,
        action="scan.rescan_created",
        user_id=user.id,
        resource_type="scan",
        resource_id=str(new_scan.id),
        details={"parent_scan_id": str(parent_scan.id)},
    )
    return _serialize_scan(new_scan, project_name)


@router.get("/scans/{scan_id}/report")
async def export_report(
    scan_id: uuid.UUID,
    format: str = Query(default="json", pattern="^(json|pdf)$"),
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Scan, Project.name)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.id == scan_id, Scan.user_id == user.id)
    )
    row = res.first()
    if row is None:
        raise HTTPException(status_code=404, detail={"code": "scan_not_found", "message": "Scan not found."})
    scan, project_name = row

    findings_res = await db.execute(
        select(Finding).where(Finding.scan_id == scan.id, Finding.user_id == user.id)
    )
    deps_res = await db.execute(
        select(Dependency).where(Dependency.scan_id == scan.id, Dependency.user_id == user.id)
    )
    findings = [_serialize_finding(f) for f in findings_res.scalars().all()]
    deps = [
        {
            "manifest_file": d.manifest_file,
            "ecosystem": d.ecosystem,
            "package_name": d.package_name,
            "package_version": d.package_version,
            "line_number": d.line_number or 1,
            "unresolved_reason": d.unresolved_reason,
            "is_direct": d.is_direct,
            "intel_status": d.intel_status,
            "vulnerabilities": d.vulnerabilities,
        }
        for d in deps_res.scalars().all()
    ]

    cfg = get_settings()
    payload = build_report_payload(_serialize_scan(scan, project_name), project_name, findings, deps)
    reports_dir = Path(cfg.REPORTS_DIR)

    if format == "pdf":
        out_path, sha256 = generate_pdf_report(reports_dir, str(scan.id), payload)
        media_type = "application/pdf"
        filename = f"codeshield-{scan.id}.pdf"
    else:
        out_path, sha256 = generate_json_report(reports_dir, str(scan.id), payload)
        media_type = "application/json"
        filename = f"codeshield-{scan.id}.json"

    db.add(Report(scan_id=scan.id, user_id=user.id, format=format, file_path=out_path, sha256=sha256))
    await db.commit()

    return FileResponse(path=out_path, media_type=media_type, filename=filename)


@router.patch("/findings/{finding_id}/status")
async def update_finding_status(
    finding_id: uuid.UUID,
    body: UpdateFindingStatusRequest,
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    """Update finding status (open / fixed / false_positive with required reason).

    Marking a finding as `false_positive` records a per-project suppression so future
    scans of the same project automatically suppress it while keeping it visible in reports.
    """
    res = await db.execute(select(Finding).where(Finding.id == finding_id, Finding.user_id == user.id))
    finding = res.scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail={"code": "finding_not_found", "message": "Finding not found."})

    clean_reason = body.reason.strip()
    if body.status == "false_positive" and len(clean_reason) < 3:
        raise HTTPException(
            status_code=400,
            detail={
                "code": "reason_required",
                "message": "A short reason (at least 3 characters) is required when marking a false positive.",
            },
        )

    scan_res = await db.execute(select(Scan).where(Scan.id == finding.scan_id, Scan.user_id == user.id))
    scan = scan_res.scalar_one()

    finding.status = body.status
    finding.suppression_reason = clean_reason if body.status == "false_positive" else None

    if body.status == "false_positive":
        sup_res = await db.execute(
            select(SuppressedFinding).where(
                SuppressedFinding.project_id == scan.project_id,
                SuppressedFinding.fingerprint == finding.fingerprint,
                SuppressedFinding.user_id == user.id,
            )
        )
        existing = sup_res.scalar_one_or_none()
        if existing:
            existing.reason = clean_reason
        else:
            db.add(
                SuppressedFinding(
                    project_id=scan.project_id,
                    user_id=user.id,
                    fingerprint=finding.fingerprint,
                    rule_id=finding.rule_id,
                    file_path=finding.file_path,
                    title=finding.title,
                    reason=clean_reason,
                )
            )
    else:
        sup_res = await db.execute(
            select(SuppressedFinding).where(
                SuppressedFinding.project_id == scan.project_id,
                SuppressedFinding.fingerprint == finding.fingerprint,
                SuppressedFinding.user_id == user.id,
            )
        )
        existing = sup_res.scalar_one_or_none()
        if existing:
            await db.delete(existing)

    await db.flush()

    # Recompute scan risk score & summary so suppressing a false positive updates KPIs accurately
    all_f_res = await db.execute(select(Finding).where(Finding.scan_id == scan.id, Finding.user_id == user.id))
    all_f = [_serialize_finding(x) for x in all_f_res.scalars().all()]
    deps_res = await db.execute(select(Dependency).where(Dependency.scan_id == scan.id, Dependency.user_id == user.id))
    deps = [{"vulnerabilities": d.vulnerabilities, "intel_status": d.intel_status} for d in deps_res.scalars().all()]
    risk_score, risk_level, risk_grade, quality_score, breakdown, summary = compute_scores_and_summary(
        all_f, scan.quality_metrics or {}, deps
    )
    scan.risk_score = risk_score
    scan.risk_level = risk_level
    scan.risk_grade = risk_grade
    scan.quality_score = quality_score
    scan.score_breakdown = breakdown
    scan.summary = summary
    await db.commit()
    await db.refresh(finding)

    await record_audit(
        db,
        action="finding.status_updated",
        user_id=user.id,
        resource_type="finding",
        resource_id=str(finding.id),
        details={"status": body.status},
    )
    return _serialize_finding(finding)


@router.get("/scans/{scan_a}/compare/{scan_b}")
async def compare_two_scans(
    scan_a: uuid.UUID,
    scan_b: uuid.UUID,
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    """Compare two scans belonging to the current user (resolved, still open, new)."""
    s1_res = await db.execute(select(Scan).where(Scan.id == scan_a, Scan.user_id == user.id))
    s2_res = await db.execute(select(Scan).where(Scan.id == scan_b, Scan.user_id == user.id))
    s1 = s1_res.scalar_one_or_none()
    s2 = s2_res.scalar_one_or_none()
    if s1 is None or s2 is None:
        raise HTTPException(status_code=404, detail={"code": "scan_not_found", "message": "One or both scans not found."})

    f1_res = await db.execute(select(Finding).where(Finding.scan_id == s1.id, Finding.user_id == user.id))
    f2_res = await db.execute(select(Finding).where(Finding.scan_id == s2.id, Finding.user_id == user.id))
    base = [{"fingerprint": f.fingerprint, "rule_id": f.rule_id, "file_path": f.file_path, "start_line": f.start_line} for f in f1_res.scalars().all()]
    curr = [{"fingerprint": f.fingerprint, "rule_id": f.rule_id, "file_path": f.file_path, "start_line": f.start_line} for f in f2_res.scalars().all()]
    return {
        "baseline_scan_id": str(s1.id),
        "compared_scan_id": str(s2.id),
        **compare_scan_findings(base, curr),
    }


@router.post("/scans/{scan_id}/cancel")
async def cancel_scan(
    scan_id: uuid.UUID,
    user: User = Depends(require_access_unlocked),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    scan = res.scalar_one_or_none()
    if scan is None:
        raise HTTPException(status_code=404, detail={"code": "scan_not_found", "message": "Scan not found."})
    if scan.status in ("completed", "partial", "failed"):
        return _serialize_scan(scan)
    scan.status = "failed"
    scan.error_message = "Scan was cancelled by the user."
    scan.completed_at = utcnow()
    if scan.archive_path:
        Path(scan.archive_path).unlink(missing_ok=True)
        scan.archive_path = None
    await db.commit()
    return _serialize_scan(scan)
