"""Trusted backend vulnerability intelligence service (OSV primary + NVD enrichment).

PRIVACY GUARANTEE:
- Runs strictly in the trusted backend/worker (NEVER inside the scanner sandbox).
- Sends ONLY package name, ecosystem, and exact version to OSV, or CVE ID to NVD.
- NEVER sends project source code, filenames, or secrets.
- Caches results in PostgreSQL `vulnerabilities_cache` with expiry.
- On network/API failure or rate limit, returns status='unavailable' and NEVER guesses.
"""

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.models import VulnerabilityCache, utcnow


def _ensure_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


import re

SUPPORTED_OSV_ECOSYSTEMS = frozenset({"PyPI", "npm", "Go", "Maven", "Packagist", "RubyGems"})
_HEX_HASH_RE = re.compile(r"^[0-9a-f]{12,64}$", re.IGNORECASE)


def _is_commit_hash(ver: str) -> bool:
    s = (ver or "").strip()
    return bool(_HEX_HASH_RE.match(s)) and not ("." in s)


def _extract_fixed_version(vuln: dict[str, Any], ecosystem: str, pkg_name: str) -> Optional[str]:
    """Return ONLY ecosystem/semver fixed versions. Strictly ignores GIT ranges & commit hashes."""
    candidates: list[str] = []
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") and str(pkg.get("ecosystem")).lower() != ecosystem.lower():
            continue
        if pkg.get("name") and str(pkg.get("name")).lower() != pkg_name.lower():
            continue
        for rng in aff.get("ranges", []) or []:
            rtype = str(rng.get("type", "")).upper()
            # Strictly ignore GIT ranges — never output commit hashes as package versions!
            if rtype not in ("ECOSYSTEM", "SEMVER"):
                continue
            for ev in rng.get("events", []) or []:
                fx = ev.get("fixed")
                if fx and not _is_commit_hash(str(fx)):
                    candidates.append(str(fx).strip())
    if not candidates:
        return None
    try:
        return max(candidates, key=_version_sort_key)
    except Exception:
        return candidates[0]


def _extract_osv_cvss(vuln: dict[str, Any]) -> tuple[Optional[float], Optional[str], str]:
    """Extract CVSS score/vector from OSV advisory `severity` array when NVD lacks it."""
    for s_obj in vuln.get("severity", []) or []:
        if not isinstance(s_obj, dict):
            continue
        stype = str(s_obj.get("type", "")).upper()
        val = str(s_obj.get("score", "")).strip()
        if not val:
            continue
        # If OSV stores a numeric string directly
        try:
            num = float(val)
            return num, None, _severity_from_cvss(num)
        except ValueError:
            pass
        # Vector string (CVSS_V3 / CVSS_V4) — preserve vector verbatim; score may live in database_specific
        if val.startswith("CVSS:"):
            db_spec = vuln.get("database_specific") or {}
            db_score = db_spec.get("cvss_score")
            if isinstance(db_score, (int, float)):
                return float(db_score), val, _severity_from_cvss(float(db_score))
            db_sev = str(db_spec.get("severity", "")).lower()
            return None, val, (db_sev if db_sev in ("critical", "high", "medium", "low") else "unknown")
    return None, None, "unknown"


def _extract_cve_ids(vuln: dict[str, Any]) -> list[str]:
    cves: list[str] = []
    vid = str(vuln.get("id", ""))
    if vid.startswith("CVE-"):
        cves.append(vid)
    for alias in vuln.get("aliases", []) or []:
        if isinstance(alias, str) and alias.startswith("CVE-") and alias not in cves:
            cves.append(alias)
    return cves


def _extract_nvd_cvss(nvd_payload: dict[str, Any]) -> tuple[Optional[float], Optional[str], str]:
    """Extract CVSS score, vector, and severity EXACTLY as returned by NVD API v2."""
    vulns = nvd_payload.get("vulnerabilities") or []
    if not vulns:
        return None, None, "unknown"
    metrics = (vulns[0].get("cve") or {}).get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries and isinstance(entries, list):
            cvss_data = entries[0].get("cvssData") or {}
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString")
            severity = str(cvss_data.get("baseSeverity") or entries[0].get("baseSeverity") or "unknown").lower()
            if score is not None:
                return float(score), (str(vector) if vector else None), severity
    return None, None, "unknown"


import re

def _version_sort_key(ver: str) -> tuple[Any, ...]:
    """Deterministic numeric-aware version key for choosing the highest minimum fix version."""
    parts = re.split(r"[.\-+_]", (ver or "").strip())
    out: list[tuple[int, Any]] = []
    for p in parts:
        m = re.match(r"^(\d+)(.*)$", p)
        if m:
            out.append((0, int(m.group(1))))
            if m.group(2):
                out.append((1, m.group(2).lower()))
        else:
            out.append((1, p.lower()))
    return tuple(out)


def aggregate_package_advisories(
    manifest_file: str,
    ecosystem: str,
    package_name: str,
    package_version: str,
    line_number: int,
    is_direct: bool,
    vulns: list[dict[str, Any]],
    intel_timestamp: Optional[str] = None,
) -> dict[str, Any]:
    """Aggregate ALL advisories for ONE vulnerable package into ONE raw finding dict.

    Guarantees:
    - Lists every returned CVE and OSV/GHSA ID.
    - Chooses the HIGHEST applicable severity across all advisories (never the first one).
    - Computes a combined fixed version that satisfies all advisories (highest min fix) plus per-advisory fixes.
    - Preserves exact manifest line_number and direct/transitive flag.
    """
    sev_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}
    ts = intel_timestamp or utcnow().isoformat()

    all_cve_ids: list[str] = []
    all_advisory_ids: list[str] = []
    per_advisory_fixes: list[dict[str, Any]] = []
    fixed_candidates: list[str] = []
    best_sev = "medium"
    best_rank = -1
    best_cvss: Optional[float] = None
    best_vector: Optional[str] = None
    sources: list[str] = []

    for v in vulns:
        osv_id = str(v.get("osv_id", "")).strip()
        if osv_id and osv_id not in all_advisory_ids:
            all_advisory_ids.append(osv_id)
        cves = v.get("cve_ids") or []
        for c in cves:
            if c not in all_advisory_ids:
                all_advisory_ids.append(c)
            if c not in all_cve_ids:
                all_cve_ids.append(c)

        v_sev = str(v.get("severity", "unknown")).lower()
        v_cvss = v.get("cvss_score")
        if v_cvss is not None:
            v_cvss_f = float(v_cvss)
            derived_sev = _severity_from_cvss(v_cvss_f)
            if sev_rank.get(derived_sev, 0) > sev_rank.get(v_sev, 0):
                v_sev = derived_sev
            if best_cvss is None or v_cvss_f > best_cvss:
                best_cvss = v_cvss_f
                best_vector = v.get("cvss_vector")

        if sev_rank.get(v_sev, 0) > best_rank:
            best_rank = sev_rank.get(v_sev, 0)
            best_sev = v_sev if v_sev in ("critical", "high", "medium", "low") else "medium"

        fx = v.get("fixed_version")
        if fx:
            fixed_candidates.append(str(fx))
        per_advisory_fixes.append({
            "id": osv_id or (cves[0] if cves else "advisory"),
            "cve_ids": cves,
            "severity": v_sev if v_sev != "unknown" else "medium",
            "cvss_score": v_cvss,
            "cvss_vector": v.get("cvss_vector"),
            "fixed_version": fx,
            "summary": str(v.get("summary", ""))[:200],
        })
        src = str(v.get("source", "OSV"))
        if src not in sources:
            sources.append(src)

    combined_fix: Optional[str] = None
    unfixed_ids: list[str] = []
    for adv in per_advisory_fixes:
        if not adv.get("fixed_version"):
            unfixed_ids.append(str(adv.get("id")))
    valid_fixes = [f for f in fixed_candidates if f and not _is_commit_hash(str(f))]
    if valid_fixes:
        try:
            combined_fix = max(valid_fixes, key=_version_sort_key)
        except Exception:
            combined_fix = valid_fixes[0]

    display_ids = all_advisory_ids[:5]
    more_count = max(0, len(all_advisory_ids) - len(display_ids))
    ids_label = ", ".join(display_ids) + (f" (+{more_count} more)" if more_count else "")
    if combined_fix and not unfixed_ids:
        fix_label = f">= {combined_fix}"
    elif combined_fix and unfixed_ids:
        fix_label = f">= {combined_fix} (note: no ecosystem fix published for {', '.join(unfixed_ids[:4])})"
    else:
        fix_label = f"No patched version published. Remove or replace this package ({', '.join(unfixed_ids[:4])})"

    nvd_statuses = list(dict.fromkeys(str(v.get("nvd_status", "NVD data: unavailable")) for v in vulns))
    nvd_summary = nvd_statuses[0] if len(nvd_statuses) == 1 else "; ".join(nvd_statuses[:3])

    return {
        "rule_id": f"osv.pkg.{ecosystem.lower()}.{package_name.lower()}",
        "tool": "osv+nvd" if best_cvss is not None else "osv",
        "file_path": manifest_file or "dependencies",
        "start_line": max(1, int(line_number or 1)),
        "end_line": max(1, int(line_number or 1)),
        "enclosing_scope": f"pkg:{ecosystem.lower()}:{package_name.lower()}:{package_version}",
        "evidence": f"{package_name}=={package_version} ({ecosystem}, {'direct' if is_direct else 'transitive'}) | advisories: {ids_label} | upgrade: {fix_label}",
        "evidence_context": f"{max(1, int(line_number or 1))}: {package_name} ({package_version}) — {len(vulns)} advisory(ies): {ids_label}",
        "severity": best_sev,
        "confidence": "confirmed",
        "has_osv_match": True,
        "attack_type": "Vulnerable Component",
        "impact_class": "vulnerable_dependency",
        "message": (
            f"{package_name} {package_version} matches {len(vulns)} advisory(ies) ({ids_label}). "
            f"Recommended upgrade: {fix_label}. "
            "Confirmed means the installed version matches an advisory range; whether the vulnerable code path is used is not assessed."
        ),
        "cwe_ids": ["CWE-1395"],
        "cve_ids": all_cve_ids,
        "cvss_score": best_cvss,
        "cvss_vector": best_vector,
        "is_secret": False,
        "dependency_meta": {
            "package_name": package_name,
            "package_version": package_version,
            "ecosystem": ecosystem,
            "manifest_file": manifest_file,
            "line_number": max(1, int(line_number or 1)),
            "is_direct": bool(is_direct),
            "advisory_count": len(vulns),
            "all_advisory_ids": all_advisory_ids,
            "all_cve_ids": all_cve_ids,
            "combined_fixed_version": combined_fix,
            "unfixed_advisory_ids": unfixed_ids,
            "upgrade_recommendation": fix_label,
            "nvd_status": nvd_summary,
            "per_advisory": per_advisory_fixes,
            "data_source": "+".join(sources) if sources else "OSV",
            "intelligence_timestamp": ts,
            "reachability_note": "Confirmed means the installed version matches an advisory range; whether the vulnerable code path is used is not assessed.",
        },
    }


def _severity_from_cvss(score: Optional[float]) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


async def _get_cached(db: AsyncSession, cache_key: str) -> Optional[VulnerabilityCache]:
    res = await db.execute(select(VulnerabilityCache).where(VulnerabilityCache.cache_key == cache_key))
    row = res.scalar_one_or_none()
    if row is None:
        return None
    if _ensure_aware(row.expires_at) <= utcnow():
        return None
    return row


async def _save_cache(
    db: AsyncSession,
    cache_key: str,
    source: str,
    payload: dict[str, Any],
    status: str,
    ttl_hours: int,
    ecosystem: Optional[str] = None,
    package_name: Optional[str] = None,
    package_version: Optional[str] = None,
    cve_id: Optional[str] = None,
) -> None:
    now = utcnow()
    expires = now + timedelta(hours=ttl_hours if status == "ok" else 1)
    res = await db.execute(select(VulnerabilityCache).where(VulnerabilityCache.cache_key == cache_key))
    existing = res.scalar_one_or_none()
    if existing:
        existing.payload = payload
        existing.status = status
        existing.fetched_at = now
        existing.expires_at = expires
    else:
        db.add(
            VulnerabilityCache(
                cache_key=cache_key,
                source=source,
                ecosystem=ecosystem,
                package_name=package_name,
                package_version=package_version,
                cve_id=cve_id,
                payload=payload,
                status=status,
                fetched_at=now,
                expires_at=expires,
            )
        )
    await db.commit()


async def fetch_nvd_cve_details(
    db: AsyncSession,
    cve_id: str,
    settings: Optional[Settings] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> dict[str, Any]:
    """Fetch official CVE CVSS details from NVD API v2 (cached, rate-limit friendly)."""
    cfg = settings or get_settings()
    if not cve_id or not cve_id.startswith("CVE-"):
        return {"status": "unavailable", "cve_id": cve_id, "cvss_score": None, "cvss_vector": None, "severity": "unknown"}

    cache_key = f"nvd:{cve_id.upper()}"
    cached = await _get_cached(db, cache_key)
    if cached is not None:
        return dict(cached.payload)

    if not cfg.INTEL_ENABLED:
        return {"status": "unavailable", "cve_id": cve_id, "cvss_score": None, "cvss_vector": None, "severity": "unknown"}

    headers = {"Accept": "application/json"}
    if cfg.NVD_API_KEY:
        headers["apiKey"] = cfg.NVD_API_KEY

    try:
        async with httpx.AsyncClient(timeout=cfg.INTEL_TIMEOUT_SECONDS, transport=transport) as client:
            resp = await client.get(
                cfg.NVD_API_URL,
                params={"cveId": cve_id},
                headers=headers,
            )
            if resp.status_code == 429 and transport is None:
                await asyncio.sleep(1.5)
                resp = await client.get(cfg.NVD_API_URL, params={"cveId": cve_id}, headers=headers)
        if resp.status_code == 429:
            result = {
                "status": "unavailable",
                "cve_id": cve_id,
                "cvss_score": None,
                "cvss_vector": None,
                "severity": "unknown",
                "reason": "rate limit",
            }
            await _save_cache(db, cache_key, "nvd", result, "unavailable", 1, cve_id=cve_id)
            return result
        if resp.status_code != 200:
            result = {
                "status": "unavailable",
                "cve_id": cve_id,
                "cvss_score": None,
                "cvss_vector": None,
                "severity": "unknown",
                "reason": f"HTTP {resp.status_code}",
            }
            await _save_cache(db, cache_key, "nvd", result, "unavailable", 1, cve_id=cve_id)
            return result

        data = resp.json()
        score, vector, severity = _extract_nvd_cvss(data)
        result = {
            "status": "ok",
            "cve_id": cve_id,
            "cvss_score": score,
            "cvss_vector": vector,
            "severity": severity,
        }
        await _save_cache(db, cache_key, "nvd", result, "ok", cfg.INTEL_CACHE_HOURS, cve_id=cve_id)
        return result
    except httpx.TimeoutException:
        return {
            "status": "unavailable",
            "cve_id": cve_id,
            "cvss_score": None,
            "cvss_vector": None,
            "severity": "unknown",
            "reason": "timeout",
        }
    except (httpx.HTTPError, ValueError):
        return {
            "status": "unavailable",
            "cve_id": cve_id,
            "cvss_score": None,
            "cvss_vector": None,
            "severity": "unknown",
            "reason": "network error",
        }


async def query_osv_package(
    db: AsyncSession,
    ecosystem: str,
    package_name: str,
    package_version: str,
    settings: Optional[Settings] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> dict[str, Any]:
    """Query OSV for exact (ecosystem, package_name, version). Never sends source code."""
    if ecosystem not in SUPPORTED_OSV_ECOSYSTEMS:
        return {
            "status": "unsupported_ecosystem",
            "vulnerabilities": [],
            "reason": f"ecosystem '{ecosystem}' not supported by the CVE check",
        }

    cfg = settings or get_settings()
    cache_key = f"osv:{ecosystem}:{package_name.lower()}:{package_version}"
    cached = await _get_cached(db, cache_key)
    if cached is not None:
        return dict(cached.payload)

    if not cfg.INTEL_ENABLED:
        return {"status": "unavailable", "vulnerabilities": [], "reason": "intelligence disabled"}

    # Strictly minimal payload — NO source code, NO project name, NO user info
    request_body = {
        "version": package_version,
        "package": {"name": package_name, "ecosystem": ecosystem},
    }
    try:
        async with httpx.AsyncClient(timeout=cfg.INTEL_TIMEOUT_SECONDS, transport=transport) as client:
            resp = await client.post(f"{cfg.OSV_API_URL.rstrip('/')}/query", json=request_body)
        if resp.status_code != 200:
            result = {
                "status": "unavailable",
                "vulnerabilities": [],
                "reason": f"OSV API returned HTTP {resp.status_code}",
            }
            await _save_cache(
                db, cache_key, "osv", result, "unavailable", 1,
                ecosystem=ecosystem, package_name=package_name, package_version=package_version,
            )
            return result

        data = resp.json()
        vulns_out: list[dict[str, Any]] = []
        nvd_failed_any = False
        for vuln in data.get("vulns", []) or []:
            cves = _extract_cve_ids(vuln)
            primary_cve = cves[0] if cves else None
            fixed = _extract_fixed_version(vuln, ecosystem, package_name)
            cvss_score: Optional[float] = None
            cvss_vector: Optional[str] = None
            severity = "unknown"
            source = "OSV"
            nvd_status = "NVD data: unavailable (no CVE ID)"

            if primary_cve:
                if not cfg.INTEL_ENABLED:
                    nvd_status = "NVD data: unavailable (disabled)"
                else:
                    nvd_info = await fetch_nvd_cve_details(db, primary_cve, cfg, transport=transport)
                    if nvd_info.get("status") == "ok":
                        cvss_score = nvd_info.get("cvss_score")
                        cvss_vector = nvd_info.get("cvss_vector")
                        severity = nvd_info.get("severity") or _severity_from_cvss(cvss_score)
                        nvd_status = "NVD data: available"
                        source = "NVD"
                    else:
                        nvd_failed_any = True
                        nvd_status = f"NVD data: unavailable ({nvd_info.get('reason') or 'error'})"
                    if transport is None and not cfg.NVD_API_KEY:
                        await asyncio.sleep(0.25)

            # Fallback to OSV/GHSA CVSS score/vector if NVD lacked it
            if cvss_score is None or not cvss_vector:
                osv_score, osv_vec, osv_sev = _extract_osv_cvss(vuln)
                if cvss_score is None and osv_score is not None:
                    cvss_score = osv_score
                    source = "OSV/GHSA"
                if not cvss_vector and osv_vec:
                    cvss_vector = osv_vec
                    if source == "OSV":
                        source = "OSV/GHSA"
                if severity == "unknown" and osv_sev != "unknown":
                    severity = osv_sev

            if severity == "unknown":
                db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
                severity = db_sev if db_sev in ("critical", "high", "medium", "low") else _severity_from_cvss(cvss_score)

            rec_msg = (
                f"Upgrade {package_name} to {fixed}"
                if fixed
                else "No patched version published. Remove or replace this package"
            )
            vulns_out.append({
                "osv_id": str(vuln.get("id", "")),
                "cve_ids": cves,
                "summary": str(vuln.get("summary", ""))[:300],
                "affected_versions": f"{package_name}=={package_version}",
                "fixed_version": fixed,
                "recommended_upgrade": rec_msg,
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "severity": severity,
                "source": source,
                "nvd_status": nvd_status,
            })

        result = {"status": "ok", "vulnerabilities": vulns_out, "partial_intelligence": nvd_failed_any}
        await _save_cache(
            db, cache_key, "osv", result, "ok", cfg.INTEL_CACHE_HOURS,
            ecosystem=ecosystem, package_name=package_name, package_version=package_version,
        )
        return result
    except httpx.TimeoutException:
        return {
            "status": "unavailable",
            "vulnerabilities": [],
            "reason": "timeout",
        }
    except (httpx.HTTPError, ValueError):
        return {
            "status": "unavailable",
            "vulnerabilities": [],
            "reason": "intelligence unavailable",
        }
