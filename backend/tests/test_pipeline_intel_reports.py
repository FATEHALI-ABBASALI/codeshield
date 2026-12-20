"""Integration tests for OSV/NVD intel service, scanner output validator, reports,
and end-to-end remediation proposal + approval + backup flow.
"""

import json
from pathlib import Path

import httpx
import pytest

from app.models import Finding, Project, Scan, User, utcnow
from app.services.intel import query_osv_package
from app.services.normalizer import ScannerOutputValidationError, validate_scanner_output
from app.services.security import create_session_tokens


@pytest.mark.asyncio
async def test_intel_service_osv_nvd_caching_and_minimal_payload(test_env):
    sf = test_env["session_factory"]
    cfg = test_env["settings"]
    seen_requests: list[tuple[str, str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((request.method, str(request.url), request.content))
        if "osv.dev" in str(request.url):
            return httpx.Response(200, json={
                "vulns": [{
                    "id": "PYSEC-2023-1",
                    "aliases": ["CVE-2023-32681"],
                    "summary": "Unintended leak of Proxy-Authorization header",
                    "affected": [{
                        "package": {"ecosystem": "PyPI", "name": "requests"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}],
                    }],
                }]
            })
        if "nvd.nist.gov" in str(request.url):
            return httpx.Response(200, json={
                "vulnerabilities": [{
                    "cve": {
                        "id": "CVE-2023-32681",
                        "metrics": {
                            "cvssMetricV31": [{
                                "cvssData": {
                                    "baseScore": 6.1,
                                    "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N",
                                    "baseSeverity": "MEDIUM",
                                }
                            }]
                        },
                    }
                }]
            })
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with sf() as db:
        res1 = await query_osv_package(db, "PyPI", "requests", "2.28.0", cfg, transport=transport)
        assert res1["status"] == "ok"
        assert len(res1["vulnerabilities"]) == 1
        v = res1["vulnerabilities"][0]
        assert "CVE-2023-32681" in v["cve_ids"]
        assert v["fixed_version"] == "2.31.0"
        assert v["cvss_score"] == 6.1
        assert v["severity"] == "medium"

        # Verify ONLY package name, ecosystem, version were sent to OSV
        osv_body = json.loads(seen_requests[0][2].decode("utf-8"))
        assert set(osv_body.keys()) == {"version", "package"}
        assert set(osv_body["package"].keys()) == {"name", "ecosystem"}

        # Second query MUST hit PostgreSQL/SQLite cache (no extra HTTP requests)
        req_count = len(seen_requests)
        res2 = await query_osv_package(db, "PyPI", "requests", "2.28.0", cfg, transport=transport)
        assert res2["status"] == "ok"
        assert len(seen_requests) == req_count


@pytest.mark.asyncio
async def test_intel_service_degrades_gracefully_when_unavailable(test_env):
    sf = test_env["session_factory"]
    cfg = test_env["settings"]

    def failing_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("network down")

    async with sf() as db:
        res = await query_osv_package(db, "PyPI", "flask", "2.0.0", cfg, transport=httpx.MockTransport(failing_handler))
        assert res["status"] == "unavailable"
        assert res["vulnerabilities"] == []


def test_scanner_output_validator_rejects_malformed_or_oversized():
    with pytest.raises(ScannerOutputValidationError):
        validate_scanner_output(["not", "a", "dict"])
    with pytest.raises(ScannerOutputValidationError):
        validate_scanner_output({"status": "hacked"})
    with pytest.raises(ScannerOutputValidationError):
        validate_scanner_output({"status": "completed", "raw_findings": [{}] * 6000}, max_findings=5000)


@pytest.mark.asyncio
async def test_proposal_approval_backup_and_pdf_json_reports(test_env):
    client = test_env["client"]
    sf = test_env["session_factory"]
    now = utcnow()

    async with sf() as db:
        user = User(
            github_id=401, github_login="dev",
            linkedin_confirmed_at=now, is_owner=False,
        )
        db.add(user)
        await db.flush()
        proj = Project(user_id=user.id, name="Demo App", source_type="zip")
        db.add(proj)
        await db.flush()
        scan = Scan(
            project_id=proj.id, user_id=user.id, status="completed",
            languages_detected=["Python"], unsupported_languages=["Ruby"],
            tools_versions={"semgrep": "1.102.0"}, rule_pack_version="1.0.0",
            risk_score=12.0, quality_score=88.0,
            score_breakdown={"risk_score_formula": "weighted"},
            summary={"total_findings": 1, "by_severity": {"high": 1}, "needs_manual_verification": ["Race conditions"]},
            completed_at=now,
        )
        db.add(scan)
        await db.flush()
        finding = Finding(
            scan_id=scan.id, user_id=user.id, fingerprint="fp-yaml",
            rule_id="codeshield.python.deserialization.pickle-yaml", tool="semgrep",
            file_path="cfg.py", start_line=4, end_line=4,
            evidence="cfg = yaml.load(text, Loader=yaml.Loader)",
            severity="high", confidence="likely",
            attack_type="Insecure Deserialization", title="Insecure Deserialization Risk",
            cwe_ids=["CWE-502"], owasp_categories=["A08:2021 - Software and Data Integrity Failures"],
            attack_techniques=[{"id": "T1190", "name": "Exploit Public-Facing Application", "reason": "test"}],
            how_to_prevent="Use yaml.safe_load().",
        )
        db.add(finding)
        await db.commit()
        tokens = await create_session_tokens(db, user)

    hdr = {"Authorization": f"Bearer {tokens['access_token']}"}

    # Generate proposal
    r_prop = await client.post(f"/findings/{finding.id}/proposal", headers=hdr)
    assert r_prop.status_code == 200
    prop = r_prop.json()
    assert prop["strategy"] == "deterministic_transform"
    assert "yaml.safe_load" in prop["proposed_code"]
    assert prop["validation_status"] == "passed"

    # Explicit confirm required
    r_no = await client.post(f"/findings/{finding.id}/approve", json={"confirm": False}, headers=hdr)
    assert r_no.status_code == 400

    # Approve creates backup + patched copy
    r_app = await client.post(f"/findings/{finding.id}/approve", json={"confirm": True}, headers=hdr)
    assert r_app.status_code == 200
    assert r_app.json()["status"] == "approved"
    assert r_app.json()["has_backup"] is True
    assert r_app.json()["has_patched_copy"] is True

    # Download JSON report
    r_json = await client.get(f"/scans/{scan.id}/report?format=json", headers=hdr)
    assert r_json.status_code == 200
    rep = r_json.json()
    assert rep["project_name"] == "Demo App"
    assert len(rep["findings"]) == 1
    assert "disclaimer" in rep

    # Download PDF report (verify %PDF header)
    r_pdf = await client.get(f"/scans/{scan.id}/report?format=pdf", headers=hdr)
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-")


def test_no_ai_or_billing_dependencies_in_requirements():
    repo_root = Path(__file__).resolve().parent.parent.parent
    forbidden = ("openai", "anthropic", "google-generativeai", "langchain", "stripe", "razorpay", "paypal")
    for req_file in (
        repo_root / "backend" / "requirements.txt",
        repo_root / "scanner" / "requirements.txt",
        repo_root / "frontend" / "package.json",
    ):
        text = req_file.read_text(encoding="utf-8").lower()
        for pkg in forbidden:
            assert pkg not in text, f"Forbidden dependency '{pkg}' found in {req_file}"
