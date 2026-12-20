"""Round-2 accuracy, official registry/title validation, provenance, SSTI/XSS split,
AST correlation, independent Risk & Quality formula, and catalog parse tests.
"""

import ast
import math
import os
from pathlib import Path

import httpx
import pytest
import yaml

from app.models import Finding, Project, Scan, User, utcnow
from app.services.catalog import (
    compute_codeshield_severity,
    load_mapping_catalog,
    load_mitre_registry,
    load_official_cwe_registry,
    load_official_owasp_2021,
    load_rule_catalog,
)
from app.services.intel import query_osv_package
from app.services.normalizer import normalize_and_deduplicate_findings
from app.services.reports import build_report_payload
from app.services.scoring import (
    compute_quality_score_only,
    compute_risk_score_only,
    compute_scores_and_summary,
)
from app.services.security import create_session_tokens

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def test_catalog_completeness_no_generic_text_and_python_examples_parse():
    catalog = load_rule_catalog()["by_cwe"]
    rule_files = [
        REPO_ROOT / "scanner" / "rules" / "codeshield-taint.yml",
        REPO_ROOT / "scanner" / "rules" / "codeshield.yml",
        REPO_ROOT / "scanner" / "rules" / "codeshield-v4.yml",
    ]
    referenced_cwes: set[str] = set()
    for rf in rule_files:
        data = yaml.safe_load(rf.read_text(encoding="utf-8"))
        for rule in data.get("rules", []):
            for cwe in (rule.get("metadata") or {}).get("cwe", []):
                referenced_cwes.add(str(cwe).upper())

    missing = sorted(c for c in referenced_cwes if c not in catalog)
    assert not missing, f"Rule catalog missing entries for CWEs: {missing}"

    for cwe, entry in catalog.items():
        for field in ("title", "beginner_explanation", "why_it_exists", "how_to_abuse", "possible_damage", "how_to_prevent"):
            val = str(entry.get(field, "")).strip()
            assert val, f"{cwe} missing catalog field '{field}'"
            assert "review the flagged code evidence" not in val.lower()

        py_example = (entry.get("code_examples") or {}).get("python")
        if py_example:
            # Wrap bare return statements inside a function stub so ast.parse validates real syntax
            snippet = py_example if "return " not in py_example or "def " in py_example else f"def _example():\n    {py_example.replace(chr(10), chr(10) + '    ')}"
            ast.parse(snippet)

    flask_debug = catalog["CWE-489"]
    assert "debug=False" in flask_debug["how_to_prevent"]
    assert "werkzeug" in flask_debug["by_language"]["python"]["why_safe"].lower()
    assert "dynamic code evaluation" not in flask_debug["how_to_prevent"].lower()


def test_official_cwe_owasp_attack_registries_and_provenance():
    cwe_reg = load_official_cwe_registry()["entries"]
    owasp_reg = load_official_owasp_2021()["categories"]
    mitre = load_mitre_registry()["techniques"]
    mappings = load_mapping_catalog()["mappings"]
    catalog = load_rule_catalog()["by_cwe"]

    for cwe in catalog:
        assert cwe in cwe_reg, f"{cwe} missing from bundled official CWE registry"
        assert cwe in mappings, f"{cwe} missing from mapping catalog"
        m = mappings[cwe]
        assert m.get("name") == cwe_reg[cwe]["name"], f"Title mismatch for {cwe}: {m.get('name')!r} != {cwe_reg[cwe]['name']!r}"
        assert m.get("provenance") in ("official_list", "reviewer_judgment"), f"Invalid provenance for {cwe}"
        assert str(m.get("rationale", "")).strip(), f"Missing rationale for {cwe}"
        assert m.get("owasp"), f"{cwe} has no OWASP 2021 category"

        for cat in m["owasp"]:
            assert cat in owasp_reg, f"Unknown OWASP category {cat}"
            if m["provenance"] == "official_list":
                assert cwe in owasp_reg[cat], f"{cwe} claims official_list in {cat} but is absent from bundled official list"
            else:
                assert cwe not in owasp_reg[cat], f"{cwe} IS in official {cat} list — mark provenance as official_list"

        for tech in m.get("attack_techniques", []):
            tid = tech.get("id", "")
            assert tid in mitre, f"Unknown ATT&CK ID {tid} in {cwe}"
            assert str(tech.get("reason", "")).strip(), f"Missing ATT&CK reason for {tid}"


def test_ssti_and_xss_split_and_linked_and_debug_cwes_clean():
    raw = [
        {"rule_id": "codeshield.taint.python.ssti", "tool": "semgrep", "file_path": "app.py", "start_line": 37, "evidence": "render_template_string(template)", "impact_class": "ssti_rce", "has_taint_proof": True, "cwe_ids": ["CWE-1336"]},
        {"rule_id": "codeshield.taint.python.reflected-xss-template", "tool": "semgrep", "file_path": "app.py", "start_line": 37, "evidence": "render_template_string(template)", "impact_class": "xss", "has_taint_proof": True, "cwe_ids": ["CWE-79"]},
        # Debug mode with bogus tool CWE-605 and CWE-94 MUST be cleaned to CWE-489 + CWE-1327
        {"rule_id": "bandit.B201", "tool": "bandit", "file_path": "app.py", "start_line": 75, "evidence": 'app.run(host="0.0.0.0", debug=True)', "impact_class": "debug_exposed_public", "cwe_ids": ["CWE-94"]},
        {"rule_id": "bandit.B104", "tool": "bandit", "file_path": "app.py", "start_line": 75, "evidence": 'app.run(host="0.0.0.0", debug=True)', "impact_class": "debug_exposed_public", "cwe_ids": ["CWE-605"]},
    ]
    out = normalize_and_deduplicate_findings(raw)
    assert len(out) == 3  # SSTI, XSS, Debug Mode (NOT merged SSTI+XSS!)

    ssti = next(f for f in out if "CWE-1336" in f["cwe_ids"])
    xss = next(f for f in out if "CWE-79" in f["cwe_ids"])
    dbg = next(f for f in out if "CWE-489" in f["cwe_ids"])

    assert ssti["severity"] == "critical"
    assert xss["severity"] == "high"
    assert any("Reflected XSS" in n["title"] for n in ssti["related_notes"])
    assert any("Template Injection" in n["title"] for n in xss["related_notes"])

    assert dbg["severity"] == "high"
    assert "CWE-1327" in dbg["cwe_ids"]
    assert "CWE-605" not in dbg["cwe_ids"]
    assert "CWE-94" not in dbg["cwe_ids"]
    assert any("2 raw results merged into 1" in n["note"] for n in dbg["related_notes"])


def test_cross_tool_ast_scope_correlation_and_placeholder_secret_and_test_path():
    raw = [
        # Different lines inside SAME enclosing function `hash_password` -> merge to ONE!
        {"rule_id": "bandit.B324", "tool": "bandit", "file_path": "auth.py", "start_line": 63, "enclosing_scope": "fn:hash_password:63-64", "evidence": "def hash_password(p):", "impact_class": "weak_password_hash", "cwe_ids": ["CWE-328"]},
        {"rule_id": "codeshield.python.weak-crypto.password-hash", "tool": "semgrep", "file_path": "auth.py", "start_line": 64, "enclosing_scope": "fn:hash_password:63-64", "evidence": "hashlib.md5(p.encode())", "impact_class": "weak_password_hash", "cwe_ids": ["CWE-916"]},
        # Placeholder secret -> lowered to Possible
        {"rule_id": "gitleaks.codeshield-generic-api-key-assignment", "tool": "gitleaks", "file_path": "cfg.py", "start_line": 2, "evidence": 'API_KEY = "changeme-example-key"', "impact_class": "hardcoded_secret", "cwe_ids": ["CWE-798"], "is_secret": True},
        # Test path finding -> lowered one level + tagged
        {"rule_id": "codeshield.taint.python.command-injection", "tool": "semgrep", "file_path": "tests/test_cmd.py", "start_line": 5, "evidence": "os.system(cmd)", "impact_class": "rce_command", "has_taint_proof": True, "cwe_ids": ["CWE-78"]},
    ]
    out = normalize_and_deduplicate_findings(raw)
    assert len(out) == 3

    pwd = next(f for f in out if f["file_path"] == "auth.py")
    assert pwd["start_line"] == 64  # Prefers Semgrep canonical sink line!
    assert set(pwd["detecting_tools"]) == {"bandit", "semgrep"}

    sec = next(f for f in out if f["file_path"] == "cfg.py")
    assert sec["confidence"] == "possible"

    tst = next(f for f in out if f["file_path"] == "tests/test_cmd.py")
    assert tst["severity"] == "high"  # lowered from critical!
    assert "in test/example code" in tst["severity_reason"]


def test_hand_computed_risk_formula_invariants_and_quality_independence():
    # Hand-computed: 1 Confirmed Critical (S=10) -> Risk = 100 * (1 - exp(-10/20)) = 39.3469 -> 39.3
    # Invariant elevates level from Moderate to High / Grade D!
    r1 = compute_risk_score_only([{"severity": "critical", "confidence": "confirmed"}])
    expected_1 = round(100.0 * (1.0 - math.exp(-10.0 / 20.0)), 1)
    assert r1["raw_s"] == 10.0
    assert r1["risk_score"] == expected_1
    assert r1["risk_level"] == "High"
    assert r1["risk_grade"] == "D"

    # 3 Confirmed Critical -> S=30 -> Risk = 100 * (1 - exp(-1.5)) = 77.7 -> High (never below High)
    r3 = compute_risk_score_only([{"severity": "critical", "confidence": "confirmed"}] * 3)
    assert r3["risk_score"] == round(100.0 * (1.0 - math.exp(-30.0 / 20.0)), 1)
    assert r3["risk_level"] in ("High", "Critical")

    # Monotonicity
    r4 = compute_risk_score_only([{"severity": "critical", "confidence": "confirmed"}] * 3 + [{"severity": "low", "confidence": "possible"}])
    assert r4["risk_score"] >= r3["risk_score"]

    # Possible RCE capped at High
    sev_cap, _ = compute_codeshield_severity("rce_command", has_taint_proof=True, confidence="possible")
    assert sev_cap == "high"

    # Quality Score: unused imports & unclosed connections MUST score strictly below 100!
    q_dirty = compute_quality_score_only({"unused_imports": 2, "unclosed_resources": 1, "missing_io_error_handling": 1})
    assert q_dirty["quality_score"] < 100.0
    assert q_dirty["penalties"]["unused_imports_penalty"] == 6.0
    assert q_dirty["penalties"]["unclosed_resources_penalty"] == 5.0

    # Independence check: adding 10 Critical security findings does NOT alter Quality Score!
    _, _, _, q_with_sec, _, _ = compute_scores_and_summary(
        [{"severity": "critical", "confidence": "confirmed"}] * 10,
        {"unused_imports": 2, "unclosed_resources": 1, "missing_io_error_handling": 1},
        [],
    )
    assert q_with_sec == q_dirty["quality_score"]


def test_report_mentions_missing_dependency_manifest():
    payload = build_report_payload(
        {"id": "s1", "status": "completed", "risk_score": 0, "risk_level": "Minimal", "risk_grade": "A", "quality_score": 95, "summary": {}},
        "NoDepsProj",
        [],
        [],
    )
    assert "no dependency manifest found" in payload["dependencies_status_message"].lower()


@pytest.mark.asyncio
async def test_false_positive_suppression_requires_reason_and_updates_score(test_env):
    client = test_env["client"]
    sf = test_env["session_factory"]
    now = utcnow()
    async with sf() as db:
        u = User(
            github_id=901, github_login="tester",
            linkedin_confirmed_at=now, is_owner=False,
        )
        db.add(u)
        await db.flush()
        p = Project(user_id=u.id, name="FP Test", source_type="zip")
        db.add(p)
        await db.flush()
        s = Scan(project_id=p.id, user_id=u.id, status="completed", completed_at=now)
        db.add(s)
        await db.flush()
        f = Finding(
            scan_id=s.id, user_id=u.id, fingerprint="fp-123", rule_id="codeshield.test",
            tool="semgrep", file_path="a.py", start_line=1, end_line=1,
            evidence="eval(x)", severity="critical", confidence="confirmed",
            attack_type="RCE", title="Dynamic Code Execution",
        )
        db.add(f)
        await db.commit()
        tok = await create_session_tokens(db, u)

    hdr = {"Authorization": f"Bearer {tok['access_token']}"}
    r_bad = await client.patch(f"/findings/{f.id}/status", json={"status": "false_positive", "reason": ""}, headers=hdr)
    assert r_bad.status_code == 400

    r_ok = await client.patch(
        f"/findings/{f.id}/status",
        json={"status": "false_positive", "reason": "Trusted internal test harness only"},
        headers=hdr,
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "false_positive"

    r_scan = await client.get(f"/scans/{s.id}", headers=hdr)
    assert r_scan.json()["summary"]["total_findings"] == 0
    assert r_scan.json()["risk_score"] == 0.0

    r_rep = await client.get(f"/scans/{s.id}/report?format=json", headers=hdr)
    assert len(r_rep.json()["suppressed_by_user"]) == 1


@pytest.mark.asyncio
async def test_opt_in_live_osv_intel(test_env):
    if os.environ.get("RUN_LIVE_INTEL_TESTS") != "1":
        pytest.skip("Opt-in live OSV test skipped (set RUN_LIVE_INTEL_TESTS=1 to run).")
    sf = test_env["session_factory"]
    cfg = test_env["settings"]
    async with sf() as db:
        res = await query_osv_package(db, "PyPI", "requests", "2.19.0", cfg)
    assert res["status"] == "ok"
    assert len(res["vulnerabilities"]) >= 1
    assert any(v.get("fixed_version") for v in res["vulnerabilities"])
