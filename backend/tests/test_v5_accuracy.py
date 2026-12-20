"""v5.0.0 accuracy & correctness tests (Fix Prompt 4):
- Part 1: Verified handler-bounded data-flow traces + single-line trace + downgrade when unverified
- Part 2: Secret masking preserving variable name, consecutive secrets never merge, labels/env excluded, sink line refinement
- Part 3: Dependency GIT range rejection, no-fix message, max severity, NVD status, unsupported ecosystem, project name isolation
- Part 4: Guard safety traps (wrong var, after sink, log-only, substring, always-true helper, slash-only redirect)
- Part 5: Express server-side XSS fix, SQL driver matrix, recomputed OWASP provenance, JS quality metrics, non-truncated PDF
"""

import sys
from pathlib import Path

import httpx
import pytest

from app.config import Settings
from app.services.catalog import (
    load_mapping_catalog,
    load_official_owasp_2021,
    load_rule_catalog,
)
from app.services.intel import (
    _extract_fixed_version,
    aggregate_package_advisories,
    query_osv_package,
)
from app.services.normalizer import mask_secret, normalize_and_deduplicate_findings
from app.services.reports import build_report_payload, generate_pdf_report
from app.services.scoring import compute_quality_score_only, compute_scores_and_summary

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scanner.guards import evaluate_guard_for_finding  # noqa: E402
from scanner.metrics import compute_quality_metrics  # noqa: E402
from scanner.runners import (  # noqa: E402
    _build_local_dataflow_trace,
    _is_non_secret_label_or_env,
    _refine_sink_line,
    mask_secret_preserving_name,
)


def test_part1_verified_dataflow_traces_multi_route_and_unverified_downgrade(tmp_path: Path):
    js_file = tmp_path / "routes.js"
    js_file.write_text(
        "\n".join([
            "const express = require('express');",
            "const router = express.Router();",
            "router.get('/first', (req, res) => {",
            "  const tag = req.query.tag;",
            "  res.send('<b>' + tag + '</b>');",
            "});",
            "router.get('/second', (req, res) => {",
            "  const node = req.query.node;",
            "  exec('echo ' + node, (err, out) => {",
            "    res.send(out);",
            "  });",
            "});",
            "router.get('/third', (req, res) => {",
            "  res.redirect(req.query.dest);",
            "});",
            "router.get('/nosrc', (req, res) => {",
            "  const val = lookupFromElsewhere();",
            "  res.redirect(val);",
            "});",
        ]),
        encoding="utf-8",
    )

    t1 = _build_local_dataflow_trace(js_file, "routes.js", 5)
    assert [s["line"] for s in t1] == [4, 5]
    assert t1[0]["role"] == "source" and "req.query.tag" in t1[0]["content"]
    assert t1[1]["role"] == "sink" and "res.send" in t1[1]["content"]

    # Second route MUST NOT leak line 4 from first route!
    t2 = _build_local_dataflow_trace(js_file, "routes.js", 9)
    assert [s["line"] for s in t2] == [8, 9]
    assert all(s["line"] >= 7 for s in t2)

    # Single-line source & sink on route 3
    t3 = _build_local_dataflow_trace(js_file, "routes.js", 14)
    assert len(t3) == 1 and t3[0]["role"] == "source_and_sink" and t3[0]["line"] == 14

    # Unverifiable flow -> empty trace -> normalizer downgrades Confirmed to Likely
    t4 = _build_local_dataflow_trace(js_file, "routes.js", 18)
    assert t4 == []
    norm = normalize_and_deduplicate_findings([
        {
            "rule_id": "codeshield.taint.js.open-redirect",
            "tool": "semgrep",
            "file_path": "routes.js",
            "start_line": 18,
            "evidence": "res.redirect(val);",
            "cwe_ids": ["CWE-601"],
            "impact_class": "open_redirect",
            "has_taint_proof": False,
            "trace_unverified": True,
            "dataflow_trace": [],
        }
    ])
    assert norm[0]["confidence"] == "likely"
    assert "could not be verified" in norm[0]["confidence_reason"].lower()


def test_part2_secret_masking_consecutive_secrets_labels_and_sink_line(tmp_path: Path):
    masked = mask_secret_preserving_name('const DB_PASSWORD = "Sup3rSecretValue99"')
    assert masked == 'const DB_PASSWORD = "Sup3***"'
    assert "cons***" not in masked
    assert mask_secret('apiKey: "AbCdEfGhIjKl"') == 'apiKey: "AbCd***"'

    assert _is_non_secret_label_or_env('const LABEL = "Please enter your account password"') is True
    assert _is_non_secret_label_or_env("const TOK = process.env.SERVICE_TOKEN") is True
    assert _is_non_secret_label_or_env('const PIN_LEN = "1234567890"') is True
    assert _is_non_secret_label_or_env('const API_KEY = "Ab9xK2mQ7vP4zR8t"') is False

    # 3 consecutive secrets on lines 10, 11, 12 MUST produce 3 separate findings!
    raw = [
        {"rule_id": "codeshield.js.hardcoded-secret.assignment", "tool": "semgrep", "file_path": "cfg.js", "start_line": 10, "evidence": 'const A_SECRET = "ValOne998877"', "cwe_ids": ["CWE-798"], "is_secret": True},
        {"rule_id": "codeshield.js.hardcoded-secret.assignment", "tool": "semgrep", "file_path": "cfg.js", "start_line": 11, "evidence": 'const B_TOKEN = "ValTwo998877"', "cwe_ids": ["CWE-798"], "is_secret": True},
        {"rule_id": "codeshield.js.hardcoded-secret.assignment", "tool": "semgrep", "file_path": "cfg.js", "start_line": 12, "evidence": 'const C_KEY = "ValThree9988"', "cwe_ids": ["CWE-798"], "is_secret": True},
        # Placeholder secret -> Low / Possible
        {"rule_id": "codeshield.js.hardcoded-secret.assignment", "tool": "semgrep", "file_path": "cfg.js", "start_line": 20, "evidence": 'const DEMO = "changeme-example-key"', "cwe_ids": ["CWE-798"], "is_secret": True},
    ]
    out = normalize_and_deduplicate_findings(raw)
    assert len(out) == 4
    ph = next(f for f in out if f["start_line"] == 20)
    assert ph["severity"] == "low" and ph["confidence"] == "possible"

    # Sink line refinement moves function header -> Math.random() call line
    js = tmp_path / "rand.js"
    js.write_text("function createOtp() {\n  const code = Math.random().toString(36);\n  return code;\n}\n", encoding="utf-8")
    assert _refine_sink_line(js, 1, 4, ["CWE-330"]) == 2


@pytest.mark.asyncio
async def test_part3_dependency_git_hash_ignored_max_severity_nofix_and_unsupported_eco():
    # GIT commit hash range MUST be ignored; only ECOSYSTEM/SEMVER accepted
    vuln_git_only = {
        "id": "OSV-GIT-ONLY-1",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "examplepkg"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"}]}],
            }
        ],
    }
    assert _extract_fixed_version(vuln_git_only, "PyPI", "examplepkg") is None

    vuln_mixed = {
        "id": "OSV-MIXED-1",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "examplepkg"},
                "ranges": [
                    {"type": "GIT", "events": [{"fixed": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"}]},
                    {"type": "ECOSYSTEM", "events": [{"fixed": "2.4.1"}]},
                ],
            }
        ],
    }
    assert _extract_fixed_version(vuln_mixed, "PyPI", "examplepkg") == "2.4.1"

    # Multi-advisory max severity (9.x beats lowers) + no-fix message + NVD status + project name isolation
    agg = aggregate_package_advisories(
        manifest_file="requirements.txt",
        ecosystem="PyPI",
        package_name="demo-pkg",
        package_version="1.0.0",
        line_number=1,
        is_direct=True,
        vulns=[
            {"osv_id": "OSV-L", "cve_ids": [], "severity": "low", "cvss_score": 3.1, "cvss_vector": "CVSS:3.1/AV:L", "fixed_version": None, "summary": "Low", "source": "OSV", "nvd_status": "NVD data: unavailable (no CVE ID)"},
            {"osv_id": "OSV-C", "cve_ids": [], "severity": "critical", "cvss_score": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "fixed_version": None, "summary": "Crit", "source": "NVD", "nvd_status": "NVD data: available"},
        ],
    )
    assert agg["severity"] == "critical"
    assert agg["cvss_score"] == 9.8
    assert agg["cvss_vector"].startswith("CVSS:3.1/")
    assert "No patched version published. Remove or replace this package" in agg["dependency_meta"]["upgrade_recommendation"]

    # Unsupported ecosystem must never masquerade as clean
    res_unsup = await query_osv_package(None, "CustomEco", "foo", "1.0.0", settings=Settings(INTEL_ENABLED=True), transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
    assert res_unsup["status"] == "unsupported_ecosystem"
    assert "not supported by the cve check" in res_unsup["reason"].lower()

    # Project name isolation in report payload
    p1 = build_report_payload({"id": "1", "status": "completed", "summary": {}}, "ProjectAlpha", [], [])
    p2 = build_report_payload({"id": "2", "status": "completed", "summary": {}}, "ProjectBeta", [], [])
    assert p1["project_name"] == "ProjectAlpha" and p2["project_name"] == "ProjectBeta"


def test_part4_guard_safety_traps_never_suppress():
    traps = REPO_ROOT / "tests" / "benchmarks" / "v5_held_out" / "guard_safety_traps.py"
    assert evaluate_guard_for_finding(traps, 29, ["CWE-918"])["status"] == "weak"   # substring
    assert evaluate_guard_for_finding(traps, 40, ["CWE-918"])["status"] == "none"   # wrong var
    assert evaluate_guard_for_finding(traps, 46, ["CWE-918"])["status"] == "none"   # guard after sink
    assert evaluate_guard_for_finding(traps, 59, ["CWE-918"])["status"] == "none"   # log-only no exit
    assert evaluate_guard_for_finding(traps, 67, ["CWE-918"])["status"] == "weak"   # always-true helper
    assert evaluate_guard_for_finding(traps, 75, ["CWE-601"])["status"] == "weak"   # slash-only redirect
    strong = evaluate_guard_for_finding(traps, 83, ["CWE-918"])
    assert strong["status"] == "strong" and strong["guard_line"] and strong["guard_code"]


def test_part5_catalog_context_recomputed_provenance_js_metrics_and_pdf(tmp_path: Path):
    catalog = load_rule_catalog()["by_cwe"]
    js_xss = catalog["CWE-79"]["by_language"]["javascript"]
    assert "textcontent" not in js_xss["secure_example"].lower()
    assert "escapehtml" in js_xss["secure_example"].lower()
    drivers = catalog["CWE-89"]["by_driver"]
    for d in ("sqlite", "psycopg2", "sqlalchemy", "pg", "mysql2"):
        assert d in drivers

    # Recompute provenance from bundled official OWASP 2021 lists for every mapping
    owasp = load_official_owasp_2021()["categories"]
    mappings = load_mapping_catalog()["mappings"]
    for cwe, m in mappings.items():
        for cat in m.get("owasp", []):
            expected_prov = "official_list" if cwe in owasp.get(cat, []) else "reviewer_judgment"
            assert m["provenance"] == expected_prov, f"{cwe} provenance mismatch for {cat}: got {m['provenance']}, expected {expected_prov}"

    # JS quality metrics must catch ignored error callback, unhandled await, and unused require
    js_q_path = REPO_ROOT / "tests" / "benchmarks" / "v5_held_out"
    qm = compute_quality_metrics(js_q_path, ["js_quality_smells.js"])
    assert qm["ignored_error_callbacks"] >= 1
    assert qm["unhandled_awaits"] >= 1
    assert qm["unused_imports"] >= 1
    q_info = compute_quality_score_only(qm)
    assert q_info["quality_score"] < 100.0
    assert q_info["penalties"]["ignored_error_callbacks_penalty"] > 0

    # Non-truncated PDF generation check
    norm = normalize_and_deduplicate_findings([
        {"rule_id": "codeshield.taint.js.xss", "tool": "semgrep", "file_path": "app.js", "start_line": 5, "evidence": "res.send(req.query.q)", "cwe_ids": ["CWE-79"], "impact_class": "xss", "has_taint_proof": True, "dataflow_trace": [{"role": "source_and_sink", "file_path": "app.js", "line": 5, "content": "res.send(req.query.q)"}]},
    ])
    rs, rl, rg, qs, bd, sm = compute_scores_and_summary(norm, qm, [])
    payload = build_report_payload(
        {"id": "v5-pdf-test", "status": "completed", "risk_score": rs, "risk_level": rl, "risk_grade": rg, "quality_score": qs, "score_breakdown": bd, "summary": sm, "checked_validations": [{"file_path": "app.js", "line": 12, "guard_line": 10, "guard_code": "if (!ok) return;", "cwe_ids": ["CWE-918"], "reason": "allowlist"}]},
        "v5-demo",
        norm,
        [],
    )
    pdf_path, sha = generate_pdf_report(tmp_path, "v5-pdf-test", payload)
    assert Path(pdf_path).is_file() and len(sha) == 64
