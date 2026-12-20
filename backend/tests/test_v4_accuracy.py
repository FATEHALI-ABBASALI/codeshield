"""v4.0.0 accuracy tests: language-mixing lint, forbidden generic reasons, guard-aware taint,
echo merging, fact-based wording, per-package CVE aggregation, manifest line numbers & unresolved
counts, docs/COVERAGE.md sync, and PDF/JSON report parity.
"""

import ast
import sys
from pathlib import Path

import yaml

from app.services.catalog import (
    load_rule_catalog,
    load_severity_matrix,
)
from app.services.coverage import (
    COVERAGE_MATRIX,
    compute_not_checked_for_languages,
    render_coverage_markdown,
)
from app.services.intel import aggregate_package_advisories
from app.services.normalizer import (
    annotate_tool_raw_final_counts,
    normalize_and_deduplicate_findings,
)
from app.services.reports import build_report_payload, generate_pdf_report
from app.services.scoring import compute_scores_and_summary

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scanner.guards import evaluate_guard_for_finding  # noqa: E402
from scanner.parsers import parse_all_manifests  # noqa: E402


FORBIDDEN_IN_JS = [
    "shell=false",
    "secure_filename",
    "ast.literal_eval",
    "json.loads",
    "htmlspecialchars",
    "defusedxml",
    "render_template",
    "werkzeug",
    "os.environ",
    "hashlib",
    "yaml.safe_load",
]

FORBIDDEN_IN_PYTHON = [
    "execfile",
    "spawn(",
    "textcontent",
    "dompurify",
    "process.env",
    "htmlspecialchars",
    "mysqli",
    "pdo->",
    "preparedstatement",
    "res.redirect",
    "res.cookie",
]

FORBIDDEN_GENERIC_REASONS = [
    "insecure defaults reduce defense-in-depth protections",
    "review the flagged code evidence",
]


def test_catalog_v4_no_cross_language_api_leakage_and_all_examples_parse():
    catalog = load_rule_catalog()["by_cwe"]
    rule_files = [
        REPO_ROOT / "scanner" / "rules" / "codeshield-taint.yml",
        REPO_ROOT / "scanner" / "rules" / "codeshield.yml",
        REPO_ROOT / "scanner" / "rules" / "codeshield-v4.yml",
    ]
    for rf in rule_files:
        data = yaml.safe_load(rf.read_text(encoding="utf-8"))
        for rule in data.get("rules", []):
            for cwe in (rule.get("metadata") or {}).get("cwe", []):
                assert str(cwe).upper() in catalog, f"Missing catalog entry for {cwe} ({rf.name})"

    for cwe, entry in catalog.items():
        # Shared prose must stay strictly language-neutral (no mixed APIs!)
        shared_text = " ".join(
            str(entry.get(k, "")) for k in ("why_it_exists", "how_to_prevent", "secure_coding_approach")
        ).lower()
        for tok in ("shell=false", "secure_filename", "ast.literal_eval", "json.loads", "htmlspecialchars", "execfile", "textcontent"):
            assert tok not in shared_text, f"{cwe} leaks language-specific token '{tok}' into shared prose"

        by_lang = entry.get("by_language") or {}
        if "javascript" in by_lang:
            js_blob = " ".join(str(v) for v in by_lang["javascript"].values()).lower()
            for tok in FORBIDDEN_IN_JS:
                assert tok not in js_blob, f"{cwe} javascript entry leaks Python/PHP token '{tok}'"

        if "python" in by_lang:
            py_blob = " ".join(str(v) for v in by_lang["python"].values()).lower()
            for tok in FORBIDDEN_IN_PYTHON:
                assert tok not in py_blob, f"{cwe} python entry leaks JS/PHP/Java token '{tok}'"
            sec = by_lang["python"].get("secure_example", "")
            if sec and not sec.lstrip().startswith("#") and "pkg>=" not in sec:
                snippet = sec if ("return " not in sec or "def " in sec) else f"def _ex():\n    {sec.replace(chr(10), chr(10) + '    ')}"
                ast.parse(snippet)


def test_severity_matrix_has_no_forbidden_generic_reasons():
    matrix = load_severity_matrix()["impact_classes"]
    for cls_name, entry in matrix.items():
        for key in ("reason_with_taint", "reason_without_taint"):
            txt = str(entry.get(key, "")).strip().lower()
            assert txt, f"{cls_name}.{key} is empty"
            for bad in FORBIDDEN_GENERIC_REASONS:
                assert bad not in txt, f"{cls_name}.{key} uses forbidden generic reason: {txt!r}"


def test_guard_aware_analyzer_strong_helper_and_weak_guards(tmp_path: Path):
    py_file = tmp_path / "views.py"
    py_file.write_text(
        "\n".join([
            "from urllib.parse import urlparse",
            "import ipaddress, os, re, requests, subprocess",
            "ALLOWED = {'api.example.org'}",
            "def is_ok_url(u):",
            "    p = urlparse(u)",
            "    return p.scheme == 'https' and p.hostname in ALLOWED",
            "def r_strong_ssrf(u):",
            "    if not is_ok_url(u):",
            "        abort(400)",
            "    return requests.get(u, timeout=5)",
            "def r_weak_ssrf(u):",
            "    if 'example.org' in u:",
            "        return requests.get(u, timeout=5)",
            "def r_strong_redirect(dest):",
            "    p = urlparse(dest)",
            "    if p.scheme or p.netloc or not dest.startswith('/') or dest.startswith('//') or '\\\\' in dest:",
            "        abort(400)",
            "    return redirect(dest)",
            "def r_strong_path(name):",
            "    real = os.path.realpath(os.path.join('/base', name))",
            "    if not real.startswith('/base' + os.sep):",
            "        abort(403)",
            "    return open(real)",
            "def r_strong_cmd(host):",
            "    addr = str(ipaddress.ip_address(host))",
            "    return subprocess.run(['ping', '-c', '1', addr], shell=False)",
        ]),
        encoding="utf-8",
    )

    assert evaluate_guard_for_finding(py_file, 10, ["CWE-918"])["status"] == "strong"
    assert evaluate_guard_for_finding(py_file, 13, ["CWE-918"])["status"] == "weak"
    assert evaluate_guard_for_finding(py_file, 18, ["CWE-601"])["status"] == "strong"
    assert evaluate_guard_for_finding(py_file, 23, ["CWE-22"])["status"] == "strong"
    assert evaluate_guard_for_finding(py_file, 26, ["CWE-78"])["status"] == "strong"

    # Weak guard must normalize to Possible + capped at Medium with exact message
    norm = normalize_and_deduplicate_findings([
        {
            "rule_id": "codeshield.taint.python.ssrf",
            "tool": "semgrep",
            "file_path": "views.py",
            "start_line": 13,
            "evidence": "requests.get(u, timeout=5)",
            "evidence_context": "if 'example.org' in u:\n    return requests.get(u, timeout=5)",
            "cwe_ids": ["CWE-918"],
            "impact_class": "ssrf",
            "has_taint_proof": True,
            "guard_status": "weak",
            "guard_reason": "A validation exists but CodeShield could not prove it sufficient. Verify manually.",
        }
    ])
    assert len(norm) == 1
    assert norm[0]["confidence"] == "possible"
    assert norm[0]["severity"] == "medium"
    assert "could not prove it sufficient" in norm[0]["confidence_reason"].lower()
    # Fact-based wording: evidence already has timeout -> fix prose must not say add timeouts!
    assert "explicit request timeouts" not in norm[0]["how_to_prevent"].lower()


def test_echo_merging_non_html_xss_and_b603_suppression():
    raw = [
        # Parent eval finding + echoed XSS on same line -> merge into parent as related consequence!
        {"rule_id": "codeshield.taint.js.eval-rce", "tool": "semgrep", "file_path": "app.js", "start_line": 12, "evidence": "res.send(eval(req.query.x))", "cwe_ids": ["CWE-94"], "impact_class": "rce_code", "has_taint_proof": True},
        {"rule_id": "codeshield.taint.js.xss", "tool": "semgrep", "file_path": "app.js", "start_line": 12, "evidence": "res.send(eval(req.query.x))", "cwe_ids": ["CWE-79"], "impact_class": "xss", "has_taint_proof": True},
        # Non-HTML JSON response -> XSS suppressed
        {"rule_id": "codeshield.taint.js.xss", "tool": "semgrep", "file_path": "app.js", "start_line": 22, "evidence": "res.json({ echo: req.query.q })", "evidence_context": "res.json({ echo: req.query.q })", "cwe_ids": ["CWE-79"], "impact_class": "xss", "has_taint_proof": True},
        # Hardening-only Bandit B603 (no shell=True) -> dropped
        {"rule_id": "bandit.B603", "tool": "bandit", "file_path": "svc.py", "start_line": 9, "evidence": "subprocess.run(['ls', '-la'], shell=False)", "cwe_ids": ["CWE-78"], "impact_class": "rce_command"},
    ]
    out = normalize_and_deduplicate_findings(raw)
    assert len(out) == 1
    assert out[0]["cwe_ids"] == ["CWE-94"]
    assert out[0]["severity"] == "critical"
    assert any("Related consequence" in n["title"] for n in out[0]["related_notes"])


def test_manifest_line_numbers_and_unresolved_counts_across_formats(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text(
        "\n".join([
            "# comment",
            "flask==2.0.1",
            "requests>=2.20.0",
            "gunicorn",
            "git+https://example.org/org/repo.git#egg=custompkg",
            "-e ./local_pkg",
        ]),
        encoding="utf-8",
    )
    pkg = tmp_path / "package.json"
    pkg.write_text(
        """{
  "dependencies": {
    "lodash": "4.17.15",
    "express": "^4.18.0",
    "axios": "~1.2.0",
    "chalk": "latest",
    "shared": "workspace:*"
  }
}""",
        encoding="utf-8",
    )
    gomod = tmp_path / "go.mod"
    gomod.write_text(
        "module example.com/demo\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n",
        encoding="utf-8",
    )

    deps = parse_all_manifests(tmp_path, ["requirements.txt", "package.json", "go.mod"])
    req_deps = {d["package_name"]: d for d in deps if d["manifest_file"] == "requirements.txt"}
    assert req_deps["flask"]["line_number"] == 2 and req_deps["flask"]["version_resolved"] is True
    assert req_deps["requests"]["line_number"] == 3 and req_deps["requests"]["unresolved_reason"] == "unpinned_range"
    assert req_deps["gunicorn"]["line_number"] == 4 and req_deps["gunicorn"]["unresolved_reason"] == "bare_name_no_version"

    pkg_deps = {d["package_name"]: d for d in deps if d["manifest_file"] == "package.json"}
    assert pkg_deps["lodash"]["line_number"] == 3 and pkg_deps["lodash"]["version_resolved"] is True
    assert pkg_deps["express"]["line_number"] == 4 and pkg_deps["express"]["version_resolved"] is False
    assert pkg_deps["chalk"]["unresolved_reason"] == "latest_tag"
    assert pkg_deps["shared"]["unresolved_reason"] == "local_or_workspace"

    go_deps = {d["package_name"]: d for d in deps if d["manifest_file"] == "go.mod"}
    assert go_deps["github.com/gin-gonic/gin"]["line_number"] == 6

    # Ensure counts add up: pinned + unresolved == total
    pinned = sum(1 for d in deps if d["version_resolved"])
    unresolved = sum(1 for d in deps if not d["version_resolved"])
    assert pinned + unresolved == len(deps)


def test_multi_advisory_per_package_finding_and_adjacent_manifest_lines():
    # Schema-contract test (uses non-CVE placeholder advisory IDs — never invents CVE IDs!)
    pkg_a = aggregate_package_advisories(
        manifest_file="requirements.txt",
        ecosystem="PyPI",
        package_name="pkg-alpha",
        package_version="1.0.0",
        line_number=1,
        is_direct=True,
        vulns=[
            {"osv_id": "OSV-CONTRACT-1", "cve_ids": [], "severity": "low", "cvss_score": 3.5, "cvss_vector": None, "fixed_version": "1.0.2", "summary": "Low issue", "source": "OSV"},
            {"osv_id": "OSV-CONTRACT-2", "cve_ids": [], "severity": "high", "cvss_score": 8.1, "cvss_vector": None, "fixed_version": "1.2.0", "summary": "High issue", "source": "OSV"},
            {"osv_id": "OSV-CONTRACT-3", "cve_ids": [], "severity": "medium", "cvss_score": 5.3, "cvss_vector": None, "fixed_version": "1.1.0", "summary": "Medium issue", "source": "OSV"},
        ],
        intel_timestamp="2026-12-20T00:00:00+00:00",
    )
    pkg_b = aggregate_package_advisories(
        manifest_file="requirements.txt",
        ecosystem="PyPI",
        package_name="pkg-beta",
        package_version="2.0.0",
        line_number=2,  # ADJACENT line in same manifest — must NOT merge with pkg-alpha!
        is_direct=False,
        vulns=[
            {"osv_id": "OSV-CONTRACT-4", "cve_ids": [], "severity": "critical", "cvss_score": 9.8, "cvss_vector": None, "fixed_version": "2.1.0", "summary": "Crit issue", "source": "OSV"},
        ],
        intel_timestamp="2026-12-20T00:00:00+00:00",
    )

    out = normalize_and_deduplicate_findings([pkg_a, pkg_b])
    assert len(out) == 2  # EXACTLY one finding per vulnerable package!

    fa = next(f for f in out if f["dependency_meta"]["package_name"] == "pkg-alpha")
    fb = next(f for f in out if f["dependency_meta"]["package_name"] == "pkg-beta")
    assert fa["severity"] == "high"  # Max across 3 advisories, NOT first ("low")!
    assert fa["start_line"] == 1
    assert fa["dependency_meta"]["combined_fixed_version"] == "1.2.0"
    assert set(fa["dependency_meta"]["all_advisory_ids"]) == {"OSV-CONTRACT-1", "OSV-CONTRACT-2", "OSV-CONTRACT-3"}
    assert "not assessed" in fa["dependency_meta"]["reachability_note"].lower()
    assert fb["severity"] == "critical"
    assert fb["start_line"] == 2
    assert fb["dependency_meta"]["is_direct"] is False


def test_coverage_doc_sync_and_v4_pdf_json_report_parity(tmp_path: Path):
    cov_doc = (REPO_ROOT / "docs" / "COVERAGE.md").read_text(encoding="utf-8")
    assert cov_doc.strip() == render_coverage_markdown("6.0.0").strip()
    assert COVERAGE_MATRIX["insecure_randomness"]["javascript"] == "supported"
    not_checked = compute_not_checked_for_languages(["python", "go"])
    assert "python" in not_checked and "go" in not_checked

    raw = [
        {"rule_id": "codeshield.taint.python.ssti", "tool": "semgrep", "file_path": "app.py", "start_line": 10, "evidence": "render_template_string(x)", "impact_class": "ssti_rce", "has_taint_proof": True, "cwe_ids": ["CWE-1336"], "dataflow_trace": [{"role": "source", "file_path": "app.py", "line": 8, "content": "x = request.args['x']"}, {"role": "sink", "file_path": "app.py", "line": 10, "content": "render_template_string(x)"}]},
    ]
    norm = normalize_and_deduplicate_findings(raw)
    t_statuses = annotate_tool_raw_final_counts(
        [{"tool": "semgrep", "status": "ran", "version": "1.102.0", "findings_count": 1, "reason": "ok", "required": True}],
        raw,
        norm,
    )
    assert t_statuses[0]["raw_count"] == 1 and t_statuses[0]["final_count"] == 1

    deps = [{"manifest_file": "requirements.txt", "line_number": 4, "ecosystem": "PyPI", "package_name": "gunicorn", "package_version": "", "intel_status": "unpinned", "unresolved_reason": "bare_name_no_version", "vulnerabilities": []}]
    r_score, r_level, r_grade, q_score, breakdown, summary = compute_scores_and_summary(norm, {"unused_imports": 1}, deps)
    scan_dict = {
        "id": "test-v4-scan",
        "status": "completed",
        "risk_score": r_score,
        "risk_level": r_level,
        "risk_grade": r_grade,
        "quality_score": q_score,
        "score_breakdown": breakdown,
        "summary": summary,
        "tool_statuses": t_statuses,
        "checked_validations": [{"file_path": "app.py", "line": 20, "cwe_ids": ["CWE-918"], "reason": "allowlist guard"}],
        "not_checked_classes": not_checked,
        "rule_pack_version": "4.0.0",
        "languages_detected": ["python"],
        "unsupported_languages": [],
    }
    payload = build_report_payload(scan_dict, "demo", norm, deps)
    assert payload["executive_summary"]["checked_validations_count"] == 1
    assert "lower is better" in payload["executive_summary"]["risk_direction"].lower()
    assert "higher is better" in payload["executive_summary"]["quality_direction"].lower()
    assert payload["dependencies_unresolved"][0]["package_name"] == "gunicorn"
    assert payload["findings"][0]["mapping_provenance"][0]["provenance_label"] == "reviewer judgment"
    assert payload["findings"][0]["language_remediation"]["language"] == "python"

    pdf_path, sha = generate_pdf_report(tmp_path, "test-v4-scan", payload)
    assert Path(pdf_path).is_file() and Path(pdf_path).stat().st_size > 1000 and len(sha) == 64
