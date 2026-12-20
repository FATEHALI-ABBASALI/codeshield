"""v6.0.0 accuracy & correctness tests (Fix Prompt 5):
- Part 1: Pre-mask secret entropy & strict placeholder classification + measured factual reasons + related_notes dedupe
- Part 2: AST constant-set membership guards + multi-line compound redirect guards + weak-guard regression checks
- Part 3: PHP & Go shared taint sources, file inclusion (CWE-98), weak password hashing, echoed shell_exec cap
- Part 4: B101 test suppression & CWE-617 catalog entry, Go/PHP quality honesty, imported OWASP 2021 provenance (CWE-330 == official_list)
"""

import sys
from pathlib import Path

from app.services.catalog import (
    get_mapping_provenance_records,
    load_mapping_catalog,
    load_official_owasp_2021,
    load_rule_catalog,
)
from app.services.coverage import COVERAGE_MATRIX
from app.services.normalizer import normalize_and_deduplicate_findings
from app.services.scoring import compute_quality_score_only, compute_scores_and_summary

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scanner.guards import evaluate_guard_for_finding  # noqa: E402
from scanner.metrics import compute_quality_metrics  # noqa: E402
from scanner.runners import compute_secret_metrics, mask_secret_preserving_name  # noqa: E402


def test_part1_secret_metrics_before_masking_placeholders_and_deduped_notes():
    real_cases = [
        'const VAULT_PASS = "Tr0ub4dor&Horse#9"',
        'const SESSION_SECRET = "a4f9c2e81b704d65a9e123456789bcde"',
        'const COOKIE_SECRET = "9f8e7d6c5b4a3210fedcba9876543210"',
        'const API_TOKEN = "K8vP2mQ9zX4nR7wT1yU6cB3fH5jL0dS8eA2gM4kN"',
        'const LEGACY_PWD = "WinterCloud2026!Vault"',
    ]
    raw_items = []
    for idx, line in enumerate(real_cases, start=1):
        sm = compute_secret_metrics(line)
        assert sm["is_placeholder"] is False, line
        assert sm["is_low_entropy"] is False, line
        raw_items.append({
            "rule_id": "codeshield.js.hardcoded-secret.assignment",
            "tool": "semgrep",
            "file_path": "cfg.js",
            "start_line": idx,
            "evidence": mask_secret_preserving_name(line),
            "cwe_ids": ["CWE-798"],
            "is_secret": True,
            "secret_metrics": sm,
        })

    # Placeholders must be Low / Possible naming matched rule
    for idx, line in enumerate(
        ['const A = "changeme"', 'const B = "your-api-key-here"', 'const C = "xxxxxxxx"', 'const D = "<token>"'],
        start=20,
    ):
        sm = compute_secret_metrics(line)
        assert sm["is_placeholder"] is True, line
        raw_items.append({
            "rule_id": "codeshield.js.hardcoded-secret.assignment",
            "tool": "semgrep",
            "file_path": "cfg.js",
            "start_line": idx,
            "evidence": mask_secret_preserving_name(line),
            "cwe_ids": ["CWE-798"],
            "is_secret": True,
            "secret_metrics": sm,
        })

    out = normalize_and_deduplicate_findings(raw_items)
    real_out = [f for f in out if f["start_line"] < 20]
    ph_out = [f for f in out if f["start_line"] >= 20]

    assert len(real_out) == 5
    for f in real_out:
        assert f["severity"] == "high"
        assert f["confidence"] == "likely"
        assert "no placeholder match" in f["severity_reason"]
        assert "low-entropy" not in f["severity_reason"].lower()

    assert len(ph_out) == 4
    for f in ph_out:
        assert f["severity"] == "low"
        assert f["confidence"] == "possible"
        assert "placeholder rule" in f["severity_reason"].lower()

    # Project with 5 real secrets must NOT score below Moderate!
    _, r_level, _, _, _, _ = compute_scores_and_summary(real_out, {}, [])
    assert r_level in ("Moderate", "High", "Critical")

    # Duplicate related_notes must be deduplicated
    dup_out = normalize_and_deduplicate_findings([
        {"rule_id": "codeshield.taint.python.ssti", "tool": "semgrep", "file_path": "app.py", "start_line": 10, "evidence": "render_template_string(x)", "cwe_ids": ["CWE-1336"], "impact_class": "ssti_rce", "has_taint_proof": True, "dataflow_trace": [{"role": "source_and_sink", "file_path": "app.py", "line": 10, "content": "render_template_string(x)"}]},
        {"rule_id": "codeshield.taint.python.reflected-xss-template", "tool": "semgrep", "file_path": "app.py", "start_line": 10, "evidence": "render_template_string(x)", "cwe_ids": ["CWE-79"], "impact_class": "xss", "has_taint_proof": True, "dataflow_trace": [{"role": "source_and_sink", "file_path": "app.py", "line": 10, "content": "render_template_string(x)"}]},
    ])
    for f in dup_out:
        keys = [(n["rule_id"], n["line"], n["title"]) for n in f["related_notes"]]
        assert len(keys) == len(set(keys))


def test_part2_constant_set_and_compound_redirect_guards():
    f_path = REPO_ROOT / "tests" / "benchmarks" / "v6_held_out" / "compound_and_set_guards.py"
    g_set = evaluate_guard_for_finding(f_path, 22, ["CWE-22"])
    assert g_set["status"] == "strong" and "constant-set" in g_set["reason"].lower()

    g_redir = evaluate_guard_for_finding(f_path, 38, ["CWE-601"])
    assert g_redir["status"] == "strong" and "compound redirect" in g_redir["reason"].lower()

    g_sub = evaluate_guard_for_finding(f_path, 45, ["CWE-918"])
    assert g_sub["status"] == "weak" and "substring" in g_sub["reason"].lower()

    g_log = evaluate_guard_for_finding(f_path, 55, ["CWE-918"])
    assert g_log["status"] == "none"


def test_part3_and_part4_echo_cap_b101_go_php_quality_and_owasp_provenance():
    # Echoed shell_exec is NEVER Confirmed XSS
    echo_out = normalize_and_deduplicate_findings([
        {"rule_id": "codeshield.taint.php.xss", "tool": "semgrep", "file_path": "index.php", "start_line": 27, "evidence": 'echo shell_exec("nslookup " . $host);', "cwe_ids": ["CWE-79"], "impact_class": "xss", "has_taint_proof": True, "dataflow_trace": [{"role": "source_and_sink", "file_path": "index.php", "line": 27, "content": 'echo shell_exec("nslookup " . $host);'}]},
    ])
    assert len(echo_out) == 1
    assert echo_out[0]["confidence"] == "possible"
    assert echo_out[0]["severity"] == "low"

    # B101 suppressed in test paths; Info with CWE-617 catalog entry outside tests
    b101_out = normalize_and_deduplicate_findings([
        {"rule_id": "bandit.B101", "tool": "bandit", "file_path": "tests/test_app.py", "start_line": 5, "evidence": "assert True", "cwe_ids": ["CWE-617"], "impact_class": "info_note"},
        {"rule_id": "bandit.B101", "tool": "bandit", "file_path": "app/service.py", "start_line": 12, "evidence": "assert user.is_admin", "cwe_ids": ["CWE-617"], "impact_class": "info_note"},
    ])
    assert len(b101_out) == 1
    assert b101_out[0]["severity"] == "info"
    assert "least-privilege defaults" not in b101_out[0]["how_to_prevent"].lower()

    # Go quality metrics & unmeasured PHP honesty
    v6_dir = REPO_ROOT / "tests" / "benchmarks" / "v6_held_out"
    qm = compute_quality_metrics(v6_dir, ["go_taint_and_hash.go", "php_taint_and_inclusion.php"])
    assert qm["go_ignored_errors"] >= 2
    assert "PHP" in qm["unmeasured_languages"]
    q_info = compute_quality_score_only(qm)
    assert q_info["quality_score"] < 100.0
    assert "not measured for PHP" in q_info["measurement_note"]
    assert q_info["penalties"]["go_ignored_errors_penalty"] > 0

    # Coverage matrix includes PHP file inclusion
    assert COVERAGE_MATRIX["file_inclusion"]["php"] == "supported"
    assert "CWE-98" in load_rule_catalog()["by_cwe"]

    # Imported official OWASP Top 10:2021 provenance verification (pure function!)
    owasp = load_official_owasp_2021()["categories"]
    assert "CWE-330" in owasp["A02:2021 - Cryptographic Failures"]
    assert "CWE-98" in owasp["A03:2021 - Injection"]
    p330 = get_mapping_provenance_records(["CWE-330"])[0]
    assert p330["provenance"] == "official_list"
    assert p330["provenance_label"] == "official list"

    p98 = get_mapping_provenance_records(["CWE-98"])[0]
    assert p98["provenance"] == "official_list"

    p489 = get_mapping_provenance_records(["CWE-489"])[0]
    assert p489["provenance"] == "reviewer_judgment"

    for cwe, m in load_mapping_catalog()["mappings"].items():
        for cat in m.get("owasp", []):
            recs = get_mapping_provenance_records([cwe])
            expected = "official_list" if cwe in owasp.get(cat, []) else "reviewer_judgment"
            assert any(r["owasp"] == cat and r["provenance"] == expected for r in recs)
