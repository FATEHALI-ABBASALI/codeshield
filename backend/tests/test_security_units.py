"""Unit & security tests for archive validator, log scrubber, normalizer, mappings, and remediations."""

import logging
import stat
import zipfile
from pathlib import Path

import pytest

from app.config import Settings
from app.logging_config import REDACTED, SecretScrubbingFilter, scrub_text
from app.services.archive_validator import ArchiveValidationError, sanitize_archive_path, validate_zip_archive
from app.services.catalog import classify_confidence, map_cwe_references
from app.services.normalizer import normalize_and_deduplicate_findings
from app.services.remediation import (
    compare_scan_findings,
    generate_remediation_proposal,
    validate_syntax_non_executing,
)
from app.services.scoring import compute_scores_and_summary


def _make_zip(path: Path, entries: list[tuple[str, bytes, int | None]], compress: int = zipfile.ZIP_DEFLATED) -> Path:
    with zipfile.ZipFile(path, "w", compression=compress) as zf:
        for name, content, mode in entries:
            zi = zipfile.ZipInfo(name)
            zi.compress_type = compress
            if mode is not None:
                zi.external_attr = mode << 16
            zf.writestr(zi, content)
    return path


def test_archive_validator_accepts_clean_zip(tmp_path: Path):
    zpath = _make_zip(
        tmp_path / "clean.zip",
        [("src/app.py", b"print('hello')\n", 0o100644), ("requirements.txt", b"requests==2.32.0\n", 0o100644)],
    )
    res = validate_zip_archive(zpath, Settings(MAX_UPLOAD_MB=5))
    assert res.entry_count == 2
    assert "src/app.py" in res.files


@pytest.mark.parametrize(
    "bad_name,expected_code",
    [
        ("../evil.py", "path_traversal"),
        ("a/../../etc/passwd", "path_traversal"),
        ("..\\win\\evil.py", "path_traversal"),
        ("/etc/passwd", "absolute_path"),
        ("C:\\Windows\\System32\\cmd.exe", "absolute_path"),
    ],
)
def test_archive_validator_blocks_malicious_paths(tmp_path: Path, bad_name: str, expected_code: str):
    zpath = _make_zip(tmp_path / "bad.zip", [(bad_name, b"x", 0o100644)])
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_archive(zpath)
    assert exc.value.code == expected_code


def test_archive_validator_blocks_null_byte_path():
    # Note: Python's zipfile.ZipInfo truncates filenames at \x00 when authoring archives,
    # so test the null-byte guard directly in sanitize_archive_path.
    with pytest.raises(ArchiveValidationError) as exc:
        sanitize_archive_path("foo\x00bar.py")
    assert exc.value.code == "invalid_path"


def test_archive_validator_blocks_symlink(tmp_path: Path):
    zpath = _make_zip(tmp_path / "sym.zip", [("link.py", b"/etc/passwd", stat.S_IFLNK | 0o777)])
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_archive(zpath)
    assert exc.value.code == "symlink_rejected"


def test_archive_validator_blocks_device_file(tmp_path: Path):
    zpath = _make_zip(tmp_path / "dev.zip", [("devnull", b"", stat.S_IFCHR | 0o666)])
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_archive(zpath)
    assert exc.value.code == "special_file_rejected"


def test_archive_validator_blocks_dangerous_executable(tmp_path: Path):
    zpath = _make_zip(tmp_path / "exe.zip", [("dropper.exe", b"MZfake", 0o100644)])
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_archive(zpath)
    assert exc.value.code == "dangerous_file_type"


def test_archive_validator_blocks_zip_bomb_ratio(tmp_path: Path):
    bomb_data = b"A" * (512 * 1024)  # compresses > 500x with DEFLATE
    zpath = _make_zip(tmp_path / "bomb.zip", [("bomb.txt", bomb_data, 0o100644)])
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_archive(zpath, Settings(MAX_COMPRESSION_RATIO=50))
    assert exc.value.code == "zip_bomb_detected"


def test_archive_validator_blocks_oversized_archive(tmp_path: Path):
    zpath = _make_zip(tmp_path / "big.zip", [("big.txt", b"X" * 4096, 0o100644)], compress=zipfile.ZIP_STORED)
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_archive(zpath, Settings(MAX_ARCHIVE_UNCOMPRESSED_MB=0))
    assert exc.value.code in ("file_too_large", "uncompressed_too_large")


def test_archive_validator_blocks_excessive_depth():
    deep = "/".join(["d"] * 20) + "/a.py"
    with pytest.raises(ArchiveValidationError) as exc:
        sanitize_archive_path(deep, max_depth=15)
    assert exc.value.code == "excessive_depth"


def test_archive_validator_rejects_non_zip(tmp_path: Path):
    fake = tmp_path / "fake.zip"
    fake.write_bytes(b"not a zip at all")
    with pytest.raises(ArchiveValidationError) as exc:
        validate_zip_archive(fake)
    assert exc.value.code == "invalid_zip"


def test_log_scrubber_strips_tokens_secrets_and_source():
    gh_token = "ghp_" + "A1b2C3d4E5f6" * 4
    jwt_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123456"
    raw = f"Authorization: Bearer {jwt_tok} token={gh_token} client_secret=supersecretvalue"
    cleaned = scrub_text(raw)
    assert gh_token not in cleaned
    assert jwt_tok not in cleaned
    assert "supersecretvalue" not in cleaned
    assert REDACTED in cleaned

    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="login failed with %s",
        args=(gh_token,),
        exc_info=None,
    )
    record.source_code = "SECRET = 'do-not-log'"
    record.access_token = jwt_tok
    flt = SecretScrubbingFilter()
    assert flt.filter(record) is True
    assert gh_token not in record.msg
    assert record.source_code == REDACTED
    assert record.access_token == REDACTED


def test_mapping_lookup_real_and_partial_unmapped():
    sqli = map_cwe_references(["CWE-89"])
    assert sqli["mapping_status"] == "mapped"
    assert "A03:2021 - Injection" in sqli["owasp_categories"]
    assert any(t["id"] == "T1190" for t in sqli["attack_techniques"])

    csrf = map_cwe_references(["CWE-352"])
    assert csrf["mapping_status"] == "partial"
    assert csrf["attack_techniques"] == []

    unknown = map_cwe_references(["CWE-99999"])
    assert unknown["mapping_status"] == "unmapped"


def test_confidence_classifier_strict_criteria():
    conf, _ = classify_confidence("confirmed", "semgrep", "some.heuristic.rule")
    assert conf == "likely"  # downgraded because lacks deterministic proof!

    conf2, _ = classify_confidence("possible", "osv", "osv.GHSA-123", has_osv_match=True)
    assert conf2 == "confirmed"

    conf3, _ = classify_confidence("possible", "semgrep", "codeshield.python.misconfig.tls-verify-false")
    assert conf3 == "confirmed"


def test_normalizer_deduplicates_and_masks_secrets_and_drops_empty_evidence():
    raw = [
        {
            "rule_id": "codeshield.python.sqli.format-string",
            "tool": "semgrep",
            "file_path": "app.py",
            "start_line": 10,
            "evidence": "cursor.execute(f'SELECT * FROM users WHERE id={uid}')",
            "severity": "high",
            "confidence": "likely",
            "cwe_ids": ["CWE-89"],
        },
        {
            "rule_id": "bandit.B608",
            "tool": "bandit",
            "file_path": "app.py",
            "start_line": 10,
            "evidence": "cursor.execute(f'SELECT * FROM users WHERE id={uid}')",
            "severity": "medium",
            "confidence": "possible",
            "cwe_ids": ["CWE-89"],
        },
        {
            "rule_id": "gitleaks.codeshield-github-pat",
            "tool": "gitleaks",
            "file_path": "config.py",
            "start_line": 2,
            "evidence": "ghp_" + "Z9y8X7w6" * 5,
            "severity": "critical",
            "confidence": "confirmed",
            "cwe_ids": ["CWE-798"],
            "is_secret": True,
        },
        {
            "rule_id": "empty.evidence.rule",
            "tool": "semgrep",
            "file_path": "x.py",
            "start_line": 1,
            "evidence": "   ",
            "severity": "low",
            "cwe_ids": ["CWE-89"],
        },
    ]
    out = normalize_and_deduplicate_findings(raw)
    assert len(out) == 2  # duplicate SQLi merged, empty evidence dropped!
    secret_finding = next(f for f in out if f["is_secret"])
    assert "Z9y8X7w6" not in secret_finding["evidence"]
    assert secret_finding["evidence"].startswith("ghp_")
    assert "***REDACTED***" in secret_finding["evidence"]
    assert secret_finding["confidence"] == "confirmed"


def test_remediation_deterministic_transforms_and_validation():
    p_yaml = generate_remediation_proposal(
        "codeshield.python.deserialization.pickle-yaml",
        ["CWE-502"],
        "loader.py",
        "data = yaml.load(raw, Loader=yaml.Loader)",
    )
    assert p_yaml["strategy"] == "deterministic_transform"
    assert p_yaml["manual_fix_required"] is False
    assert "yaml.safe_load(raw)" in p_yaml["proposed_code"]
    assert p_yaml["validation_status"] == "passed"

    p_verify = generate_remediation_proposal(
        "codeshield.python.misconfig.tls-verify-false",
        ["CWE-295"],
        "client.py",
        "requests.get(url, verify=False)",
    )
    assert "verify=False" not in p_verify["proposed_code"]
    assert p_verify["validation_status"] == "passed"

    p_shell = generate_remediation_proposal(
        "codeshield.python.command-injection.shell-true",
        ["CWE-78"],
        "runner.py",
        'subprocess.run("ls -la", shell=True)',
    )
    assert "shell=False" in p_shell["proposed_code"]
    assert "['ls', '-la']" in p_shell["proposed_code"]
    assert p_shell["validation_status"] == "passed"

    # Manual required fallback for SQLi
    p_sqli = generate_remediation_proposal(
        "codeshield.python.sqli.format-string",
        ["CWE-89"],
        "db.py",
        'cursor.execute(f"SELECT * FROM t WHERE id={x}")',
    )
    assert p_sqli["manual_fix_required"] is True

    # Non-executing syntax validator catches broken Python syntax
    status_bad, _ = validate_syntax_non_executing("def broken(:\n", "python")
    assert status_bad == "failed"


def test_rescan_comparison_and_honest_wording():
    base = [
        {"fingerprint": "fp1", "rule_id": "r1", "file_path": "a.py", "start_line": 1},
        {"fingerprint": "fp2", "rule_id": "r2", "file_path": "b.py", "start_line": 2},
    ]
    new = [
        {"fingerprint": "fp2", "rule_id": "r2", "file_path": "b.py", "start_line": 2},
        {"fingerprint": "fp3", "rule_id": "r3", "file_path": "c.py", "start_line": 3},
    ]
    comp = compare_scan_findings(base, new)
    assert comp["no_longer_detected_count"] == 1
    assert comp["still_present_count"] == 1
    assert comp["new_findings_count"] == 1
    assert "no longer detected by the current rules" in comp["disclaimer"]


def test_scoring_formulas_transparent():
    findings = [
        {"severity": "high", "confidence": "confirmed", "attack_type": "SQL Injection"},
        {"severity": "medium", "confidence": "likely", "attack_type": "Weak Cryptography"},
    ]
    metrics = {
        "lines_of_code": 200,
        "avg_cyclomatic_complexity": 4.0,
        "high_complexity_functions": 1,
        "long_functions_over_50_lines": 0,
        "duplicate_code_ratio": 0.05,
    }
    risk, level, grade, quality, breakdown, summary = compute_scores_and_summary(findings, metrics, [])
    # S = 5.0 * 1.0 + 2.0 * 0.7 = 6.4 -> Risk = 100 * (1 - exp(-6.4/20)) = 27.4
    assert risk == 27.4
    assert level == "Low"
    assert grade == "B"
    assert 0 <= quality <= 100
    assert "risk_score_formula" in breakdown
    assert summary["total_findings"] == 2
    assert len(summary["needs_manual_verification"]) >= 3
