"""Single source of truth for vulnerability class x language coverage matrix.

Generates docs/COVERAGE.md deterministically and computes "Not checked for <language>: <classes>"
for every scan report so users are never misled by a clean result.
"""

from pathlib import Path
from typing import Any

# Status values: "supported", "partial", "not_supported"
COVERAGE_CLASSES: list[tuple[str, str]] = [
    ("sql_injection", "SQL Injection (CWE-89)"),
    ("ssti", "Server-Side Template Injection (CWE-1336)"),
    ("xss", "Cross-Site Scripting / XSS (CWE-79)"),
    ("command_injection", "OS Command Injection (CWE-78)"),
    ("path_traversal", "Path Traversal (CWE-22)"),
    ("ssrf", "Server-Side Request Forgery (CWE-918)"),
    ("deserialization", "Unsafe Deserialization (CWE-502)"),
    ("code_execution", "Dynamic Code Execution (CWE-94)"),
    ("open_redirect", "Open Redirect (CWE-601)"),
    ("hardcoded_secret", "Hardcoded Secrets (CWE-798)"),
    ("weak_crypto", "Weak Hashing / Crypto (CWE-327/328/916)"),
    ("insecure_randomness", "Insecure Randomness (CWE-330)"),
    ("debug_mode", "Debug Mode / 0.0.0.0 Bind (CWE-489/1327)"),
    ("tls_disabled", "TLS Verification Disabled (CWE-295)"),
    ("xxe", "XML External Entity (CWE-611)"),
    ("race_business_logic", "Race Conditions & Business Logic"),
]

LANGUAGES: list[str] = ["python", "javascript", "php", "java", "go"]

COVERAGE_MATRIX: dict[str, dict[str, str]] = {
    "sql_injection": {"python": "supported", "javascript": "supported", "php": "supported", "java": "supported", "go": "supported"},
    "ssti": {"python": "supported", "javascript": "partial", "php": "not_supported", "java": "not_supported", "go": "not_supported"},
    "xss": {"python": "supported", "javascript": "supported", "php": "supported", "java": "partial", "go": "partial"},
    "command_injection": {"python": "supported", "javascript": "supported", "php": "supported", "java": "supported", "go": "supported"},
    "path_traversal": {"python": "supported", "javascript": "supported", "php": "supported", "java": "partial", "go": "partial"},
    "ssrf": {"python": "supported", "javascript": "supported", "php": "supported", "java": "partial", "go": "supported"},
    "deserialization": {"python": "supported", "javascript": "supported", "php": "supported", "java": "supported", "go": "not_supported"},
    "code_execution": {"python": "supported", "javascript": "supported", "php": "supported", "java": "not_supported", "go": "not_supported"},
    "open_redirect": {"python": "supported", "javascript": "supported", "php": "supported", "java": "partial", "go": "supported"},
    "hardcoded_secret": {"python": "supported", "javascript": "supported", "php": "supported", "java": "supported", "go": "supported"},
    "weak_crypto": {"python": "supported", "javascript": "supported", "php": "partial", "java": "partial", "go": "partial"},
    "insecure_randomness": {"python": "supported", "javascript": "supported", "php": "supported", "java": "not_supported", "go": "not_supported"},
    "debug_mode": {"python": "supported", "javascript": "partial", "php": "not_supported", "java": "not_supported", "go": "not_supported"},
    "tls_disabled": {"python": "supported", "javascript": "supported", "php": "not_supported", "java": "not_supported", "go": "supported"},
    "xxe": {"python": "supported", "javascript": "not_supported", "php": "not_supported", "java": "partial", "go": "not_supported"},
    "race_business_logic": {"python": "not_supported", "javascript": "not_supported", "php": "not_supported", "java": "not_supported", "go": "not_supported"},
}


def compute_not_checked_for_languages(detected_languages: list[str]) -> dict[str, list[str]]:
    """Return {language: [human-readable classes not fully supported]} for detected languages."""
    out: dict[str, list[str]] = {}
    for raw_lang in detected_languages:
        lang = str(raw_lang).strip().lower()
        if lang in ("typescript", "jsx", "tsx", "js", "ts"):
            lang = "javascript"
        if lang not in LANGUAGES:
            continue
        missing: list[str] = []
        for key, label in COVERAGE_CLASSES:
            st = COVERAGE_MATRIX.get(key, {}).get(lang, "not_supported")
            if st != "supported":
                suffix = " (partial)" if st == "partial" else ""
                missing.append(f"{label}{suffix}")
        if missing:
            out[lang] = missing
    return out


def render_coverage_markdown(rule_pack_version: str = "5.0.0") -> str:
    lines = [
        "# CodeShield Deterministic Coverage Matrix",
        "",
        f"Generated from `backend/app/services/coverage.py` (rule pack **v{rule_pack_version}**).",
        "CodeShield is 100% AI-free and deterministic. This matrix states honestly what is supported, partial, or not checked.",
        "",
        "- **supported**: Dedicated deterministic rule(s) + both vulnerable and safe fixtures verified.",
        "- **partial**: Basic sink/heuristic coverage only; manual review recommended.",
        "- **not_supported**: Not checked by current deterministic rules (reported under \"Not checked for <language>\").",
        "",
        "| Vulnerability Class | Python | JavaScript/TS | PHP | Java | Go |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    badge = {
        "supported": "Supported",
        "partial": "Partial",
        "not_supported": "Not supported",
    }
    for key, label in COVERAGE_CLASSES:
        row = COVERAGE_MATRIX.get(key, {})
        cells = [badge.get(row.get(lang, "not_supported"), "Not supported") for lang in LANGUAGES]
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines.extend([
        "",
        "## Honest Limitations",
        "",
        "- Validation guards inside **cross-file helper functions** cannot be resolved statically.",
        "- **Race conditions and business logic flaws** cannot be reliably proven by deterministic static rules (narrow file TOCTOU only).",
        "- Dependency **Confirmed** means the installed version matches an advisory range; runtime reachability of the vulnerable code path is not assessed.",
        "- **LinkedIn follow step** in the unlock gate is entirely self-confirmed (honor system).",
        "",
    ])
    return "\n".join(lines)


def write_coverage_doc(target_path: Path, rule_pack_version: str = "5.0.0") -> None:
    target_path.write_text(render_coverage_markdown(rule_pack_version), encoding="utf-8")
