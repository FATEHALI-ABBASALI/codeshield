"""Round-2 finding normalizer: catalog-owned CWEs, SSTI/XSS separation, AST correlation,
secret entropy/placeholder lowering, test-path downgrade, and exact sink location agreement.
"""

import hashlib
import math
import re
from collections import Counter
from typing import Any

from app.services.catalog import (
    classify_confidence,
    compute_codeshield_severity,
    get_mapping_provenance_records,
    get_rule_description,
    map_cwe_references,
)

VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_SEV_ORDER = ["info", "low", "medium", "high", "critical"]
BANDIT_IMPORT_ONLY = frozenset({f"bandit.B{i}" for i in range(401, 416)})

_SECRET_PATTERNS = [
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
]

_PASSWORD_CTX_RE = re.compile(r"(?i)(?:password|passwd|pwd|hash_password|check_password|set_password)")
_EXACT_PLACEHOLDER_WORDS = frozenset({
    "changeme", "change_me", "change-me", "password", "passwd", "secret",
    "example", "sample", "dummy", "test", "todo", "placeholder", "none", "null", "tbd",
})
_PLACEHOLDER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("angle-bracket template", re.compile(r"^<[^<>]+>$")),
    ("your-... placeholder", re.compile(r"(?i)^your[-_][a-z0-9_-]{2,}$")),
    ("changeme prefix", re.compile(r"(?i)^changeme[-_][a-z0-9_-]+$")),
    ("repeated x/placeholder chars", re.compile(r"(?i)^x{4,}$")),
    ("repeated single character", re.compile(r"^(.)\1{3,}$")),
    ("example prefix", re.compile(r"(?i)^(?:example|dummy|sample|test|placeholder)[-_][a-z0-9_-]+$")),
]
_HEX_LIKE_RE = re.compile(r"^[0-9a-fA-F]{16,}$")


def _classify_secret_literal(raw_evidence: str) -> dict[str, Any]:
    """Deterministically measure secret literal entropy and check reviewed placeholder rules.

    Never labels a mixed-class string containing a dictionary word (e.g. 'WinterCloud2026!Vault')
    or a 32-char hex string / 40-char base64 string as a placeholder or low-entropy literal.
    """
    m = _QUOTED_SECRET_RE.search(raw_evidence or "")
    candidate = m.group(2).strip() if m else (raw_evidence or "").strip()
    length = len(candidate)
    if length == 0:
        return {"is_placeholder": True, "placeholder_rule": "empty string", "length": 0, "bpc": 0.0, "total_bits": 0.0, "is_low_entropy": True}

    bpc = round(_shannon_entropy(candidate), 2)
    total_bits = round(bpc * length, 1)

    has_upper = any(c.isupper() for c in candidate)
    has_lower = any(c.islower() for c in candidate)
    has_digit = any(c.isdigit() for c in candidate)
    has_sym = any(not c.isalnum() for c in candidate)
    char_classes = sum((has_upper, has_lower, has_digit, has_sym))

    if candidate.lower() in _EXACT_PLACEHOLDER_WORDS:
        return {"is_placeholder": True, "placeholder_rule": f"exact placeholder word '{candidate.lower()}'", "length": length, "bpc": bpc, "total_bits": total_bits, "is_low_entropy": False}
    for label, pat in _PLACEHOLDER_PATTERNS:
        if pat.match(candidate):
            return {"is_placeholder": True, "placeholder_rule": label, "length": length, "bpc": bpc, "total_bits": total_bits, "is_low_entropy": False}

    # Mixed-class passwords with symbols (>= 12 chars), long hex (>= 16 chars), or long base64 (>= 24 chars)
    # are NEVER placeholders or low-entropy literals.
    is_hex = bool(_HEX_LIKE_RE.match(candidate)) and bpc >= 2.5
    is_strong_mixed = length >= 12 and char_classes >= 3
    is_low_entropy = (not is_hex) and (not is_strong_mixed) and (total_bits < 24.0 and bpc < 2.2)

    return {
        "is_placeholder": False,
        "placeholder_rule": "",
        "length": length,
        "bpc": bpc,
        "total_bits": total_bits,
        "is_low_entropy": is_low_entropy,
        "is_hex": is_hex,
    }
_TEST_PATH_RE = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|fixtures?|examples?|docs?|samples?|benchmarks?)(?:/|$)")

# Catalog-owned CWE family keys — SSTI and XSS are STRICTLY SEPARATE families!
_CWE_FAMILY: dict[str, str] = {
    "CWE-89": "sqli",
    "CWE-78": "command_injection",
    "CWE-1336": "ssti",
    "CWE-79": "xss",
    "CWE-22": "path_traversal",
    "CWE-98": "file_inclusion",
    "CWE-502": "deserialization",
    "CWE-94": "code_injection",
    "CWE-918": "ssrf",
    "CWE-798": "hardcoded_secret",
    "CWE-489": "debug_exposed",
    "CWE-1327": "debug_exposed",
    "CWE-327": "weak_crypto",
    "CWE-328": "weak_crypto",
    "CWE-330": "insecure_randomness",
    "CWE-916": "weak_crypto",
    "CWE-295": "tls_disabled",
    "CWE-347": "auth_bypass",
    "CWE-601": "open_redirect",
    "CWE-611": "xxe",
    "CWE-617": "hardening_assert",
    "CWE-352": "csrf",
    "CWE-942": "cors",
    "CWE-400": "missing_timeout",
    "CWE-367": "toctou",
    "CWE-1333": "redos",
    "CWE-1395": "vulnerable_dependency",
}

_IMPACT_BY_CWE: dict[str, str] = {
    "CWE-89": "sql_injection",
    "CWE-78": "rce_command",
    "CWE-1336": "ssti_rce",
    "CWE-79": "xss",
    "CWE-22": "path_traversal",
    "CWE-98": "path_traversal",
    "CWE-502": "rce_deserialization",
    "CWE-94": "rce_code",
    "CWE-918": "ssrf",
    "CWE-798": "hardcoded_secret",
    "CWE-489": "debug_mode",
    "CWE-1327": "debug_bind_all",
    "CWE-327": "weak_crypto",
    "CWE-328": "weak_crypto",
    "CWE-330": "insecure_randomness",
    "CWE-916": "weak_password_hash",
    "CWE-295": "insecure_config",
    "CWE-347": "auth_bypass",
    "CWE-601": "open_redirect",
    "CWE-611": "xxe",
    "CWE-617": "info_note",
    "CWE-352": "insecure_config",
    "CWE-942": "insecure_config",
    "CWE-400": "missing_timeout",
    "CWE-367": "minor_hardening",
    "CWE-1333": "minor_hardening",
    "CWE-1395": "vulnerable_dependency",
}


class ScannerOutputValidationError(ValueError):
    pass


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _lower_one_level(sev: str) -> str:
    idx = _SEV_ORDER.index(sev) if sev in _SEV_ORDER else 2
    return _SEV_ORDER[max(0, idx - 1)]


_QUOTED_SECRET_RE = re.compile(r"""(["'])([^"'\r\n]{4,})\1""")


def mask_secret(value: str) -> str:
    s = (value or "").strip()
    if _QUOTED_SECRET_RE.search(s):
        def _repl(m: re.Match[str]) -> str:
            q, val = m.group(1), m.group(2)
            shown = val[:4] if len(val) > 4 else ""
            return f"{q}{shown}***{q}"
        if "=" in s:
            lhs, rhs = s.split("=", 1)
            return f"{lhs}={_QUOTED_SECRET_RE.sub(_repl, rhs, count=1)}"
        if ":" in s:
            lhs, rhs = s.split(":", 1)
            return f"{lhs}:{_QUOTED_SECRET_RE.sub(_repl, rhs, count=1)}"
        return _QUOTED_SECRET_RE.sub(_repl, s, count=1)
    if len(s) <= 4:
        return "****"
    return f"{s[:4]}***REDACTED***"


def sanitize_evidence(evidence: str, is_secret: bool = False) -> str:
    text = (evidence or "").strip()
    if is_secret:
        return mask_secret(text)
    for pat in _SECRET_PATTERNS:
        text = pat.sub(lambda m: mask_secret(m.group(0)), text)
    if len(text) > 700:
        return text[:700] + "..."
    return text


def validate_scanner_output(payload: Any, max_findings: int = 5000, max_deps: int = 2000) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ScannerOutputValidationError("Scanner output must be a JSON object.")
    status = payload.get("status")
    if status not in ("completed", "partial", "failed"):
        raise ScannerOutputValidationError(f"Invalid scanner status: {status!r}")
    for list_field in ("languages_detected", "unsupported_languages", "skipped_files", "dependencies", "raw_findings"):
        val = payload.get(list_field, [])
        if not isinstance(val, list):
            raise ScannerOutputValidationError(f"Field '{list_field}' must be a list.")
    if len(payload.get("raw_findings", [])) > max_findings:
        raise ScannerOutputValidationError("Scanner output exceeded maximum allowed findings count.")
    if len(payload.get("dependencies", [])) > max_deps:
        raise ScannerOutputValidationError("Scanner output exceeded maximum allowed dependency count.")
    for dict_field in ("tools_versions", "quality_metrics"):
        val = payload.get(dict_field, {})
        if not isinstance(val, dict):
            raise ScannerOutputValidationError(f"Field '{dict_field}' must be an object.")
    return payload


def _canonical_cwes_for_rule(rule_id: str, raw_cwes: list[str], impact_class: str) -> list[str]:
    """Catalog-owned CWE assignment — drops unjustified raw tool tags (e.g., CWE-605/CWE-94 on debug mode)."""
    rl = rule_id.lower()
    if impact_class == "missing_timeout" or rl == "bandit.b113":
        return ["CWE-400"]
    if impact_class == "debug_exposed_public":
        return ["CWE-489", "CWE-1327"]
    if rl in ("bandit.b201", "codeshield.python.misconfig.flask-debug-true"):
        return ["CWE-489"]
    if rl == "bandit.b104":
        return ["CWE-1327"]
    if impact_class == "hardcoded_secret" or rl in ("bandit.b105", "bandit.b106", "bandit.b107") or rl.startswith("gitleaks."):
        return ["CWE-798"]
    if impact_class == "weak_password_hash":
        return ["CWE-916"]
    if impact_class == "ssti_rce" or "ssti" in rl:
        return ["CWE-1336"]
    if impact_class == "xss" or "xss" in rl:
        return ["CWE-79"]
    # Keep only CWEs known to our reviewed mapping table
    allowed = [str(c).strip().upper() for c in raw_cwes if str(c).strip().upper() in _CWE_FAMILY]
    return list(dict.fromkeys(allowed))


def _cwe_family(cwe_ids: list[str], attack_type: str, rule_id: str) -> str:
    if "B113" in rule_id or "timeout" in rule_id.lower():
        return "missing_timeout"
    if "B104" in rule_id or "B201" in rule_id or "flask-debug" in rule_id.lower():
        return "debug_exposed"
    if "B105" in rule_id or "B106" in rule_id or "B107" in rule_id or "gitleaks" in rule_id.lower():
        return "hardcoded_secret"
    for c in cwe_ids:
        if c in _CWE_FAMILY:
            return _CWE_FAMILY[c]
    return attack_type.strip().lower().replace(" ", "_") or rule_id.lower()


def _canonical_fingerprint(file_path: str, line_or_scope: str, family: str) -> str:
    raw = f"{file_path.replace(chr(92), '/').lower()}:{line_or_scope}:{family}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _lines_overlap(a_start: int, a_end: int, b_start: int, b_end: int, slack: int = 2) -> bool:
    return (a_start - slack) <= b_end and (b_start - slack) <= a_end


def _infer_impact_class(item: dict[str, Any], cwe_ids: list[str], rule_id: str, evidence_ctx: str) -> str:
    explicit = str(item.get("impact_class", "") or "").strip()
    evidence = str(item.get("evidence", "") or "")

    if explicit in ("weak_crypto", "") and any(c in ("CWE-327", "CWE-328", "CWE-916") for c in cwe_ids):
        if _PASSWORD_CTX_RE.search(evidence_ctx) or _PASSWORD_CTX_RE.search(evidence) or "password-hash" in rule_id:
            return "weak_password_hash"

    if explicit == "debug_exposed_public" or (
        ("debug=True" in evidence or "debug=True" in evidence_ctx)
        and ("0.0.0.0" in evidence or "0.0.0.0" in evidence_ctx)
        and ("flask-debug" in rule_id or "B201" in rule_id or "B104" in rule_id)
    ):
        return "debug_exposed_public"

    if explicit:
        return explicit
    for c in cwe_ids:
        if c in _IMPACT_BY_CWE:
            return _IMPACT_BY_CWE[c]
    return "insecure_config"


def normalize_and_deduplicate_findings(raw_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    severity_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    confidence_rank = {"confirmed": 3, "likely": 2, "possible": 1}

    normalized_items: list[dict[str, Any]] = []
    timeout_notes: list[dict[str, Any]] = []
    _NON_HTML_CT_RE = re.compile(r"(?i)(?:application/json|text/plain|res\.json\(|jsonify\(|content-type[\"']?\s*[:=]\s*[\"']?(?:application/json|text/plain))")

    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("rule_id", "unknown"))[:160]
        if rule_id in BANDIT_IMPORT_ONLY:
            continue

        is_secret = bool(item.get("is_secret", False))
        raw_evidence = str(item.get("evidence", "") or "")
        if not raw_evidence.strip():
            continue

        # Defense-in-depth: hardening-only Bandit B603/B607 (non-shell list subprocess / partial path)
        # must not be elevated into OS Command Injection findings.
        evidence_ctx = str(item.get("evidence_context", "") or raw_evidence)
        if rule_id in ("bandit.B603", "bandit.B607") and "shell=True" not in evidence_ctx and "shell=True" not in raw_evidence:
            continue

        enclosing_scope = str(item.get("enclosing_scope", "") or "")

        # Blanket stdlib PRNG checks (Bandit B311) must not fire on non-security UI sampling/shuffles.
        if rule_id == "bandit.B311" and not re.search(
            r"(?i)(?:token|secret|session|password|passwd|nonce|otp|reset|csrf|auth[_-]?key|api[_-]?key|secret[_-]?key)",
            f"{enclosing_scope} {evidence_ctx} {raw_evidence}",
        ):
            continue

        file_path = str(item.get("file_path", "") or "").replace("\\", "/").lstrip("/")
        if not file_path:
            continue

        # Suppress Bandit B101 (assert used) in test/example/fixture paths; elsewhere Info only.
        if rule_id == "bandit.B101" and _TEST_PATH_RE.search(file_path):
            continue
        tool = str(item.get("tool", "unknown"))[:64]
        start_line = max(1, int(item.get("start_line", 1)))
        end_line = max(start_line, int(item.get("end_line", start_line)))

        raw_cwes = [str(c).strip().upper() for c in item.get("cwe_ids", [])]
        impact_class = _infer_impact_class(item, raw_cwes, rule_id, evidence_ctx)
        cwes = _canonical_cwes_for_rule(rule_id, raw_cwes, impact_class)

        # Suppress XSS findings when response explicitly sets JSON or text/plain Content-Type
        if impact_class == "xss" and _NON_HTML_CT_RE.search(evidence_ctx):
            continue

        guard_status = str(item.get("guard_status", "none") or "none").lower()
        guard_reason = str(item.get("guard_reason", "") or "")

        trace = item.get("dataflow_trace") if isinstance(item.get("dataflow_trace"), list) else []
        trace_unverified = bool(item.get("trace_unverified", False))
        has_taint_proof = (
            guard_status != "weak"
            and not trace_unverified
            and (bool(item.get("has_taint_proof", False)) or bool(trace))
        )

        is_exact_secret = is_secret and tool == "gitleaks" and any(
            p in rule_id for p in ("github", "aws", "slack", "stripe", "google", "private-key")
        )
        confidence, conf_reason = classify_confidence(
            raw_confidence=str(item.get("confidence", "possible")),
            tool=tool,
            rule_id=rule_id,
            has_osv_match=bool(item.get("has_osv_match", False)),
            has_taint_proof=has_taint_proof,
            is_exact_secret_format=is_exact_secret,
            guard_status=guard_status,
            guard_reason=guard_reason,
        )
        if trace_unverified and guard_status == "none":
            confidence = "likely"
            conf_reason = "Data flow could not be verified inside the sink's enclosing function; downgraded from Confirmed to Likely."

        # PHP/shell command-output echoed directly (`echo shell_exec(...)`) is NEVER Confirmed XSS!
        cmd_output_echo = impact_class == "xss" and bool(
            re.search(r"(?i)\b(?:shell_exec|passthru|system|exec)\s*\(", f"{raw_evidence} {evidence_ctx}")
        )
        if cmd_output_echo:
            confidence = "possible"
            conf_reason = "Command output echoed to response may reflect input (never Confirmed XSS; verify escaping/sanitization)."
            has_taint_proof = False

        # Generic secret classification with factual entropy & strict placeholder matching
        secret_note = ""
        secret_stats: dict[str, Any] = {}
        if is_secret and not is_exact_secret:
            # Skip human UI labels (2+ spaces), pure digits, or env lookups if any tool forwarded them
            lit_m = _QUOTED_SECRET_RE.search(raw_evidence)
            if lit_m:
                lit_val = lit_m.group(2).strip()
                if lit_val.isdigit() or lit_val.count(" ") >= 2:
                    continue
            if re.search(r"(?i)\b(?:process\.env|os\.environ|os\.getenv|getenv\()\b", raw_evidence):
                continue
            # Prefer entropy measured inside the scanner BEFORE masking!
            secret_stats = (
                dict(item["secret_metrics"])
                if isinstance(item.get("secret_metrics"), dict)
                else _classify_secret_literal(raw_evidence)
            )
            if secret_stats["is_placeholder"]:
                confidence = "possible"
                conf_reason = f"Lowered to Low/Possible: matched placeholder rule ({secret_stats['placeholder_rule']})."
                secret_note = secret_stats["placeholder_rule"]
            elif secret_stats["is_low_entropy"]:
                confidence = "possible"
                conf_reason = (
                    f"Lowered to Low/Possible: low measured entropy "
                    f"({secret_stats['length']} chars, {secret_stats['bpc']} bits/char, ~{secret_stats['total_bits']} total bits)."
                )
                secret_note = "low_entropy"
            else:
                confidence = "likely"
                conf_reason = (
                    f"Generic credential literal ({secret_stats['length']} chars, "
                    f"{secret_stats['bpc']} bits/char, ~{secret_stats['total_bits']} total bits, no placeholder match)."
                )

        severity, severity_reason = compute_codeshield_severity(
            impact_class=impact_class,
            has_taint_proof=has_taint_proof,
            confidence=confidence,
            cvss_score=item.get("cvss_score"),
            explicit_advisory_severity=item.get("severity") if impact_class == "vulnerable_dependency" else None,
        )
        if is_secret and not is_exact_secret and secret_stats:
            if secret_note:
                severity = "low"
                severity_reason = (
                    f"Low: matched placeholder rule ({secret_stats['placeholder_rule']})"
                    if secret_stats["is_placeholder"]
                    else f"Low: measured low entropy ({secret_stats['length']} chars, {secret_stats['bpc']} bits/char, ~{secret_stats['total_bits']} total bits)."
                )
            else:
                severity = "high"
                severity_reason = (
                    f"High because hardcoded credential literal "
                    f"({secret_stats['length']} chars, {secret_stats['bpc']} bits/char, ~{secret_stats['total_bits']} total bits, no placeholder match) "
                    "is embedded in source code."
                )

        if rule_id == "bandit.B101":
            severity = "info"
            severity_reason = "Info: assert statements are removed when Python runs with -O; do not rely on assert for security checks."
        if cmd_output_echo:
            severity = "low"
            severity_reason = "Low (Possible): echoed command output may reflect user input even when shell metacharacters are escaped."
        if guard_status == "weak":
            if _SEV_ORDER.index(severity) > _SEV_ORDER.index("medium"):
                severity = "medium"
            confidence = "possible"
            weak_msg = guard_reason or "A validation exists but CodeShield could not prove it sufficient. Verify manually."
            severity_reason = f"{severity.capitalize()} (Possible, capped at Medium): {weak_msg}"
            conf_reason = weak_msg

        # Test / fixture / docs path lowering
        in_test_code = bool(_TEST_PATH_RE.search(file_path))
        if in_test_code:
            severity = _lower_one_level(severity)
            severity_reason = f"{severity_reason} [in test/example code: lowered one level]"

        desc = get_rule_description(
            cwes,
            fallback_title=str(item.get("attack_type", "Security Finding")),
            fallback_message=str(item.get("message", "")),
            file_path=file_path,
        )
        how_to_prevent = desc["how_to_prevent"]
        # Fact-based wording: do not advise adding a timeout when evidence already sets one
        if impact_class == "ssrf" and re.search(r"(?i)\btimeout\b|\bAbortSignal\.timeout\b", evidence_ctx):
            how_to_prevent = re.sub(r",?\s*and set explicit request timeouts", "", how_to_prevent)

        mapped = map_cwe_references(cwes)
        provenance_records = get_mapping_provenance_records(cwes)
        family = _cwe_family(cwes, desc["attack_type"], rule_id)
        fp = _canonical_fingerprint(
            file_path,
            str(start_line) if family == "hardcoded_secret" else (enclosing_scope or str(start_line)),
            family,
        )

        entry: dict[str, Any] = {
            "fingerprint": fp,
            "group_key": f"{file_path}:{family}",
            "rule_id": rule_id,
            "rule_ids": [rule_id],
            "tool": tool,
            "detecting_tools": [tool],
            "file_path": file_path[:512],
            "start_line": start_line,
            "end_line": end_line,
            "evidence": sanitize_evidence(raw_evidence, is_secret=is_secret),
            "evidence_context": (
                f"{start_line}: {mask_secret(raw_evidence)}"
                if is_secret
                else sanitize_evidence(evidence_ctx, is_secret=False)
            ),
            "severity": severity if severity in VALID_SEVERITIES else "medium",
            "severity_reason": severity_reason,
            "impact_class": impact_class,
            "confidence": confidence,
            "confidence_reason": conf_reason,
            "dataflow_trace": trace,
            "related_notes": (
                [{"rule_id": "codeshield.secret.entropy", "tool": "codeshield", "severity": "info", "line": start_line, "title": "Placeholder / Low Entropy", "note": "Secret appears to be a placeholder or low-entropy value."}]
                if secret_note
                else []
            ),
            "attack_type": desc["attack_type"][:120],
            "title": desc["title"][:255],
            "beginner_explanation": desc.get("beginner_explanation", desc["why_it_exists"]),
            "why_it_exists": desc["why_it_exists"],
            "how_to_abuse": desc["how_to_abuse"],
            "possible_damage": desc["possible_damage"],
            "how_to_prevent": how_to_prevent,
            "secure_coding_approach": desc["secure_coding_approach"],
            "code_examples": desc.get("code_examples", {}),
            "language_remediation": desc.get("language_remediation"),
            "cwe_ids": cwes,
            "owasp_categories": mapped["owasp_categories"],
            "mapping_provenance": provenance_records,
            "cve_ids": list(item.get("cve_ids", [])),
            "cvss_score": item.get("cvss_score"),
            "cvss_vector": item.get("cvss_vector"),
            "dependency_meta": item.get("dependency_meta"),
            "attack_techniques": mapped["attack_techniques"],
            "mapping_status": mapped["mapping_status"],
            "mapping_note": mapped["mapping_note"],
            "is_secret": is_secret,
            "status": "open",
            "suppression_reason": None,
            "_family": family,
            "_scope": enclosing_scope,
            "_raw_count": 1,
            "_guard_status": guard_status,
        }

        if family == "missing_timeout":
            timeout_notes.append(entry)
        else:
            normalized_items.append(entry)

    # AST enclosing-scope + overlapping line-range correlation within the SAME vulnerability family
    merged: list[dict[str, Any]] = []
    for cand in normalized_items:
        target = None
        for ex in merged:
            same_file = ex["file_path"].lower() == cand["file_path"].lower()
            same_family = ex["_family"] == cand["_family"]
            # NEVER merge two different vulnerable packages sitting on adjacent manifest lines!
            if same_family and ex["_family"] == "vulnerable_dependency":
                if ex["_scope"] and cand["_scope"] and ex["_scope"] == cand["_scope"]:
                    target = ex
                    break
                continue
            # NEVER merge two consecutive hardcoded secrets on different lines!
            if same_family and ex["_family"] == "hardcoded_secret":
                if same_file and ex["start_line"] == cand["start_line"]:
                    target = ex
                    break
                continue
            same_scope = bool(ex["_scope"]) and ex["_scope"] == cand["_scope"]
            overlaps = _lines_overlap(ex["start_line"], ex["end_line"], cand["start_line"], cand["end_line"], slack=2)
            if same_file and same_family and (same_scope or overlaps):
                target = ex
                break
        if target is None:
            merged.append(cand)
            continue

        # Track merge provenance
        for t in cand["detecting_tools"]:
            if t not in target["detecting_tools"]:
                target["detecting_tools"].append(t)
        for rid in cand["rule_ids"]:
            if rid not in target["rule_ids"]:
                target["rule_ids"].append(rid)
        new_raw_count = target["_raw_count"] + cand["_raw_count"]

        # Prefer Semgrep taint proof & canonical sink line over Bandit/heuristic line numbers
        cand_score = (
            1 if cand["dataflow_trace"] else 0,
            1 if cand["tool"] == "semgrep" else 0,
            severity_rank[cand["severity"]],
            confidence_rank[cand["confidence"]],
        )
        tgt_score = (
            1 if target["dataflow_trace"] else 0,
            1 if target["tool"] == "semgrep" else 0,
            severity_rank[target["severity"]],
            confidence_rank[target["confidence"]],
        )

        union_cwes = list(dict.fromkeys(target["cwe_ids"] + cand["cwe_ids"]))
        keep_tools = list(target["detecting_tools"])
        keep_rules = list(target["rule_ids"])
        keep_notes = list(target["related_notes"]) + list(cand["related_notes"])

        if cand_score > tgt_score:
            target.clear()
            target.update(cand)

        target["detecting_tools"] = keep_tools
        target["rule_ids"] = keep_rules
        target["related_notes"] = keep_notes
        target["cwe_ids"] = union_cwes
        target["_raw_count"] = new_raw_count
        if cand["is_secret"]:
            target["is_secret"] = True
            # Prefer the evidence that preserves the variable/property name (`=` or `:`)
            if ("=" in cand["evidence"] or ":" in cand["evidence"]) and ("=" not in target["evidence"] and ":" not in target["evidence"]):
                target["evidence"] = mask_secret(cand["evidence"])
            else:
                target["evidence"] = mask_secret(target["evidence"])
        if cand["dataflow_trace"] and not target["dataflow_trace"]:
            target["dataflow_trace"] = cand["dataflow_trace"]

    # Attach missing-timeout (B113) as a related Low note on same-line SSRF
    for tn in timeout_notes:
        attached = False
        for ex in merged:
            if (
                ex["file_path"].lower() == tn["file_path"].lower()
                and ex["_family"] == "ssrf"
                and _lines_overlap(ex["start_line"], ex["end_line"], tn["start_line"], tn["end_line"], slack=1)
            ):
                ex["related_notes"].append({
                    "rule_id": tn["rule_id"],
                    "tool": tn["tool"],
                    "severity": "low",
                    "line": tn["start_line"],
                    "title": "Missing Request Timeout",
                    "note": "No timeout parameter set on this HTTP call; add timeout=(3, 10) to avoid hanging worker threads.",
                })
                attached = True
                break
        if not attached:
            merged.append(tn)

    # Link SSTI & Reflected XSS on overlapping lines as "related: same line, different attack"
    for a in merged:
        if a["_family"] == "ssti":
            for b in merged:
                if (
                    b["_family"] == "xss"
                    and a["file_path"].lower() == b["file_path"].lower()
                    and _lines_overlap(a["start_line"], a["end_line"], b["start_line"], b["end_line"], slack=2)
                ):
                    a["related_notes"].append({
                        "rule_id": b["rule_id"],
                        "tool": b["tool"],
                        "severity": b["severity"],
                        "line": b["start_line"],
                        "title": "Related: Reflected XSS (different attack)",
                        "note": "Same template sink also causes client-side Reflected XSS (CWE-79).",
                    })
                    b["related_notes"].append({
                        "rule_id": a["rule_id"],
                        "tool": a["tool"],
                        "severity": a["severity"],
                        "line": a["start_line"],
                        "title": "Related: Server-Side Template Injection (different attack)",
                        "note": "Same template sink also causes server-side SSTI / RCE (CWE-1336).",
                    })

    # Merge echo/consequence XSS findings whose source is the return value of another finding's sink
    # (e.g. eval(...) output echoed to client, or SSRF response body echoed back) into the parent finding.
    echo_parent_families = frozenset({"code_injection", "ssrf", "deserialization", "command_injection"})
    merged_after_echo: list[dict[str, Any]] = []
    echo_absorbed: set[int] = set()
    for i, xss_f in enumerate(merged):
        if xss_f["_family"] != "xss":
            continue
        for j, parent_f in enumerate(merged):
            if i == j or parent_f["_family"] not in echo_parent_families:
                continue
            if xss_f["file_path"].lower() != parent_f["file_path"].lower():
                continue
            same_scope = bool(xss_f["_scope"]) and xss_f["_scope"] == parent_f["_scope"]
            near_line = parent_f["start_line"] <= xss_f["start_line"] <= parent_f["end_line"] + 4
            if not (same_scope or near_line):
                continue
            # Check if XSS evidence or immediate context echoes parent sink output (e.g., eval() / fetch() assigned then res.send(out))
            combined_ev = f"{xss_f['evidence']} {xss_f.get('evidence_context', '')}"
            if re.search(r"(?i)\beval\s*\(|new\s+Function|vm\.runIn|requests\.get|urllib|httpx|fetch\(|axios\.", combined_ev) or (
                xss_f["start_line"] == parent_f["start_line"]
            ):
                parent_f["related_notes"].append({
                    "rule_id": xss_f["rule_id"],
                    "tool": xss_f["tool"],
                    "severity": "info",
                    "line": xss_f["start_line"],
                    "title": f"Related consequence: echoed output ({xss_f['title']})",
                    "note": "Return value of this sink is echoed in the response; merged into parent finding to avoid double-counting in Risk.",
                })
                echo_absorbed.add(i)
                break
    for i, m in enumerate(merged):
        if i not in echo_absorbed:
            merged_after_echo.append(m)
    merged = merged_after_echo

    # Add merge summary note when multiple raw results merged into 1 finding
    for m in merged:
        raw_c = m.pop("_raw_count", 1)
        m.pop("_family", None)
        m.pop("_scope", None)
        m.pop("_guard_status", None)
        m["detecting_tools"].sort()
        m["rule_ids"].sort()
        # Deduplicate related_notes so identical items never appear twice!
        dedup_notes: list[dict[str, Any]] = []
        seen_note_keys: set[tuple[str, int, str]] = set()
        for rn in m.get("related_notes", []):
            nk = (str(rn.get("rule_id", "")), int(rn.get("line", 0)), str(rn.get("title", "")))
            if nk not in seen_note_keys:
                seen_note_keys.add(nk)
                dedup_notes.append(rn)
        m["related_notes"] = dedup_notes
        if raw_c > 1:
            m["related_notes"].append({
                "rule_id": "codeshield.correlation",
                "tool": "codeshield",
                "severity": "info",
                "line": m["start_line"],
                "title": "Cross-Tool Correlation",
                "note": f"Reported by: {', '.join(m['detecting_tools'])}; {raw_c} raw results merged into 1 finding.",
            })

    merged.sort(
        key=lambda f: (
            -severity_rank[f["severity"]],
            -confidence_rank[f["confidence"]],
            f["file_path"],
            f["start_line"],
        )
    )
    return merged


def annotate_tool_raw_final_counts(
    tool_statuses: list[dict[str, Any]],
    raw_findings: list[dict[str, Any]],
    final_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Attach raw_count and final_count per tool to the tool_statuses table."""
    raw_counts: Counter[str] = Counter()
    final_counts: Counter[str] = Counter()
    for rf in raw_findings:
        if isinstance(rf, dict):
            raw_counts[str(rf.get("tool", "unknown"))] += 1
    for ff in final_findings:
        if isinstance(ff, dict):
            for t in (ff.get("detecting_tools") or [ff.get("tool", "unknown")]):
                final_counts[str(t)] += 1

    out: list[dict[str, Any]] = []
    for ts in tool_statuses:
        item = dict(ts)
        t_name = str(item.get("tool", ""))
        item["raw_count"] = int(raw_counts.get(t_name, item.get("findings_count", 0)))
        item["final_count"] = int(final_counts.get(t_name, 0))
        out.append(item)
    return out
