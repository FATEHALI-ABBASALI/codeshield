"""Reviewed catalog loaders, official CWE/OWASP/ATT&CK registries, provenance, and severity matrix."""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


@lru_cache(maxsize=1)
def load_mapping_catalog() -> dict[str, Any]:
    return json.loads((DATA_DIR / "cwe_owasp_attack_mapping.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_rule_catalog() -> dict[str, Any]:
    return json.loads((DATA_DIR / "rule_catalog.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_remediation_catalog() -> dict[str, Any]:
    return json.loads((DATA_DIR / "remediation_templates.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_severity_matrix() -> dict[str, Any]:
    return json.loads((DATA_DIR / "severity_matrix.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_mitre_registry() -> dict[str, Any]:
    return json.loads((DATA_DIR / "mitre_attack_registry.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_official_cwe_registry() -> dict[str, Any]:
    return json.loads((DATA_DIR / "official_cwe_registry.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_official_owasp_2021() -> dict[str, Any]:
    return json.loads((DATA_DIR / "official_owasp_2021.json").read_text(encoding="utf-8"))


def map_cwe_references(cwe_ids: list[str]) -> dict[str, Any]:
    """Map catalog-owned CWE IDs to OWASP Top 10:2021 with explicit provenance & validated ATT&CK IDs."""
    catalog = load_mapping_catalog()
    registry = load_mitre_registry().get("techniques", {})
    cwe_registry = load_official_cwe_registry().get("entries", {})
    owasp_official = load_official_owasp_2021().get("categories", {})
    mappings = catalog.get("mappings", {})
    owasp: list[str] = []
    techniques: list[dict[str, str]] = []
    notes: list[str] = []
    provenance_parts: list[str] = []
    seen_owasp: set[str] = set()
    seen_tech: set[str] = set()
    statuses: set[str] = set()

    for raw_cwe in cwe_ids:
        cwe = raw_cwe.strip().upper()
        if not cwe.startswith("CWE-"):
            continue
        if cwe not in cwe_registry:
            statuses.add("unmapped")
            notes.append(f"{cwe}: unknown CWE ID (not in bundled MITRE CWE registry).")
            continue
        entry = mappings.get(cwe)
        if not entry:
            statuses.add("unmapped")
            notes.append(f"{cwe}: no reviewed OWASP mapping entry in catalog v{catalog.get('version', '3.0.0')}.")
            continue
        statuses.add(str(entry.get("status", "partial")))
        for cat in entry.get("owasp", []):
            is_official = cwe in owasp_official.get(cat, [])
            prov = "official_list" if is_official else "reviewer_judgment"
            rat = (
                f"{cwe} is present in OWASP Top 10:2021 {cat.split(' - ')[0]} official mapped CWE list."
                if is_official
                else str(entry.get("rationale", ""))
            )
            short = cat.split(" - ")[0]
            if cat not in seen_owasp:
                seen_owasp.add(cat)
                owasp.append(cat)
                provenance_parts.append(f"{short}: {prov} — {rat}")
        for tech in entry.get("attack_techniques", []):
            tid = tech.get("id", "")
            reason = str(tech.get("reason", "")).strip()
            # Attach ATT&CK only when ID validates against bundled official registry AND written reason exists
            if tid and tid in registry and reason and tid not in seen_tech:
                seen_tech.add(tid)
                techniques.append({
                    "id": tid,
                    "name": registry[tid]["name"],
                    "tactic": registry[tid].get("tactic", ""),
                    "reason": reason,
                    "source": catalog.get("sources", {}).get("mitre_attack", "MITRE ATT&CK Enterprise v15.1"),
                })
        if rat:
            notes.append(rat)

    if not cwe_ids:
        return {
            "owasp_categories": [],
            "attack_techniques": [],
            "mapping_status": "unmapped",
            "mapping_note": "Detecting rule did not carry a catalog-owned CWE; left unmapped intentionally.",
        }

    overall = "mapped" if "mapped" in statuses else ("partial" if "partial" in statuses else "unmapped")
    return {
        "owasp_categories": owasp,
        "attack_techniques": techniques,
        "mapping_status": overall,
        "mapping_note": " | ".join(provenance_parts[:2]) or " ".join(notes[:2]),
    }


def compute_codeshield_severity(
    impact_class: str,
    has_taint_proof: bool = False,
    confidence: str = "likely",
    cvss_score: Optional[float] = None,
    explicit_advisory_severity: Optional[str] = None,
) -> tuple[str, str]:
    """Compute CodeShield's severity from impact class x exposure evidence.

    Hard rule: a `possible` finding is ALWAYS capped at `high` (never `critical`).
    """
    if impact_class == "vulnerable_dependency":
        if cvss_score is not None:
            if cvss_score >= 9.0:
                return "critical", f"Critical based on highest official NVD/OSV CVSS score {cvss_score}."
            if cvss_score >= 7.0:
                return "high", f"High based on highest official NVD/OSV CVSS score {cvss_score}."
            if cvss_score >= 4.0:
                return "medium", f"Medium based on highest official NVD/OSV CVSS score {cvss_score}."
            return "low", f"Low based on highest official NVD/OSV CVSS score {cvss_score}."
        if explicit_advisory_severity and explicit_advisory_severity.lower() in ("critical", "high", "medium", "low"):
            sev = explicit_advisory_severity.lower()
            return sev, f"{sev.capitalize()} based on highest published OSV advisory severity (CVSS score unavailable)."
        return "medium", "Medium based on published OSV advisory (no CVSS score returned)."

    matrix = load_severity_matrix().get("impact_classes", {})
    entry = matrix.get(impact_class) or matrix.get("insecure_config", {})
    if has_taint_proof:
        sev = str(entry.get("with_taint", "medium"))
        reason = str(entry.get("reason_with_taint", ""))
    else:
        sev = str(entry.get("without_taint", "medium"))
        reason = str(entry.get("reason_without_taint", ""))

    if confidence == "possible" and sev == "critical":
        sev = "high"
        reason = "High (capped from Critical because confidence is Possible, not Confirmed/Likely)."
    return sev, reason


def detect_language_from_path(file_path: str) -> str:
    ext = Path(file_path or "").suffix.lower()
    if ext in (".py", ".pyw"):
        return "python"
    if ext in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"):
        return "javascript"
    if ext in (".php", ".phtml"):
        return "php"
    if ext == ".java":
        return "java"
    if ext == ".go":
        return "go"
    return "generic"


def get_rule_description(cwe_ids: list[str], fallback_title: str, fallback_message: str, file_path: str = "") -> dict[str, Any]:
    catalog = load_rule_catalog().get("by_cwe", {})
    lang = detect_language_from_path(file_path)
    for raw_cwe in cwe_ids:
        entry = catalog.get(raw_cwe.strip().upper())
        if entry:
            out = dict(entry)
            by_lang = entry.get("by_language") or {}
            if lang in by_lang:
                out["language_remediation"] = {"language": lang, **by_lang[lang]}
            elif "generic" in by_lang:
                out["language_remediation"] = {"language": "generic", **by_lang["generic"]}
            else:
                out["language_remediation"] = None
            out["detected_language"] = lang
            return out
    return {
        "title": fallback_title or "Security Configuration Finding",
        "attack_type": fallback_title or "Security Issue",
        "beginner_explanation": fallback_message or "A deterministic security rule flagged this line for review.",
        "why_it_exists": fallback_message or "Matched a deterministic static-analysis security rule.",
        "how_to_abuse": "Verify whether untrusted input or elevated privileges can reach this code path.",
        "possible_damage": "Impact depends on runtime reachability, authentication, and data sensitivity.",
        "how_to_prevent": "Apply least-privilege defaults, validate inputs strictly, and use safe standard-library APIs.",
        "secure_coding_approach": "Replace risky APIs with hardened equivalents and verify with a re-scan.",
        "code_examples": {},
        "language_remediation": None,
        "detected_language": lang,
    }


def get_mapping_provenance_records(cwe_ids: list[str]) -> list[dict[str, str]]:
    """Compute OWASP provenance purely from bundled official_owasp_2021.json (never trusts hand labels)."""
    catalog = load_mapping_catalog()
    cwe_registry = load_official_cwe_registry().get("entries", {})
    owasp_official = load_official_owasp_2021().get("categories", {})
    mappings = catalog.get("mappings", {})
    records: list[dict[str, str]] = []
    for raw_cwe in cwe_ids:
        cwe = raw_cwe.strip().upper()
        if cwe not in cwe_registry or cwe not in mappings:
            records.append({
                "cwe_id": cwe,
                "owasp": "Unmapped",
                "provenance": "unmapped",
                "provenance_label": "Unmapped",
                "rationale": "Not present in bundled official OWASP Top 10:2021 mapping table.",
            })
            continue
        entry = mappings[cwe]
        for cat in entry.get("owasp", []):
            is_official = cwe in owasp_official.get(cat, [])
            prov = "official_list" if is_official else "reviewer_judgment"
            prov_label = "official list" if is_official else "reviewer judgment"
            rationale = (
                f"{cwe} is present in OWASP Top 10:2021 {cat.split(' - ')[0]} official mapped CWE list."
                if is_official
                else str(entry.get("rationale", "Grouped by CodeShield reviewer judgment."))
            )
            records.append({
                "cwe_id": cwe,
                "owasp": cat,
                "provenance": prov,
                "provenance_label": prov_label,
                "rationale": rationale,
            })
    return records


def classify_confidence(
    raw_confidence: str,
    tool: str,
    rule_id: str,
    has_osv_match: bool = False,
    has_taint_proof: bool = False,
    is_exact_secret_format: bool = False,
    guard_status: str = "none",
    guard_reason: str = "",
) -> tuple[str, str]:
    if guard_status == "weak":
        return (
            "possible",
            guard_reason or "A validation exists but CodeShield could not prove it sufficient. Verify manually.",
        )
    deterministic_config_rules = (
        "tls-verify-false",
        "tls-reject-unauthorized",
        "tls-skip-verify",
        "flask-debug-true",
        "flask-debug-all-interfaces",
        "jwt.verify-disabled",
        "weak-crypto.password-hash",
    )
    if has_osv_match:
        return "confirmed", "Exact package version matches an advisory range (code-path reachability is not assessed)."
    if has_taint_proof:
        return "confirmed", "Deterministic source-to-sink taint proof with no recognized sanitizer or dominating guard (authentication/exposure not assessed)."
    if is_exact_secret_format:
        return "confirmed", "Matched exact provider secret token format (value masked; never tested externally)."
    if any(r in rule_id for r in deterministic_config_rules):
        return "confirmed", "Explicit insecure configuration or password-hash context verified directly in AST."

    normalized = (raw_confidence or "").strip().lower()
    if normalized == "confirmed":
        return "likely", "Insecure API or sink detected, but lacks full source-to-sink taint proof."
    if normalized == "likely":
        return "likely", f"Dangerous sink or insecure API call detected by {tool}."
    return "possible", f"Heuristic pattern matched by {tool}; manual verification required."
