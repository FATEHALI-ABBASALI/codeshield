"""Independent, documented Risk Score (security only) and Quality Score (maintainability only).

EXACT FORMULAS (verified by hand-computed unit tests & documented in docs/DETECTION.md):

1. Risk Score (0-100, HIGHER = WORSE, security findings ONLY):
   - S = sum(w_severity * c_confidence)
     w = {critical: 10.0, high: 5.0, medium: 2.0, low: 0.5, info: 0.0}
     c = {confirmed: 1.0, likely: 0.7, possible: 0.4}
   - Risk = 100 * (1 - exp(-S / 20))
   - Levels: 0-9 Minimal, 10-29 Low, 30-59 Moderate, 60-79 High, 80-100 Critical
   - Grades: A (0-9), B (10-29), C (30-59), D (60-79), F (80-100)
   - Hard invariants:
     * Adding a finding never lowers Risk.
     * >= 1 Confirmed or Likely Critical -> level is AT LEAST High (grade <= D).
     * >= 3 Confirmed Critical -> level is NEVER below High (grade <= D).

2. Quality Score (0-100, HIGHER = BETTER, NON-SECURITY metrics ONLY — zero finding inputs!):
   - Start at 100 and subtract capped penalties:
     * Complexity penalty: min(25, max(0, (avg_cc - 2) * 3) + high_complexity_functions * 4)
     * Function length penalty: min(15, long_functions_over_50_lines * 3)
     * Duplication penalty: min(20, duplicate_code_ratio * 100 * 0.8)
     * Unused imports penalty: min(15, unused_imports * 3)
     * Resource-handling penalty: min(15, unclosed_resources * 5)
     * Missing I/O error handling penalty: min(10, missing_io_error_handling * 3)
"""

import math
from collections import Counter
from typing import Any

SEVERITY_WEIGHTS = {
    "critical": 10.0,
    "high": 5.0,
    "medium": 2.0,
    "low": 0.5,
    "info": 0.0,
}

CONFIDENCE_MULTIPLIERS = {
    "confirmed": 1.0,
    "likely": 0.7,
    "possible": 0.4,
}

MANUAL_VERIFICATION_ITEMS = [
    "Race conditions & concurrency bugs (only narrow file TOCTOU patterns are checked statically)",
    "Business logic vulnerabilities (workflow bypass, pricing/quota/permission logic flaws)",
    "Complex multi-service Broken Access Control / IDOR requiring runtime authorization context",
    "Runtime configuration, deployment hardening, and network segmentation",
    "Zero-day vulnerabilities and undocumented third-party library flaws",
]


def compute_risk_score_only(active_findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute security Risk Score independently (NEVER reads quality metrics)."""
    total_s = 0.0
    for f in active_findings:
        sev = str(f.get("severity", "info")).lower()
        conf = str(f.get("confidence", "possible")).lower()
        total_s += SEVERITY_WEIGHTS.get(sev, 0.0) * CONFIDENCE_MULTIPLIERS.get(conf, 0.4)

    risk_score = round(100.0 * (1.0 - math.exp(-total_s / 20.0)), 1)

    confirmed_or_likely_critical = sum(
        1 for f in active_findings
        if f.get("severity") == "critical" and f.get("confidence") in ("confirmed", "likely")
    )
    confirmed_critical = sum(
        1 for f in active_findings
        if f.get("severity") == "critical" and f.get("confidence") == "confirmed"
    )

    if risk_score >= 80.0:
        level, grade = "Critical", "F"
    elif risk_score >= 60.0:
        level, grade = "High", "D"
    elif risk_score >= 30.0:
        level, grade = "Moderate", "C"
    elif risk_score >= 10.0:
        level, grade = "Low", "B"
    else:
        level, grade = "Minimal", "A"

    # Hard invariants: Confirmed/Likely Critical guarantees at least High / D
    if confirmed_or_likely_critical >= 1 and level in ("Minimal", "Low", "Moderate"):
        level, grade = "High", "D"
    if confirmed_critical >= 3 and level in ("Minimal", "Low", "Moderate"):
        level, grade = "High", "D"

    return {
        "raw_s": round(total_s, 3),
        "risk_score": risk_score,
        "risk_level": level,
        "risk_grade": grade,
        "direction": "higher = worse (0 = minimal risk, 100 = critical)",
        "formula": "S = sum(w_severity * c_confidence); Risk = 100 * (1 - exp(-S / 20))",
    }


def compute_quality_score_only(quality_metrics: dict[str, Any]) -> dict[str, Any]:
    """Compute maintainability Quality Score independently (ZERO security finding inputs)."""
    avg_cc = float(quality_metrics.get("avg_cyclomatic_complexity", 1.0) or 1.0)
    high_cc_fns = int(quality_metrics.get("high_complexity_functions", 0) or 0)
    long_fns = int(quality_metrics.get("long_functions_over_50_lines", 0) or 0)
    dup_ratio = float(quality_metrics.get("duplicate_code_ratio", 0.0) or 0.0)
    unused_imports = int(quality_metrics.get("unused_imports", 0) or 0)
    unclosed_resources = int(quality_metrics.get("unclosed_resources", 0) or 0)
    missing_io = int(quality_metrics.get("missing_io_error_handling", 0) or 0)
    ignored_err_cb = int(quality_metrics.get("ignored_error_callbacks", 0) or 0)
    unhandled_awaits = int(quality_metrics.get("unhandled_awaits", 0) or 0)
    go_ignored_err = int(quality_metrics.get("go_ignored_errors", 0) or 0)
    measured_files = int(quality_metrics.get("measured_files", quality_metrics.get("files_analyzed", 0)) or 0)
    total_files = int(quality_metrics.get("files_analyzed", 0) or 0)
    unmeasured_langs = list(quality_metrics.get("unmeasured_languages", []) or [])

    cc_pen = min(25.0, max(0.0, (avg_cc - 2.0) * 3.0) + high_cc_fns * 4.0)
    len_pen = min(15.0, long_fns * 3.0)
    dup_pen = min(20.0, dup_ratio * 100.0 * 0.8)
    unused_pen = min(15.0, unused_imports * 3.0)
    res_pen = min(15.0, unclosed_resources * 5.0)
    io_pen = min(10.0, missing_io * 3.0)
    err_cb_pen = min(15.0, ignored_err_cb * 5.0)
    await_pen = min(15.0, unhandled_awaits * 3.0)
    go_err_pen = min(15.0, go_ignored_err * 4.0)

    quality_score = round(
        max(0.0, 100.0 - cc_pen - len_pen - dup_pen - unused_pen - res_pen - io_pen - err_cb_pen - await_pen - go_err_pen),
        1,
    )
    measurement_note = (
        f"measured on {measured_files} of {total_files} files"
        + (f"; not measured for {', '.join(unmeasured_langs)}" if unmeasured_langs else "")
        if total_files > 0
        else "no files measured"
    )
    return {
        "quality_score": quality_score,
        "measurement_note": measurement_note,
        "direction": "higher = better (100 = cleanest maintainability)",
        "formula": "max(0, 100 - complexity - length - duplication - unused_imports - unclosed_resources - missing_io_handling - ignored_error_callbacks - unhandled_awaits - go_ignored_errors)",
        "penalties": {
            "complexity_penalty": round(cc_pen, 2),
            "function_length_penalty": round(len_pen, 2),
            "duplication_penalty": round(dup_pen, 2),
            "unused_imports_penalty": round(unused_pen, 2),
            "unclosed_resources_penalty": round(res_pen, 2),
            "missing_io_error_handling_penalty": round(io_pen, 2),
            "ignored_error_callbacks_penalty": round(err_cb_pen, 2),
            "unhandled_awaits_penalty": round(await_pen, 2),
            "go_ignored_errors_penalty": round(go_err_pen, 2),
        },
        "suggestions": _optimization_suggestions(avg_cc, high_cc_fns, long_fns, dup_ratio, unused_imports, unclosed_resources, missing_io),
    }


def compute_scores_and_summary(
    findings: list[dict[str, Any]],
    quality_metrics: dict[str, Any],
    dependencies: list[dict[str, Any]],
) -> tuple[float, str, str, float, dict[str, Any], dict[str, Any]]:
    active = [f for f in findings if f.get("status", "open") != "false_positive"]
    suppressed = [f for f in findings if f.get("status") == "false_positive"]

    risk_info = compute_risk_score_only(active)
    qual_info = compute_quality_score_only(quality_metrics)

    severity_counts = Counter(f.get("severity", "info") for f in active)
    attack_counts = Counter(f.get("attack_type", "Other") for f in active)
    confidence_counts = Counter(f.get("confidence", "possible") for f in active)

    sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    conf_order = {"confirmed": 3, "likely": 2, "possible": 1}
    top_priority = sorted(
        active,
        key=lambda f: (-sev_order.get(f.get("severity", "info"), 0), -conf_order.get(f.get("confidence", "possible"), 0), f.get("file_path", ""), f.get("start_line", 1)),
    )[:5]
    fix_first = [
        {
            "id": str(f.get("id", "")),
            "fingerprint": f.get("fingerprint", ""),
            "title": f.get("title", ""),
            "severity": f.get("severity", "medium"),
            "confidence": f.get("confidence", "possible"),
            "file_path": f.get("file_path", ""),
            "start_line": f.get("start_line", 1),
            "severity_reason": f.get("severity_reason", ""),
        }
        for f in top_priority
    ]

    score_breakdown = {
        "risk_score_formula": risk_info["formula"],
        "risk_direction": risk_info["direction"],
        "raw_weighted_risk_S": risk_info["raw_s"],
        "severity_weights": SEVERITY_WEIGHTS,
        "confidence_multipliers": CONFIDENCE_MULTIPLIERS,
        "risk_level": risk_info["risk_level"],
        "risk_grade": risk_info["risk_grade"],
        "quality_score_formula": qual_info["formula"],
        "quality_direction": qual_info["direction"],
        "quality_measurement_note": qual_info["measurement_note"],
        "quality_penalties": qual_info["penalties"],
        "optimization_suggestions": qual_info["suggestions"],
    }

    vuln_deps = [d for d in dependencies if d.get("vulnerabilities")]
    unresolved_deps = [d for d in dependencies if d.get("intel_status") in ("unpinned", "unresolved")]
    unsupported_eco_deps = [d for d in dependencies if d.get("intel_status") == "unsupported_ecosystem"]
    pinned_count = len(dependencies) - len(unresolved_deps) - len(unsupported_eco_deps)
    intel_unavail = sum(1 for d in dependencies if d.get("intel_status") == "unavailable")
    partial_intel = any(bool(d.get("partial_intelligence")) for d in dependencies) or (0 < intel_unavail < max(1, pinned_count))
    intel_ts = next((d.get("intelligence_timestamp") for d in dependencies if d.get("intelligence_timestamp")), None)

    if not dependencies:
        deps_message = "No dependency manifest found — CVE check was not performed."
    elif pinned_count > 0 and intel_unavail == pinned_count:
        deps_message = f"Intelligence unavailable — could not query OSV/NVD for {pinned_count} pinned package(s); {len(unresolved_deps)} unresolved."
    else:
        deps_message = (
            f"Checked {pinned_count} pinned package(s), {len(vuln_deps)} with known vulnerabilities"
            + (f", {intel_unavail} intelligence unavailable" if intel_unavail else "")
            + ("; partial intelligence (some NVD/OSV lookups failed)" if partial_intel else "")
            + (f"; {len(unsupported_eco_deps)} ecosystem not supported by the CVE check" if unsupported_eco_deps else "")
            + (f"; {len(unresolved_deps)} unresolved (add a lockfile for exact checks)" if unresolved_deps else "")
            + (f" — intelligence timestamp {intel_ts}." if intel_ts else ".")
        )

    unresolved_items = [
        {
            "manifest_file": d.get("manifest_file", ""),
            "line_number": d.get("line_number", 1),
            "ecosystem": d.get("ecosystem", ""),
            "package_name": d.get("package_name", ""),
            "package_version": d.get("package_version", ""),
            "reason": d.get("unresolved_reason") or "unpinned_range",
        }
        for d in unresolved_deps
    ]

    summary = {
        "total_findings": len(active),
        "suppressed_count": len(suppressed),
        "by_severity": {k: int(severity_counts.get(k, 0)) for k in ("critical", "high", "medium", "low", "info")},
        "by_confidence": {k: int(confidence_counts.get(k, 0)) for k in ("confirmed", "likely", "possible")},
        "by_attack_type": dict(attack_counts.most_common(20)),
        "fix_these_first": fix_first,
        "dependencies_total": len(dependencies),
        "dependencies_pinned": pinned_count,
        "dependencies_unresolved": len(unresolved_deps),
        "unresolved_items": unresolved_items,
        "vulnerable_dependencies": len(vuln_deps),
        "dependencies_status_message": deps_message,
        "intel_unavailable_count": intel_unavail,
        "needs_manual_verification": MANUAL_VERIFICATION_ITEMS,
    }
    return (
        risk_info["risk_score"],
        risk_info["risk_level"],
        risk_info["risk_grade"],
        qual_info["quality_score"],
        score_breakdown,
        summary,
    )


def _optimization_suggestions(
    avg_cc: float,
    high_cc_fns: int,
    long_fns: int,
    dup_ratio: float,
    unused_imports: int,
    unclosed_resources: int,
    missing_io: int,
) -> list[str]:
    suggestions: list[str] = []
    if unused_imports > 0:
        suggestions.append(f"Remove {unused_imports} unused import(s) to reduce dead code and attack surface.")
    if unclosed_resources > 0:
        suggestions.append(f"Wrap {unclosed_resources} open()/connect() call(s) in a `with` context manager so resources always close.")
    if missing_io > 0:
        suggestions.append(f"Add error handling (try/except OSError) around {missing_io} file I/O call(s).")
    if high_cc_fns > 0 or avg_cc > 8:
        suggestions.append(f"Reduce branching complexity ({high_cc_fns} function(s) > CC 10, average {avg_cc}).")
    if long_fns > 0:
        suggestions.append(f"Split {long_fns} long function(s) (> 50 lines) into smaller units.")
    if dup_ratio > 0.08:
        suggestions.append(f"Consolidate duplicate code ({round(dup_ratio * 100, 1)}% duplicated blocks).")
    if not suggestions:
        suggestions.append("Maintainability metrics are clean within deterministic thresholds.")
    return suggestions
