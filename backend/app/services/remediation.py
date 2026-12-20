"""Deterministic, reviewed remediation proposals, safe transforms, diffing, and non-executing validation.

NO AI is used anywhere. Every proposal comes strictly from:
1. A deterministic code transformation (verified parse-safe), OR
2. A human-reviewed remediation template from backend/app/data/remediation_templates.json.

Validation strictly uses non-executing syntax parsers (e.g., Python ast.parse).
Project tests, scripts, installers, and build commands are NEVER executed.
"""

import ast
import difflib
import os
import re
import shlex
from pathlib import Path
from typing import Any, Optional

from app.services.catalog import load_remediation_catalog

_EXT_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".php": "php",
    ".go": "go",
}


def detect_language_from_path(file_path: str) -> str:
    return _EXT_LANG.get(Path(file_path).suffix.lower(), "generic")


def _select_template(rule_id: str, cwe_ids: list[str], language: str) -> dict[str, Any]:
    templates = load_remediation_catalog().get("templates", [])
    rule_low = (rule_id or "").lower()
    cwe_set = {c.upper() for c in cwe_ids}

    # Priority 1: exact rule substring match + language
    for tpl in templates:
        tpl_lang = tpl.get("language", "generic")
        if tpl_lang not in (language, "generic"):
            continue
        for token in tpl.get("rule_match", []):
            if token.lower() in rule_low:
                return tpl

    # Priority 2: CWE match + language
    for tpl in templates:
        tpl_lang = tpl.get("language", "generic")
        if tpl_lang not in (language, "generic"):
            continue
        if cwe_set.intersection({c.upper() for c in tpl.get("cwe_ids", [])}):
            return tpl

    # Fallback: manual review template
    return templates[-1]


def _transform_python_yaml_safe_load(code: str) -> Optional[str]:
    if "yaml.load(" not in code:
        return None
    updated = re.sub(
        r"yaml\.load\(([^,)]+)(?:\s*,\s*Loader\s*=\s*yaml\.(?:UnsafeLoader|FullLoader|Loader))?\)",
        r"yaml.safe_load(\1)",
        code,
    )
    return updated if updated != code else None


def _transform_python_remove_verify_false(code: str) -> Optional[str]:
    if "verify=False" not in code and "verify = False" not in code:
        return None
    updated = re.sub(r",\s*verify\s*=\s*False\b", "", code)
    updated = re.sub(r"\bverify\s*=\s*False\s*,\s*", "", updated)
    updated = re.sub(r"\bverify\s*=\s*False\b", "verify=True", updated)
    return updated if updated != code else None


def _transform_python_flask_debug_false(code: str) -> Optional[str]:
    updated = re.sub(r"\bdebug\s*=\s*True\b", "debug=False", code)
    updated = re.sub(r'host\s*=\s*(["\'])0\.0\.0\.0\1', r'host=\g<1>127.0.0.1\g<1>', updated)
    return updated if updated != code else None


def _transform_python_weak_hash(code: str) -> Optional[str]:
    updated = re.sub(r"\bhashlib\.(?:md5|sha1)\(", "hashlib.sha256(", code)
    return updated if updated != code else None


def _transform_python_subprocess_shell_false(code: str) -> Optional[str]:
    """Safely convert subprocess.*('cmd arg', shell=True) -> subprocess.*(['cmd', 'arg'], shell=False)
    when the command is a static string literal with no shell metacharacters.
    """
    m = re.search(
        r"(subprocess\.(?:run|Popen|call|check_output)\()\s*(['\"])([^'\"]+)\2\s*,\s*shell\s*=\s*True",
        code,
    )
    if not m:
        return None
    cmd_str = m.group(3)
    if any(ch in cmd_str for ch in ("|", ";", "&", "$", "`", ">", "<", "\n")):
        return None
    try:
        parts = shlex.split(cmd_str)
    except ValueError:
        return None
    if not parts:
        return None
    arg_list = repr(parts)
    replacement = f"{m.group(1)}{arg_list}, shell=False"
    return code[: m.start()] + replacement + code[m.end() :]


def _transform_js_tls(code: str) -> Optional[str]:
    updated = re.sub(r"\brejectUnauthorized\s*:\s*false\b", "rejectUnauthorized: true", code)
    return updated if updated != code else None


def _transform_js_weak_hash(code: str) -> Optional[str]:
    updated = re.sub(
        r"""crypto\.createHash\(\s*(['"])(?:md5|sha1)\1\s*\)""",
        r'crypto.createHash("sha256")',
        code,
    )
    return updated if updated != code else None


def _transform_go_tls(code: str) -> Optional[str]:
    updated = re.sub(r"\bInsecureSkipVerify\s*:\s*true\b", "InsecureSkipVerify: false", code)
    return updated if updated != code else None


_TRANSFORMERS = {
    "py-yaml-safe-load": _transform_python_yaml_safe_load,
    "py-remove-verify-false": _transform_python_remove_verify_false,
    "py-flask-debug-false": _transform_python_flask_debug_false,
    "py-weak-hash-sha256": _transform_python_weak_hash,
    "py-subprocess-shell-false": _transform_python_subprocess_shell_false,
    "js-tls-reject-unauthorized": _transform_js_tls,
    "js-weak-hash-sha256": _transform_js_weak_hash,
    "go-tls-skip-verify-false": _transform_go_tls,
}


def validate_syntax_non_executing(code: str, language: str) -> tuple[str, str]:
    """Validate proposed code syntax strictly without executing anything."""
    if language == "python":
        try:
            ast.parse(code)
            return "passed", "Python ast.parse() syntax check passed (code was NOT executed)."
        except SyntaxError as exc:
            return "failed", f"Python syntax error at line {exc.lineno}: {exc.msg}"
    if language in ("javascript", "typescript", "go", "java", "php"):
        # Lightweight non-executing balanced delimiter check for non-Python snippets
        stack: list[str] = []
        pairs = {"(": ")", "[": "]", "{": "}"}
        in_str: Optional[str] = None
        escaped = False
        for ch in code:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if in_str:
                if ch == in_str:
                    in_str = None
                continue
            if ch in ("'", '"'):
                in_str = ch
            elif ch in pairs:
                stack.append(pairs[ch])
            elif ch in (")", "]", "}"):
                if not stack or stack.pop() != ch:
                    return "failed", f"Unbalanced delimiter '{ch}' detected during non-executing syntax check."
        if stack:
            return "failed", "Unclosed delimiter detected during non-executing syntax check."
        return "passed", f"Non-executing structural syntax check passed for {language} (project tests/builds NOT executed)."
    return "skipped", "No non-executing syntax parser configured for this file type."


def build_unified_diff(original: str, proposed: str, file_path: str) -> str:
    diff_lines = difflib.unified_diff(
        original.splitlines(keepends=True),
        proposed.splitlines(keepends=True),
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        lineterm="",
    )
    return "\n".join(line.rstrip("\n") for line in diff_lines)


def generate_remediation_proposal(
    rule_id: str,
    cwe_ids: list[str],
    file_path: str,
    original_code: str,
    is_secret: bool = False,
) -> dict[str, Any]:
    """Generate a deterministic proposal from reviewed templates/transforms."""
    language = detect_language_from_path(file_path)
    if is_secret:
        tpl = _select_template("gitleaks", ["CWE-798"], "generic")
        proposed = tpl.get("guidance_snippet", "")
        return {
            "template_id": tpl["template_id"],
            "language": language,
            "strategy": "template_guidance",
            "manual_fix_required": True,
            "original_code": original_code,
            "proposed_code": proposed,
            "unified_diff": build_unified_diff(original_code, proposed, file_path),
            "explanation": tpl["explanation"],
            "validation_status": "skipped",
            "validation_details": "Secrets require manual removal, environment configuration, and provider-side rotation.",
        }

    tpl = _select_template(rule_id, cwe_ids, language)
    tid = tpl["template_id"]
    transformer = _TRANSFORMERS.get(tid)

    if transformer is not None:
        transformed = transformer(original_code)
        if transformed is not None:
            val_status, val_details = validate_syntax_non_executing(transformed, language)
            return {
                "template_id": tid,
                "language": language,
                "strategy": "deterministic_transform",
                "manual_fix_required": False,
                "original_code": original_code,
                "proposed_code": transformed,
                "unified_diff": build_unified_diff(original_code, transformed, file_path),
                "explanation": (
                    tpl["explanation"]
                    + " Note: automated static validation only parses syntax; project tests and runtime code are never executed."
                ),
                "validation_status": val_status,
                "validation_details": val_details,
            }

    # Guidance-only template when no safe deterministic transform applies
    guidance = tpl.get("guidance_snippet", "")
    return {
        "template_id": tid,
        "language": language,
        "strategy": tpl.get("strategy", "manual_required"),
        "manual_fix_required": True,
        "original_code": original_code,
        "proposed_code": guidance,
        "unified_diff": build_unified_diff(original_code, guidance, file_path),
        "explanation": tpl["explanation"],
        "validation_status": "skipped",
        "validation_details": "Manual fix required; template guidance provided for review.",
    }


def write_backup_and_patched_copy(
    backups_dir: Path,
    scan_id: str,
    proposal_id: str,
    file_path: str,
    original_code: str,
    proposed_code: str,
) -> tuple[str, str]:
    """Store an immutable backup of the original snippet and a patched copy without mutating originals."""
    safe_rel = os.path.basename(file_path.replace("\\", "/")) or "snippet.txt"
    backup_folder = backups_dir / scan_id / proposal_id
    backup_folder.mkdir(parents=True, exist_ok=True)
    backup_file = backup_folder / f"{safe_rel}.orig.bak"
    patched_file = backup_folder / f"{safe_rel}.patched"
    backup_file.write_text(original_code, encoding="utf-8")
    patched_file.write_text(proposed_code, encoding="utf-8")
    return str(backup_file), str(patched_file)


def compare_scan_findings(
    baseline_findings: list[dict[str, Any]],
    rescan_findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare baseline and re-scan findings by canonical fingerprint.

    NEVER claims a vulnerability is fully fixed based only on static analysis.
    """
    base_map = {f["fingerprint"]: f for f in baseline_findings}
    new_map = {f["fingerprint"]: f for f in rescan_findings}

    resolved_fps = set(base_map) - set(new_map)
    still_present_fps = set(base_map) & set(new_map)
    new_fps = set(new_map) - set(base_map)

    return {
        "disclaimer": (
            "Static re-scan comparison only: 'no longer detected by the current rules' does not "
            "guarantee a vulnerability is completely eliminated. Perform manual review and testing."
        ),
        "no_longer_detected_count": len(resolved_fps),
        "still_present_count": len(still_present_fps),
        "new_findings_count": len(new_fps),
        "no_longer_detected": [
            {"fingerprint": fp, "rule_id": base_map[fp]["rule_id"], "file_path": base_map[fp]["file_path"], "start_line": base_map[fp]["start_line"]}
            for fp in sorted(resolved_fps)
        ],
        "still_present": [
            {"fingerprint": fp, "rule_id": new_map[fp]["rule_id"], "file_path": new_map[fp]["file_path"], "start_line": new_map[fp]["start_line"]}
            for fp in sorted(still_present_fps)
        ],
        "new_findings": [
            {"fingerprint": fp, "rule_id": new_map[fp]["rule_id"], "file_path": new_map[fp]["file_path"], "start_line": new_map[fp]["start_line"]}
            for fp in sorted(new_fps)
        ],
    }
