"""Deterministic offline tool runners (Semgrep taint + AST, Bandit, Gitleaks, ESLint security).

- Zero network access, zero code execution.
- Returns BOTH raw findings AND explicit per-tool status records (`ran`, `failed`, `skipped`, `timed_out`).
- Extracts Semgrep `dataflow_trace` (source -> intermediate -> sink) for taint-mode findings.
- Masks secret values (first 4 characters only) before leaving the scanner.
- Captures exact vulnerable line(s) + at most 2 lines of context (never unrelated surrounding code).
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

RULES_DIR = Path(__file__).parent / "rules"
RULE_PACK_VERSION = "6.0.0"

_SECRET_MASK_PATTERNS = [
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
]

# Bandit B401-B415 are import-only blacklist checks — noisy, never real vulnerabilities alone.
BANDIT_IMPORT_ONLY_IDS = frozenset({f"B{i}" for i in range(401, 416)})


def mask_secret_value(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) <= 4:
        return "****"
    return f"{cleaned[:4]}***REDACTED***"


_QUOTED_SECRET_RE = re.compile(r"""(["'])([^"'\r\n]{4,})\1""")
_ENV_LOOKUP_RE = re.compile(r"(?i)\b(?:process\.env|os\.environ|os\.getenv|getenv\(|System\.getenv|ENV\[)\b")


def mask_secret_preserving_name(line: str) -> str:
    """Mask ONLY the secret literal value, preserving declaration keyword & variable/property name.

    Example: `const DB_PASSWORD = "Sup3rSecretValue"` -> `const DB_PASSWORD = "Sup3***"`
    """
    text = (line or "").strip()
    if _QUOTED_SECRET_RE.search(text):
        def _repl(m: re.Match[str]) -> str:
            q, val = m.group(1), m.group(2)
            shown = val[:4] if len(val) > 4 else ""
            return f"{q}{shown}***{q}"
        if "=" in text:
            lhs, rhs = text.split("=", 1)
            return f"{lhs}={_QUOTED_SECRET_RE.sub(_repl, rhs, count=1)}"
        if ":" in text:
            lhs, rhs = text.split(":", 1)
            return f"{lhs}:{_QUOTED_SECRET_RE.sub(_repl, rhs, count=1)}"
        return _QUOTED_SECRET_RE.sub(_repl, text, count=1)
    return mask_secret_value(text)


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
_HEX_SECRET_RE = re.compile(r"^[0-9a-fA-F]{16,}$")


def compute_secret_metrics(raw_line_or_val: str) -> dict[str, Any]:
    """Measure entropy & placeholder status INSIDE the scanner BEFORE masking (never leaks raw secret)."""
    import math
    from collections import Counter

    m = _QUOTED_SECRET_RE.search(raw_line_or_val or "")
    candidate = m.group(2).strip() if m else (raw_line_or_val or "").strip()
    length = len(candidate)
    if length == 0:
        return {"is_placeholder": True, "placeholder_rule": "empty string", "length": 0, "bpc": 0.0, "total_bits": 0.0, "is_low_entropy": True, "is_hex": False}
    counts = Counter(candidate)
    bpc = round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 2)
    total_bits = round(bpc * length, 1)

    has_upper = any(c.isupper() for c in candidate)
    has_lower = any(c.islower() for c in candidate)
    has_digit = any(c.isdigit() for c in candidate)
    has_sym = any(not c.isalnum() for c in candidate)
    char_classes = sum((has_upper, has_lower, has_digit, has_sym))

    if candidate.lower() in _EXACT_PLACEHOLDER_WORDS:
        return {"is_placeholder": True, "placeholder_rule": f"exact placeholder word '{candidate.lower()}'", "length": length, "bpc": bpc, "total_bits": total_bits, "is_low_entropy": False, "is_hex": False}
    for label, pat in _PLACEHOLDER_PATTERNS:
        if pat.match(candidate):
            return {"is_placeholder": True, "placeholder_rule": label, "length": length, "bpc": bpc, "total_bits": total_bits, "is_low_entropy": False, "is_hex": False}

    is_hex = bool(_HEX_SECRET_RE.match(candidate)) and bpc >= 2.5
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


def _is_non_secret_label_or_env(line: str) -> bool:
    """Exclude env lookups, pure numeric constants, and human UI labels containing spaces."""
    if _ENV_LOOKUP_RE.search(line):
        return True
    m = _QUOTED_SECRET_RE.search(line)
    if m:
        val = m.group(2).strip()
        if val.isdigit():
            return True
        if val.count(" ") >= 2:
            return True
    return False


_SINK_PATTERNS_BY_CWE: dict[str, re.Pattern[str]] = {
    "CWE-330": re.compile(r"\b(?:Math\.random|random\.\w+|mt_rand|rand)\s*\("),
    "CWE-94": re.compile(r"\b(?:eval|exec|compile|new\s+Function|vm\.runIn\w+|setTimeout|setInterval)\s*\("),
    "CWE-502": re.compile(r"\b(?:pickle\.loads?|marshal\.loads?|dill\.loads?|jsonpickle\.decode|unserialize|yaml\.load|readObject)\s*\("),
    "CWE-328": re.compile(r"\b(?:hashlib\.(?:md5|sha1)|createHash|md5|sha1)\s*\("),
    "CWE-916": re.compile(r"\b(?:hashlib\.(?:md5|sha1)|createHash|md5\.Sum|sha1\.Sum|md5\.New|sha1\.New|md5|sha1)\s*\("),
    "CWE-98": re.compile(r"\b(?:include|include_once|require|require_once)\b"),
}


def _refine_sink_line(full_path: Path, start_line: int, end_line: int, cwe_list: list[str]) -> int:
    """Point start_line strictly at the sink statement line, never an enclosing function/def header."""
    if end_line <= start_line or not full_path.is_file():
        return start_line
    try:
        lines = full_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return start_line
    s = max(1, start_line)
    e = min(len(lines), end_line)
    for cwe in cwe_list:
        pat = _SINK_PATTERNS_BY_CWE.get(cwe.upper())
        if not pat:
            continue
        for ln in range(s, e + 1):
            if pat.search(lines[ln - 1]):
                return ln
    return start_line


def sanitize_snippet(snippet: str, is_secret: bool = False) -> str:
    text = snippet.strip()
    if is_secret:
        return mask_secret_preserving_name(text)
    for pat in _SECRET_MASK_PATTERNS:
        text = pat.sub(lambda m: mask_secret_value(m.group(0)), text)
    if len(text) > 700:
        text = text[:700] + "..."
    return text


def extract_context_snippet(
    file_path: Path,
    start_line: int,
    end_line: int,
    context_lines: int = 2,
    is_secret: bool = False,
) -> tuple[str, str]:
    """Return (exact_evidence, evidence_with_max_2_lines_context)."""
    try:
        all_lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return "", ""
    if not all_lines:
        return "", ""
    s_idx = max(0, start_line - 1)
    e_idx = min(len(all_lines), max(start_line, end_line))
    exact = "\n".join(all_lines[s_idx:e_idx])
    ctx_s = max(0, s_idx - context_lines)
    ctx_e = min(len(all_lines), e_idx + context_lines)
    numbered = []
    for idx in range(ctx_s, ctx_e):
        line_text = mask_secret_preserving_name(all_lines[idx]) if is_secret and s_idx <= idx < e_idx else all_lines[idx]
        if not is_secret:
            for pat in _SECRET_MASK_PATTERNS:
                line_text = pat.sub(lambda m: mask_secret_value(m.group(0)), line_text)
        numbered.append(f"{idx + 1}: {line_text}")
    return sanitize_snippet(exact, is_secret=is_secret), "\n".join(numbered)[:1200]


def _python_enclosing_scope(file_path: Path, line_no: int) -> str:
    """Return canonical enclosing function/class span (e.g., 'fn:hash_password:63-64') via Python AST."""
    import ast
    try:
        tree = ast.parse(file_path.read_text(encoding="utf-8", errors="ignore"))
    except (SyntaxError, OSError):
        return ""
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            s = getattr(node, "lineno", 0)
            e = getattr(node, "end_lineno", s) or s
            if s <= line_no <= e:
                span = e - s
                if best is None or span < best[0]:
                    best = (span, f"{'fn' if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else 'cls'}:{node.name}:{s}-{e}")
    return best[1] if best else ""


def _rel(path_str: str, root: Path) -> str:
    try:
        return str(Path(path_str).resolve().relative_to(root.resolve())).replace("\\", "/")
    except ValueError:
        return path_str.replace("\\", "/").lstrip("/")


def _run_cmd(cmd: list[str], cwd: Path, timeout: int) -> tuple[subprocess.CompletedProcess[str] | None, str | None]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp/scanner_home"),
        "LANG": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "NO_PROXY": "*",
    }
    try:
        Path(env["HOME"]).mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc, None
    except subprocess.TimeoutExpired:
        return None, "timed_out"
    except FileNotFoundError:
        return None, "missing_binary"
    except OSError as exc:
        return None, f"os_error:{exc.__class__.__name__}"


def get_tool_versions() -> dict[str, str]:
    versions: dict[str, str] = {"codeshield_rule_pack": RULE_PACK_VERSION}
    for name, args in (
        ("semgrep", ["semgrep", "--version"]),
        ("bandit", ["bandit", "--version"]),
        ("gitleaks", ["gitleaks", "version"]),
    ):
        if shutil.which(args[0]):
            proc, err = _run_cmd(args, Path("/tmp"), timeout=15)
            if proc and proc.returncode == 0 and proc.stdout.strip():
                versions[name] = proc.stdout.strip().splitlines()[0][:64]
            elif err:
                versions[name] = f"unavailable ({err})"
    eslint_bin = Path("/opt/eslint/node_modules/.bin/eslint")
    if eslint_bin.exists():
        proc, _ = _run_cmd([str(eslint_bin), "--version"], Path("/tmp"), timeout=10)
        if proc and proc.returncode == 0 and proc.stdout.strip():
            versions["eslint"] = proc.stdout.strip().splitlines()[0][:64]
    return versions


def _extract_taint_loc(loc_node: Any, target_dir: Path, role: str) -> dict[str, Any] | None:
    if not isinstance(loc_node, list) or len(loc_node) < 2:
        return None
    meta = loc_node[0] if isinstance(loc_node[0], dict) else {}
    # Semgrep emits ["CliLoc", [{"path": ..., "start": {"line": ...}}, "code"]]
    if loc_node[0] == "CliLoc" and isinstance(loc_node[1], list) and len(loc_node[1]) == 2:
        loc_info = loc_node[1][0]
        content = str(loc_node[1][1])
        return {
            "role": role,
            "file_path": _rel(str(loc_info.get("path", "")), target_dir),
            "line": int(loc_info.get("start", {}).get("line", 1)),
            "content": sanitize_snippet(content),
        }
    if loc_node[0] == "CliCall" and isinstance(loc_node[1], list) and loc_node[1]:
        return _extract_taint_loc(loc_node[1][0], target_dir, role)
    return None


def _parse_dataflow_trace(trace_obj: Any, target_dir: Path) -> list[dict[str, Any]]:
    if not isinstance(trace_obj, dict):
        return []
    steps: list[dict[str, Any]] = []
    src = _extract_taint_loc(trace_obj.get("taint_source"), target_dir, "source")
    if src:
        steps.append(src)
    for ivar in trace_obj.get("intermediate_vars", []) or []:
        if isinstance(ivar, dict) and isinstance(ivar.get("location"), dict):
            loc = ivar["location"]
            steps.append({
                "role": "intermediate",
                "file_path": _rel(str(loc.get("path", "")), target_dir),
                "line": int(loc.get("start", {}).get("line", 1)),
                "content": sanitize_snippet(str(ivar.get("content", ""))),
            })
    sink = _extract_taint_loc(trace_obj.get("taint_sink"), target_dir, "sink")
    if sink:
        steps.append(sink)
    return steps


_TAINT_SRC_LINE_RE = re.compile(
    r"(?:"
    r"request\.(?:args|form|values|json|data|headers|cookies|files|get_json|get_data)\b"
    r"|req\.(?:query|body|params|headers|cookies)\b"
    r"|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|getallheaders\("
    r"|r\.URL\.Query\(\)|r\.FormValue\(|r\.PostFormValue\(|r\.Header\.Get\(|r\.Cookie\("
    r"|\bc\.(?:Query|Param|PostForm)\("
    r"|getParameter\("
    r")"
)
_HANDLER_START_RE = re.compile(
    r"(?:^\s*(?:app|router)\.(?:get|post|put|delete|patch|use|all)\s*\("
    r"|^\s*(?:async\s+)?function\s+\w+\s*\("
    r"|^\s*func\s+\w+"
    r"|^\s*(?:public|private|protected)\s+\w+)"
)
_IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b")
_STOP_IDENTS = frozenset({
    "const", "let", "var", "return", "res", "req", "request", "send", "status", "type",
    "json", "text", "plain", "utf8", "fs", "readFileSync", "readFile", "path", "join",
    "resolve", "exec", "execSync", "redirect", "open", "requests", "get", "post", "http",
    "true", "false", "null", "undefined", "None", "True", "False", "err", "out", "self",
    "render_template_string", "subprocess", "run", "shell", "timeout", "new", "String",
})


def _find_enclosing_bounds(full_path: Path, lines: list[str], sink_line: int) -> tuple[int, int]:
    """Return 1-indexed inclusive (fn_start, fn_end) for the enclosing handler/function."""
    total = len(lines)
    if full_path.suffix.lower() == ".py":
        import ast
        try:
            tree = ast.parse("\n".join(lines))
            best_span = 10**9
            bounds = (1, total)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    s = getattr(node, "lineno", 1)
                    e = getattr(node, "end_lineno", s) or s
                    if s <= sink_line <= e and (e - s) < best_span:
                        best_span = e - s
                        bounds = (s, e)
            return bounds
        except SyntaxError:
            pass

    fn_start = 1
    for ln in range(sink_line, 0, -1):
        if _HANDLER_START_RE.search(lines[ln - 1]):
            fn_start = ln
            break
    fn_end = total
    for ln in range(sink_line + 1, total + 1):
        if _HANDLER_START_RE.search(lines[ln - 1]):
            fn_end = ln - 1
            break
    return fn_start, fn_end


def _verify_dataflow_trace(
    steps: list[dict[str, Any]],
    rel_path: str,
    lines: list[str],
    fn_start: int,
    fn_end: int,
) -> bool:
    """Strictly verify every trace step lies inside enclosing function and matches real taint text."""
    if not steps:
        return False
    has_src = False
    for st in steps:
        ln = int(st.get("line", 0))
        if st.get("file_path") != rel_path or not (fn_start <= ln <= fn_end) or not (1 <= ln <= len(lines)):
            return False
        role = st.get("role", "")
        if role in ("source", "source_and_sink"):
            if not _TAINT_SRC_LINE_RE.search(lines[ln - 1]):
                return False
            has_src = True
    return has_src


def _build_local_dataflow_trace(full_path: Path, rel_path: str, sink_line: int) -> list[dict[str, Any]]:
    """Verified backward-slice data-flow trace strictly within the sink's enclosing function/handler."""
    try:
        lines = full_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    if not lines or sink_line < 1 or sink_line > len(lines):
        return []

    fn_start, fn_end = _find_enclosing_bounds(full_path, lines, sink_line)
    sink_text = lines[sink_line - 1]

    if _TAINT_SRC_LINE_RE.search(sink_text):
        single = [{
            "role": "source_and_sink",
            "file_path": rel_path,
            "line": sink_line,
            "content": sanitize_snippet(sink_text),
        }]
        return single if _verify_dataflow_trace(single, rel_path, lines, fn_start, fn_end) else []

    needed_vars: set[str] = {
        tok for tok in _IDENT_RE.findall(sink_text) if tok not in _STOP_IDENTS and len(tok) >= 1
    }
    assign_re = re.compile(r"^\s*(?:(?:const|let|var|my|local)\s+|\$)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*(.+)$")
    rev_steps: list[dict[str, Any]] = [{
        "role": "sink",
        "file_path": rel_path,
        "line": sink_line,
        "content": sanitize_snippet(sink_text),
    }]

    found_source = False
    for ln in range(sink_line - 1, fn_start - 1, -1):
        raw = lines[ln - 1]
        m = assign_re.match(raw)
        if not m:
            continue
        lhs = m.group(1)
        rhs = m.group(2)
        if lhs not in needed_vars:
            continue
        is_src = bool(_TAINT_SRC_LINE_RE.search(rhs))
        rev_steps.append({
            "role": "source" if is_src else "intermediate",
            "file_path": rel_path,
            "line": ln,
            "content": sanitize_snippet(raw),
        })
        if is_src:
            found_source = True
            break
        needed_vars.discard(lhs)
        for tok in _IDENT_RE.findall(rhs):
            if tok not in _STOP_IDENTS:
                needed_vars.add(tok)

    if not found_source:
        return []
    steps = list(reversed(rev_steps))
    return steps if _verify_dataflow_trace(steps, rel_path, lines, fn_start, fn_end) else []


def run_semgrep(target_dir: Path, timeout: int, detected_langs: list[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    required = any(l in ("Python", "JavaScript", "TypeScript", "Java", "PHP", "Go") for l in detected_langs)
    if not detected_langs:
        return [], {"tool": "semgrep", "status": "skipped", "reason": "No supported source languages detected.", "version": "", "findings_count": 0, "required": False}
    if not shutil.which("semgrep"):
        return [], {"tool": "semgrep", "status": "failed", "reason": "Semgrep binary is not installed.", "version": "", "findings_count": 0, "required": required}

    configs = [
        RULES_DIR / "codeshield-taint.yml",
        RULES_DIR / "codeshield.yml",
        RULES_DIR / "codeshield-v4.yml",
        RULES_DIR / "codeshield-v6.yml",
    ]
    existing_configs = [str(c) for c in configs if c.exists()]
    if not existing_configs:
        return [], {"tool": "semgrep", "status": "failed", "reason": "Bundled Semgrep rule packs are missing.", "version": "", "findings_count": 0, "required": required}

    cmd = [
        "semgrep", "scan", "--json", "--dataflow-traces",
        "--no-git-ignore", "--metrics", "off", "--disable-version-check",
        "--timeout", "15", "--max-target-bytes", "2097152",
    ]
    for c in existing_configs:
        cmd.extend(["--config", c])
    cmd.append(str(target_dir))

    proc, err = _run_cmd(cmd, target_dir, timeout=timeout)
    if err == "timed_out":
        return [], {"tool": "semgrep", "status": "timed_out", "reason": f"Semgrep exceeded {timeout}s timeout.", "version": "", "findings_count": 0, "required": required}
    if err or proc is None:
        return [], {"tool": "semgrep", "status": "failed", "reason": f"Semgrep failed to launch ({err}).", "version": "", "findings_count": 0, "required": required}
    if not proc.stdout.strip():
        reason = (proc.stderr or "Semgrep exited with empty output.").strip().splitlines()[-1][:200]
        return [], {"tool": "semgrep", "status": "failed", "reason": reason, "version": "", "findings_count": 0, "required": required}

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [], {"tool": "semgrep", "status": "failed", "reason": "Semgrep produced invalid JSON output.", "version": "", "findings_count": 0, "required": required}

    version = str(data.get("version", ""))
    findings: list[dict[str, Any]] = []
    for item in data.get("results", []):
        extra = item.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        is_secret = bool(meta.get("is_secret", False))
        rule_id = str(item.get("check_id", "semgrep.unknown"))
        # Strip temporary filesystem prefix from check_id when Semgrep prepends path segments
        if "codeshield." in rule_id:
            rule_id = rule_id[rule_id.index("codeshield."):]

        cwe_list = [str(c) for c in meta.get("cwe", []) if str(c).startswith("CWE-")]
        raw_start = int(item.get("start", {}).get("line", 1))
        raw_end = int(item.get("end", {}).get("line", raw_start))
        full_path = Path(str(item.get("path", "")))

        start_line = _refine_sink_line(full_path, raw_start, raw_end, cwe_list)
        end_line = start_line if start_line != raw_start else raw_end

        secret_metrics: dict[str, Any] | None = None
        if is_secret and full_path.is_file():
            try:
                sec_lines = full_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                raw_sec_line = sec_lines[start_line - 1] if 1 <= start_line <= len(sec_lines) else ""
            except OSError:
                raw_sec_line = ""
            if raw_sec_line and _is_non_secret_label_or_env(raw_sec_line):
                continue
            if raw_sec_line:
                secret_metrics = compute_secret_metrics(raw_sec_line)

        exact_ev, ctx_ev = extract_context_snippet(full_path, start_line, end_line, context_lines=2, is_secret=is_secret)
        if not exact_ev:
            exact_ev = sanitize_snippet(str(extra.get("lines", "") or ""), is_secret=is_secret)
            ctx_ev = exact_ev
        if not exact_ev:
            continue

        rel_path = _rel(str(full_path), target_dir)
        is_taint_rule = rule_id.startswith("codeshield.taint.")
        trace = _parse_dataflow_trace(extra.get("dataflow_trace"), target_dir)
        if not trace and is_taint_rule:
            trace = _build_local_dataflow_trace(full_path, rel_path, start_line)

        has_taint_proof = bool(trace)
        trace_unverified = is_taint_rule and not has_taint_proof

        # Include exact line of the sink AND enclosing Python function scope for cross-tool AST correlation
        enclosing_span = ""
        if full_path.suffix == ".py" and full_path.is_file():
            enclosing_span = _python_enclosing_scope(full_path, start_line)

        findings.append({
            "rule_id": rule_id,
            "tool": "semgrep",
            "file_path": _rel(str(item.get("path", "")), target_dir),
            "start_line": start_line,
            "end_line": end_line,
            "enclosing_scope": enclosing_span,
            "evidence": exact_ev,
            "evidence_context": ctx_ev,
            "severity_raw": str(extra.get("severity", "WARNING")).upper(),
            "impact_class": str(meta.get("impact_class", "")),
            "confidence": "confirmed" if has_taint_proof else ("likely" if trace_unverified else str(meta.get("confidence", "possible")).lower()),
            "has_taint_proof": has_taint_proof,
            "trace_unverified": trace_unverified,
            "dataflow_trace": trace,
            "attack_type": str(meta.get("attack_type", "Security Issue")),
            "message": str(extra.get("message", "")),
            "cwe_ids": cwe_list,
            "is_secret": is_secret,
            "secret_metrics": secret_metrics,
        })

    return findings, {
        "tool": "semgrep",
        "status": "ran",
        "reason": "Completed offline with custom taint-mode and AST rules.",
        "version": version,
        "findings_count": len(findings),
        "required": required,
    }


def run_bandit(target_dir: Path, timeout: int, detected_langs: list[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    has_py = "Python" in detected_langs or any(target_dir.rglob("*.py"))
    if not has_py:
        return [], {"tool": "bandit", "status": "skipped", "reason": "No Python files detected.", "version": "", "findings_count": 0, "required": False}
    if not shutil.which("bandit"):
        return [], {"tool": "bandit", "status": "failed", "reason": "Bandit binary is not installed.", "version": "", "findings_count": 0, "required": True}

    cmd = ["bandit", "-r", str(target_dir), "-f", "json", "-q"]
    proc, err = _run_cmd(cmd, target_dir, timeout=timeout)
    if err == "timed_out":
        return [], {"tool": "bandit", "status": "timed_out", "reason": f"Bandit exceeded {timeout}s timeout.", "version": "", "findings_count": 0, "required": False}
    if err or proc is None:
        return [], {"tool": "bandit", "status": "failed", "reason": f"Bandit failed ({err}).", "version": "", "findings_count": 0, "required": False}
    if not proc.stdout.strip():
        return [], {"tool": "bandit", "status": "failed", "reason": "Bandit produced empty output.", "version": "", "findings_count": 0, "required": False}

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [], {"tool": "bandit", "status": "failed", "reason": "Bandit produced invalid JSON.", "version": "", "findings_count": 0, "required": False}

    # Explicit impact class mapping for common Bandit rules so we never copy raw Bandit severities
    bandit_impact = {
        "B101": "info_note",           # assert
        "B104": "debug_bind_all",      # hardcoded_bind_all_interfaces (0.0.0.0)
        "B105": "hardcoded_secret",    # hardcoded_password_string
        "B106": "hardcoded_secret",    # hardcoded_password_funcarg
        "B107": "hardcoded_secret",    # hardcoded_password_default
        "B108": "minor_hardening",     # tmp file
        "B110": "minor_hardening",     # try_except_pass
        "B113": "missing_timeout",     # request_without_timeout -> Low!
        "B201": "debug_mode",          # flask_debug_true
        "B301": "rce_deserialization", # pickle
        "B303": "weak_crypto",         # md5/sha1
        "B307": "rce_code",            # eval
        "B310": "ssrf",                # urllib urlopen
        "B324": "weak_crypto",         # hashlib md5/sha1
        "B501": "insecure_config",     # request_with_no_cert_validation
        "B506": "rce_deserialization", # yaml.load
        "B602": "rce_command",         # subprocess_popen_with_shell_equals_true
        "B605": "rce_command",         # start_process_with_a_shell
        "B608": "sql_injection",       # hardcoded_sql_expressions
    }

    findings: list[dict[str, Any]] = []
    for item in data.get("results", []):
        test_id = str(item.get("test_id", "B000"))
        # Suppress import-only rules (B401-B415) completely from active findings!
        if test_id in BANDIT_IMPORT_ONLY_IDS:
            continue

        start_line = int(item.get("line_number", 1))
        line_range = item.get("line_range") or [start_line]
        end_line = int(max(line_range))
        full_path = Path(str(item.get("filename", "")))
        is_secret = test_id in ("B105", "B106", "B107")
        exact_ev, ctx_ev = extract_context_snippet(full_path, start_line, end_line, context_lines=2, is_secret=is_secret)
        if not exact_ev:
            exact_ev = sanitize_snippet(str(item.get("code", "") or ""), is_secret=is_secret)
            ctx_ev = exact_ev
        if not exact_ev:
            continue

        # Suppress Bandit B603 false positive when shell=False (or default omitted shell) is used with a list literal
        if test_id == "B603" and "shell=True" not in exact_ev and "shell=True" not in ctx_ev:
            if "[" in exact_ev or "shell=False" in exact_ev:
                continue

        cwe_obj = item.get("issue_cwe") or {}
        cwe_ids = [f"CWE-{cwe_obj['id']}"] if isinstance(cwe_obj, dict) and cwe_obj.get("id") else []
        if test_id == "B113" and not cwe_ids:
            cwe_ids = ["CWE-400"]
        if test_id == "B101":
            # Tag assert-used cleanly as CWE-617 / info_note (never generic fallback text!)
            cwe_ids = ["CWE-617"]
        if test_id == "B201":
            # Bandit tags B201 as CWE-94; Flask debug mode belongs cleanly under CWE-489
            cwe_ids = ["CWE-489"]
        if test_id == "B104":
            # Bandit tags B104 as CWE-605 (multiple binds); binding to 0.0.0.0 is CWE-1327
            cwe_ids = ["CWE-1327"]

        enclosing_span = _python_enclosing_scope(full_path, start_line) if full_path.suffix == ".py" and full_path.is_file() else ""
        conf_raw = str(item.get("issue_confidence", "MEDIUM")).upper()
        findings.append({
            "rule_id": f"bandit.{test_id}",
            "tool": "bandit",
            "file_path": _rel(str(item.get("filename", "")), target_dir),
            "start_line": start_line,
            "end_line": end_line,
            "enclosing_scope": enclosing_span,
            "evidence": exact_ev,
            "evidence_context": ctx_ev,
            "severity_raw": str(item.get("issue_severity", "MEDIUM")).upper(),
            "impact_class": bandit_impact.get(test_id, "insecure_config"),
            "confidence": "likely" if conf_raw == "HIGH" else "possible",
            "has_taint_proof": False,
            "dataflow_trace": [],
            "attack_type": str(item.get("test_name", "Security Issue")).replace("_", " ").title(),
            "message": str(item.get("issue_text", "")),
            "cwe_ids": cwe_ids,
            "is_secret": is_secret,
        })

    return findings, {
        "tool": "bandit",
        "status": "ran",
        "reason": "Completed (import-only B401-B415 noise suppressed).",
        "version": "",
        "findings_count": len(findings),
        "required": False,
    }


def run_gitleaks(target_dir: Path, timeout: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not shutil.which("gitleaks"):
        return [], {"tool": "gitleaks", "status": "failed", "reason": "Gitleaks binary is not installed.", "version": "", "findings_count": 0, "required": True}
    config = RULES_DIR / "gitleaks.toml"
    report_path = Path("/tmp") / f"gitleaks_{os.getpid()}.json"
    cmd = [
        "gitleaks", "detect",
        "--source", str(target_dir),
        "--no-git",
        "--config", str(config),
        "--report-format", "json",
        "--report-path", str(report_path),
        "--exit-code", "0",
    ]
    proc, err = _run_cmd(cmd, target_dir, timeout=timeout)
    if err == "timed_out":
        report_path.unlink(missing_ok=True)
        return [], {"tool": "gitleaks", "status": "timed_out", "reason": f"Gitleaks exceeded {timeout}s timeout.", "version": "", "findings_count": 0, "required": False}
    if err or proc is None or not report_path.exists():
        report_path.unlink(missing_ok=True)
        return [], {"tool": "gitleaks", "status": "failed", "reason": f"Gitleaks failed ({err or 'no report generated'}).", "version": "", "findings_count": 0, "required": False}

    try:
        raw = json.loads(report_path.read_text(encoding="utf-8", errors="ignore") or "[]")
    except json.JSONDecodeError:
        raw = []
    finally:
        report_path.unlink(missing_ok=True)

    findings: list[dict[str, Any]] = []
    for item in raw if isinstance(raw, list) else []:
        secret = str(item.get("Secret", "") or item.get("Match", ""))
        rule_id = str(item.get("RuleID", "generic-secret"))
        is_exact_provider = any(
            p in rule_id for p in ("github", "aws", "slack", "stripe", "google", "private-key")
        )
        start_line = int(item.get("StartLine", 1))
        end_line = int(item.get("EndLine", start_line))
        full_src = Path(str(item.get("File", "")))
        masked = mask_secret_value(secret)
        gl_metrics = compute_secret_metrics(secret)
        if full_src.is_file():
            try:
                src_lines = full_src.read_text(encoding="utf-8", errors="ignore").splitlines()
                if 1 <= start_line <= len(src_lines):
                    raw_line = src_lines[start_line - 1]
                    if _is_non_secret_label_or_env(raw_line):
                        continue
                    masked = mask_secret_preserving_name(raw_line)
                    gl_metrics = compute_secret_metrics(raw_line)
            except OSError:
                pass
        findings.append({
            "rule_id": f"gitleaks.{rule_id}",
            "tool": "gitleaks",
            "file_path": _rel(str(item.get("File", "")), target_dir),
            "start_line": start_line,
            "end_line": end_line,
            "evidence": masked,
            "evidence_context": f"{start_line}: {masked}",
            "severity_raw": "CRITICAL" if is_exact_provider else "HIGH",
            "impact_class": "hardcoded_secret",
            "confidence": "confirmed" if is_exact_provider else "likely",
            "has_taint_proof": False,
            "dataflow_trace": [],
            "attack_type": "Hardcoded Secret",
            "message": str(item.get("Description", "Hardcoded secret pattern matched.")),
            "cwe_ids": ["CWE-798"],
            "is_secret": True,
            "secret_metrics": gl_metrics,
        })

    return findings, {
        "tool": "gitleaks",
        "status": "ran",
        "reason": "Completed (secrets masked to first 4 chars).",
        "version": "",
        "findings_count": len(findings),
        "required": False,
    }


def run_eslint_security(target_dir: Path, timeout: int, detected_langs: list[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    has_js = any(l in ("JavaScript", "TypeScript") for l in detected_langs) or any(target_dir.rglob("*.js"))
    if not has_js:
        return [], {"tool": "eslint-security", "status": "skipped", "reason": "No JavaScript files detected.", "version": "", "findings_count": 0, "required": False}
    eslint_bin = Path("/opt/eslint/node_modules/.bin/eslint")
    config = RULES_DIR / "eslint.config.mjs"
    if not eslint_bin.exists() or not config.exists():
        return [], {"tool": "eslint-security", "status": "skipped", "reason": "ESLint security plugin not installed.", "version": "", "findings_count": 0, "required": False}

    cmd = [str(eslint_bin), "--no-config-lookup", "-c", str(config), "-f", "json", str(target_dir)]
    proc, err = _run_cmd(cmd, target_dir, timeout=timeout)
    if err == "timed_out":
        return [], {"tool": "eslint-security", "status": "timed_out", "reason": f"ESLint exceeded {timeout}s timeout.", "version": "", "findings_count": 0, "required": False}
    if err or proc is None or not proc.stdout.strip():
        return [], {"tool": "eslint-security", "status": "failed", "reason": f"ESLint failed ({err or 'empty output'}).", "version": "", "findings_count": 0, "required": False}

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [], {"tool": "eslint-security", "status": "failed", "reason": "ESLint produced invalid JSON.", "version": "", "findings_count": 0, "required": False}

    eslint_cwe_map = {
        "security/detect-eval-with-expression": ["CWE-94"],
        "security/detect-child-process": ["CWE-78"],
        "security/detect-non-literal-fs-filename": ["CWE-22"],
        "security/detect-non-literal-regexp": ["CWE-1333"],
        "security/detect-unsafe-regex": ["CWE-1333"],
    }
    findings: list[dict[str, Any]] = []
    for file_res in data if isinstance(data, list) else []:
        fpath = _rel(str(file_res.get("filePath", "")), target_dir)
        full = target_dir / fpath
        for msg in file_res.get("messages", []):
            rule_id = msg.get("ruleId")
            if not rule_id or not str(rule_id).startswith("security/"):
                continue
            line_no = int(msg.get("line", 1))
            end_no = int(msg.get("endLine", line_no))
            exact_ev, ctx_ev = extract_context_snippet(full, line_no, end_no, context_lines=2)
            if not exact_ev:
                exact_ev = sanitize_snippet(str(msg.get("message", "")))
                ctx_ev = exact_ev
            # Drop ESLint heuristic FS/child-process warnings when path.basename or execFile guard already exists
            if str(rule_id) == "security/detect-non-literal-fs-filename" and "basename" in ctx_ev:
                continue
            findings.append({
                "rule_id": f"eslint.{rule_id}",
                "tool": "eslint-security",
                "file_path": fpath,
                "start_line": line_no,
                "end_line": end_no,
                "evidence": exact_ev,
                "evidence_context": ctx_ev,
                "severity_raw": "MEDIUM",
                "impact_class": "insecure_config",
                "confidence": "possible",
                "has_taint_proof": False,
                "dataflow_trace": [],
                "attack_type": "JavaScript Security Risk",
                "message": str(msg.get("message", "")),
                "cwe_ids": eslint_cwe_map.get(str(rule_id), []),
                "is_secret": False,
            })

    return findings, {
        "tool": "eslint-security",
        "status": "ran",
        "reason": "Completed offline.",
        "version": "",
        "findings_count": len(findings),
        "required": False,
    }
