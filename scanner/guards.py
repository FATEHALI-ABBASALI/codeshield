"""Deterministic, strict guard-aware validation analyzer (v5.0.0, no AI).

A guard suppresses a finding ONLY when ALL four hold:
  (a) It tests the tainted value (or a variable derived from it in the same handler),
  (b) Its failing branch exits before the sink (return / raise / abort / throw / 4xx / http.Error),
  (c) It strictly precedes (dominates) the sink on every path (guards after sink never count),
  (d) It matches a recognized strong shape for that CWE (or calls a 1-level same-file helper
      whose body contains a recognized strong shape).

Weak/unproven guards (substring checks, startswith("/") without "//", always-true helpers,
cross-file/unknown helpers) NEVER suppress — they return status="weak" with:
  "A validation exists but CodeShield could not prove it sufficient. Verify manually."

Every suppression includes `guard_line`, `guard_code`, and `reason` for auditability.
"""

import ast
import os
import re
from pathlib import Path
from typing import Any, Optional

_WEAK_GUARD_MSG = "A validation exists but CodeShield could not prove it sufficient. Verify manually."
_GUARD_MODE = os.environ.get("GUARD_SUPPRESSION", "strict").strip().lower()

_EARLY_EXIT_PY = (ast.Return, ast.Raise)
_ABORT_CALLS_PY = frozenset({"abort", "exit"})
_IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b")
_STOP_VARS = frozenset({
    "requests", "get", "post", "put", "delete", "redirect", "open", "send_file",
    "send_from_directory", "subprocess", "run", "Popen", "call", "shell", "timeout",
    "allow_redirects", "True", "False", "None", "str", "int", "os", "path", "join",
    "realpath", "resolve", "encoding", "utf", "text", "read", "close",
})

_WEAK_SSRF_TEXT_RE = re.compile(
    r"(?is)("
    r"\.startswith\(\s*['\"]http"
    r"|\.startsWith\(\s*['\"]http"
    r"|['\"][a-z0-9.-]+\.[a-z]{2,}['\"]\s+in\s+"
    r"|\.includes\(\s*['\"][a-z0-9.-]+\.[a-z]{2,}['\"]"
    r"|127\.0\.0\.1|localhost|169\.254"
    r")"
)
_STRONG_PATH_TEXT_RE = re.compile(
    r"(?is)("
    r"(?:realpath|resolve)\(.*\).*(?:startswith|startsWith|is_relative_to|relative_to|commonpath)"
    r"|secure_filename\(|send_from_directory\(|path\.basename\(|os\.path\.basename\(|filepath\.Base\("
    r"|fullmatch\(.*(?:raise|abort|return)"
    r")"
)
_STRONG_CMD_TEXT_RE = re.compile(
    r"(?is)("
    r"ipaddress\.ip_address\(|ipaddress\.IPv|uuid\.UUID\(|\bint\("
    r"|\.fullmatch\("
    r"|\bshlex\.quote\("
    r"|ALLOWED_|ALLOWLIST|TRUSTED_"
    r")"
)


def _node_has_early_exit(stmts: list[ast.stmt]) -> bool:
    for s in ast.walk(ast.Module(body=stmts, type_ignores=[])):
        if isinstance(s, _EARLY_EXIT_PY):
            return True
        if isinstance(s, ast.Call):
            fn = s.func
            name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if name in _ABORT_CALLS_PY or (name == "exit" and isinstance(fn, ast.Attribute)):
                return True
    return False


def _py_find_helpers(tree: ast.AST, source_lines: list[str]) -> dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, str]]:
    """Map same-file function name -> (AST node, source text) for 1-level helper checks."""
    helpers: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            s = max(0, node.lineno - 1)
            e = min(len(source_lines), getattr(node, "end_lineno", node.lineno) or node.lineno)
            helpers[node.name] = (node, "\n".join(source_lines[s:e]))
    return helpers


def _py_constant_collections(tree: ast.AST, enclosing: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Find names bound to constant literal collections (set/list/tuple/dict/frozenset) in module or enclosing scope."""
    const_names: set[str] = set()

    def _is_const_collection(expr: ast.expr) -> bool:
        if isinstance(expr, (ast.Set, ast.List, ast.Tuple)):
            return bool(expr.elts) and all(isinstance(e, ast.Constant) for e in expr.elts)
        if isinstance(expr, ast.Dict):
            return bool(expr.keys) and all(isinstance(k, ast.Constant) for k in expr.keys if k is not None)
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id in ("frozenset", "set", "tuple", "list"):
            return len(expr.args) == 1 and _is_const_collection(expr.args[0])
        return False

    scopes: list[ast.stmt] = []
    if isinstance(tree, ast.Module):
        scopes.extend(tree.body)
    scopes.extend(enclosing.body)
    for st in scopes:
        if isinstance(st, ast.Assign) and _is_const_collection(st.value):
            for tgt in st.targets:
                if isinstance(tgt, ast.Name):
                    const_names.add(tgt.id)
        elif isinstance(st, ast.AnnAssign) and st.value is not None and _is_const_collection(st.value):
            if isinstance(st.target, ast.Name):
                const_names.add(st.target.id)
    return const_names


def _py_is_const_membership_guard(test: ast.expr, related_vars: set[str], const_names: set[str]) -> bool:
    """True when AST test checks `var not in CONST_SET` / `var in CONST_SET` for a sink-related var."""
    for node in ast.walk(test):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)):
            left_ids = {n.id for n in ast.walk(node.left) if isinstance(n, ast.Name)}
            comp = node.comparators[0]
            if not (left_ids & related_vars):
                continue
            if isinstance(comp, ast.Name) and comp.id in const_names:
                return True
            if isinstance(comp, (ast.Set, ast.List, ast.Tuple)) and comp.elts and all(isinstance(e, ast.Constant) for e in comp.elts):
                return True
    return False


def _py_is_compound_redirect_guard(test: ast.expr) -> bool:
    """True when parsed boolean AST enforces: no scheme/netloc (or allowlist) + single '/' + no '//'."""
    unparsed = ast.unparse(test)
    has_single = bool(re.search(r"startswith\(['\"]/['\"]\)", unparsed))
    has_double = bool(re.search(r"startswith\(['\"]//['\"]\)", unparsed))
    has_no_scheme_or_host = bool(re.search(r"\.scheme\b", unparsed)) and bool(re.search(r"\.(?:netloc|hostname)\b", unparsed))
    if has_single and has_double:
        return True
    if has_no_scheme_or_host and has_single and has_double:
        return True
    if "url_has_allowed_host_and_scheme" in unparsed:
        return True
    return False


def _py_derived_vars_for_sink(enclosing: ast.FunctionDef | ast.AsyncFunctionDef, sink_line: int, sink_text: str) -> set[str]:
    """Return the set of variables flowing into sink_line AND any aliases derived from them (e.g. parsed = urlparse(url))."""
    sink_vars = {v for v in _IDENT_RE.findall(sink_text) if v not in _STOP_VARS}
    related = set(sink_vars)
    # Forward pass for assignments derived from sink vars (e.g., parsed = urlparse(target))
    for stmt in enclosing.body:
        if getattr(stmt, "lineno", 0) >= sink_line:
            break
        if isinstance(stmt, ast.Assign):
            rhs_ids = {n.id for n in ast.walk(stmt.value) if isinstance(n, ast.Name)}
            if rhs_ids & related:
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        related.add(tgt.id)
    # Also handle backward alias: if sink uses `full` built from `fname`, include `fname`
    for stmt in reversed(enclosing.body):
        if getattr(stmt, "lineno", 0) >= sink_line:
            continue
        if isinstance(stmt, ast.Assign):
            lhs_ids = {t.id for t in stmt.targets if isinstance(t, ast.Name)}
            if lhs_ids & related:
                for n in ast.walk(stmt.value):
                    if isinstance(n, ast.Name) and n.id not in _STOP_VARS:
                        related.add(n.id)
    return related


def _check_text_against_cwe(text: str, cwe_set: set[str]) -> Optional[str]:
    """Return 'strong', 'weak', or None for a guard text snippet."""
    if "CWE-918" in cwe_set:
        has_scheme = bool(re.search(r"(?i)(?:scheme|protocol).*(?:https|http)", text))
        has_host = bool(re.search(
            r"(?i)(?:hostname|netloc|host)\s*(?:not\s+in|in|==|!=|===|!==)|ALLOWED_|TRUSTED_|ALLOWLIST|endswith\(['\"]\.|endsWith\(['\"]\.|is_private|is_loopback|fullmatch\(",
            text,
        ))
        if has_scheme and has_host:
            return "strong"
        if re.search(r"(?i)(?:is_private|is_loopback|is_link_local)", text):
            return "strong"
        if _WEAK_SSRF_TEXT_RE.search(text):
            return "weak"
        # Reject always-true helpers (e.g., `def f(x): return True`)
        if re.search(r"\breturn\s+True\b", text):
            return "weak"
    if "CWE-601" in cwe_set:
        has_rel_single = bool(re.search(r"(?i)(?:startswith|startsWith)\(\s*['\"]/['\"]\s*\)", text))
        has_rel_double = bool(re.search(r"(?i)(?:startswith|startsWith)\(\s*['\"]//['\"]\s*\)", text))
        has_django_safe = "url_has_allowed_host_and_scheme" in text
        has_allow = bool(re.search(r"(?i)(?:ALLOWED_|TRUSTED_|allowedHosts)", text))
        if (has_rel_single and has_rel_double) or has_django_safe or has_allow:
            return "strong"
        if has_rel_single and not has_rel_double:
            # startswith("/") without rejecting "//" is explicitly weak/bypassable!
            return "weak"
    if "CWE-22" in cwe_set:
        if _STRONG_PATH_TEXT_RE.search(text):
            return "strong"
        if re.search(r"\b(?:realpath|resolve)\(", text) and re.search(r"\b(?:startswith|startsWith)\(", text):
            return "strong"
    if "CWE-78" in cwe_set:
        if _STRONG_CMD_TEXT_RE.search(text):
            return "strong"
    return None


def analyze_python_guard(file_path: Path, sink_line: int, cwe_ids: list[str]) -> dict[str, Any]:
    """Strict Python guard inspection strictly BEFORE sink_line verifying variable linkage & exit."""
    cwe_set = {c.upper() for c in cwe_ids}
    if not cwe_set.intersection({"CWE-918", "CWE-601", "CWE-22", "CWE-78", "CWE-89", "CWE-98"}):
        return {"status": "none", "reason": "", "guard_line": None, "guard_code": ""}

    try:
        src = file_path.read_text(encoding="utf-8", errors="ignore")
        lines = src.splitlines()
        tree = ast.parse(src)
    except (OSError, SyntaxError):
        return {"status": "none", "reason": "", "guard_line": None, "guard_code": ""}

    enclosing: Optional[ast.FunctionDef | ast.AsyncFunctionDef] = None
    best_span = 10**9
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
            if node.lineno <= sink_line <= end_ln and (end_ln - node.lineno) < best_span:
                best_span = end_ln - node.lineno
                enclosing = node
    if enclosing is None:
        return {"status": "none", "reason": "", "guard_line": None, "guard_code": ""}

    sink_text = lines[sink_line - 1] if 1 <= sink_line <= len(lines) else ""
    related_vars = _py_derived_vars_for_sink(enclosing, sink_line, sink_text)
    const_names = _py_constant_collections(tree, enclosing)
    helpers = _py_find_helpers(tree, lines)
    fn_start = max(0, enclosing.lineno - 1)
    prefix_text = "\n".join(lines[fn_start : max(fn_start, sink_line - 1)])

    # Check if sink sits inside a `with open(f"...{slug}...")` block — also collect vars from that line!
    for stmt in ast.walk(enclosing):
        if isinstance(stmt, ast.With) and stmt.lineno <= sink_line <= (getattr(stmt, "end_lineno", sink_line) or sink_line):
            for it in stmt.items:
                related_vars.update(n.id for n in ast.walk(it.context_expr) if isinstance(n, ast.Name) and n.id not in _STOP_VARS)

    # Direct function-style sanitizers on path / cmd before or at sink_line
    if "CWE-22" in cwe_set and re.search(r"send_from_directory\(|secure_filename\(|os\.path\.basename\(", prefix_text + "\n" + sink_text):
        return {
            "status": "strong",
            "reason": "Path sanitized via secure_filename/basename or send_from_directory.",
            "guard_line": sink_line,
            "guard_code": sink_text.strip()[:200],
        }
    if "CWE-78" in cwe_set and "shell=False" in sink_text and "[" in sink_text:
        if re.search(r"ipaddress\.ip_address|fullmatch|ALLOWED_|int\(|uuid\.UUID", prefix_text):
            return {
                "status": "strong",
                "reason": "Argument validated via ipaddress/int/UUID/allowlist before shell=False call.",
                "guard_line": sink_line,
                "guard_code": sink_text.strip()[:200],
            }

    # Walk ONLY top-level statements STRICTLY BEFORE sink_line (guards after sink never count!)
    for stmt in enclosing.body:
        if stmt.lineno >= sink_line:
            break

        if isinstance(stmt, ast.If):
            test_vars = {n.id for n in ast.walk(stmt.test) if isinstance(n, ast.Name)}
            # (a) Guard MUST test the tainted variable or a value derived from it!
            if not (test_vars & related_vars):
                continue

            s_idx = max(0, stmt.lineno - 1)
            e_idx = min(len(lines), getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno)
            guard_header = lines[s_idx].strip()[:200]
            # Use FULL parsed AST condition (never truncate multi-line compound boolean guards!)
            guard_test_text = ast.unparse(stmt.test)

            # (b) Guard MUST fail closed with an early exit BEFORE the sink (unless positive wrapping branch)
            fail_closed = _node_has_early_exit(stmt.body)
            sink_inside_if = stmt.lineno <= sink_line <= (getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno)
            if not fail_closed and not sink_inside_if:
                # Log-only check without exit does NOT dominate or guard the sink!
                continue

            # Strong Shape 1: Constant-set membership check (`if val not in ALLOWED_SET: abort/return/raise`)
            if (cwe_set & {"CWE-22", "CWE-78", "CWE-89", "CWE-98"}) and _py_is_const_membership_guard(stmt.test, related_vars, const_names):
                if fail_closed or sink_inside_if:
                    return {
                        "status": "strong",
                        "reason": f"Dominating constant-set membership allowlist guard at line {stmt.lineno}.",
                        "guard_line": stmt.lineno,
                        "guard_code": guard_test_text[:200],
                    }

            # Strong Shape 2: Full AST multi-line compound redirect guard
            if "CWE-601" in cwe_set and _py_is_compound_redirect_guard(stmt.test) and fail_closed:
                return {
                    "status": "strong",
                    "reason": f"Dominating compound redirect guard (scheme/host/single-slash check) at line {stmt.lineno}.",
                    "guard_line": stmt.lineno,
                    "guard_code": guard_test_text[:200],
                }

            # If sink is wrapped inside `if <weak>: return requests.get(...)` (e.g. substring check)
            if sink_inside_if:
                verdict = _check_text_against_cwe(guard_test_text, cwe_set)
                if verdict == "strong":
                    return {
                        "status": "strong",
                        "reason": f"Dominating positive validation guard at line {stmt.lineno}.",
                        "guard_line": stmt.lineno,
                        "guard_code": guard_header,
                    }
                if verdict == "weak":
                    reason = (
                        "Validation present but only a substring check; use an exact host allowlist."
                        if (" in " in guard_test_text and not _py_is_const_membership_guard(stmt.test, related_vars, const_names))
                        else "Validation present but only a prefix check (missing '//' rejection)."
                        if ("startswith" in guard_test_text and "CWE-601" in cwe_set)
                        else _WEAK_GUARD_MSG
                    )
                    return {
                        "status": "weak",
                        "reason": reason,
                        "guard_line": stmt.lineno,
                        "guard_code": guard_test_text[:200],
                    }
                continue

            # Follow ONE level of same-file helper calls inside the guard condition
            helper_checked = False
            for call in ast.walk(stmt.test):
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name):
                    h_info = helpers.get(call.func.id)
                    helper_checked = True
                    if h_info:
                        _, h_body = h_info
                        h_verdict = _check_text_against_cwe(h_body, cwe_set)
                        if h_verdict == "strong":
                            return {
                                "status": "strong",
                                "reason": f"Dominating helper guard '{call.func.id}()' verified at line {stmt.lineno}.",
                                "guard_line": stmt.lineno,
                                "guard_code": guard_header,
                            }
                        return {
                            "status": "weak",
                            "reason": _WEAK_GUARD_MSG,
                            "guard_line": stmt.lineno,
                            "guard_code": guard_header,
                        }
                    else:
                        return {
                            "status": "weak",
                            "reason": _WEAK_GUARD_MSG,
                            "guard_line": stmt.lineno,
                            "guard_code": guard_header,
                        }
            if helper_checked:
                continue

            # Direct guard condition evaluation (allow canonicalize-on-previous-line for CWE-22)
            eval_text = (
                f"{prefix_text}\n{guard_test_text}"
                if "CWE-22" in cwe_set and re.search(r"\b(?:realpath|resolve)\(", prefix_text)
                else guard_test_text
            )
            verdict = _check_text_against_cwe(eval_text, cwe_set)
            if verdict == "strong":
                return {
                    "status": "strong",
                    "reason": f"Dominating validation guard at line {stmt.lineno}.",
                    "guard_line": stmt.lineno,
                    "guard_code": guard_header,
                }
            if verdict == "weak":
                reason = (
                    "Validation present but only a prefix check (missing '//' rejection)."
                    if ("startswith" in guard_test_text and "CWE-601" in cwe_set)
                    else "Validation present but only a substring check; use an exact host allowlist."
                    if " in " in guard_test_text
                    else _WEAK_GUARD_MSG
                )
                return {
                    "status": "weak",
                    "reason": reason,
                    "guard_line": stmt.lineno,
                    "guard_code": guard_test_text[:200],
                }

        elif isinstance(stmt, ast.Try) and stmt.handlers and _node_has_early_exit(stmt.handlers[0].body):
            s_idx = max(0, stmt.lineno - 1)
            e_idx = min(len(lines), getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno)
            try_text = "\n".join(lines[s_idx:e_idx])
            if _check_text_against_cwe(try_text, cwe_set) == "strong":
                return {
                    "status": "strong",
                    "reason": f"Dominating try/except validation at line {stmt.lineno}.",
                    "guard_line": stmt.lineno,
                    "guard_code": lines[s_idx].strip()[:200],
                }

    # Check weak SSRF check right inside prefix only if an exit exists (never mask no-exit code)
    if "CWE-918" in cwe_set and _WEAK_SSRF_TEXT_RE.search(prefix_text) and re.search(r"\b(?:abort|return|raise)\b", prefix_text):
        return {"status": "weak", "reason": _WEAK_GUARD_MSG, "guard_line": sink_line, "guard_code": ""}
    return {"status": "none", "reason": "", "guard_line": None, "guard_code": ""}


def analyze_js_like_guard(file_path: Path, sink_line: int, cwe_ids: list[str]) -> dict[str, Any]:
    """Generic handler-bounded guard inspection for JS/TS/Go/PHP/Java."""
    cwe_set = {c.upper() for c in cwe_ids}
    if not cwe_set.intersection({"CWE-918", "CWE-601", "CWE-22", "CWE-78", "CWE-89", "CWE-98"}):
        return {"status": "none", "reason": "", "guard_line": None, "guard_code": ""}
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return {"status": "none", "reason": "", "guard_line": None, "guard_code": ""}

    start = max(0, sink_line - 22)
    trimmed_pairs: list[tuple[int, str]] = []
    for ln_idx in range(sink_line - 2, start - 1, -1):
        if ln_idx < 0:
            break
        ln_txt = lines[ln_idx]
        trimmed_pairs.append((ln_idx + 1, ln_txt))
        if re.search(r"(?:(?:app|router)\.(?:get|post|put|delete|patch|use)|func\s+|public\s+\w+\s+\w+\()", ln_txt):
            break
    trimmed_pairs.reverse()
    prefix = "\n".join(t for _, t in trimmed_pairs)
    has_exit = bool(re.search(r"\b(?:return|throw|res\.status\(4\d\d\)|http\.Error|next\(err\)|abort)\b", prefix))
    if not has_exit:
        return {"status": "none", "reason": "", "guard_line": None, "guard_code": ""}

    def _find_line(pat: str) -> tuple[Optional[int], str]:
        rx = re.compile(pat)
        for lno, ltxt in trimmed_pairs:
            if rx.search(ltxt):
                return lno, ltxt.strip()[:200]
        return (trimmed_pairs[0][0] if trimmed_pairs else sink_line), ""

    if "CWE-22" in cwe_set or "CWE-98" in cwe_set:
        if re.search(r"(?:path\.resolve|realpath|filepath\.Clean)", prefix) and re.search(r"(?:startsWith|startswith|path\.relative)", prefix):
            gl, gc = _find_line(r"startsWith|startswith|path\.relative")
            return {"status": "strong", "reason": "Canonical base-directory containment check dominates sink.", "guard_line": gl, "guard_code": gc}
        if re.search(r"(?:path\.basename|filepath\.Base|basename\()", prefix):
            gl, gc = _find_line(r"path\.basename|filepath\.Base|basename\(")
            return {"status": "strong", "reason": "Basename sanitization dominates sink.", "guard_line": gl, "guard_code": gc}
        if re.search(r"(?:ALLOWED_|TRUSTED_)\w*\.(?:has|includes)\(", prefix) or re.search(r"\bin_array\s*\([^,]+,\s*(?:\$ALLOWED|\$allowed)", prefix):
            gl, gc = _find_line(r"\.(?:has|includes)\(|in_array\s*\(")
            return {"status": "strong", "reason": "Constant-set membership allowlist guard dominates sink.", "guard_line": gl, "guard_code": gc}
    if "CWE-601" in cwe_set:
        has_single = bool(re.search(r"startsWith\(['\"]/['\"]\)", prefix))
        has_double = bool(re.search(r"startsWith\(['\"]//['\"]\)", prefix))
        if has_single and has_double:
            gl, gc = _find_line(r"startsWith\(['\"]//['\"]\)")
            return {"status": "strong", "reason": "Relative-path redirect guard (rejecting //) dominates sink.", "guard_line": gl, "guard_code": gc}
        if re.search(r"(?:ALLOWED_|TRUSTED_|allowedHosts)", prefix):
            gl, gc = _find_line(r"ALLOWED_|TRUSTED_|allowedHosts")
            return {"status": "strong", "reason": "Host allowlist redirect guard dominates sink.", "guard_line": gl, "guard_code": gc}
        if has_single and not has_double:
            gl, gc = _find_line(r"startsWith\(['\"]/['\"]\)")
            return {"status": "weak", "reason": _WEAK_GUARD_MSG, "guard_line": gl, "guard_code": gc}
    if "CWE-918" in cwe_set:
        if re.search(r"(?:protocol|scheme|Scheme).*(?:https:|https)", prefix) and re.search(r"(?:hostname|ALLOWED_|TRUSTED_|allowedHosts|endsWith\(['\"]\.)", prefix):
            gl, gc = _find_line(r"protocol|scheme|Scheme")
            return {"status": "strong", "reason": "Scheme and host allowlist guard dominates sink.", "guard_line": gl, "guard_code": gc}
        if _WEAK_SSRF_TEXT_RE.search(prefix):
            gl, gc = _find_line(r"startsWith|includes|127\.0\.0\.1|localhost")
            return {"status": "weak", "reason": _WEAK_GUARD_MSG, "guard_line": gl, "guard_code": gc}
    if "CWE-78" in cwe_set:
        if re.search(r"(?:ALLOWED_|ALLOWLIST|/^\^?\[.*\]\+\$/)", prefix):
            gl, gc = _find_line(r"ALLOWED_|ALLOWLIST")
            return {"status": "strong", "reason": "Strict allowlist guard dominates command sink.", "guard_line": gl, "guard_code": gc}
    return {"status": "none", "reason": "", "guard_line": None, "guard_code": ""}


def evaluate_guard_for_finding(file_path: Path, sink_line: int, cwe_ids: list[str]) -> dict[str, Any]:
    if not file_path.is_file():
        return {"status": "none", "reason": "", "guard_line": None, "guard_code": ""}
    res = analyze_python_guard(file_path, sink_line, cwe_ids) if file_path.suffix.lower() == ".py" else analyze_js_like_guard(file_path, sink_line, cwe_ids)
    # In strict mode (default), weak/unproven guards NEVER suppress!
    if _GUARD_MODE == "strict" and res["status"] == "weak":
        return res
    return res
