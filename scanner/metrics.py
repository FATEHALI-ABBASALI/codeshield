"""Deterministic language detection and independent non-security code-quality metrics (no AI).

Measures ONLY maintainability signals (zero security finding inputs):
- Cyclomatic complexity & function lengths (Python AST + Lizard)
- Duplicate code blocks (6-line sliding window)
- Unused imports & unused local assignments (Python AST)
- Resource-handling smells (open() / sqlite3.connect() called outside `with` statement)
- Missing error handling around file I/O (open() outside try/except)
"""

import ast
import hashlib
import re
from collections import Counter
from pathlib import Path
from typing import Any

SUPPORTED_EXTENSIONS: dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".php": "PHP",
    ".go": "Go",
}

UNSUPPORTED_CODE_EXTENSIONS: dict[str, str] = {
    ".c": "C",
    ".h": "C/C++ Header",
    ".cpp": "C++",
    ".hpp": "C++",
    ".cs": "C#",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".kt": "Kotlin",
    ".swift": "Swift",
    ".scala": "Scala",
    ".sol": "Solidity",
    ".sh": "Shell",
    ".ps1": "PowerShell",
    ".sql": "SQL",
}

MANIFEST_NAMES = frozenset({
    "requirements.txt", "pyproject.toml", "pipfile.lock", "poetry.lock",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "pom.xml", "build.gradle", "build.gradle.kts",
    "go.mod", "go.sum", "composer.json", "composer.lock", "gemfile.lock",
})

FRAMEWORK_HINTS: dict[str, str] = {
    "fastapi": "FastAPI",
    "django": "Django",
    "flask": "Flask",
    "react": "React",
    "next": "Next.js",
    "express": "Express",
    "spring-boot": "Spring Boot",
    "laravel/framework": "Laravel",
    "github.com/gin-gonic/gin": "Gin",
}


def detect_languages_and_skipped(
    rel_files: list[str],
    deps: list[dict[str, Any]],
) -> tuple[list[str], list[str], list[dict[str, str]], list[str]]:
    supported: set[str] = set()
    unsupported: set[str] = set()
    skipped: list[dict[str, str]] = []

    for rel in rel_files:
        p = Path(rel)
        ext = p.suffix.lower()
        name = p.name.lower()
        if ext in SUPPORTED_EXTENSIONS:
            supported.add(SUPPORTED_EXTENSIONS[ext])
        elif name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt")):
            continue
        elif ext in UNSUPPORTED_CODE_EXTENSIONS:
            lang = UNSUPPORTED_CODE_EXTENSIONS[ext]
            unsupported.add(lang)
            skipped.append({"path": rel, "reason": f"unsupported_language:{lang}"})

    frameworks: set[str] = set()
    for d in deps:
        pkg = d.get("package_name", "").lower()
        for hint, label in FRAMEWORK_HINTS.items():
            if hint in pkg:
                frameworks.add(label)

    return sorted(supported), sorted(unsupported), skipped[:200], sorted(frameworks)


def _python_quality_ast(file_path: Path) -> dict[str, Any]:
    """Extract complexity, function lengths, unused imports, unclosed resources, and missing I/O try/except."""
    res: dict[str, Any] = {
        "complexities": [],
        "lengths": [],
        "loc": 0,
        "unused_imports": 0,
        "unclosed_resources": 0,
        "missing_io_error_handling": 0,
    }
    try:
        src = file_path.read_text(encoding="utf-8", errors="ignore")
        res["loc"] = len([ln for ln in src.splitlines() if ln.strip() and not ln.strip().startswith("#")])
        tree = ast.parse(src)
    except (SyntaxError, OSError):
        return res

    # Track imported names vs referenced Name / Attribute root names
    imported: list[str] = []
    used_names: set[str] = set()
    with_calls: set[int] = set()
    try_calls: set[int] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = (alias.asname or alias.name.split(".")[0]).strip()
                if local and local != "*":
                    imported.append(local)
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            for alias in node.names:
                local = (alias.asname or alias.name).strip()
                if local and local != "*":
                    imported.append(local)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            used_names.add(node.id)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.context_expr, ast.Call):
                    with_calls.add(id(item.context_expr))
        elif isinstance(node, ast.Try):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    try_calls.add(id(sub))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_lineno = getattr(node, "end_lineno", node.lineno) or node.lineno
            res["lengths"].append(max(1, end_lineno - node.lineno + 1))
            cc = 1
            for sub in ast.walk(node):
                if isinstance(sub, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.IfExp, ast.With, ast.AsyncWith)):
                    cc += 1
                elif isinstance(sub, ast.BoolOp):
                    cc += max(0, len(sub.values) - 1)
            res["complexities"].append(cc)

    for name in set(imported):
        if name not in used_names:
            res["unused_imports"] += 1

    # Detect unclosed resources (open() / sqlite3.connect() outside `with`) & unguarded file I/O
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            call_name = ""
            if isinstance(fn, ast.Name):
                call_name = fn.id
            elif isinstance(fn, ast.Attribute):
                root_id = fn.value.id if isinstance(fn.value, ast.Name) else ""
                call_name = f"{root_id}.{fn.attr}" if root_id else fn.attr

            if call_name in ("open", "sqlite3.connect", "connect"):
                if id(node) not in with_calls:
                    res["unclosed_resources"] += 1
                if call_name == "open" and id(node) not in try_calls:
                    res["missing_io_error_handling"] += 1

    return res


def _duplicate_line_ratio(root_dir: Path, rel_files: list[str], block_size: int = 6) -> float:
    block_counts: Counter[str] = Counter()
    total_blocks = 0
    for rel in rel_files:
        if Path(rel).suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        full = root_dir / rel
        if not full.is_file() or full.stat().st_size > 512 * 1024:
            continue
        lines = [
            ln.strip()
            for ln in full.read_text(encoding="utf-8", errors="ignore").splitlines()
            if len(ln.strip()) > 3
        ]
        if len(lines) < block_size:
            continue
        for i in range(len(lines) - block_size + 1):
            window = "\n".join(lines[i : i + block_size])
            digest = hashlib.sha1(window.encode("utf-8")).hexdigest()[:16]
            block_counts[digest] += 1
            total_blocks += 1
    if total_blocks == 0:
        return 0.0
    duplicate_blocks = sum(count for count in block_counts.values() if count > 1)
    return round(min(1.0, duplicate_blocks / total_blocks), 4)


def _js_quality_metrics(file_path: Path) -> dict[str, int]:
    """Deterministic JS/TS maintainability metrics (unused imports/vars, ignored err callbacks, unhandled awaits)."""
    res = {"unused_imports": 0, "ignored_error_callbacks": 0, "unhandled_awaits": 0}
    try:
        src = file_path.read_text(encoding="utf-8", errors="ignore")
        lines = src.splitlines()
    except OSError:
        return res

    # Strip string literals & comments before counting identifier usage so require("os") doesn't count as using `os`
    src_no_strings = re.sub(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""", '""', src)
    src_no_strings = re.sub(r"//.*", "", src_no_strings)
    # Unused CommonJS requires & ES default imports
    for m in re.finditer(r"^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(", src, re.MULTILINE):
        name = m.group(1)
        occurrences = len(re.findall(rf"\b{re.escape(name)}\b", src_no_strings))
        if occurrences <= 1:
            res["unused_imports"] += 1
    for m in re.finditer(r"^\s*import\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+", src, re.MULTILINE):
        name = m.group(1)
        if len(re.findall(rf"\b{re.escape(name)}\b", src_no_strings)) <= 1:
            res["unused_imports"] += 1

    # Ignored error callbacks: (err, data) => { ... } where `err` is never referenced in the body
    for m in re.finditer(r"(?:\(\s*(err|error)\b[^)]*\)\s*=>\s*\{|function\s*\(\s*(err|error)\b[^)]*\)\s*\{)([^}]*)\}", src, re.DOTALL):
        err_name = m.group(1) or m.group(2)
        body = m.group(3)
        if not re.search(rf"\b{re.escape(err_name)}\b", body):
            res["ignored_error_callbacks"] += 1

    # Unhandled await calls outside a try block and without .catch(
    in_try = False
    for ln in lines:
        stripped = ln.strip()
        if re.search(r"\btry\s*\{", stripped):
            in_try = True
        elif re.search(r"\bcatch\b", stripped):
            in_try = False
        if re.search(r"\bawait\s+", stripped) and not in_try and ".catch(" not in stripped:
            res["unhandled_awaits"] += 1

    return res


def _go_quality_metrics(file_path: Path) -> dict[str, int]:
    """Basic Go maintainability metrics: ignored error assignments (`_ =` / `_, _ :=`) and unchecked Write()."""
    res = {"ignored_errors": 0, "unchecked_writes": 0}
    try:
        src = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return res
    res["ignored_errors"] = len(re.findall(r"(?m)^\s*(?:[A-Za-z_]\w*\s*,\s*)?_\s*:?=\s*", src))
    res["unchecked_writes"] = len(re.findall(r"(?m)^\s*[A-Za-z_]\w*\.Write\(", src))
    return res


def compute_quality_metrics(root_dir: Path, rel_files: list[str]) -> dict[str, Any]:
    total_loc = 0
    total_files = 0
    measured_files = 0
    unmeasured_langs: set[str] = set()
    all_cc: list[int] = []
    all_lengths: list[int] = []
    unused_imports = 0
    unclosed_resources = 0
    missing_io_error_handling = 0
    ignored_error_callbacks = 0
    unhandled_awaits = 0
    go_ignored_errors = 0

    try:
        import lizard  # type: ignore
        has_lizard = True
    except ImportError:
        lizard = None
        has_lizard = False

    for rel in rel_files:
        ext = Path(rel).suffix.lower()
        if ext not in SUPPORTED_EXTENSIONS:
            continue
        full = root_dir / rel
        if not full.is_file() or full.stat().st_size > 1024 * 1024:
            continue
        total_files += 1
        if ext == ".py":
            measured_files += 1
            info = _python_quality_ast(full)
            total_loc += info["loc"]
            all_cc.extend(info["complexities"])
            all_lengths.extend(info["lengths"])
            unused_imports += info["unused_imports"]
            unclosed_resources += info["unclosed_resources"]
            missing_io_error_handling += info["missing_io_error_handling"]
        elif ext in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"):
            measured_files += 1
            js_q = _js_quality_metrics(full)
            unused_imports += js_q["unused_imports"]
            ignored_error_callbacks += js_q["ignored_error_callbacks"]
            unhandled_awaits += js_q["unhandled_awaits"]
            if has_lizard:
                try:
                    info = lizard.analyze_file(str(full))
                    total_loc += info.nloc
                    for fn in info.function_list:
                        all_cc.append(int(fn.cyclomatic_complexity))
                        all_lengths.append(int(fn.length))
                except Exception:
                    pass
            else:
                src = full.read_text(encoding="utf-8", errors="ignore")
                total_loc += len([ln for ln in src.splitlines() if ln.strip()])
        elif ext == ".go":
            measured_files += 1
            go_q = _go_quality_metrics(full)
            go_ignored_errors += go_q["ignored_errors"] + go_q["unchecked_writes"]
            if has_lizard:
                try:
                    info = lizard.analyze_file(str(full))
                    total_loc += info.nloc
                    for fn in info.function_list:
                        all_cc.append(int(fn.cyclomatic_complexity))
                        all_lengths.append(int(fn.length))
                except Exception:
                    pass
            else:
                src = full.read_text(encoding="utf-8", errors="ignore")
                total_loc += len([ln for ln in src.splitlines() if ln.strip()])
        else:
            unmeasured_langs.add(SUPPORTED_EXTENSIONS.get(ext, ext))
            src = full.read_text(encoding="utf-8", errors="ignore")
            total_loc += len([ln for ln in src.splitlines() if ln.strip()])

    high_cc_fns = sum(1 for cc in all_cc if cc > 10)
    long_fns = sum(1 for ln in all_lengths if ln > 50)
    dup_ratio = _duplicate_line_ratio(root_dir, rel_files)
    avg_cc = round(sum(all_cc) / len(all_cc), 2) if all_cc else 1.0
    max_cc = max(all_cc) if all_cc else 1
    avg_fn_len = round(sum(all_lengths) / len(all_lengths), 2) if all_lengths else 0.0

    return {
        "files_analyzed": total_files,
        "measured_files": measured_files,
        "unmeasured_languages": sorted(unmeasured_langs),
        "lines_of_code": total_loc,
        "functions_analyzed": len(all_cc),
        "avg_cyclomatic_complexity": avg_cc,
        "max_cyclomatic_complexity": max_cc,
        "high_complexity_functions": high_cc_fns,
        "avg_function_length": avg_fn_len,
        "long_functions_over_50_lines": long_fns,
        "duplicate_code_ratio": dup_ratio,
        "unused_imports": unused_imports,
        "unclosed_resources": unclosed_resources,
        "missing_io_error_handling": missing_io_error_handling,
        "ignored_error_callbacks": ignored_error_callbacks,
        "unhandled_awaits": unhandled_awaits,
        "go_ignored_errors": go_ignored_errors,
        "method": "python_ast+js_quality+go_quality+lizard+block_duplicate_detector" if has_lizard else "python_ast+js_quality+go_quality+block_duplicate_detector",
    }
