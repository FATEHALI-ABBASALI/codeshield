"""Recursive deterministic dependency manifest parser with exact line numbers & unresolved tracking.

Supports:
- Python: requirements*.txt, pyproject.toml, Pipfile.lock, poetry.lock
- Node: package.json, package-lock.json, yarn.lock, pnpm-lock.yaml
- Java: pom.xml (XXE-safe), build.gradle / build.gradle.kts
- Go: go.mod, go.sum
- PHP: composer.json, composer.lock
- Ruby: Gemfile.lock

Every dependency entry records:
- `line_number` (exact 1-indexed line in the manifest file)
- `version_resolved` (True ONLY for exact pinned/locked versions; NEVER guesses ranges)
- `unresolved_reason` (`""` if resolved, else `unpinned_range` | `bare_name_no_version` | `latest_tag` | `vcs_or_url` | `local_or_workspace`)
"""

import json
import re
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    import tomli as tomllib  # type: ignore

_REQ_EXACT_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:==|===)\s*([A-Za-z0-9][A-Za-z0-9._+-]*)")
_REQ_RANGE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(>=|<=|>|<|~=|\^|!=)\s*([^\s,;]+)")
_REQ_BARE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*$")
_GO_REQ_RE = re.compile(r"^\s*([A-Za-z0-9.\-_/]+)\s+(v[0-9][A-Za-z0-9.\-+]*)\b")
_EXACT_VER_RE = re.compile(r"^v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[A-Za-z0-9.\-+]*))$")
_GRADLE_DEP_RE = re.compile(r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([A-Za-z0-9._-]+:[A-Za-z0-9._-]+):([^'"]+)['"]""")


def _classify_version(ver_s: str) -> tuple[str, bool, str]:
    v = (ver_s or "").strip()
    if not v or v == "*":
        return v or "unspecified", False, "bare_name_no_version"
    if v.lower() == "latest":
        return v, False, "latest_tag"
    if v.startswith(("git+", "http://", "https://", "ssh://", "github:", "git://")) or " @ " in v:
        return v, False, "vcs_or_url"
    if v.startswith(("file:", "link:", "workspace:", "portal:", "./", "../")):
        return v, False, "local_or_workspace"
    m = _EXACT_VER_RE.match(v)
    if m:
        return m.group(1), True, ""
    return v, False, "unpinned_range"


def _dep(
    rel_path: str,
    ecosystem: str,
    name: str,
    version: str,
    is_direct: bool,
    resolved: bool,
    line_number: int = 1,
    unresolved_reason: str = "",
) -> dict[str, Any]:
    return {
        "manifest_file": rel_path,
        "ecosystem": ecosystem,
        "package_name": name,
        "package_version": version,
        "is_direct": is_direct,
        "version_resolved": resolved,
        "unresolved_reason": "" if resolved else (unresolved_reason or "unpinned_range"),
        "line_number": max(1, int(line_number)),
    }


def _find_key_line(lines: list[str], key: str, start_idx: int = 0) -> int:
    pat = re.compile(rf'^\s*"{re.escape(key)}"\s*:')
    for i in range(start_idx, len(lines)):
        if pat.match(lines[i]):
            return i + 1
    return 1


def parse_requirements_txt(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            if line.startswith(("-e ", "git+", "http://", "https://")):
                deps.append(_dep(rel_path, "PyPI", line[:100], line[:80], True, False, idx, "vcs_or_url"))
            continue
        if " @ " in line:
            pkg = line.split(" @ ", 1)[0].strip().lower()
            src = line.split(" @ ", 1)[1].strip()
            deps.append(_dep(rel_path, "PyPI", pkg, src[:80], True, False, idx, "vcs_or_url"))
            continue
        m = _REQ_EXACT_RE.match(line)
        if m:
            deps.append(_dep(rel_path, "PyPI", m.group(1).lower(), m.group(2), True, True, idx))
            continue
        mr = _REQ_RANGE_RE.match(line)
        if mr:
            deps.append(_dep(rel_path, "PyPI", mr.group(1).lower(), f"{mr.group(2)}{mr.group(3)}", True, False, idx, "unpinned_range"))
            continue
        mb = _REQ_BARE_RE.match(line)
        if mb:
            deps.append(_dep(rel_path, "PyPI", mb.group(1).lower(), "unspecified", True, False, idx, "bare_name_no_version"))
    return deps


def parse_pyproject_toml(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    try:
        data = tomllib.loads(text)
    except Exception:
        return deps
    for entry in data.get("project", {}).get("dependencies", []) or []:
        if not isinstance(entry, str):
            continue
        clean = entry.split(";", 1)[0].strip()
        ln = next((i + 1 for i, l in enumerate(lines) if clean in l), 1)
        m = _REQ_EXACT_RE.match(clean)
        if m:
            deps.append(_dep(rel_path, "PyPI", m.group(1).lower(), m.group(2), True, True, ln))
            continue
        mr = _REQ_RANGE_RE.match(clean)
        if mr:
            deps.append(_dep(rel_path, "PyPI", mr.group(1).lower(), f"{mr.group(2)}{mr.group(3)}", True, False, ln, "unpinned_range"))
            continue
        mb = _REQ_BARE_RE.match(clean)
        if mb:
            deps.append(_dep(rel_path, "PyPI", mb.group(1).lower(), "unspecified", True, False, ln, "bare_name_no_version"))
    for name, spec in (data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}).items():
        if name.lower() == "python":
            continue
        ver = spec if isinstance(spec, str) else (spec.get("version", "") if isinstance(spec, dict) else "")
        ln = next((i + 1 for i, l in enumerate(lines) if re.match(rf"^\s*{re.escape(name)}\s*=", l)), 1)
        v, ok, reason = _classify_version(str(ver))
        deps.append(_dep(rel_path, "PyPI", name.lower(), v, True, ok, ln, reason))
    return deps


def parse_pipfile_lock(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    try:
        data = json.loads(text)
    except Exception:
        return deps
    for sec in ("default", "develop"):
        for name, meta in (data.get(sec) or {}).items():
            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                ver = meta["version"].lstrip("=")
                ln = _find_key_line(lines, name)
                deps.append(_dep(rel_path, "PyPI", name.lower(), ver, sec == "default", True, ln))
    return deps


def parse_poetry_lock(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    try:
        data = tomllib.loads(text)
    except Exception:
        return deps
    for pkg in data.get("package", []) or []:
        if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
            ln = next((i + 1 for i, l in enumerate(lines) if f'"{pkg["name"]}"' in l), 1)
            deps.append(_dep(rel_path, "PyPI", str(pkg["name"]).lower(), str(pkg["version"]), False, True, ln))
    return deps


def parse_package_json(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    try:
        data = json.loads(text)
    except Exception:
        return deps
    for section in ("dependencies", "devDependencies"):
        sec_idx = next((i for i, l in enumerate(lines) if f'"{section}"' in l), 0)
        for name, ver in (data.get(section) or {}).items():
            if not isinstance(ver, str):
                continue
            ln = _find_key_line(lines, name, sec_idx)
            v, ok, reason = _classify_version(ver)
            deps.append(_dep(rel_path, "npm", name, v, True, ok, ln, reason))
    return deps


def parse_package_lock_json(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    try:
        data = json.loads(text)
    except Exception:
        return deps
    for pkg_path, meta in (data.get("packages") or {}).items():
        if not pkg_path or not isinstance(meta, dict) or "node_modules/" not in pkg_path:
            continue
        name = pkg_path.rsplit("node_modules/", 1)[-1]
        ver = meta.get("version")
        if name and isinstance(ver, str):
            ln = _find_key_line(lines, pkg_path)
            deps.append(_dep(rel_path, "npm", name, ver, False, True, ln))
    return deps


def parse_yarn_lock(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    cur_name = ""
    cur_line = 1
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        if line and not line.startswith(" ") and not line.startswith("#") and line.endswith(":"):
            header = line.rstrip(":").strip().strip('"').split(",")[0].strip().strip('"')
            if header.startswith("@"):
                parts = header.split("@")
                cur_name = "@" + parts[1] if len(parts) > 2 else ""
            else:
                cur_name = header.split("@", 1)[0]
            cur_line = idx
        elif cur_name and line.strip().startswith("version"):
            m = re.search(r'"([^"]+)"', line)
            if m:
                deps.append(_dep(rel_path, "npm", cur_name, m.group(1), False, True, cur_line))
                cur_name = ""
    return deps


def parse_pnpm_lock(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        m = re.match(r"^\s*['\"]?/?(@?[^@/'\"\s]+)@([0-9][A-Za-z0-9.\-+]*)", line)
        if m and ("packages:" not in line) and ("/" in line or line.startswith("  '")):
            deps.append(_dep(rel_path, "npm", m.group(1), m.group(2), False, True, idx))
    return deps


def parse_pom_xml(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    try:
        if "<!ENTITY" in text.upper() or "<!DOCTYPE" in text.upper():
            return deps
        root = ET.fromstring(text)
    except Exception:
        return deps
    ns_match = re.match(r"(\{[^}]+\})", root.tag)
    ns = ns_match.group(1) if ns_match else ""
    for dep in root.findall(f".//{ns}dependency"):
        group = (dep.findtext(f"{ns}groupId") or "").strip()
        artifact = (dep.findtext(f"{ns}artifactId") or "").strip()
        version = (dep.findtext(f"{ns}version") or "").strip()
        if group and artifact:
            ln = next((i + 1 for i, l in enumerate(lines) if f"<artifactId>{artifact}</artifactId>" in l), 1)
            if not version or version.startswith("${"):
                deps.append(_dep(rel_path, "Maven", f"{group}:{artifact}", version or "unspecified", True, False, ln, "bare_name_no_version"))
            else:
                v, ok, reason = _classify_version(version)
                deps.append(_dep(rel_path, "Maven", f"{group}:{artifact}", v, True, ok, ln, reason))
    return deps


def parse_gradle(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        for m in _GRADLE_DEP_RE.finditer(line):
            v, ok, reason = _classify_version(m.group(2))
            deps.append(_dep(rel_path, "Maven", m.group(1), v, True, ok, idx, reason))
    return deps


def parse_go_mod(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    in_req = False
    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require ("):
            in_req = True
            continue
        if in_req and line == ")":
            in_req = False
            continue
        cand = line[len("require "):].strip() if line.startswith("require ") else (line if in_req else "")
        if cand:
            m = _GO_REQ_RE.match(cand)
            if m:
                deps.append(_dep(rel_path, "Go", m.group(1), m.group(2).lstrip("v"), "// indirect" not in raw, True, idx))
    return deps


def parse_go_sum(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        parts = raw.split()
        if len(parts) >= 2 and parts[1].startswith("v") and not parts[1].endswith("/go.mod"):
            deps.append(_dep(rel_path, "Go", parts[0], parts[1].lstrip("v"), False, True, idx))
    return deps


def parse_composer_json(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    try:
        data = json.loads(text)
    except Exception:
        return deps
    for section in ("require", "require-dev"):
        sec_idx = next((i for i, l in enumerate(lines) if f'"{section}"' in l), 0)
        for name, ver in (data.get(section) or {}).items():
            if name == "php" or name.startswith("ext-") or not isinstance(ver, str):
                continue
            ln = _find_key_line(lines, name, sec_idx)
            v, ok, reason = _classify_version(ver)
            deps.append(_dep(rel_path, "Packagist", name, v, True, ok, ln, reason))
    return deps


def parse_composer_lock(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    try:
        data = json.loads(text)
    except Exception:
        return deps
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and isinstance(pkg.get("version"), str):
                ln = next((i + 1 for i, l in enumerate(lines) if f'"{pkg["name"]}"' in l), 1)
                deps.append(_dep(rel_path, "Packagist", pkg["name"], pkg["version"].lstrip("v"), False, True, ln))
    return deps


def parse_gemfile_lock(path: Path, rel_path: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    in_specs = False
    for idx, raw in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        if raw.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and raw and not raw.startswith(" "):
            in_specs = False
        if in_specs:
            m = re.match(r"^\s{4}([A-Za-z0-9._-]+)\s+\(([0-9][A-Za-z0-9.\-+]*)\)$", raw)
            if m:
                deps.append(_dep(rel_path, "RubyGems", m.group(1), m.group(2), False, True, idx))
    return deps


def parse_all_manifests(root_dir: Path, rel_files: list[str]) -> list[dict[str, Any]]:
    all_deps: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for rel in rel_files:
        fname = Path(rel).name.lower()
        full = root_dir / rel
        if not full.is_file():
            continue
        parsed: list[dict[str, Any]] = []
        if fname.startswith("requirements") and fname.endswith(".txt"):
            parsed = parse_requirements_txt(full, rel)
        elif fname == "pyproject.toml":
            parsed = parse_pyproject_toml(full, rel)
        elif fname == "pipfile.lock":
            parsed = parse_pipfile_lock(full, rel)
        elif fname == "poetry.lock":
            parsed = parse_poetry_lock(full, rel)
        elif fname == "package.json":
            parsed = parse_package_json(full, rel)
        elif fname == "package-lock.json":
            parsed = parse_package_lock_json(full, rel)
        elif fname == "yarn.lock":
            parsed = parse_yarn_lock(full, rel)
        elif fname == "pnpm-lock.yaml":
            parsed = parse_pnpm_lock(full, rel)
        elif fname == "pom.xml":
            parsed = parse_pom_xml(full, rel)
        elif fname in ("build.gradle", "build.gradle.kts"):
            parsed = parse_gradle(full, rel)
        elif fname == "go.mod":
            parsed = parse_go_mod(full, rel)
        elif fname == "go.sum":
            parsed = parse_go_sum(full, rel)
        elif fname == "composer.json":
            parsed = parse_composer_json(full, rel)
        elif fname == "composer.lock":
            parsed = parse_composer_lock(full, rel)
        elif fname == "gemfile.lock":
            parsed = parse_gemfile_lock(full, rel)

        for dep in parsed:
            key = (rel.lower(), dep["ecosystem"], dep["package_name"].lower(), dep["package_version"])
            if key not in seen:
                seen.add(key)
                all_deps.append(dep)
    return all_deps
