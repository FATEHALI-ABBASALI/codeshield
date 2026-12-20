"""Offline startup self-check for the isolated CodeShield scanner container.

Verifies every bundled tool binary and rule pack actually executes cleanly OFFLINE
(without using `semgrep --validate`, which tries to fetch rule lints from semgrep.dev).
Fails with non-zero exit code if a required tool (Semgrep, Bandit, Gitleaks) is broken.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RULES_DIR = Path(__file__).parent / "rules"


def _run(cmd: list[str], timeout: int = 30) -> tuple[bool, str]:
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
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()[:300]
            return False, f"exit {proc.returncode}: {err}"
        out = (proc.stdout or proc.stderr).strip().splitlines()[0][:80]
        return True, out
    except Exception as exc:
        return False, str(exc)[:200]


def _smoke_check_semgrep_pack(rule_file: Path, sample_py: Path) -> tuple[bool, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp/scanner_home"),
        "LANG": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "NO_PROXY": "*",
    }
    cmd = [
        "semgrep", "scan",
        "--config", str(rule_file),
        "--json",
        "--metrics", "off",
        "--disable-version-check",
        "--no-git-ignore",
        "--timeout", "10",
        str(sample_py),
    ]
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=45, check=False)
        if not proc.stdout.strip():
            return False, f"empty output (exit {proc.returncode}): {(proc.stderr or '')[:200]}"
        data = json.loads(proc.stdout)
        errors = data.get("errors") or []
        if errors:
            return False, f"rule errors: {str(errors[0])[:200]}"
        return True, f"loaded offline (version {data.get('version', '?')}, hits={len(data.get('results', []))})"
    except Exception as exc:
        return False, str(exc)[:200]


def run_self_check() -> tuple[bool, dict[str, dict[str, str | bool]]]:
    results: dict[str, dict[str, str | bool]] = {}
    all_ok = True

    for name, cmd, required in (
        ("semgrep", ["semgrep", "--version"], True),
        ("bandit", ["bandit", "--version"], True),
        ("gitleaks", ["gitleaks", "version"], True),
        ("eslint", ["/opt/eslint/node_modules/.bin/eslint", "--version"], False),
    ):
        bin_path = cmd[0]
        if not (bin_path.startswith("/") and Path(bin_path).exists()) and not shutil.which(bin_path):
            results[name] = {"ok": False, "required": required, "detail": f"missing binary: {bin_path}"}
            if required:
                all_ok = False
            continue
        ok, detail = _run(cmd, timeout=30)
        results[name] = {"ok": ok, "required": required, "detail": detail}
        if required and not ok:
            all_ok = False

    # Offline rule-pack execution check (zero network calls)
    with tempfile.TemporaryDirectory(prefix="cs_selfcheck_") as tmpdir:
        sample_py = Path(tmpdir) / "smoke.py"
        sample_py.write_text(
            "import yaml\nfrom flask import request\nx = request.args.get('a')\nyaml.load(x)\n",
            encoding="utf-8",
        )
        for pack_name, fname in (
            ("semgrep_rules_taint", "codeshield-taint.yml"),
            ("semgrep_rules_ast", "codeshield.yml"),
            ("semgrep_rules_v4", "codeshield-v4.yml"),
            ("semgrep_rules_v6", "codeshield-v6.yml"),
        ):
            rpath = RULES_DIR / fname
            if not rpath.exists():
                results[pack_name] = {"ok": False, "required": True, "detail": f"missing {fname}"}
                all_ok = False
                continue
            ok, detail = _smoke_check_semgrep_pack(rpath, sample_py)
            results[pack_name] = {"ok": ok, "required": True, "detail": detail}
            if not ok:
                all_ok = False

    return all_ok, results


def main() -> int:
    ok, results = run_self_check()
    for name, info in results.items():
        flag = "OK" if info["ok"] else ("FAIL" if info["required"] else "WARN")
        print(f"[{flag}] {name}: {info['detail']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
