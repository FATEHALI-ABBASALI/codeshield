"""Scanner sandbox unit, archive security, parser, metrics, and docker-compose isolation tests."""

import json
import stat
import sys
import uuid
import zipfile
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scanner.archive import ArchiveLimits, ScannerArchiveError, safe_extract_zip
from scanner.main import process_job
from scanner.metrics import compute_quality_metrics, detect_languages_and_skipped
from scanner.parsers import parse_all_manifests
from scanner.runners import mask_secret_value


def test_scanner_safe_extract_blocks_traversal_and_symlinks(tmp_path: Path):
    bad_zip = tmp_path / "trav.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../outside.py", "print(1)")
    with pytest.raises(ScannerArchiveError) as exc:
        safe_extract_zip(bad_zip, tmp_path / "dest", ArchiveLimits())
    assert exc.value.code == "path_traversal"

    sym_zip = tmp_path / "sym.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("evil_link")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ScannerArchiveError) as exc2:
        safe_extract_zip(sym_zip, tmp_path / "dest2", ArchiveLimits())
    assert exc2.value.code == "symlink_rejected"


def test_dependency_parsers_and_xxe_safety(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\nflask~=3.0.0\n# comment\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"express": "^4.19.2"}}), encoding="utf-8"
    )
    (tmp_path / "go.mod").write_text(
        "module example.com/app\nrequire (\n  github.com/gin-gonic/gin v1.10.0\n)\n", encoding="utf-8"
    )
    (tmp_path / "composer.json").write_text(
        json.dumps({"require": {"php": "^8.2", "laravel/framework": "^11.0.0"}}), encoding="utf-8"
    )
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency><groupId>org.apache</groupId>"
        "<artifactId>commons</artifactId><version>1.2.3</version></dependency></dependencies></project>",
        encoding="utf-8",
    )
    # Malicious XXE pom must be safely ignored
    (tmp_path / "evil_pom.xml").write_text(
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project>&xxe;</project>',
        encoding="utf-8",
    )
    files = ["requirements.txt", "package.json", "go.mod", "composer.json", "pom.xml", "evil_pom.xml"]
    deps = parse_all_manifests(tmp_path, files)
    names = {d["package_name"] for d in deps}
    assert "requests" in names
    assert "express" in names
    assert "github.com/gin-gonic/gin" in names
    assert "laravel/framework" in names
    assert "org.apache:commons" in names

    supported, unsupported, skipped, frameworks = detect_languages_and_skipped(
        files + ["app.py", "legacy.rb"], deps
    )
    assert "Python" in supported
    assert "Ruby" in unsupported
    assert any(s["path"] == "legacy.rb" for s in skipped)
    assert "Flask" in frameworks


def test_metrics_and_secret_masking(tmp_path: Path):
    py = tmp_path / "sample.py"
    py.write_text("def foo(x):\n    if x > 0:\n        return x\n    return -x\n", encoding="utf-8")
    m = compute_quality_metrics(tmp_path, ["sample.py"])
    assert m["files_analyzed"] == 1
    assert m["functions_analyzed"] == 1
    assert m["avg_cyclomatic_complexity"] == 2.0

    masked = mask_secret_value("AKIAIOSFODNN7EXAMPLE")
    assert masked == "AKIA***REDACTED***"
    assert "IOSFODNN7" not in masked


def test_process_job_handles_malicious_archive_and_cleans_up(tmp_path: Path):
    inbox = tmp_path / "inbox"
    outbox = tmp_path / "outbox"
    work = tmp_path / "work"
    job_id = str(uuid.uuid4())
    job_dir = inbox / job_id
    job_dir.mkdir(parents=True)

    with zipfile.ZipFile(job_dir / "archive.zip", "w") as zf:
        zf.writestr("../escape.py", "evil()")
    (job_dir / "job.json").write_text(json.dumps({"job_id": job_id}), encoding="utf-8")

    process_job(job_dir, outbox, work, ArchiveLimits(), timeout_seconds=30)
    result_file = outbox / job_id / "result.json"
    assert result_file.is_file()
    payload = json.loads(result_file.read_text(encoding="utf-8"))
    assert payload["status"] == "failed"
    assert payload["error_code"] == "path_traversal"
    # Workspace must be completely cleaned up!
    assert list(work.iterdir()) == []


def test_docker_compose_scanner_isolation_hardening():
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    compose_raw = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")

    # Zero Docker socket anywhere!
    assert "docker.sock" not in compose_raw

    scanner = compose["services"]["scanner"]
    assert scanner["read_only"] is True
    assert scanner["user"] == "10001:10001"
    assert "ALL" in scanner["cap_drop"]
    assert "no-new-privileges:true" in scanner["security_opt"]
    assert scanner["pids_limit"] <= 512
    assert "ports" not in scanner
    assert any(":ro" in v and "inbox" in v for v in scanner["volumes"])
    assert any("noexec" in t for t in scanner["tmpfs"])

    # scanner_net must be internal: true
    assert compose["networks"]["scanner_net"]["internal"] is True
    # DB and Redis must NOT expose host ports
    assert "ports" not in compose["services"]["db"]
    assert "ports" not in compose["services"]["redis"]
