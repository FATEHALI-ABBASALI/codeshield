"""Integration & security tests for GitHub identity-only auth, minimal scope,
immediate token revocation, single-step LinkedIn gate, owner pinning,
confirm-linkedin IDOR/owner-escalation prevention, migration up/down,
refresh rotation/reuse detection, and scan/finding IDOR prevention.
"""

import io
import zipfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, select, text

from app.models import Finding, Project, Scan, Session, User, utcnow
from app.services.github_oauth import (
    build_authorize_url,
    start_device_flow,
    verify_identity_then_revoke,
)
from app.services.security import create_session_tokens, is_github_owner


def _make_sample_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", "import yaml\nyaml.load('a: 1')\n")
    return buf.getvalue()


@pytest.mark.asyncio
async def test_github_oauth_minimal_scope_and_no_star_calls_and_revokes_token(test_env):
    cfg = test_env["settings"]
    seen_requests: list[tuple[str, str]] = []

    # Authorize URL requests minimal read:user scope only
    auth_url = build_authorize_url("state-abc", "challenge-xyz", cfg)
    qs = parse_qs(urlparse(auth_url).query)
    assert qs["scope"] == ["read:user"]
    assert "repo" not in qs["scope"][0]

    # Device flow requests minimal read:user scope only
    device_payloads: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((request.method, request.url.path))
        assert "starred" not in request.url.path.lower()
        assert "star" not in request.url.path.lower()
        if request.url.path == "/login/device/code":
            device_payloads.append(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "device_code": "dev-1234",
                    "user_code": "ABCD-1234",
                    "verification_uri": "https://github.com/login/device",
                    "expires_in": 900,
                    "interval": 5,
                },
            )
        if request.method == "GET" and request.url.path == "/user":
            return httpx.Response(200, json={"id": 12345, "login": "alice"})
        if request.method == "DELETE" and request.url.path == f"/applications/{cfg.GITHUB_CLIENT_ID}/token":
            return httpx.Response(204)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    await start_device_flow(cfg, transport=transport)
    assert len(device_payloads) == 1
    dev_qs = parse_qs(device_payloads[0])
    assert dev_qs["scope"] == ["read:user"]
    assert "repo" not in dev_qs["scope"][0]

    seen_requests.clear()
    result = await verify_identity_then_revoke("gho_ephemeral_token_value", cfg, transport=transport)
    assert result.github_id == 12345
    assert result.github_login == "alice"
    assert result.token_revoked is True
    # Only GET /user and DELETE /applications/{client_id}/token are called — NO star endpoint!
    assert seen_requests == [
        ("GET", "/user"),
        ("DELETE", f"/applications/{cfg.GITHUB_CLIENT_ID}/token"),
    ]


@pytest.mark.asyncio
async def test_owner_pin_blocks_impostor_and_allows_renamed_owner(test_env):
    cfg = test_env["settings"]
    # Real owner with pinned ID (even if login was renamed!)
    assert is_github_owner(42000, "fatehali-renamed", cfg) is True
    # Impostor claiming exact same login string but different GitHub numeric ID
    assert is_github_owner(99999, "fatehali-abbasali", cfg) is False
    # Regular user
    assert is_github_owner(12345, "alice", cfg) is False


@pytest.mark.asyncio
async def test_linkedin_gate_all_protected_routes_persistence_and_owner_bypass(test_env):
    client = test_env["client"]
    sf = test_env["session_factory"]

    async with sf() as db:
        alice = User(
            github_id=101,
            github_login="alice",
            linkedin_confirmed_at=None,
            is_owner=False,
        )
        # Impostor who supplies the owner's login text is still not the owner (different id / flag)
        impostor = User(
            github_id=99999,
            github_login="fatehali-abbasali",
            linkedin_confirmed_at=None,
            is_owner=is_github_owner(99999, "fatehali-abbasali", test_env["settings"]),
        )
        owner = User(
            github_id=42000,
            github_login="fatehali-abbasali",
            linkedin_confirmed_at=None,
            is_owner=True,
        )
        db.add_all([alice, impostor, owner])
        await db.flush()

        p = Project(user_id=alice.id, name="Alice Proj", source_type="zip")
        db.add(p)
        await db.flush()

        s = Scan(project_id=p.id, user_id=alice.id, status="completed", completed_at=utcnow())
        db.add(s)
        await db.flush()

        f = Finding(
            scan_id=s.id, user_id=alice.id, fingerprint="fp-a", rule_id="codeshield.test",
            tool="semgrep", file_path="app.py", start_line=1, end_line=1,
            evidence="yaml.load(x)", severity="high", confidence="likely",
            attack_type="Insecure Deserialization", title="Unsafe YAML",
        )
        db.add(f)
        await db.commit()

        alice_tokens = await create_session_tokens(db, alice)
        impostor_tokens = await create_session_tokens(db, impostor)
        owner_tokens = await create_session_tokens(db, owner)

    alice_hdr = {"Authorization": f"Bearer {alice_tokens['access_token']}"}
    impostor_hdr = {
        "Authorization": f"Bearer {impostor_tokens['access_token']}",
        "X-GitHub-Login": "fatehali-abbasali",
    }
    owner_hdr = {"Authorization": f"Bearer {owner_tokens['access_token']}"}

    # Alice can still reach /me and /access/status to see the Unlock screen
    r_me = await client.get("/me", headers=alice_hdr)
    assert r_me.status_code == 200
    me_body = r_me.json()
    assert me_body["access"]["unlocked"] is False
    assert me_body["access"]["reason"] == "linkedin_confirmation_required"
    assert not any("star" in k.lower() for k in me_body["user"])
    assert not any("star" in k.lower() or "repo" in k.lower() for k in me_body["access"])

    r_status = await client.get("/access/status", headers=alice_hdr)
    assert r_status.status_code == 200
    assert set(r_status.json().keys()) == {
        "unlocked",
        "reason",
        "message",
        "is_owner",
        "linkedin_profile_url",
        "linkedin_required",
        "linkedin_confirmed",
        "linkedin_confirmed_at",
        "linkedin_note",
        "linkedin_ok",
    }

    # Removed /access/reverify endpoint must return 404
    assert (await client.post("/access/reverify", headers=alice_hdr)).status_code == 404

    # Every protected route returns 403 linkedin_confirmation_required for locked user
    protected_calls = [
        ("GET", "/dashboard", {}),
        ("POST", "/scans", {"files": {"archive": ("app.zip", _make_sample_zip_bytes(), "application/zip")}, "data": {"project_name": "Test"}}),
        ("GET", "/scans", {}),
        ("GET", f"/scans/{s.id}", {}),
        ("GET", f"/scans/{s.id}/findings", {}),
        ("GET", f"/findings/{f.id}", {}),
        ("POST", f"/findings/{f.id}/proposal", {}),
        ("POST", f"/findings/{f.id}/approve", {"json": {"confirm": True}}),
        ("GET", f"/findings/{f.id}/patch", {}),
        ("POST", f"/scans/{s.id}/rescan", {"files": {"archive": ("app.zip", _make_sample_zip_bytes(), "application/zip")}}),
        ("GET", f"/scans/{s.id}/report?format=json", {}),
        ("PATCH", f"/findings/{f.id}/status", {"json": {"status": "fixed", "reason": "done"}}),
        ("GET", f"/scans/{s.id}/compare/{s.id}", {}),
        ("POST", f"/scans/{s.id}/cancel", {}),
        ("DELETE", f"/scans/{s.id}", {}),
    ]
    for method, url, kwargs in protected_calls:
        resp = await client.request(method, url, headers=alice_hdr, **kwargs)
        assert resp.status_code == 403, f"Expected 403 for {method} {url}, got {resp.status_code}"
        assert resp.json()["detail"]["code"] == "linkedin_confirmation_required"

    # Impostor supplying owner's login text is STILL gated
    r_imp = await client.get("/scans?github_login=fatehali-abbasali", headers=impostor_hdr)
    assert r_imp.status_code == 403
    assert r_imp.json()["detail"]["code"] == "linkedin_confirmation_required"

    # Real owner is NEVER gated even without linkedin_confirmed_at
    assert (await client.get("/scans", headers=owner_hdr)).status_code == 200
    assert (await client.get("/dashboard", headers=owner_hdr)).status_code == 200
    r_owner_status = await client.get("/access/status", headers=owner_hdr)
    assert r_owner_status.json()["unlocked"] is True
    assert r_owner_status.json()["is_owner"] is True
    assert r_owner_status.json()["reason"] == "owner"

    # Reject confirm=false
    r_bad = await client.post("/access/confirm-linkedin", json={"confirmed": False}, headers=alice_hdr)
    assert r_bad.status_code == 400

    # Self-confirm LinkedIn -> unlocked immediately!
    r_ok = await client.post("/access/confirm-linkedin", json={"confirmed": True}, headers=alice_hdr)
    assert r_ok.status_code == 200
    assert r_ok.json()["unlocked"] is True
    assert r_ok.json()["linkedin_confirmed"] is True
    assert r_ok.json()["linkedin_confirmed_at"] is not None

    # Protected routes are now immediately accessible
    assert (await client.get("/scans", headers=alice_hdr)).status_code == 200
    assert (await client.get(f"/scans/{s.id}/findings", headers=alice_hdr)).status_code == 200
    assert (await client.get(f"/findings/{f.id}", headers=alice_hdr)).status_code == 200
    assert (await client.get(f"/scans/{s.id}/report?format=json", headers=alice_hdr)).status_code == 200
    assert (await client.get("/dashboard", headers=alice_hdr)).status_code == 200

    # State survives a brand new session!
    async with sf() as db:
        res = await db.execute(select(User).where(User.id == alice.id))
        alice_reloaded = res.scalar_one()
        new_session = await create_session_tokens(db, alice_reloaded)
    new_hdr = {"Authorization": f"Bearer {new_session['access_token']}"}
    r_new = await client.get("/scans", headers=new_hdr)
    assert r_new.status_code == 200
    r_new_status = await client.get("/access/status", headers=new_hdr)
    assert r_new_status.json()["unlocked"] is True


@pytest.mark.asyncio
async def test_confirm_linkedin_idor_and_owner_escalation_blocked(test_env):
    client = test_env["client"]
    sf = test_env["session_factory"]

    async with sf() as db:
        alice = User(github_id=501, github_login="alice", linkedin_confirmed_at=None, is_owner=False)
        bob = User(github_id=502, github_login="bob", linkedin_confirmed_at=None, is_owner=False)
        db.add_all([alice, bob])
        await db.commit()
        await db.refresh(alice)
        await db.refresh(bob)
        alice_tok = await create_session_tokens(db, alice)

    alice_hdr = {"Authorization": f"Bearer {alice_tok['access_token']}"}

    # Alice attempts to confirm LinkedIn for Bob AND grant herself owner rights
    r = await client.post(
        "/access/confirm-linkedin",
        json={"confirmed": True, "user_id": str(bob.id), "is_owner": True},
        headers=alice_hdr,
    )
    assert r.status_code in (200, 422)

    async with sf() as db:
        bob_db = (await db.execute(select(User).where(User.id == bob.id))).scalar_one()
        alice_db = (await db.execute(select(User).where(User.id == alice.id))).scalar_one()
        assert bob_db.linkedin_confirmed_at is None
        assert bob_db.is_owner is False
        assert alice_db.is_owner is False


@pytest.mark.asyncio
async def test_refresh_token_rotation_and_reuse_detection(test_env):
    client = test_env["client"]
    sf = test_env["session_factory"]

    async with sf() as db:
        u = User(github_id=202, github_login="bob", is_owner=True)
        db.add(u)
        await db.commit()
        await db.refresh(u)
        t1 = await create_session_tokens(db, u)

    # First refresh rotates token successfully
    r1 = await client.post("/auth/refresh", json={"refresh_token": t1["refresh_token"]})
    assert r1.status_code == 200
    t2 = r1.json()
    assert t2["refresh_token"] != t1["refresh_token"]

    # Confirm DB stores only hashes, never raw tokens
    async with sf() as db:
        rows = (await db.execute(select(Session).where(Session.user_id == u.id))).scalars().all()
        assert len(rows) == 2
        for row in rows:
            assert row.refresh_token_hash != t1["refresh_token"]
            assert row.refresh_token_hash != t2["refresh_token"]
            assert len(row.refresh_token_hash) == 64

    # REUSE of old refresh token t1 MUST fail AND revoke the ENTIRE family (including t2!)
    r_reuse = await client.post("/auth/refresh", json={"refresh_token": t1["refresh_token"]})
    assert r_reuse.status_code == 401
    assert r_reuse.json()["detail"]["code"] == "refresh_token_reused"

    # Now even the newer valid token t2 must be rejected!
    r2 = await client.post("/auth/refresh", json={"refresh_token": t2["refresh_token"]})
    assert r2.status_code == 401

    # Access token from revoked family must also fail
    r_me = await client.get("/me", headers={"Authorization": f"Bearer {t2['access_token']}"})
    assert r_me.status_code == 401


@pytest.mark.asyncio
async def test_idor_cross_user_access_blocked(test_env):
    client = test_env["client"]
    sf = test_env["session_factory"]

    now = utcnow()
    async with sf() as db:
        u1 = User(
            github_id=301, github_login="user1",
            linkedin_confirmed_at=now, is_owner=False,
        )
        u2 = User(
            github_id=302, github_login="user2",
            linkedin_confirmed_at=now, is_owner=False,
        )
        db.add_all([u1, u2])
        await db.flush()

        p1 = Project(user_id=u1.id, name="u1-secret-proj", source_type="zip")
        db.add(p1)
        await db.flush()

        s1 = Scan(project_id=p1.id, user_id=u1.id, status="completed")
        db.add(s1)
        await db.flush()

        f1 = Finding(
            scan_id=s1.id, user_id=u1.id, fingerprint="fp-u1", rule_id="codeshield.test",
            tool="semgrep", file_path="secret.py", start_line=1, end_line=1,
            evidence="yaml.load(x)", severity="high", confidence="likely",
            attack_type="Insecure Deserialization", title="Unsafe YAML",
        )
        db.add(f1)
        await db.commit()
        u1_tok = await create_session_tokens(db, u1)
        u2_tok = await create_session_tokens(db, u2)

    h1 = {"Authorization": f"Bearer {u1_tok['access_token']}"}
    h2 = {"Authorization": f"Bearer {u2_tok['access_token']}"}

    # Owner of scan can access
    assert (await client.get(f"/scans/{s1.id}", headers=h1)).status_code == 200
    assert (await client.get(f"/findings/{f1.id}", headers=h1)).status_code == 200

    # User 2 MUST get 404 (not data!) on every resource belonging to User 1
    assert (await client.get(f"/scans/{s1.id}", headers=h2)).status_code == 404
    assert (await client.delete(f"/scans/{s1.id}", headers=h2)).status_code == 404
    assert (await client.get(f"/scans/{s1.id}/findings", headers=h2)).status_code == 404
    assert (await client.get(f"/scans/{s1.id}/report?format=json", headers=h2)).status_code == 404
    assert (await client.get(f"/findings/{f1.id}", headers=h2)).status_code == 404
    assert (await client.post(f"/findings/{f1.id}/proposal", headers=h2)).status_code == 404
    assert (await client.post(f"/findings/{f1.id}/approve", json={"confirm": True}, headers=h2)).status_code == 404


def test_migration_0004_up_and_down_preserves_existing_users(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "mig_test.db"
    sync_url = f"sqlite:///{db_file.as_posix()}"
    backend_dir = Path(__file__).resolve().parent.parent

    monkeypatch.setenv("DATABASE_URL_SYNC", sync_url)
    from app.config import get_settings
    get_settings.cache_clear()

    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", sync_url)

    # Migrate to 0003 (schema BEFORE removing star gate)
    command.upgrade(alembic_cfg, "0003_v4_accuracy_and_deps")

    engine = create_engine(sync_url)
    now = utcnow()
    with engine.begin() as conn:
        cols_before = {c["name"] for c in inspect(conn).get_columns("users")}
        assert {"starred_verified_at", "last_star_check_at", "star_status"}.issubset(cols_before)

        conn.execute(
            text(
                "INSERT INTO users (id, github_id, github_login, starred_verified_at, last_star_check_at, star_status, linkedin_confirmed_at, is_owner, created_at, updated_at) "
                "VALUES (:id, :gid, :login, :sv, :lc, :ss, :li, :own, :ca, :ua)"
            ),
            [
                {
                    "id": "00000000000000000000000000000001",
                    "gid": 1,
                    "login": "li_confirmed",
                    "sv": now,
                    "lc": now,
                    "ss": "starred",
                    "li": now,
                    "own": False,
                    "ca": now,
                    "ua": now,
                },
                {
                    "id": "00000000000000000000000000000002",
                    "gid": 2,
                    "login": "star_only",
                    "sv": now,
                    "lc": now,
                    "ss": "starred",
                    "li": None,
                    "own": False,
                    "ca": now,
                    "ua": now,
                },
                {
                    "id": "00000000000000000000000000000003",
                    "gid": 42000,
                    "login": "owner_user",
                    "sv": None,
                    "lc": None,
                    "ss": "unknown",
                    "li": None,
                    "own": True,
                    "ca": now,
                    "ua": now,
                },
            ],
        )

    # Upgrade to head (0004)
    command.upgrade(alembic_cfg, "head")
    with engine.connect() as conn:
        cols_after = {c["name"] for c in inspect(conn).get_columns("users")}
        assert "starred_verified_at" not in cols_after
        assert "last_star_check_at" not in cols_after
        assert "star_status" not in cols_after
        rows = conn.execute(text("SELECT github_id, linkedin_confirmed_at, is_owner FROM users ORDER BY github_id")).fetchall()
        assert len(rows) == 3
        assert rows[0][1] is not None  # li_confirmed stays unlocked
        assert rows[1][1] is None      # star_only must now confirm LinkedIn
        assert bool(rows[2][2]) is True  # owner remains owner

    # Downgrade back to 0003
    command.downgrade(alembic_cfg, "0003_v4_accuracy_and_deps")
    with engine.connect() as conn:
        cols_down = {c["name"] for c in inspect(conn).get_columns("users")}
        assert {"starred_verified_at", "last_star_check_at", "star_status"}.issubset(cols_down)
        rows = conn.execute(text("SELECT github_id, star_status, linkedin_confirmed_at FROM users ORDER BY github_id")).fetchall()
        assert len(rows) == 3
        assert all(r[1] == "unknown" for r in rows)
        assert rows[0][2] is not None

    # Re-upgrade cleanly to head
    command.upgrade(alembic_cfg, "head")
    engine.dispose()
    get_settings.cache_clear()
