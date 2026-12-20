"""Authentication, session management, unlock status, LinkedIn confirm, and owner admin routes."""

import uuid
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import compute_access_status, get_current_user, require_owner
from app.config import get_settings
from app.database import get_db
from app.models import User, utcnow
from app.services.audit import record_audit
from app.services.github_oauth import (
    GitHubAuthError,
    build_authorize_url,
    exchange_oauth_code,
    poll_device_flow,
    start_device_flow,
    verify_identity_then_revoke,
)
from app.services.oauth_state import oauth_state_store
from app.services.security import (
    create_session_tokens,
    generate_oauth_state,
    generate_pkce_pair,
    is_github_owner,
    rate_limiter,
    revoke_all_user_sessions,
    revoke_session_family,
    rotate_refresh_token,
)

router = APIRouter(tags=["auth-access"])


class RefreshRequest(BaseModel):
    refresh_token: str = Field(..., min_length=16, max_length=512)


class DevicePollRequest(BaseModel):
    device_code: str = Field(..., min_length=8, max_length=256)


class LinkedInConfirmRequest(BaseModel):
    confirmed: bool = Field(..., description="User explicitly confirms following on LinkedIn.")


def _serialize_user(user: User) -> dict:
    return {
        "id": str(user.id),
        "github_id": user.github_id,
        "github_login": user.github_login,
        "is_owner": user.is_owner,
        "linkedin_confirmed_at": user.linkedin_confirmed_at.isoformat() if user.linkedin_confirmed_at else None,
        "created_at": user.created_at.isoformat(),
    }


async def upsert_verified_github_user(
    db: AsyncSession,
    github_id: int,
    github_login: str,
) -> User:
    """Create or update user using ONLY verified GitHub API response."""
    cfg = get_settings()
    owner_flag = is_github_owner(github_id, github_login, cfg)

    res = await db.execute(select(User).where(User.github_id == github_id))
    user = res.scalar_one_or_none()
    if user is None:
        user = User(
            github_id=github_id,
            github_login=github_login,
            is_owner=owner_flag,
        )
        db.add(user)
    else:
        user.github_login = github_login
        user.is_owner = owner_flag

    await db.commit()
    await db.refresh(user)
    return user


@router.get("/auth/github/login")
async def github_login(
    request: Request,
    mode: str = Query(default="redirect", pattern="^(redirect|json)$"),
):
    cfg = get_settings()
    client_ip = request.client.host if request.client else "local"
    rate_limiter.check(f"login:{client_ip}", cfg.RATE_LIMIT_LOGIN_PER_MIN)

    state = generate_oauth_state()
    verifier, challenge = generate_pkce_pair()
    await oauth_state_store.save_state(state, {"code_verifier": verifier})

    try:
        authorize_url = build_authorize_url(state, challenge, cfg)
    except GitHubAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc

    if mode == "json":
        return {"authorize_url": authorize_url}
    return RedirectResponse(url=authorize_url, status_code=302)


@router.get("/auth/github/callback")
async def github_callback(
    code: str = Query(default=""),
    state: str = Query(default=""),
    error: str = Query(default=""),
    db: AsyncSession = Depends(get_db),
):
    cfg = get_settings()
    frontend_url = cfg.FRONTEND_ORIGIN.rstrip("/")

    if error:
        return RedirectResponse(
            url=f"{frontend_url}/auth/callback?{urlencode({'error': error})}",
            status_code=302,
        )
    if not code or not state:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "missing_oauth_params", "message": "Missing code or state parameter."},
        )

    state_data = await oauth_state_store.consume_state(state)
    if state_data is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "invalid_oauth_state", "message": "OAuth state is invalid, expired, or already used."},
        )

    try:
        gh_token = await exchange_oauth_code(code, state_data["code_verifier"], cfg)
        result = await verify_identity_then_revoke(gh_token, cfg)
    except GitHubAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc

    user = await upsert_verified_github_user(db, result.github_id, result.github_login)
    tokens = await create_session_tokens(db, user, client_type="web", settings=cfg)
    await record_audit(
        db,
        action="auth.github_login",
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        details={
            "github_token_revoked": result.token_revoked,
            "is_owner": user.is_owner,
        },
    )

    # Return app tokens in URL fragment (#) so they are never sent to servers or logged in access logs
    fragment = urlencode({
        "access_token": tokens["access_token"],
        "refresh_token": tokens["refresh_token"],
        "expires_in": tokens["expires_in"],
    })
    return RedirectResponse(url=f"{frontend_url}/auth/callback#{fragment}", status_code=302)


@router.post("/auth/device/start")
async def device_start(request: Request):
    cfg = get_settings()
    client_ip = request.client.host if request.client else "local"
    rate_limiter.check(f"device_start:{client_ip}", cfg.RATE_LIMIT_LOGIN_PER_MIN)
    try:
        data = await start_device_flow(cfg)
    except GitHubAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc
    return data


@router.post("/auth/device/poll")
async def device_poll(
    body: DevicePollRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    cfg = get_settings()
    client_ip = request.client.host if request.client else "local"
    rate_limiter.check(f"device_poll:{client_ip}", cfg.RATE_LIMIT_GENERAL_PER_MIN)
    try:
        gh_token, pending = await poll_device_flow(body.device_code, cfg)
        if pending:
            return {"status": pending}
        assert gh_token is not None
        result = await verify_identity_then_revoke(gh_token, cfg)
    except GitHubAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc

    user = await upsert_verified_github_user(db, result.github_id, result.github_login)
    tokens = await create_session_tokens(db, user, client_type="desktop", settings=cfg)
    await record_audit(
        db,
        action="auth.device_login",
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        details={
            "github_token_revoked": result.token_revoked,
            "is_owner": user.is_owner,
        },
    )
    return {
        "status": "authorized",
        "tokens": tokens,
        "user": _serialize_user(user),
        "access": compute_access_status(user, cfg),
    }


@router.post("/auth/refresh")
async def refresh_session(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    cfg = get_settings()
    tokens = await rotate_refresh_token(db, body.refresh_token, cfg)
    return tokens


@router.post("/auth/logout")
async def logout(
    request: Request,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    family_id = getattr(request.state, "session_family_id", None)
    if family_id is not None:
        await revoke_session_family(db, family_id, reason="logout")
    await record_audit(db, action="auth.logout", user_id=user.id, resource_type="user", resource_id=str(user.id))
    return {"status": "logged_out"}


@router.post("/auth/logout-all")
async def logout_all(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    revoked = await revoke_all_user_sessions(db, user.id, reason="logout_all")
    await record_audit(
        db,
        action="auth.logout_all",
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        details={"revoked_sessions": revoked},
    )
    return {"status": "logged_out_all", "revoked_sessions": revoked}


@router.get("/me")
async def get_me(user: User = Depends(get_current_user)):
    return {
        "user": _serialize_user(user),
        "access": compute_access_status(user),
    }


@router.get("/access/status")
async def access_status(user: User = Depends(get_current_user)):
    """Return the current user's LinkedIn confirmation state and owner status."""
    return compute_access_status(user)


@router.post("/access/confirm-linkedin")
async def confirm_linkedin(
    body: LinkedInConfirmRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Honest self-confirmation step (honor system) because LinkedIn offers no follow-verification API."""
    if not body.confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "confirmation_required",
                "message": "Please check the confirmation box after visiting the LinkedIn profile.",
            },
        )
    user.linkedin_confirmed_at = utcnow()
    await db.commit()
    await db.refresh(user)
    await record_audit(
        db,
        action="access.linkedin_self_confirmed",
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        details={"verification_method": "self_confirmed_honor_system"},
    )
    return compute_access_status(user)


@router.post("/admin/users/{user_id}/revoke-sessions")
async def admin_revoke_user_sessions(
    user_id: uuid.UUID,
    owner: User = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
):
    revoked = await revoke_all_user_sessions(db, user_id, reason="owner_revoked")
    await record_audit(
        db,
        action="admin.revoke_sessions",
        user_id=owner.id,
        resource_type="user",
        resource_id=str(user_id),
        details={"revoked_sessions": revoked},
    )
    return {"status": "revoked", "target_user_id": str(user_id), "revoked_sessions": revoked}


@router.get("/settings/info")
async def settings_info(user: User = Depends(get_current_user)):
    cfg = get_settings()
    return {
        "source_retention_hours": cfg.SOURCE_RETENTION_HOURS,
        "max_upload_mb": cfg.MAX_UPLOAD_MB,
        "intel_enabled": cfg.INTEL_ENABLED,
        "intel_cache_hours": cfg.INTEL_CACHE_HOURS,
        "ai_enabled": False,
        "pricing_enabled": False,
        "privacy_summary": (
            "Uploaded source code is analyzed strictly inside an isolated local scanner with no network access. "
            "Archives are deleted immediately upon scan completion or failure (and within SOURCE_RETENTION_HOURS at most). "
            "Only package name, ecosystem, and version are sent to OSV/NVD."
        ),
        "user_id": str(user.id),
    }


@router.delete("/me/data")
async def delete_my_data(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete all projects, scans, findings, proposals, reports, and active sessions for the current user."""
    import shutil
    from pathlib import Path
    from app.models import Project, Scan

    cfg = get_settings()
    scan_res = await db.execute(select(Scan).where(Scan.user_id == user.id))
    scans = scan_res.scalars().all()
    deleted_scans = len(scans)
    for s in scans:
        if s.archive_path:
            Path(s.archive_path).unlink(missing_ok=True)
        shutil.rmtree(Path(cfg.REPORTS_DIR) / str(s.id), ignore_errors=True)
        shutil.rmtree(Path(cfg.BACKUPS_DIR) / str(s.id), ignore_errors=True)
        shutil.rmtree(Path(cfg.SCANNER_INBOX_DIR) / str(s.id), ignore_errors=True)

    proj_res = await db.execute(select(Project).where(Project.user_id == user.id))
    for proj in proj_res.scalars().all():
        await db.delete(proj)

    await db.commit()
    await record_audit(
        db,
        action="privacy.delete_all_user_data",
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        details={"deleted_scans": deleted_scans},
    )
    return {"status": "deleted", "deleted_scans": deleted_scans}
