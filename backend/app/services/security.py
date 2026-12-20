"""Token issuing, refresh-token rotation with reuse detection, PKCE, and owner checks."""

import base64
import hashlib
import hmac
import secrets
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.models import Session, User, utcnow


def _ensure_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def hash_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a refresh token. Never store raw tokens."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def generate_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge_S256)."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def generate_oauth_state() -> str:
    return secrets.token_urlsafe(32)


def is_github_owner(github_id: int, github_login: str, settings: Optional[Settings] = None) -> bool:
    """Determine owner rights solely from verified GitHub API identity.

    If OWNER_GITHUB_ID is configured, it pins the numeric GitHub user ID so a
    renamed or re-registered login cannot gain owner rights.
    """
    cfg = settings or get_settings()
    if cfg.OWNER_GITHUB_ID is not None:
        return int(github_id) == int(cfg.OWNER_GITHUB_ID)
    if not cfg.OWNER_GITHUB_LOGIN:
        return False
    return hmac.compare_digest(
        github_login.strip().lower().encode("utf-8"),
        cfg.OWNER_GITHUB_LOGIN.strip().lower().encode("utf-8"),
    )


def create_access_token(
    user_id: uuid.UUID,
    family_id: uuid.UUID,
    settings: Optional[Settings] = None,
) -> tuple[str, int]:
    """Create a short-lived signed JWT access token. Returns (token, expires_in_seconds)."""
    cfg = settings or get_settings()
    now = datetime.now(timezone.utc)
    expires_in = cfg.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    payload = {
        "sub": str(user_id),
        "sid": str(family_id),
        "typ": "access",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
    }
    token = jwt.encode(payload, cfg.JWT_SECRET_KEY, algorithm=cfg.JWT_ALGORITHM)
    return token, expires_in


def decode_access_token(token: str, settings: Optional[Settings] = None) -> dict:
    """Verify and decode a short-lived access token."""
    cfg = settings or get_settings()
    try:
        payload = jwt.decode(token, cfg.JWT_SECRET_KEY, algorithms=[cfg.JWT_ALGORITHM])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_token", "message": "Access token is invalid or expired."},
        ) from exc
    if payload.get("typ") != "access" or not payload.get("sub") or not payload.get("sid"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_token", "message": "Malformed access token."},
        )
    return payload


async def create_session_tokens(
    db: AsyncSession,
    user: User,
    client_type: str = "web",
    settings: Optional[Settings] = None,
) -> dict:
    """Create a new session family and issue access + refresh tokens."""
    cfg = settings or get_settings()
    now = utcnow()
    family_id = uuid.uuid4()
    raw_refresh = generate_refresh_token()
    session_row = Session(
        user_id=user.id,
        family_id=family_id,
        refresh_token_hash=hash_token(raw_refresh),
        parent_session_id=None,
        client_type=client_type if client_type in ("web", "desktop") else "web",
        expires_at=now + timedelta(days=cfg.REFRESH_TOKEN_MAX_DAYS),
        last_used_at=now,
    )
    db.add(session_row)
    await db.commit()
    await db.refresh(session_row)

    access_token, expires_in = create_access_token(user.id, family_id, cfg)
    return {
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "bearer",
        "expires_in": expires_in,
        "refresh_expires_at": _ensure_aware(session_row.expires_at).isoformat(),
    }


async def revoke_session_family(
    db: AsyncSession,
    family_id: uuid.UUID,
    reason: str = "logout",
) -> int:
    """Revoke every session row belonging to a token family."""
    now = utcnow()
    result = await db.execute(
        update(Session)
        .where(Session.family_id == family_id, Session.revoked_at.is_(None))
        .values(revoked_at=now, revoke_reason=reason)
    )
    await db.commit()
    return int(result.rowcount or 0)


async def revoke_all_user_sessions(
    db: AsyncSession,
    user_id: uuid.UUID,
    reason: str = "logout_all",
) -> int:
    """Revoke all active session families for a user."""
    now = utcnow()
    result = await db.execute(
        update(Session)
        .where(Session.user_id == user_id, Session.revoked_at.is_(None))
        .values(revoked_at=now, revoke_reason=reason)
    )
    await db.commit()
    return int(result.rowcount or 0)


async def rotate_refresh_token(
    db: AsyncSession,
    raw_refresh_token: str,
    settings: Optional[Settings] = None,
) -> dict:
    """Rotate a refresh token with strict reuse detection.

    If a previously rotated (or revoked) refresh token is presented, the entire
    token family is revoked immediately and 401 is raised.
    """
    cfg = settings or get_settings()
    token_digest = hash_token(raw_refresh_token)
    res = await db.execute(select(Session).where(Session.refresh_token_hash == token_digest))
    session_row = res.scalar_one_or_none()
    if session_row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_refresh_token", "message": "Refresh token is invalid."},
        )

    now = utcnow()
    # Reuse detection: an already-rotated token was replayed!
    if session_row.rotated_at is not None:
        await revoke_session_family(db, session_row.family_id, reason="refresh_reuse_detected")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "refresh_token_reused",
                "message": "Refresh token reuse detected. Session family has been revoked.",
            },
        )

    if session_row.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "session_revoked", "message": "Session has been revoked."},
        )

    if _ensure_aware(session_row.expires_at) <= now:
        await revoke_session_family(db, session_row.family_id, reason="expired")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "refresh_token_expired", "message": "Refresh token has expired."},
        )

    idle_deadline = _ensure_aware(session_row.last_used_at) + timedelta(
        hours=cfg.REFRESH_TOKEN_IDLE_HOURS
    )
    if idle_deadline <= now:
        await revoke_session_family(db, session_row.family_id, reason="idle_timeout")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "session_idle_timeout", "message": "Session timed out due to inactivity."},
        )

    # Mark old row rotated & revoked
    session_row.rotated_at = now
    session_row.revoked_at = now
    session_row.revoke_reason = "rotated"

    # Issue replacement row in the same family preserving original max expiry
    new_raw_refresh = generate_refresh_token()
    new_session = Session(
        user_id=session_row.user_id,
        family_id=session_row.family_id,
        refresh_token_hash=hash_token(new_raw_refresh),
        parent_session_id=session_row.id,
        client_type=session_row.client_type,
        expires_at=_ensure_aware(session_row.expires_at),
        last_used_at=now,
    )
    db.add(new_session)
    await db.commit()

    access_token, expires_in = create_access_token(session_row.user_id, session_row.family_id, cfg)
    return {
        "access_token": access_token,
        "refresh_token": new_raw_refresh,
        "token_type": "bearer",
        "expires_in": expires_in,
        "refresh_expires_at": _ensure_aware(new_session.expires_at).isoformat(),
    }


async def is_session_family_active(db: AsyncSession, family_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Confirm at least one unrevoked, unexpired session exists in the family."""
    now = utcnow()
    res = await db.execute(
        select(Session.id).where(
            Session.family_id == family_id,
            Session.user_id == user_id,
            Session.revoked_at.is_(None),
            Session.expires_at > now,
        )
    )
    return res.first() is not None


class SlidingWindowRateLimiter:
    """Simple in-memory sliding-window rate limiter (per-process localhost safety)."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int = 60) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        q = self._hits[key]
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={"code": "rate_limited", "message": "Too many requests. Please wait a moment."},
            )
        q.append(now)

    def reset(self) -> None:
        self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()
