"""FastAPI dependencies for authentication, owner checks, and the access unlock gate."""

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.database import get_db
from app.models import User
from app.services.security import decode_access_token, is_session_family_active

bearer_scheme = HTTPBearer(auto_error=False)


def _ensure_aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def compute_access_status(user: User, settings: Optional[Settings] = None) -> dict:
    """Compute live unlock status for a user (owner OR LinkedIn self-confirmed)."""
    cfg = settings or get_settings()
    linkedin_at = _ensure_aware(user.linkedin_confirmed_at)
    linkedin_ok = (not cfg.REQUIRE_LINKEDIN_CONFIRM) or (linkedin_at is not None)

    if user.is_owner:
        unlocked = True
        reason = "owner"
        message = "Owner account has unrestricted access."
    elif not linkedin_ok:
        unlocked = False
        reason = "linkedin_confirmation_required"
        message = "Please visit the author's LinkedIn profile and confirm you followed (self-confirmed step)."
    else:
        unlocked = True
        reason = "unlocked"
        message = "CodeShield is unlocked."

    return {
        "unlocked": unlocked,
        "reason": reason,
        "message": message,
        "is_owner": user.is_owner,
        "linkedin_profile_url": cfg.LINKEDIN_PROFILE_URL,
        "linkedin_required": cfg.REQUIRE_LINKEDIN_CONFIRM,
        "linkedin_confirmed": linkedin_at is not None,
        "linkedin_confirmed_at": linkedin_at.isoformat() if linkedin_at else None,
        "linkedin_note": "This step is self-confirmed (honor system). LinkedIn offers no public API to verify follows.",
        "linkedin_ok": linkedin_ok or user.is_owner,
    }


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "missing_token", "message": "Authentication required."},
        )
    payload = decode_access_token(credentials.credentials)
    try:
        user_id = uuid.UUID(payload["sub"])
        family_id = uuid.UUID(payload["sid"])
    except (ValueError, KeyError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_token", "message": "Invalid token claims."},
        ) from exc

    active = await is_session_family_active(db, family_id, user_id)
    if not active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "session_revoked", "message": "Session is no longer active. Please sign in again."},
        )

    res = await db.execute(select(User).where(User.id == user_id))
    user = res.scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "user_not_found", "message": "User not found."},
        )

    request.state.session_family_id = family_id
    return user


async def require_access_unlocked(
    user: User = Depends(get_current_user),
) -> User:
    """Single mandatory backend gate enforced on every scan, fix, and report endpoint."""
    status_info = compute_access_status(user)
    if not status_info["unlocked"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": status_info["reason"],
                "message": status_info["message"],
                "access": status_info,
            },
        )
    return user


async def require_owner(
    user: User = Depends(get_current_user),
) -> User:
    if not user.is_owner:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "owner_required", "message": "Owner privileges required."},
        )
    return user
