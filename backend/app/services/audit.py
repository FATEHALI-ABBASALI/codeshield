"""Audit logging helper with guaranteed secret scrubbing."""

import uuid
from typing import Any, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.logging_config import scrub_value
from app.models import AuditLog


async def record_audit(
    db: AsyncSession,
    action: str,
    user_id: Optional[uuid.UUID] = None,
    resource_type: str = "",
    resource_id: str = "",
    details: Optional[dict[str, Any]] = None,
) -> None:
    safe_details = scrub_value(details or {})
    db.add(
        AuditLog(
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id),
            details=safe_details if isinstance(safe_details, dict) else {},
        )
    )
    await db.commit()
