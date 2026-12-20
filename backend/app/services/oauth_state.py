"""OAuth state store backed by Redis with safe in-memory fallback for unit tests."""

import json
import time
from typing import Optional

import redis.asyncio as aioredis

from app.config import get_settings

_OAUTH_STATE_PREFIX = "codeshield:oauth_state:"
_OAUTH_STATE_TTL = 600  # 10 minutes


class OAuthStateStore:
    def __init__(self) -> None:
        self._memory: dict[str, tuple[float, dict]] = {}
        self._redis_client: Optional[aioredis.Redis] = None

    def _get_redis(self) -> aioredis.Redis:
        if self._redis_client is None:
            settings = get_settings()
            self._redis_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        return self._redis_client

    async def save_state(self, state: str, data: dict, ttl_seconds: int = _OAUTH_STATE_TTL) -> None:
        key = f"{_OAUTH_STATE_PREFIX}{state}"
        try:
            r = self._get_redis()
            await r.set(key, json.dumps(data), ex=ttl_seconds)
            return
        except Exception:
            # Fallback only if Redis is unavailable in local dev/test
            self._memory[state] = (time.monotonic() + ttl_seconds, data)

    async def consume_state(self, state: str) -> Optional[dict]:
        """Atomically fetch and delete single-use OAuth state."""
        if not state:
            return None
        key = f"{_OAUTH_STATE_PREFIX}{state}"
        try:
            r = self._get_redis()
            raw = await r.getdel(key)
            if raw is not None:
                return json.loads(raw)
        except Exception:
            pass
        entry = self._memory.pop(state, None)
        if not entry:
            return None
        expires_at, data = entry
        if time.monotonic() > expires_at:
            return None
        return data

    def reset_memory(self) -> None:
        self._memory.clear()


oauth_state_store = OAuthStateStore()
