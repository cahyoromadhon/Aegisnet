"""Lightweight JSON cache with Redis backend and in-memory TTL fallback."""

from __future__ import annotations

import json
import logging
import time
from typing import Any

logger = logging.getLogger(__name__)


class CacheStore:
    """Uses Redis when ``redis_url`` is configured and installed, else in-memory TTL."""

    def __init__(self, redis_url: str = "") -> None:
        self.redis_url = redis_url.strip()
        self._redis: Any | None = None
        self._memory: dict[str, tuple[float, str]] = {}
        self.backend = "memory"

        if self.redis_url:
            try:
                import redis  # type: ignore

                client = redis.Redis.from_url(self.redis_url, decode_responses=True)
                client.ping()
                self._redis = client
                self.backend = "redis"
            except Exception as exc:
                logger.warning("Redis unavailable (%s); falling back to in-memory cache", exc)

    def get_json(self, key: str) -> Any | None:
        if self._redis is not None:
            try:
                raw = self._redis.get(key)
                return json.loads(raw) if raw is not None else None
            except Exception:
                return None
        entry = self._memory.get(key)
        if entry is None:
            return None
        expires_at, raw = entry
        if time.time() > expires_at:
            self._memory.pop(key, None)
            return None
        return json.loads(raw)

    def set_json(self, key: str, value: Any, ttl_seconds: int = 60) -> None:
        raw = json.dumps(value)
        if self._redis is not None:
            try:
                self._redis.setex(key, ttl_seconds, raw)
                return
            except Exception:
                pass
        self._memory[key] = (time.time() + ttl_seconds, raw)

    def delete(self, key: str) -> None:
        if self._redis is not None:
            try:
                self._redis.delete(key)
            except Exception:
                pass
        self._memory.pop(key, None)
