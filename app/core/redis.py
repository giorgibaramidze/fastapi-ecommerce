import json
from typing import Annotated, Any

import redis.asyncio as aioredis
from fastapi import Depends

from app.core.config import settings


class RedisManager:
    """Infrastructure-only Redis connection manager and generic cache helpers.

    Domain-specific Redis operations (OTP, JTI blacklist, refresh sessions,
    OAuth state, guest cart) belong in each module's repository.py — NOT here.
    """

    def __init__(self, redis_url: str) -> None:
        self._redis_url = redis_url
        self._client: aioredis.Redis | None = None

    async def connect(self) -> None:
        """Open the connection pool and ping Redis so startup fails fast."""
        if self._client is None:
            self._client = aioredis.from_url(
                self._redis_url,
                encoding="utf-8",
                decode_responses=True,
                max_connections=50,
            )
            await self._client.ping()

    async def disconnect(self) -> None:
        """Close the underlying Redis connection pool gracefully."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @property
    def client(self) -> aioredis.Redis:
        if self._client is None:
            raise RuntimeError("RedisManager is not connected. Call connect() first.")
        return self._client

    async def ping(self) -> bool:
        return bool(await self.client.ping())

    # --- Generic JSON Cache Helpers ---

    async def get_json(self, key: str) -> Any | None:
        raw = await self.client.get(key)
        return json.loads(raw) if raw is not None else None

    async def set_json(self, key: str, value: Any, ttl_seconds: int) -> None:
        await self.client.set(
            key,
            json.dumps(value, default=str),
            ex=ttl_seconds,
        )

    async def delete(self, *keys: str) -> None:
        if keys:
            await self.client.delete(*keys)

    # --- O(1) Namespace Cache Versioning ---

    async def get_namespace_version(self, namespace: str) -> int:
        val = await self.client.get(f"cache_ver:{namespace}")
        return int(val) if val is not None else 1

    async def bump_namespace_version(self, namespace: str) -> int:
        return int(await self.client.incr(f"cache_ver:{namespace}"))


redis_manager = RedisManager(settings.REDIS_URL)


def get_redis() -> aioredis.Redis:
    return redis_manager.client


RedisDep = Annotated[aioredis.Redis, Depends(get_redis)]
