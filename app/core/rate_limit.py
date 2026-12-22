from collections.abc import Callable

from fastapi import Request

from app.core.exceptions import RateLimitError
from app.managers.redis import RedisDep

# Atomic Redis Lua script: increments counter, sets TTL on first hit, and returns {count, ttl}.
# Running inside Lua guarantees a crash can never leave a permanent key without expiration.
_RATE_LIMIT_LUA = """
local current = redis.call("INCR", KEYS[1])
if current == 1 then
    redis.call("EXPIRE", KEYS[1], ARGV[1])
end
local ttl = redis.call("TTL", KEYS[1])
if ttl == -1 then
    redis.call("EXPIRE", KEYS[1], ARGV[1])
    ttl = tonumber(ARGV[1])
end
return {current, ttl}
"""


def get_client_ip(request: Request) -> str:
    """Extract the real client IP forwarded by Nginx (prefer trusted X-Real-IP)."""
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip.strip()
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        return forwarded_for.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


def rate_limit(
    *,
    scope: str,
    max_requests: int,
    window_seconds: int,
) -> Callable:
    """FastAPI dependency factory enforcing an atomic per-IP Redis rate limit.

    Usage:
        @router.post("/login", dependencies=[Depends(rate_limit(scope="auth:login", max_requests=10, window_seconds=60))])
    """

    async def _dependency(request: Request, redis: RedisDep) -> None:
        client_ip = get_client_ip(request)
        key = f"ratelimit:{scope}:{client_ip}"
        current, ttl = await redis.eval(_RATE_LIMIT_LUA, 1, key, window_seconds)
        if int(current) > max_requests:
            raise RateLimitError(
                detail="Too many requests. Please slow down and try again.",
                retry_after=max(1, int(ttl)),
            )

    return _dependency
