import redis.asyncio as aioredis

from app.core.security import constant_time_compare


class AuthRedisRepository:
    """Owns all Auth-domain Redis state (OTPs, and soon sessions, JTI blacklist, OAuth state)."""

    def __init__(self, redis: aioredis.Redis) -> None:
        self.redis = redis

    # --- Namespaced 6-Digit OTP Engine (reused for email verification & password reset) ---

    @staticmethod
    def _otp_code_key(namespace: str, email: str) -> str:
        return f"otp:{namespace}:code:{email}"

    @staticmethod
    def _otp_attempts_key(namespace: str, email: str) -> str:
        return f"otp:{namespace}:attempts:{email}"

    @staticmethod
    def _otp_cooldown_key(namespace: str, email: str) -> str:
        return f"otp:{namespace}:cooldown:{email}"

    async def store_otp(
        self,
        *,
        namespace: str,
        email: str,
        code: str,
        ttl_seconds: int,
    ) -> None:
        code_key = self._otp_code_key(namespace, email)
        attempts_key = self._otp_attempts_key(namespace, email)
        await self.redis.set(code_key, code, ex=ttl_seconds)
        await self.redis.delete(attempts_key)

    async def verify_otp(
        self,
        *,
        namespace: str,
        email: str,
        code: str,
        max_attempts: int,
        ttl_seconds: int,
    ) -> bool:
        code_key = self._otp_code_key(namespace, email)
        attempts_key = self._otp_attempts_key(namespace, email)

        stored_code = await self.redis.get(code_key)
        if not isinstance(stored_code, str):
            return False

        if constant_time_compare(stored_code, code):
            await self.redis.delete(code_key, attempts_key)
            return True

        attempts = await self.redis.incr(attempts_key)
        if attempts == 1:
            await self.redis.expire(attempts_key, ttl_seconds)

        # Invalidate OTP after max failed guesses to stop brute-force attacks
        if attempts >= max_attempts:
            await self.redis.delete(code_key, attempts_key)

        return False

    async def acquire_otp_cooldown(
        self,
        *,
        namespace: str,
        email: str,
        cooldown_seconds: int,
    ) -> bool:
        """Atomically enforce a cooldown gap between OTP emails using SET ... NX."""
        result = await self.redis.set(
            self._otp_cooldown_key(namespace, email),
            "1",
            ex=cooldown_seconds,
            nx=True,
        )
        return bool(result)

    async def get_otp_cooldown_ttl(self, *, namespace: str, email: str) -> int:
        ttl = await self.redis.ttl(self._otp_cooldown_key(namespace, email))
        return max(1, int(ttl)) if ttl and ttl > 0 else 1
