import json
from datetime import UTC, datetime

import redis.asyncio as aioredis

from app.core.security import constant_time_compare


class AuthRedisRepository:
    """Owns all Auth-domain Redis state: OTPs, JTI blacklist, and device sessions."""

    def __init__(self, redis: aioredis.Redis) -> None:
        self.redis = redis

    # --- Namespaced 6-Digit OTP Engine ---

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

    # --- JWT JTI Blacklist & Atomic Replay Protection ---

    @staticmethod
    def _blacklist_key(jti: str) -> str:
        return f"auth:blacklist:{jti}"

    async def blacklist_token(self, jti: str, ttl_seconds: int) -> None:
        if ttl_seconds > 0:
            await self.redis.set(self._blacklist_key(jti), "1", ex=ttl_seconds)

    async def blacklist_token_once(self, jti: str, ttl_seconds: int) -> bool:
        """Atomically mark a refresh JTI as consumed via SET ... NX.

        Returns True on first consumption, False if already used (replay/theft!).
        """
        if ttl_seconds <= 0:
            return False
        result = await self.redis.set(
            self._blacklist_key(jti),
            "1",
            ex=ttl_seconds,
            nx=True,
        )
        return bool(result)

    async def is_token_blacklisted(self, jti: str) -> bool:
        return bool(await self.redis.exists(self._blacklist_key(jti)))

    # --- Multi-Device Refresh Sessions ---

    @staticmethod
    def _session_key(user_id: str, jti: str) -> str:
        return f"auth:session:{user_id}:{jti}"

    @staticmethod
    def _user_sessions_key(user_id: str) -> str:
        return f"auth:user_sessions:{user_id}"

    async def create_session(
        self,
        *,
        user_id: str,
        jti: str,
        ip: str,
        user_agent: str,
        ttl_seconds: int,
    ) -> None:
        session_data = {
            "session_id": jti,
            "ip": ip,
            "user_agent": user_agent[:255],
            "created_at": datetime.now(UTC).isoformat(),
        }
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.set(
                self._session_key(user_id, jti),
                json.dumps(session_data),
                ex=ttl_seconds,
            )
            pipe.sadd(self._user_sessions_key(user_id), jti)
            pipe.expire(self._user_sessions_key(user_id), ttl_seconds)
            await pipe.execute()

    async def session_exists(self, *, user_id: str, jti: str) -> bool:
        return bool(await self.redis.exists(self._session_key(user_id, jti)))

    async def delete_session(self, *, user_id: str, jti: str) -> bool:
        deleted = await self.redis.delete(self._session_key(user_id, jti))
        await self.redis.srem(self._user_sessions_key(user_id), jti)  # type: ignore[misc]
        return bool(deleted)

    async def list_sessions(self, user_id: str) -> list[dict[str, str]]:
        index_key = self._user_sessions_key(user_id)
        jtis: set[str] = await self.redis.smembers(index_key)  # type: ignore[misc]
        if not jtis:
            return []

        jti_list = list(jtis)
        keys = [self._session_key(user_id, jti) for jti in jti_list]
        raw_values = await self.redis.mget(keys)

        sessions: list[dict[str, str]] = []
        expired_jtis: list[str] = []

        for jti, raw in zip(jti_list, raw_values, strict=True):
            if isinstance(raw, str):
                sessions.append(json.loads(raw))
            else:
                expired_jtis.append(jti)

        # Lazily clean up expired JTIs from the user's index Set
        if expired_jtis:
            await self.redis.srem(index_key, *expired_jtis)  # type: ignore[misc]

        sessions.sort(key=lambda item: item["created_at"], reverse=True)
        return sessions

    async def revoke_all_sessions(self, user_id: str) -> int:
        index_key = self._user_sessions_key(user_id)
        jtis: set[str] = await self.redis.smembers(index_key)  # type: ignore[misc]
        keys_to_delete = [self._session_key(user_id, jti) for jti in jtis]
        keys_to_delete.append(index_key)
        await self.redis.delete(*keys_to_delete)
        return len(jtis)

        # --- OAuth2 One-Time CSRF State ---

    @staticmethod
    def _oauth_state_key(state: str) -> str:
        return f"auth:oauth_state:{state}"

    async def store_oauth_state(
        self,
        *,
        state: str,
        provider: str,
        ttl_seconds: int,
    ) -> None:
        await self.redis.set(
            self._oauth_state_key(state),
            provider,
            ex=ttl_seconds,
        )

    async def consume_oauth_state(self, *, state: str, provider: str) -> bool:
        """Atomically read and delete a one-time OAuth CSRF state via Redis GETDEL."""
        stored_provider = await self.redis.getdel(self._oauth_state_key(state))
        if not isinstance(stored_provider, str):
            return False
        return stored_provider == provider
