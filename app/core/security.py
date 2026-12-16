import asyncio
import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Response

from app.core.config import settings

# OWASP-recommended Argon2id parameters (64 MiB memory-hard)
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
)


# --- Password Hashing (Argon2id) ---


def hash_password(plain_password: str) -> str:
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    return _password_hasher.check_needs_rehash(password_hash)


async def ahash_password(plain_password: str) -> str:
    """Offload CPU-heavy Argon2id hashing to a thread so the async loop never stalls."""
    return await asyncio.to_thread(hash_password, plain_password)


async def averify_password(plain_password: str, password_hash: str) -> bool:
    """Offload CPU-heavy Argon2id verification to a thread."""
    return await asyncio.to_thread(verify_password, plain_password, password_hash)


# --- JWT Access & Refresh Tokens ---


def create_access_token(*, subject: str, role: str) -> tuple[str, str, int]:
    """Create a short-lived JWT access token.

    Returns (encoded_token, jti, expires_in_seconds).
    """
    now = datetime.now(UTC)
    expires_in = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    jti = str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": subject,
        "jti": jti,
        "role": role,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, jti, expires_in


def create_refresh_token(*, subject: str) -> tuple[str, str, int]:
    """Create a longer-lived JWT refresh token for HttpOnly cookie storage.

    Returns (encoded_token, jti, expires_in_seconds).
    """
    now = datetime.now(UTC)
    expires_in = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    jti = str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": subject,
        "jti": jti,
        "type": "refresh",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, jti, expires_in


def decode_token(
    token: str,
    *,
    expected_type: Literal["access", "refresh"],
) -> dict[str, Any]:
    """Decode & validate signature, expiry, required claims, and token type.

    Raises jwt.InvalidTokenError on any failure.
    """
    payload: dict[str, Any] = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM],
        options={"require": ["sub", "jti", "type", "iat", "exp"]},
    )
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError(f"Expected token type '{expected_type}'.")
    return payload


def get_token_remaining_ttl(payload: dict[str, Any]) -> int:
    """Seconds remaining until JWT expiration (used as exact Redis blacklist TTL)."""
    exp = int(payload["exp"])
    now = int(datetime.now(UTC).timestamp())
    return max(0, exp - now)


# --- Cryptographic Helpers (OTPs, OAuth state, hashing) ---


def generate_otp_code(length: int = 6) -> str:
    """Cryptographically secure zero-padded numeric OTP (e.g., '048291')."""
    return f"{secrets.randbelow(10**length):0{length}d}"


def generate_state_token(nbytes: int = 32) -> str:
    """URL-safe cryptographic random token (used for OAuth2 CSRF state)."""
    return secrets.token_urlsafe(nbytes)


def hash_sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_compare(a: str, b: str) -> bool:
    """Timing-attack-safe string comparison."""
    return hmac.compare_digest(a, b)


# --- Refresh Token Cookie Helpers ---


def set_refresh_cookie(response: Response, refresh_token: str) -> None:
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path=settings.REFRESH_COOKIE_PATH,
        httponly=True,
        secure=settings.REFRESH_COOKIE_SECURE,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
    )


def clear_refresh_cookie(response: Response) -> None:
    # Must match the exact path/flags used in set_refresh_cookie or browsers ignore it!
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=settings.REFRESH_COOKIE_PATH,
        httponly=True,
        secure=settings.REFRESH_COOKIE_SECURE,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
    )