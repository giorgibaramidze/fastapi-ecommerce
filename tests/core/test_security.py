import jwt
import pytest
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient

from app.core.rate_limit import rate_limit
from app.core.security import (
    ahash_password,
    averify_password,
    constant_time_compare,
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_otp_code,
    get_token_remaining_ttl,
)


async def test_argon2_hash_and_verify() -> None:
    hashed = await ahash_password("SuperSecret123!")
    assert hashed.startswith("$argon2id$")
    assert await averify_password("SuperSecret123!", hashed) is True
    assert await averify_password("WrongPassword!", hashed) is False
    assert await averify_password("SuperSecret123!", "not-a-valid-hash") is False


def test_access_and_refresh_tokens_cannot_be_confused() -> None:
    access_token, access_jti, access_ttl = create_access_token(
        subject="user-123", role="customer"
    )
    refresh_token, refresh_jti, refresh_ttl = create_refresh_token(subject="user-123")

    assert access_jti != refresh_jti
    assert access_ttl > 0 and refresh_ttl > access_ttl

    access_payload = decode_token(access_token, expected_type="access")
    assert access_payload["sub"] == "user-123"
    assert access_payload["role"] == "customer"
    assert get_token_remaining_ttl(access_payload) > 0

    refresh_payload = decode_token(refresh_token, expected_type="refresh")
    assert refresh_payload["sub"] == "user-123"

    # Security check: refresh token must be rejected when an access token is expected
    with pytest.raises(jwt.InvalidTokenError):
        decode_token(refresh_token, expected_type="access")

    with pytest.raises(jwt.InvalidTokenError):
        decode_token(access_token, expected_type="refresh")


def test_otp_generation_and_constant_time_compare() -> None:
    for _ in range(50):
        code = generate_otp_code(6)
        assert len(code) == 6
        assert code.isdigit()

    assert constant_time_compare("012345", "012345") is True
    assert constant_time_compare("012345", "012346") is False


async def test_global_404_error_envelope(client: AsyncClient) -> None:
    resp = await client.get("/does-not-exist")
    assert resp.status_code == 404
    assert resp.json() == {"error_code": "HTTP_404", "detail": "Not Found"}


async def test_rate_limiter_blocks_after_limit(app: FastAPI) -> None:
    @app.get(
        "/test-limited",
        dependencies=[
            Depends(rate_limit(scope="test:ping", max_requests=2, window_seconds=30))
        ],
    )
    async def _limited() -> dict[str, str]:
        return {"ok": "yes"}

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as ac:
        assert (await ac.get("/test-limited")).status_code == 200
        assert (await ac.get("/test-limited")).status_code == 200
        blocked = await ac.get("/test-limited")
        assert blocked.status_code == 429
        assert blocked.json()["error_code"] == "RATE_LIMIT_EXCEEDED"
        assert int(blocked.headers["Retry-After"]) >= 1