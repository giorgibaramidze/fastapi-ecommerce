import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.managers.redis import RedisManager
from app.modules.auth import service as auth_service_module
from app.modules.users.repository import UserRepository


@pytest.fixture
def captured_emails(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """Intercept Celery .delay() calls so tests stay fast and can inspect sent OTPs."""
    sent: list[dict[str, str]] = []

    def _fake_delay(*, to_email: str, first_name: str, otp_code: str) -> None:
        sent.append(
            {
                "to_email": to_email,
                "first_name": first_name,
                "otp_code": otp_code,
            }
        )

    monkeypatch.setattr(
        auth_service_module.send_verification_otp_email,
        "delay",
        _fake_delay,
    )
    return sent


async def test_register_and_verify_email_flow(
    client: AsyncClient,
    db_session: AsyncSession,
    test_redis: RedisManager,
    captured_emails: list[dict[str, str]],
) -> None:
    resp = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "Alice@Example.com",
            "password": "StrongPassword1",
            "first_name": "Alice",
            "last_name": "Smith",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["email"] == "alice@example.com"
    assert body["is_verified"] is False
    assert "password_hash" not in body

    # Verify Celery task received the 6-digit OTP
    assert len(captured_emails) == 1
    otp_code = captured_emails[0]["otp_code"]
    assert len(otp_code) == 6
    assert otp_code.isdigit()

    # Duplicate email (different letter casing) must return 409
    dup = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "ALICE@example.com",
            "password": "StrongPassword1",
            "first_name": "Alice",
            "last_name": "Duplicate",
        },
    )
    assert dup.status_code == 409
    assert dup.json()["error_code"] == "EMAIL_ALREADY_REGISTERED"

    # Verify email with the real 6-digit OTP -> 200
    verify_resp = await client.post(
        "/api/v1/auth/verify-email",
        json={"email": "alice@example.com", "code": otp_code},
    )
    assert verify_resp.status_code == 200

    # Confirm PostgreSQL updated and Redis OTP was deleted (one-time use)
    user = await UserRepository(db_session).get_active_by_email("alice@example.com")
    assert user is not None
    assert user.is_verified is True
    assert await test_redis.client.get("otp:email_verify:code:alice@example.com") is None

    # Trying to verify an already verified account -> 400
    again = await client.post(
        "/api/v1/auth/verify-email",
        json={"email": "alice@example.com", "code": otp_code},
    )
    assert again.status_code == 400
    assert again.json()["error_code"] == "EMAIL_ALREADY_VERIFIED"


async def test_verify_otp_brute_force_lockout(
    client: AsyncClient,
    captured_emails: list[dict[str, str]],
) -> None:
    await client.post(
        "/api/v1/auth/register",
        json={
            "email": "brute@example.com",
            "password": "StrongPassword1",
            "first_name": "Brute",
            "last_name": "Test",
        },
    )
    real_otp = captured_emails[0]["otp_code"]
    wrong_otp = "000000" if real_otp != "000000" else "999999"

    # 5 wrong guesses must destroy the OTP in Redis
    for _ in range(5):
        r = await client.post(
            "/api/v1/auth/verify-email",
            json={"email": "brute@example.com", "code": wrong_otp},
        )
        assert r.status_code == 400
        assert r.json()["error_code"] == "INVALID_VERIFICATION_CODE"

    # Even the real OTP must now fail on attempt #6!
    final = await client.post(
        "/api/v1/auth/verify-email",
        json={"email": "brute@example.com", "code": real_otp},
    )
    assert final.status_code == 400
    assert final.json()["error_code"] == "INVALID_VERIFICATION_CODE"


async def test_resend_verification_enforces_cooldown(
    client: AsyncClient,
    test_redis: RedisManager,
    captured_emails: list[dict[str, str]],
) -> None:
    await client.post(
        "/api/v1/auth/register",
        json={
            "email": "resend@example.com",
            "password": "StrongPassword1",
            "first_name": "Resend",
            "last_name": "User",
        },
    )

    # Immediate resend must hit the 60s Redis NX cooldown -> 429 + Retry-After
    blocked = await client.post(
        "/api/v1/auth/resend-verification",
        json={"email": "resend@example.com"},
    )
    assert blocked.status_code == 429
    assert blocked.json()["error_code"] == "VERIFICATION_RESEND_COOLDOWN"
    assert int(blocked.headers["Retry-After"]) >= 1

    # Simulate 60s cooldown expiring -> resend works and sends a fresh OTP
    await test_redis.client.delete("otp:email_verify:cooldown:resend@example.com")
    ok = await client.post(
        "/api/v1/auth/resend-verification",
        json={"email": "resend@example.com"},
    )
    assert ok.status_code == 200
    assert len(captured_emails) == 2

    new_otp = captured_emails[1]["otp_code"]
    verified = await client.post(
        "/api/v1/auth/verify-email",
        json={"email": "resend@example.com", "code": new_otp},
    )
    assert verified.status_code == 200
