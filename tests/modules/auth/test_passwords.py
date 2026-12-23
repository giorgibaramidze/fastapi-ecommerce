import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import ahash_password, create_access_token
from app.managers.redis import RedisManager
from app.modules.auth import service as auth_service_module
from app.modules.users.models import User
from app.modules.users.repository import UserRepository


@pytest.fixture
def captured_reset_emails(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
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
        auth_service_module.send_password_reset_otp_email,
        "delay",
        _fake_delay,
    )
    return sent


async def _create_user(
    db_session: AsyncSession,
    *,
    email: str,
    password: str | None = "OldPassword1",
    is_verified: bool = True,
) -> User:
    repo = UserRepository(db_session)
    pw_hash = await ahash_password(password) if password is not None else None
    user = await repo.create(
        email=email,
        password_hash=pw_hash,
        first_name="Reset",
        last_name="Tester",
        is_verified=is_verified,
    )
    await db_session.commit()
    return user


async def test_forgot_and_reset_password_revokes_all_sessions(
    client: AsyncClient,
    db_session: AsyncSession,
    captured_reset_emails: list[dict[str, str]],
) -> None:
    await _create_user(db_session, email="forgot@example.com")

    # Log in first so an active refresh session exists
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "forgot@example.com", "password": "OldPassword1"},
    )
    old_rt = login_resp.cookies.get("refresh_token")
    assert old_rt is not None

    # Request reset OTP -> 200 + Celery dispatched
    forgot_resp = await client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "forgot@example.com"},
    )
    assert forgot_resp.status_code == 200
    assert len(captured_reset_emails) == 1
    reset_otp = captured_reset_emails[0]["otp_code"]

    # Immediate repeat -> 429 cooldown
    cooldown = await client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "forgot@example.com"},
    )
    assert cooldown.status_code == 429
    assert cooldown.json()["error_code"] == "PASSWORD_RESET_COOLDOWN"
    assert int(cooldown.headers["Retry-After"]) >= 1

    # Anti-enumeration: unknown email behaves identically (200 first, 429 second, 0 emails sent)
    ghost1 = await client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "ghost@example.com"},
    )
    ghost2 = await client.post(
        "/api/v1/auth/forgot-password",
        json={"email": "ghost@example.com"},
    )
    assert ghost1.status_code == 200
    assert ghost2.status_code == 429
    assert len(captured_reset_emails) == 1

    # Complete password reset with the real 6-digit OTP
    reset_resp = await client.post(
        "/api/v1/auth/reset-password",
        json={
            "email": "forgot@example.com",
            "code": reset_otp,
            "new_password": "NewPassword2",
        },
    )
    assert reset_resp.status_code == 200

    # Old refresh session must be revoked!
    client.cookies.clear()
    stale_refresh = await client.post(
        "/api/v1/auth/refresh",
        headers={"Cookie": f"refresh_token={old_rt}"},
    )
    assert stale_refresh.status_code == 401
    assert stale_refresh.json()["error_code"] == "REFRESH_TOKEN_REVOKED"

    # Old password fails, new password succeeds!
    assert (
        await client.post(
            "/api/v1/auth/login",
            json={"email": "forgot@example.com", "password": "OldPassword1"},
        )
    ).status_code == 401
    assert (
        await client.post(
            "/api/v1/auth/login",
            json={"email": "forgot@example.com", "password": "NewPassword2"},
        )
    ).status_code == 200


async def test_email_verify_otp_cannot_reset_password_and_brute_force_locks_out(
    client: AsyncClient,
    db_session: AsyncSession,
    test_redis: RedisManager,
    captured_reset_emails: list[dict[str, str]],
) -> None:
    await _create_user(db_session, email="iso@example.com")

    # Namespace isolation: an email_verify OTP must NOT work for /reset-password
    await test_redis.client.set("otp:email_verify:code:iso@example.com", "111222", ex=600)
    cross = await client.post(
        "/api/v1/auth/reset-password",
        json={
            "email": "iso@example.com",
            "code": "111222",
            "new_password": "NewPassword2",
        },
    )
    assert cross.status_code == 400
    assert cross.json()["error_code"] == "INVALID_RESET_CODE"

    # Brute-force lockout: 5 wrong reset guesses destroy the real reset OTP
    await client.post("/api/v1/auth/forgot-password", json={"email": "iso@example.com"})
    real_otp = captured_reset_emails[0]["otp_code"]
    wrong_otp = "000000" if real_otp != "000000" else "999999"

    for _ in range(5):
        r = await client.post(
            "/api/v1/auth/reset-password",
            json={
                "email": "iso@example.com",
                "code": wrong_otp,
                "new_password": "NewPassword2",
            },
        )
        assert r.status_code == 400
        assert r.json()["error_code"] == "INVALID_RESET_CODE"

    final = await client.post(
        "/api/v1/auth/reset-password",
        json={
            "email": "iso@example.com",
            "code": real_otp,
            "new_password": "NewPassword2",
        },
    )
    assert final.status_code == 400
    assert final.json()["error_code"] == "INVALID_RESET_CODE"


async def test_change_password_for_regular_and_oauth_only_user(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    await _create_user(db_session, email="change@example.com", password="OldPassword1")
    oauth_user = await _create_user(db_session, email="oauthonly@example.com", password=None)

    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "change@example.com", "password": "OldPassword1"},
    )
    access_token = login_resp.json()["access_token"]
    old_rt = login_resp.cookies.get("refresh_token")
    assert old_rt is not None

    # Wrong current password -> 400
    wrong = await client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"current_password": "WrongPassword1", "new_password": "ChangedPass99"},
    )
    assert wrong.status_code == 400
    assert wrong.json()["error_code"] == "INCORRECT_CURRENT_PASSWORD"

    # Missing current password for regular user -> 400
    missing = await client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"new_password": "ChangedPass99"},
    )
    assert missing.status_code == 400
    assert missing.json()["error_code"] == "INCORRECT_CURRENT_PASSWORD"

    # Valid password change -> 200 + revokes current access token & refresh sessions
    ok = await client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"current_password": "OldPassword1", "new_password": "ChangedPass99"},
    )
    assert ok.status_code == 200

    assert (
        await client.get(
            "/api/v1/auth/sessions",
            headers={"Authorization": f"Bearer {access_token}"},
        )
    ).status_code == 401

    client.cookies.clear()
    assert (
        await client.post(
            "/api/v1/auth/refresh",
            headers={"Cookie": f"refresh_token={old_rt}"},
        )
    ).status_code == 401

    # OAuth-only user (password_hash=None) can set their first password without current_password!
    oauth_token, _, _ = create_access_token(
        subject=str(oauth_user.id),
        role=oauth_user.role.value,
    )
    first_pw = await client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {oauth_token}"},
        json={"new_password": "FirstOAuthPass1"},
    )
    assert first_pw.status_code == 200
    assert (
        await client.post(
            "/api/v1/auth/login",
            json={"email": "oauthonly@example.com", "password": "FirstOAuthPass1"},
        )
    ).status_code == 200
