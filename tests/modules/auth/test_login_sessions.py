from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import ahash_password
from app.modules.auth.dependencies import AdminUserDep
from app.modules.users.models import User, UserRole
from app.modules.users.repository import UserRepository


async def _create_user(
    db_session: AsyncSession,
    *,
    email: str,
    password: str = "StrongPassword1",
    is_verified: bool = True,
    is_active: bool = True,
    role: UserRole = UserRole.CUSTOMER,
) -> User:
    repo = UserRepository(db_session)
    user = await repo.create(
        email=email,
        password_hash=await ahash_password(password),
        first_name="Test",
        last_name="User",
        role=role,
        is_verified=is_verified,
    )
    user.is_active = is_active
    await db_session.commit()
    return user


async def test_login_validation_and_account_checks(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    await _create_user(db_session, email="unverified@example.com", is_verified=False)
    await _create_user(db_session, email="banned@example.com", is_active=False)

    # Unknown email -> 401 + WWW-Authenticate header (runs timing shield)
    unknown = await client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "StrongPassword1"},
    )
    assert unknown.status_code == 401
    assert unknown.json()["error_code"] == "INVALID_CREDENTIALS"
    assert unknown.headers["WWW-Authenticate"] == "Bearer"

    # Wrong password -> 401
    wrong_pw = await client.post(
        "/api/v1/auth/login",
        json={"email": "unverified@example.com", "password": "WrongPassword1"},
    )
    assert wrong_pw.status_code == 401
    assert wrong_pw.json()["error_code"] == "INVALID_CREDENTIALS"

    # Correct password but unverified -> 403
    unverified = await client.post(
        "/api/v1/auth/login",
        json={"email": "unverified@example.com", "password": "StrongPassword1"},
    )
    assert unverified.status_code == 403
    assert unverified.json()["error_code"] == "EMAIL_NOT_VERIFIED"

    # Correct password but banned/inactive -> 403
    banned = await client.post(
        "/api/v1/auth/login",
        json={"email": "banned@example.com", "password": "StrongPassword1"},
    )
    assert banned.status_code == 403
    assert banned.json()["error_code"] == "INACTIVE_ACCOUNT"


async def test_login_cookie_and_list_sessions(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    await _create_user(db_session, email="alice@example.com")

    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "StrongPassword1"},
        headers={"User-Agent": "TestBrowser/1.0"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] > 0
    assert "refresh_token" not in body

    # Verify HttpOnly path-scoped refresh cookie
    set_cookie = resp.headers["set-cookie"]
    assert "HttpOnly" in set_cookie
    assert "Path=/api/v1/auth" in set_cookie
    assert resp.cookies.get("refresh_token") is not None

    # List active sessions -> current device marked is_current=True
    sessions_resp = await client.get(
        "/api/v1/auth/sessions",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert sessions_resp.status_code == 200
    sessions = sessions_resp.json()
    assert len(sessions) == 1
    assert sessions[0]["user_agent"] == "TestBrowser/1.0"
    assert sessions[0]["is_current"] is True

    # Confirm last_login_at was recorded in PostgreSQL
    user = await UserRepository(db_session).get_active_by_email("alice@example.com")
    assert user is not None and user.last_login_at is not None


async def test_refresh_rotation_and_stolen_token_reuse_detection(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    await _create_user(db_session, email="rotate@example.com")

    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "rotate@example.com", "password": "StrongPassword1"},
    )
    rt1 = login_resp.cookies.get("refresh_token")
    assert rt1 is not None

    # Legitimate refresh rotates rt1 -> rt2
    refresh_resp = await client.post("/api/v1/auth/refresh")
    assert refresh_resp.status_code == 200
    rt2 = refresh_resp.cookies.get("refresh_token")
    assert rt2 is not None and rt2 != rt1

    # Simulate thief replaying already-rotated rt1 -> 401 + nukes ALL sessions!
    client.cookies.clear()
    theft = await client.post(
        "/api/v1/auth/refresh",
        headers={"Cookie": f"refresh_token={rt1}"},
    )
    assert theft.status_code == 401
    assert theft.json()["error_code"] == "REFRESH_TOKEN_REVOKED"

    # Even the legitimate rt2 must now be revoked because theft was detected!
    after_theft = await client.post(
        "/api/v1/auth/refresh",
        headers={"Cookie": f"refresh_token={rt2}"},
    )
    assert after_theft.status_code == 401
    assert after_theft.json()["error_code"] == "REFRESH_TOKEN_REVOKED"


async def test_logout_blacklists_access_token_immediately(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    await _create_user(db_session, email="logout@example.com")

    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "logout@example.com", "password": "StrongPassword1"},
    )
    access_token = login_resp.json()["access_token"]
    rt = login_resp.cookies.get("refresh_token")
    assert rt is not None

    out = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert out.status_code == 200

    # Same access token must be rejected immediately via Redis JTI blacklist
    denied = await client.get(
        "/api/v1/auth/sessions",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert denied.status_code == 401
    assert denied.json()["error_code"] == "INVALID_ACCESS_TOKEN"

    # Same refresh token can no longer refresh
    client.cookies.clear()
    refresh_denied = await client.post(
        "/api/v1/auth/refresh",
        headers={"Cookie": f"refresh_token={rt}"},
    )
    assert refresh_denied.status_code == 401
    assert refresh_denied.json()["error_code"] == "REFRESH_TOKEN_REVOKED"


async def test_multi_device_revoke_single_session_and_logout_all(
    app: FastAPI,
    db_session: AsyncSession,
) -> None:
    await _create_user(db_session, email="devices@example.com")

    transport = ASGITransport(app=app)
    async with (
        AsyncClient(transport=transport, base_url="http://test") as laptop,
        AsyncClient(transport=transport, base_url="http://test") as phone,
    ):
        r_laptop = await laptop.post(
            "/api/v1/auth/login",
            json={"email": "devices@example.com", "password": "StrongPassword1"},
            headers={"User-Agent": "MacBook"},
        )
        r_phone = await phone.post(
            "/api/v1/auth/login",
            json={"email": "devices@example.com", "password": "StrongPassword1"},
            headers={"User-Agent": "iPhone"},
        )
        laptop_token = r_laptop.json()["access_token"]
        assert r_phone.status_code == 200

        # Laptop sees both sessions (MacBook = is_current True, iPhone = False)
        sessions = (
            await laptop.get(
                "/api/v1/auth/sessions",
                headers={"Authorization": f"Bearer {laptop_token}"},
            )
        ).json()
        assert len(sessions) == 2
        phone_session = next(s for s in sessions if s["user_agent"] == "iPhone")
        assert phone_session["is_current"] is False

        # Laptop remotely kicks iPhone
        kick = await laptop.delete(
            f"/api/v1/auth/sessions/{phone_session['session_id']}",
            headers={"Authorization": f"Bearer {laptop_token}"},
        )
        assert kick.status_code == 200

        # Kicking unknown session -> 404
        missing = await laptop.delete(
            "/api/v1/auth/sessions/non-existent-jti",
            headers={"Authorization": f"Bearer {laptop_token}"},
        )
        assert missing.status_code == 404
        assert missing.json()["error_code"] == "SESSION_NOT_FOUND"

        # iPhone cannot refresh, BUT Laptop stays logged in and refreshes cleanly!
        assert (await phone.post("/api/v1/auth/refresh")).status_code == 401
        laptop_refresh = await laptop.post("/api/v1/auth/refresh")
        assert laptop_refresh.status_code == 200
        new_laptop_token = laptop_refresh.json()["access_token"]

        # Logout-all kills Laptop's remaining session too
        out_all = await laptop.post(
            "/api/v1/auth/logout-all",
            headers={"Authorization": f"Bearer {new_laptop_token}"},
        )
        assert out_all.status_code == 200
        assert (await laptop.post("/api/v1/auth/refresh")).status_code == 401


async def test_admin_dependency_enforces_rbac(
    app: FastAPI,
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    @app.get("/test-admin-only")
    async def _admin_only(admin: AdminUserDep) -> dict[str, str]:
        return {"admin_email": admin.email}

    await _create_user(db_session, email="cust@example.com", role=UserRole.CUSTOMER)
    await _create_user(db_session, email="boss@example.com", role=UserRole.ADMIN)

    cust_token = (
        await client.post(
            "/api/v1/auth/login",
            json={"email": "cust@example.com", "password": "StrongPassword1"},
        )
    ).json()["access_token"]
    boss_token = (
        await client.post(
            "/api/v1/auth/login",
            json={"email": "boss@example.com", "password": "StrongPassword1"},
        )
    ).json()["access_token"]

    denied = await client.get(
        "/test-admin-only",
        headers={"Authorization": f"Bearer {cust_token}"},
    )
    assert denied.status_code == 403
    assert denied.json()["error_code"] == "ADMIN_REQUIRED"

    allowed = await client.get(
        "/test-admin-only",
        headers={"Authorization": f"Bearer {boss_token}"},
    )
    assert allowed.status_code == 200
    assert allowed.json() == {"admin_email": "boss@example.com"}