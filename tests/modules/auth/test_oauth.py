from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import ahash_password
from app.modules.auth.dependencies import get_oauth_client
from app.modules.auth.oauth import (
    FACEBOOK_TOKEN_URL,
    FACEBOOK_USERINFO_URL,
    GOOGLE_TOKEN_URL,
    GOOGLE_USERINFO_URL,
    OAuthClient,
)
from app.modules.users.repository import UserRepository


def _extract_state(authorization_url: str) -> str:
    params = parse_qs(urlparse(authorization_url).query)
    assert "state" in params and len(params["state"]) == 1
    return params["state"][0]


async def test_oauth_unconfigured_provider_and_invalid_provider(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", "")

    unconfigured = await client.get("/api/v1/auth/oauth/google/login")
    assert unconfigured.status_code == 503
    assert unconfigured.json()["error_code"] == "OAUTH_PROVIDER_NOT_CONFIGURED"

    invalid = await client.get("/api/v1/auth/oauth/tiktok/login")
    assert invalid.status_code == 422
    assert invalid.json()["error_code"] == "VALIDATION_ERROR"


async def test_google_oauth_signup_state_replay_and_lockout_guard(
    app: FastAPI,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "test-google-id")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", "test-google-secret")

    async def _google_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url).split("?", maxsplit=1)[0]
        if url == GOOGLE_TOKEN_URL:
            return httpx.Response(200, json={"access_token": "google-access-token"})
        if url == GOOGLE_USERINFO_URL:
            assert request.headers["Authorization"] == "Bearer google-access-token"
            return httpx.Response(
                200,
                json={
                    "sub": "google-sub-12345",
                    "email": "Google.User@Example.com",
                    "email_verified": True,
                    "given_name": "Nino",
                    "family_name": "Kapanadze",
                },
            )
        return httpx.Response(404)

    mock_client = OAuthClient(transport=httpx.MockTransport(_google_handler))
    app.dependency_overrides[get_oauth_client] = lambda: mock_client

    # 1. Provider Mix-Up Protection: Google state must be rejected on Facebook callback
    login_1 = await client.get("/api/v1/auth/oauth/google/login")
    assert login_1.status_code == 200
    state_1 = _extract_state(login_1.json()["authorization_url"])

    mixup = await client.get(
        "/api/v1/auth/oauth/facebook/callback",
        params={"code": "fake-code", "state": state_1},
    )
    assert mixup.status_code == 400
    assert mixup.json()["error_code"] == "INVALID_OAUTH_STATE"

    # 2. Legitimate Google signup & login
    login_2 = await client.get("/api/v1/auth/oauth/google/login")
    assert login_2.status_code == 200
    state_2 = _extract_state(login_2.json()["authorization_url"])

    cb = await client.get(
        "/api/v1/auth/oauth/google/callback",
        params={"code": "valid-google-code", "state": state_2},
    )
    assert cb.status_code == 200
    access_token = cb.json()["access_token"]
    assert cb.cookies.get(settings.REFRESH_COOKIE_NAME) is not None

    # 3. Replay Attack Protection: reusing the exact same state fails immediately (GETDEL!)
    replay = await client.get(
        "/api/v1/auth/oauth/google/callback",
        params={"code": "valid-google-code", "state": state_2},
    )
    assert replay.status_code == 400
    assert replay.json()["error_code"] == "INVALID_OAUTH_STATE"

    # 4. Linked accounts list shows Google
    accounts = await client.get(
        "/api/v1/auth/oauth/accounts",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert accounts.status_code == 200
    assert len(accounts.json()) == 1
    assert accounts.json()[0]["provider"] == "google"
    assert accounts.json()[0]["provider_email"] == "google.user@example.com"

    # 5. Account Lockout Guard: cannot unlink sole OAuth provider when password_hash is None
    blocked = await client.delete(
        "/api/v1/auth/oauth/google",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert blocked.status_code == 400
    assert blocked.json()["error_code"] == "CANNOT_UNLINK_LAST_AUTH_METHOD"

    # Unlinking a provider that isn't linked -> 404
    missing = await client.delete(
        "/api/v1/auth/oauth/facebook",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert missing.status_code == 404
    assert missing.json()["error_code"] == "OAUTH_ACCOUNT_NOT_FOUND"

    # 6. Once the user sets a password, unlinking Google succeeds cleanly!
    set_pw = await client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"new_password": "StrongPassword1"},
    )
    assert set_pw.status_code == 200

    pw_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "google.user@example.com", "password": "StrongPassword1"},
    )
    assert pw_login.status_code == 200
    new_token = pw_login.json()["access_token"]

    unlink_ok = await client.delete(
        "/api/v1/auth/oauth/google",
        headers={"Authorization": f"Bearer {new_token}"},
    )
    assert unlink_ok.status_code == 200

    after = await client.get(
        "/api/v1/auth/oauth/accounts",
        headers={"Authorization": f"Bearer {new_token}"},
    )
    assert after.status_code == 200
    assert after.json() == []


async def test_facebook_oauth_auto_links_existing_user_and_updates_email(
    app: FastAPI,
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "FACEBOOK_CLIENT_ID", "test-fb-id")
    monkeypatch.setattr(settings, "FACEBOOK_CLIENT_SECRET", "test-fb-secret")

    # Pre-create an unverified password user with the same email
    user_repo = UserRepository(db_session)
    existing = await user_repo.create(
        email="linkme@example.com",
        password_hash=await ahash_password("OldPassword1"),
        first_name="Giorgi",
        last_name="Test",
        is_verified=False,
    )
    await db_session.commit()

    fb_email = {"value": "linkme@example.com"}

    async def _fb_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url).split("?", maxsplit=1)[0]
        if url == FACEBOOK_TOKEN_URL:
            return httpx.Response(200, json={"access_token": "fb-access-token"})
        if url == FACEBOOK_USERINFO_URL:
            return httpx.Response(
                200,
                json={
                    "id": "fb-user-999",
                    "email": fb_email["value"],
                    "first_name": "Giorgi",
                    "last_name": "Test",
                },
            )
        return httpx.Response(404)

    mock_client = OAuthClient(transport=httpx.MockTransport(_fb_handler))
    app.dependency_overrides[get_oauth_client] = lambda: mock_client

    # First Facebook login -> auto-links to existing user & marks verified
    r1 = await client.get("/api/v1/auth/oauth/facebook/login")
    state_1 = _extract_state(r1.json()["authorization_url"])
    cb1 = await client.get(
        "/api/v1/auth/oauth/facebook/callback",
        params={"code": "fb-code-1", "state": state_1},
    )
    assert cb1.status_code == 200
    token_1 = cb1.json()["access_token"]

    await db_session.refresh(existing)
    assert existing.is_verified is True

    # Second Facebook login after user changed their Facebook email ->
    # still resolves the SAME user by immutable provider_user_id and refreshes provider_email!
    fb_email["value"] = "updated.fb@example.com"
    r2 = await client.get("/api/v1/auth/oauth/facebook/login")
    state_2 = _extract_state(r2.json()["authorization_url"])
    cb2 = await client.get(
        "/api/v1/auth/oauth/facebook/callback",
        params={"code": "fb-code-2", "state": state_2},
    )
    assert cb2.status_code == 200

    accounts = await client.get(
        "/api/v1/auth/oauth/accounts",
        headers={"Authorization": f"Bearer {token_1}"},
    )
    assert accounts.status_code == 200
    assert len(accounts.json()) == 1
    assert accounts.json()[0]["provider"] == "facebook"
    assert accounts.json()[0]["provider_email"] == "updated.fb@example.com"


async def test_oauth_rejects_unverified_google_email_and_upstream_failure(
    app: FastAPI,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "test-google-id")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", "test-google-secret")

    # Case 1: Google returns email_verified=False -> 400 OAUTH_EMAIL_UNAVAILABLE
    async def _unverified_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url).split("?", maxsplit=1)[0]
        if url == GOOGLE_TOKEN_URL:
            return httpx.Response(200, json={"access_token": "tok"})
        return httpx.Response(
            200,
            json={
                "sub": "google-unverified-1",
                "email": "victim@example.com",
                "email_verified": False,
            },
        )

    app.dependency_overrides[get_oauth_client] = lambda: OAuthClient(
        transport=httpx.MockTransport(_unverified_handler)
    )
    r1 = await client.get("/api/v1/auth/oauth/google/login")
    s1 = _extract_state(r1.json()["authorization_url"])
    unverified = await client.get(
        "/api/v1/auth/oauth/google/callback",
        params={"code": "c1", "state": s1},
    )
    assert unverified.status_code == 400
    assert unverified.json()["error_code"] == "OAUTH_EMAIL_UNAVAILABLE"

    # Case 2: Google token endpoint fails (500) -> 502 OAUTH_EXCHANGE_ERROR
    async def _broken_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "upstream_down"})

    app.dependency_overrides[get_oauth_client] = lambda: OAuthClient(
        transport=httpx.MockTransport(_broken_handler)
    )
    r2 = await client.get("/api/v1/auth/oauth/google/login")
    s2 = _extract_state(r2.json()["authorization_url"])
    upstream_fail = await client.get(
        "/api/v1/auth/oauth/google/callback",
        params={"code": "c2", "state": s2},
    )
    assert upstream_fail.status_code == 502
    assert upstream_fail.json()["error_code"] == "OAUTH_EXCHANGE_ERROR"
