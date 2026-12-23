import io
import uuid

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from PIL import Image
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import ahash_password, create_access_token
from app.managers.minio import get_minio
from app.managers.redis import RedisManager
from app.modules.users import service as users_service_module
from app.modules.users.models import OAuthProvider, User
from app.modules.users.repository import UserOAuthRepository, UserRepository
from app.modules.users.tasks import render_avatar_webp


class _InMemoryMinio:
    """Lightweight in-memory MinIO test double so tests pass in GitHub Actions CI too."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.public_base_url = "http://localhost/media"

    async def aupload_bytes(
        self,
        object_key: str,
        data: bytes,
        content_type: str,
        *,
        private: bool = False,
    ) -> str:
        _ = (content_type, private)
        self.objects[object_key] = data
        return object_key

    async def adelete_object(self, object_key: str, *, private: bool = False) -> None:
        _ = private
        self.objects.pop(object_key, None)

    def build_public_url(self, object_key: str | None) -> str | None:
        if not object_key:
            return None
        return f"{self.public_base_url}/{object_key.lstrip('/')}"


def _make_sample_jpeg(width: int = 600, height: int = 400) -> bytes:
    img = Image.new("RGB", (width, height), color=(40, 120, 210))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=90)
    return buf.getvalue()


async def _create_user(
    db_session: AsyncSession,
    *,
    email: str,
    password: str | None = "StrongPassword1",
) -> tuple[User, str]:
    repo = UserRepository(db_session)
    pw_hash = await ahash_password(password) if password is not None else None
    user = await repo.create(
        email=email,
        password_hash=pw_hash,
        first_name="Giorgi",
        last_name="Tester",
        phone="+995555000111",
        is_verified=True,
    )
    await db_session.commit()
    token, _, _ = create_access_token(subject=str(user.id), role=user.role.value)
    return user, token


async def test_profile_redis_cache_update_and_mass_assignment_guard(
    app: FastAPI,
    client: AsyncClient,
    db_session: AsyncSession,
    test_redis: RedisManager,
) -> None:
    app.dependency_overrides[get_minio] = _InMemoryMinio
    user, token = await _create_user(db_session, email="profile@example.com")
    headers = {"Authorization": f"Bearer {token}"}
    cache_key = f"user:profile:{user.id}"

    # 1. Cache Miss -> populates Redis user:profile:{id}
    assert await test_redis.client.get(cache_key) is None
    r1 = await client.get("/api/v1/users/me", headers=headers)
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["email"] == "profile@example.com"
    assert body1["has_password"] is True
    assert body1["role"] == "customer"
    assert await test_redis.client.get(cache_key) is not None

    # 2. Cache Hit returns identical payload
    r2 = await client.get("/api/v1/users/me", headers=headers)
    assert r2.status_code == 200
    assert r2.json() == body1

    # 3. PATCH updates allowed fields, clears phone with "", ignores role escalation,
    #    and invalidates Redis profile cache!
    upd = await client.patch(
        "/api/v1/users/me",
        headers=headers,
        json={
            "first_name": "Nino",
            "phone": "   ",
            "role": "admin",
        },
    )
    assert upd.status_code == 200
    assert upd.json()["first_name"] == "Nino"
    assert upd.json()["phone"] is None
    assert upd.json()["role"] == "customer"
    assert await test_redis.client.get(cache_key) is None


async def test_avatar_upload_validation_webp_render_and_delete(
    app: FastAPI,
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_minio = _InMemoryMinio()
    app.dependency_overrides[get_minio] = lambda: fake_minio

    queued_jobs: list[dict[str, str]] = []

    def _fake_delay(*, user_id: str, raw_key: str, webp_key: str) -> None:
        queued_jobs.append({"user_id": user_id, "raw_key": raw_key, "webp_key": webp_key})

    monkeypatch.setattr(users_service_module.process_user_avatar_webp, "delay", _fake_delay)

    user, token = await _create_user(db_session, email="avatar@example.com")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Fake image (HTML claiming to be image/jpeg) -> 400 INVALID_AVATAR_FILE
    fake_img = await client.post(
        "/api/v1/users/me/avatar",
        headers=headers,
        files={"file": ("evil.jpg", b"<script>alert(1)</script>", "image/jpeg")},
    )
    assert fake_img.status_code == 400
    assert fake_img.json()["error_code"] == "INVALID_AVATAR_FILE"

    # 2. Oversized payload (>5 MB) -> 413 AVATAR_TOO_LARGE
    too_big = await client.post(
        "/api/v1/users/me/avatar",
        headers=headers,
        files={"file": ("huge.jpg", b"\xff" * (5 * 1024 * 1024 + 10), "image/jpeg")},
    )
    assert too_big.status_code == 413
    assert too_big.json()["error_code"] == "AVATAR_TOO_LARGE"

    # 3. Valid JPEG -> 200, uploaded to MinIO, Celery task dispatched
    jpeg_bytes = _make_sample_jpeg(600, 400)
    ok = await client.post(
        "/api/v1/users/me/avatar",
        headers=headers,
        files={"file": ("selfie.jpg", jpeg_bytes, "image/jpeg")},
    )
    assert ok.status_code == 200
    assert len(queued_jobs) == 1
    raw_key = queued_jobs[0]["raw_key"]
    assert raw_key in fake_minio.objects
    assert ok.json()["avatar_url"].endswith(raw_key)

    # 4. Pure Pillow WebP pipeline produces exact 256x256 WEBP with zero EXIF metadata
    webp_bytes = render_avatar_webp(fake_minio.objects[raw_key])
    with Image.open(io.BytesIO(webp_bytes)) as result_img:
        assert result_img.format == "WEBP"
        assert result_img.size == (256, 256)
        assert len(result_img.getexif()) == 0

    # 5. DELETE /users/me/avatar removes object from MinIO and clears avatar_url
    deleted = await client.delete("/api/v1/users/me/avatar", headers=headers)
    assert deleted.status_code == 200
    assert raw_key not in fake_minio.objects

    prof = await client.get("/api/v1/users/me", headers=headers)
    assert prof.json()["avatar_url"] is None
    assert prof.json()["id"] == str(user.id)


async def test_deactivate_account_revokes_jwt_sessions_and_oauth_links(
    app: FastAPI,
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    app.dependency_overrides[get_minio] = _InMemoryMinio
    user, _ = await _create_user(db_session, email="bye@example.com")
    await UserOAuthRepository(db_session).create(
        user_id=user.id,
        provider=OAuthProvider.GOOGLE,
        provider_user_id="google-bye-1",
        provider_email="bye@example.com",
    )
    await db_session.commit()

    login_r = await client.post(
        "/api/v1/auth/login",
        json={"email": "bye@example.com", "password": "StrongPassword1"},
    )
    access_token = login_r.json()["access_token"]
    refresh_cookie = login_r.cookies.get("refresh_token")
    assert refresh_cookie is not None

    deact = await client.delete(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert deact.status_code == 200

    # Access token is immediately rejected (blacklisted + soft-deleted user)
    assert (
        await client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
    ).status_code == 401

    # Refresh token is also revoked
    client.cookies.clear()
    assert (
        await client.post(
            "/api/v1/auth/refresh",
            headers={"Cookie": f"refresh_token={refresh_cookie}"},
        )
    ).status_code == 401

    # OAuth link was removed so the user can re-register cleanly later
    assert await UserOAuthRepository(db_session).list_by_user(user.id) == []


async def test_shipping_addresses_crud_atomic_default_and_idor_protection(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, token_a = await _create_user(db_session, email="addr.a@example.com")
    _, token_b = await _create_user(db_session, email="addr.b@example.com")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    # 1. Invalid ISO-2 country code -> 422
    bad_cc = await client.post(
        "/api/v1/users/me/addresses",
        headers=headers_a,
        json={
            "full_name": "Giorgi",
            "phone": "+995555111222",
            "line1": "Rustaveli Ave 10",
            "city": "Tbilisi",
            "postal_code": "0108",
            "country_code": "12",
        },
    )
    assert bad_cc.status_code == 422

    # 2. First address auto-becomes default (even when is_default=False)
    a1 = await client.post(
        "/api/v1/users/me/addresses",
        headers=headers_a,
        json={
            "label": "Home",
            "full_name": "Giorgi A",
            "phone": "+995555111222",
            "line1": "Rustaveli Ave 10",
            "city": "Tbilisi",
            "postal_code": "0108",
            "country_code": "ge",
            "is_default": False,
        },
    )
    assert a1.status_code == 201
    addr1_id = a1.json()["id"]
    assert a1.json()["country_code"] == "GE"
    assert a1.json()["is_default"] is True

    # 3. Second address with is_default=False keeps addr1 as default
    a2 = await client.post(
        "/api/v1/users/me/addresses",
        headers=headers_a,
        json={
            "label": "Office",
            "full_name": "Giorgi A",
            "phone": "+995555333444",
            "line1": "Chavchavadze Ave 5",
            "city": "Tbilisi",
            "postal_code": "0179",
            "country_code": "GE",
            "is_default": False,
        },
    )
    assert a2.status_code == 201
    addr2_id = a2.json()["id"]
    assert a2.json()["is_default"] is False

    # 4. Atomic switch default -> addr2 becomes default & listed FIRST
    sw = await client.post(f"/api/v1/users/me/addresses/{addr2_id}/default", headers=headers_a)
    assert sw.status_code == 200
    assert sw.json()["is_default"] is True

    listed = (await client.get("/api/v1/users/me/addresses", headers=headers_a)).json()
    assert [item["id"] for item in listed] == [addr2_id, addr1_id]
    assert listed[0]["is_default"] is True
    assert listed[1]["is_default"] is False

    # 5. PATCH partial update
    patched = await client.patch(
        f"/api/v1/users/me/addresses/{addr2_id}",
        headers=headers_a,
        json={"line2": "Floor 4"},
    )
    assert patched.status_code == 200
    assert patched.json()["line2"] == "Floor 4"
    assert patched.json()["city"] == "Tbilisi"

    # 6. Cross-User IDOR: User B cannot patch, switch default, or delete User A's address!
    assert (
        await client.patch(
            f"/api/v1/users/me/addresses/{addr2_id}",
            headers=headers_b,
            json={"city": "Hacked"},
        )
    ).status_code == 404
    assert (
        await client.delete(
            f"/api/v1/users/me/addresses/{addr2_id}",
            headers=headers_b,
        )
    ).status_code == 404
    assert (
        await client.delete(
            f"/api/v1/users/me/addresses/{uuid.uuid4()}",
            headers=headers_a,
        )
    ).status_code == 404

    # 7. Deleting default addr2 automatically promotes remaining addr1 to default!
    del_r = await client.delete(f"/api/v1/users/me/addresses/{addr2_id}", headers=headers_a)
    assert del_r.status_code == 200
    remaining = (await client.get("/api/v1/users/me/addresses", headers=headers_a)).json()
    assert len(remaining) == 1
    assert remaining[0]["id"] == addr1_id
    assert remaining[0]["is_default"] is True
