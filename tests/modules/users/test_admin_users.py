import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import ahash_password, create_access_token
from app.managers.redis import RedisManager
from app.modules.users.models import OAuthProvider, User, UserRole
from app.modules.users.repository import (
    UserAddressRepository,
    UserOAuthRepository,
    UserRepository,
)
from scripts.seed_admin import seed_admin


async def _create_user(
    db_session: AsyncSession,
    *,
    email: str,
    first_name: str = "Test",
    last_name: str = "User",
    role: UserRole = UserRole.CUSTOMER,
    is_verified: bool = True,
    is_active: bool = True,
    password: str = "StrongPassword1",
) -> tuple[User, str]:
    repo = UserRepository(db_session)
    user = await repo.create(
        email=email,
        password_hash=await ahash_password(password),
        first_name=first_name,
        last_name=last_name,
        role=role,
        is_verified=is_verified,
    )
    if not is_active:
        await repo.admin_update(user, updates={"is_active": False})
    await db_session.commit()
    token, _, _ = create_access_token(subject=str(user.id), role=user.role.value)
    return user, token


async def test_admin_endpoints_enforce_rbac(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    customer, customer_token = await _create_user(db_session, email="cust@example.com")
    headers = {"Authorization": f"Bearer {customer_token}"}

    # Anonymous -> 401
    assert (await client.get("/api/v1/admin/users")).status_code == 401

    # Regular customer -> 403 ADMIN_REQUIRED on all 3 admin endpoints
    r_list = await client.get("/api/v1/admin/users", headers=headers)
    assert r_list.status_code == 403
    assert r_list.json()["error_code"] == "ADMIN_REQUIRED"

    r_detail = await client.get(f"/api/v1/admin/users/{customer.id}", headers=headers)
    assert r_detail.status_code == 403
    assert r_detail.json()["error_code"] == "ADMIN_REQUIRED"

    r_patch = await client.patch(
        f"/api/v1/admin/users/{customer.id}",
        headers=headers,
        json={"role": "admin"},
    )
    assert r_patch.status_code == 403
    assert r_patch.json()["error_code"] == "ADMIN_REQUIRED"


async def test_admin_list_pagination_search_escape_and_detail_relations(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    _, admin_token = await _create_user(
        db_session,
        email="boss@example.com",
        first_name="Boss",
        role=UserRole.ADMIN,
    )
    special, _ = await _create_user(
        db_session,
        email="promo@example.com",
        first_name="50%Discount",
        last_name="Buyer",
    )
    await _create_user(db_session, email="unverified@example.com", is_verified=False)
    await _create_user(db_session, email="banned@example.com", is_active=False)

    # Attach an address and an OAuth account to `special`
    await UserAddressRepository(db_session).create(
        user_id=special.id,
        data={
            "label": "Home",
            "full_name": "Promo Buyer",
            "phone": "+995555111222",
            "line1": "Rustaveli 1",
            "city": "Tbilisi",
            "postal_code": "0108",
            "country_code": "GE",
            "is_default": True,
        },
    )
    await UserOAuthRepository(db_session).create(
        user_id=special.id,
        provider=OAuthProvider.GOOGLE,
        provider_user_id="google-promo-1",
        provider_email="promo@example.com",
    )
    await db_session.commit()

    headers = {"Authorization": f"Bearer {admin_token}"}

    # 1. Pagination metadata
    page1 = (await client.get("/api/v1/admin/users?page=1&page_size=2", headers=headers)).json()
    assert page1["total"] == 4
    assert page1["total_pages"] == 2
    assert page1["has_next"] is True
    assert page1["has_prev"] is False
    assert len(page1["items"]) == 2

    # 2. Filters: role, is_active, is_verified
    assert (await client.get("/api/v1/admin/users?role=admin", headers=headers)).json()[
        "total"
    ] == 1
    assert (await client.get("/api/v1/admin/users?is_active=false", headers=headers)).json()[
        "total"
    ] == 1
    assert (await client.get("/api/v1/admin/users?is_verified=false", headers=headers)).json()[
        "total"
    ] == 1

    # 3. SQL LIKE wildcard escaping: searching "50%" matches ONLY "50%Discount" (not all 4!)
    search = (
        await client.get("/api/v1/admin/users", params={"q": "50%"}, headers=headers)
    ).json()
    assert search["total"] == 1
    assert search["items"][0]["id"] == str(special.id)

    # 4. Detail endpoint eager-loads addresses + oauth_accounts without lazy="raise" errors
    detail = await client.get(f"/api/v1/admin/users/{special.id}", headers=headers)
    assert detail.status_code == 200
    body = detail.json()
    assert len(body["addresses"]) == 1
    assert body["addresses"][0]["city"] == "Tbilisi"
    assert len(body["oauth_accounts"]) == 1
    assert body["oauth_accounts"][0]["provider"] == "google"

    # Unknown user -> 404
    missing = await client.get(f"/api/v1/admin/users/{uuid.uuid4()}", headers=headers)
    assert missing.status_code == 404
    assert missing.json()["error_code"] == "USER_NOT_FOUND"


async def test_admin_ban_revokes_sessions_and_blocks_self_lockout(
    client: AsyncClient,
    db_session: AsyncSession,
    test_redis: RedisManager,
) -> None:
    admin, admin_token = await _create_user(
        db_session,
        email="root@example.com",
        role=UserRole.ADMIN,
    )
    target, _ = await _create_user(db_session, email="target@example.com")
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # 1. Self-Lockout Guard: admin cannot ban or demote themselves
    self_ban = await client.patch(
        f"/api/v1/admin/users/{admin.id}",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert self_ban.status_code == 400
    assert self_ban.json()["error_code"] == "CANNOT_MODIFY_SELF"

    self_demote = await client.patch(
        f"/api/v1/admin/users/{admin.id}",
        headers=admin_headers,
        json={"role": "customer"},
    )
    assert self_demote.status_code == 400
    assert self_demote.json()["error_code"] == "CANNOT_MODIFY_SELF"

    # 2. Target user logs in & warms Redis profile cache
    login_r = await client.post(
        "/api/v1/auth/login",
        json={"email": "target@example.com", "password": "StrongPassword1"},
    )
    target_token = login_r.json()["access_token"]
    target_rt = login_r.cookies.get("refresh_token")
    assert target_rt is not None

    me_before = await client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {target_token}"},
    )
    assert me_before.status_code == 200
    assert await test_redis.client.get(f"user:profile:{target.id}") is not None

    # 3. Admin bans target -> cache cleared, live JWT -> 403, refresh cookie -> 401!
    ban = await client.patch(
        f"/api/v1/admin/users/{target.id}",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert ban.status_code == 200
    assert ban.json()["is_active"] is False
    assert await test_redis.client.get(f"user:profile:{target.id}") is None

    me_after = await client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {target_token}"},
    )
    assert me_after.status_code == 403
    assert me_after.json()["error_code"] == "INACTIVE_ACCOUNT"

    client.cookies.clear()
    refresh_after = await client.post(
        "/api/v1/auth/refresh",
        headers={"Cookie": f"refresh_token={target_rt}"},
    )
    assert refresh_after.status_code == 401
    assert refresh_after.json()["error_code"] == "REFRESH_TOKEN_REVOKED"

    # 4. Admin unbans & promotes target to ADMIN -> target can now access /admin/users!
    promote = await client.patch(
        f"/api/v1/admin/users/{target.id}",
        headers=admin_headers,
        json={"is_active": True, "role": "admin"},
    )
    assert promote.status_code == 200
    assert promote.json()["is_active"] is True
    assert promote.json()["role"] == "admin"

    relogin = await client.post(
        "/api/v1/auth/login",
        json={"email": "target@example.com", "password": "StrongPassword1"},
    )
    assert relogin.status_code == 200
    new_admin_token = relogin.json()["access_token"]
    assert (
        await client.get(
            "/api/v1/admin/users",
            headers={"Authorization": f"Bearer {new_admin_token}"},
        )
    ).status_code == 200


async def test_seed_admin_rejects_local_email_and_admin_list_handles_legacy_emails(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    with pytest.raises(ValueError, match="Invalid admin email"):
        await seed_admin(
            email="admin@shop.local",
            password="StrongAdmin1",
            first_name="Store",
            last_name="Admin",
        )

    _, admin_token = await _create_user(
        db_session,
        email="realadmin@example.com",
        role=UserRole.ADMIN,
    )
    # Even if a legacy .local email exists in DB, GET /admin/users must NEVER crash with 500!
    await _create_user(db_session, email="legacy@internal.local")

    resp = await client.get(
        "/api/v1/admin/users",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp.status_code == 200
    emails = {item["email"] for item in resp.json()["items"]}
    assert "legacy@internal.local" in emails