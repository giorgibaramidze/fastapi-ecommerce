import json
import uuid
from datetime import UTC, datetime
from typing import Any

import redis.asyncio as aioredis
from sqlalchemy import ColumnElement, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.modules.users.models import (
    OAuthProvider,
    User,
    UserAddress,
    UserOAuthAccount,
    UserRole,
)


class UserRepository:
    """PostgreSQL data-access layer for User records (no business rules or commits)."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def get_active_by_email(self, email: str) -> User | None:
        normalized = email.strip().lower()
        stmt = select(User).where(
            User.email == normalized,
            User.deleted_at.is_(None),
        )
        return await self.db.scalar(stmt)

    async def get_active_by_id(self, user_id: uuid.UUID) -> User | None:
        stmt = select(User).where(
            User.id == user_id,
            User.deleted_at.is_(None),
        )
        return await self.db.scalar(stmt)

    async def create(
        self,
        *,
        email: str,
        password_hash: str | None,
        first_name: str,
        last_name: str,
        phone: str | None = None,
        role: UserRole = UserRole.CUSTOMER,
        is_verified: bool = False,
    ) -> User:
        user = User(
            email=email.strip().lower(),
            password_hash=password_hash,
            first_name=first_name.strip(),
            last_name=last_name.strip(),
            phone=phone.strip() if phone else None,
            role=role,
            is_verified=is_verified,
        )
        self.db.add(user)
        await self.db.flush()
        return user

    async def mark_verified(self, user: User) -> User:
        user.is_verified = True
        await self.db.flush()
        return user

    async def update_last_login(self, user: User) -> User:
        user.last_login_at = datetime.now(UTC)
        await self.db.flush()
        return user

    async def update_password_hash(self, user: User, password_hash: str) -> User:
        user.password_hash = password_hash
        await self.db.flush()
        return user

    async def update_profile(self, user: User, *, updates: dict[str, Any]) -> User:
        for field, value in updates.items():
            setattr(user, field, value)
        await self.db.flush()
        await self.db.refresh(user)
        return user

    async def update_avatar_key(self, user: User, avatar_key: str | None) -> User:
        user.avatar_key = avatar_key
        await self.db.flush()
        return user

    async def soft_delete(self, user: User) -> User:
        user.deleted_at = datetime.now(UTC)
        user.is_active = False
        user.avatar_key = None
        await self.db.flush()
        return user

    async def get_active_by_id_with_relations(self, user_id: uuid.UUID) -> User | None:
        stmt = (
            select(User)
            .where(User.id == user_id, User.deleted_at.is_(None))
            .options(
                selectinload(User.addresses),
                selectinload(User.oauth_accounts),
            )
        )
        return await self.db.scalar(stmt)

    async def list_paginated(
        self,
        *,
        offset: int,
        limit: int,
        search: str | None = None,
        role: UserRole | None = None,
        is_active: bool | None = None,
        is_verified: bool | None = None,
    ) -> tuple[list[User], int]:
        conditions: list[ColumnElement[bool]] = [User.deleted_at.is_(None)]

        if search and search.strip():
            cleaned = search.strip()
            escaped = cleaned.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            pattern = f"%{escaped}%"
            conditions.append(
                or_(
                    User.email.ilike(pattern, escape="\\"),
                    User.first_name.ilike(pattern, escape="\\"),
                    User.last_name.ilike(pattern, escape="\\"),
                )
            )

        if role is not None:
            conditions.append(User.role == role)
        if is_active is not None:
            conditions.append(User.is_active.is_(is_active))
        if is_verified is not None:
            conditions.append(User.is_verified.is_(is_verified))

        total_stmt = select(func.count(User.id)).where(*conditions)
        total = int(await self.db.scalar(total_stmt) or 0)
        if total == 0:
            return [], 0

        items_stmt = (
            select(User)
            .where(*conditions)
            .order_by(User.created_at.desc(), User.id.desc())
            .offset(offset)
            .limit(limit)
        )
        result = await self.db.scalars(items_stmt)
        return list(result.all()), total

    async def admin_update(self, user: User, *, updates: dict[str, Any]) -> User:
        for field, value in updates.items():
            setattr(user, field, value)
        await self.db.flush()
        await self.db.refresh(user)
        return user


class UserOAuthRepository:
    """PostgreSQL data-access layer for UserOAuthAccount links (no commits)."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def get_by_provider_account(
        self,
        *,
        provider: OAuthProvider,
        provider_user_id: str,
    ) -> UserOAuthAccount | None:
        stmt = select(UserOAuthAccount).where(
            UserOAuthAccount.provider == provider,
            UserOAuthAccount.provider_user_id == provider_user_id,
        )
        return await self.db.scalar(stmt)

    async def get_by_user_and_provider(
        self,
        *,
        user_id: uuid.UUID,
        provider: OAuthProvider,
    ) -> UserOAuthAccount | None:
        stmt = select(UserOAuthAccount).where(
            UserOAuthAccount.user_id == user_id,
            UserOAuthAccount.provider == provider,
        )
        return await self.db.scalar(stmt)

    async def list_by_user(self, user_id: uuid.UUID) -> list[UserOAuthAccount]:
        stmt = (
            select(UserOAuthAccount)
            .where(UserOAuthAccount.user_id == user_id)
            .order_by(UserOAuthAccount.created_at.asc())
        )
        result = await self.db.scalars(stmt)
        return list(result.all())

    async def create(
        self,
        *,
        user_id: uuid.UUID,
        provider: OAuthProvider,
        provider_user_id: str,
        provider_email: str | None = None,
    ) -> UserOAuthAccount:
        account = UserOAuthAccount(
            user_id=user_id,
            provider=provider,
            provider_user_id=provider_user_id,
            provider_email=provider_email.strip().lower() if provider_email else None,
        )
        self.db.add(account)
        await self.db.flush()
        return account

    async def update_provider_email(
        self,
        account: UserOAuthAccount,
        provider_email: str | None,
    ) -> UserOAuthAccount:
        account.provider_email = provider_email.strip().lower() if provider_email else None
        await self.db.flush()
        return account

    async def delete(self, account: UserOAuthAccount) -> None:
        await self.db.delete(account)
        await self.db.flush()

    async def delete_all_for_user(self, user_id: uuid.UUID) -> None:
        stmt = delete(UserOAuthAccount).where(UserOAuthAccount.user_id == user_id)
        await self.db.execute(stmt)
        await self.db.flush()


class UserAddressRepository:
    """PostgreSQL data-access layer for UserAddress records (no commits)."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def list_by_user(self, user_id: uuid.UUID) -> list[UserAddress]:
        stmt = (
            select(UserAddress)
            .where(UserAddress.user_id == user_id)
            .order_by(UserAddress.is_default.desc(), UserAddress.created_at.desc())
        )
        result = await self.db.scalars(stmt)
        return list(result.all())

    async def count_by_user(self, user_id: uuid.UUID) -> int:
        stmt = select(func.count(UserAddress.id)).where(UserAddress.user_id == user_id)
        return int(await self.db.scalar(stmt) or 0)

    async def get_by_id_and_user(
        self,
        *,
        address_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> UserAddress | None:
        stmt = select(UserAddress).where(
            UserAddress.id == address_id,
            UserAddress.user_id == user_id,
        )
        return await self.db.scalar(stmt)

    async def get_latest_for_user(self, user_id: uuid.UUID) -> UserAddress | None:
        stmt = (
            select(UserAddress)
            .where(UserAddress.user_id == user_id)
            .order_by(UserAddress.created_at.desc())
            .limit(1)
        )
        return await self.db.scalar(stmt)

    async def clear_default(self, user_id: uuid.UUID) -> None:
        stmt = (
            update(UserAddress)
            .where(UserAddress.user_id == user_id, UserAddress.is_default.is_(True))
            .values(is_default=False)
        )
        await self.db.execute(stmt)
        await self.db.flush()

    async def create(
        self,
        *,
        user_id: uuid.UUID,
        data: dict[str, Any],
    ) -> UserAddress:
        address = UserAddress(user_id=user_id, **data)
        self.db.add(address)
        await self.db.flush()
        return address

    async def update(
        self,
        address: UserAddress,
        *,
        updates: dict[str, Any],
    ) -> UserAddress:
        for field, value in updates.items():
            setattr(address, field, value)
        await self.db.flush()
        await self.db.refresh(address)
        return address

    async def delete(self, address: UserAddress) -> None:
        await self.db.delete(address)
        await self.db.flush()


class UserCacheRepository:
    """Redis Cache-Aside repository for serialized user profiles."""

    PROFILE_TTL_SECONDS = 300

    def __init__(self, redis: aioredis.Redis) -> None:
        self.redis = redis

    @staticmethod
    def _profile_key(user_id: uuid.UUID) -> str:
        return f"user:profile:{user_id}"

    async def get_profile(self, user_id: uuid.UUID) -> dict[str, Any] | None:
        raw = await self.redis.get(self._profile_key(user_id))
        if not isinstance(raw, str):
            return None
        return json.loads(raw)

    async def set_profile(
        self,
        user_id: uuid.UUID,
        payload: dict[str, Any],
        ttl_seconds: int = PROFILE_TTL_SECONDS,
    ) -> None:
        await self.redis.set(
            self._profile_key(user_id),
            json.dumps(payload),
            ex=ttl_seconds,
        )

    async def invalidate_profile(self, user_id: uuid.UUID) -> None:
        await self.redis.delete(self._profile_key(user_id))
