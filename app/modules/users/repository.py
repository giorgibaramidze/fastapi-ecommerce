import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.users.models import OAuthProvider, User, UserOAuthAccount, UserRole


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
