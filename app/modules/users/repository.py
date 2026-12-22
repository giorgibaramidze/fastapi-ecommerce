import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.users.models import User, UserRole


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
