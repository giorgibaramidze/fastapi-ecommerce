import argparse
import asyncio
import logging

from pydantic import EmailStr, TypeAdapter, ValidationError

from app.core.logging import setup_logging
from app.core.security import ahash_password
from app.db.session import AsyncSessionLocal, engine
from app.modules.users.models import UserRole
from app.modules.users.repository import UserRepository

setup_logging()
logger = logging.getLogger(__name__)
_email_adapter: TypeAdapter[EmailStr] = TypeAdapter(EmailStr)


async def seed_admin(
    *,
    email: str,
    password: str,
    first_name: str,
    last_name: str,
) -> None:
    """Idempotently create or promote an initial verified Admin user."""
    try:
        normalized_email = str(_email_adapter.validate_python(email)).strip().lower()
    except ValidationError as exc:
        raise ValueError(
            f"Invalid admin email '{email}': must be a valid RFC email (avoid .local domains)."
        ) from exc
    if len(password) < 8:
        raise ValueError("Admin password must be at least 8 characters long.")
    try:
        async with AsyncSessionLocal() as session:
            repo = UserRepository(session)
            existing = await repo.get_active_by_email(normalized_email)
            if existing is not None:
                await repo.admin_update(
                    existing,
                    updates={
                        "role": UserRole.ADMIN,
                        "is_active": True,
                        "is_verified": True,
                    },
                )
                await session.commit()
                logger.info("Promoted existing user %s to ADMIN.", existing.email)
                return

            password_hash = await ahash_password(password)
            user = await repo.create(
                email=normalized_email,
                password_hash=password_hash,
                first_name=first_name,
                last_name=last_name,
                role=UserRole.ADMIN,
                is_verified=True,
            )
            await session.commit()
            logger.info("Created initial ADMIN user %s (id=%s).", user.email, user.id)
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap an initial Admin user.")
    parser.add_argument("--email", required=True, help="Admin email address")
    parser.add_argument("--password", required=True, help="Admin password (min 8 chars)")
    parser.add_argument("--first-name", default="Store", help="Admin first name")
    parser.add_argument("--last-name", default="Admin", help="Admin last name")
    args = parser.parse_args()

    asyncio.run(
        seed_admin(
            email=args.email,
            password=args.password,
            first_name=args.first_name,
            last_name=args.last_name,
        )
    )


if __name__ == "__main__":
    main()