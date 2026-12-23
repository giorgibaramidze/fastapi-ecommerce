from datetime import UTC, datetime

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.users.models import OAuthProvider, User, UserAddress, UserOAuthAccount, UserRole


async def test_user_uuidv7_and_soft_delete_email_uniqueness(db_session: AsyncSession) -> None:
    user1 = User(
        email="alice@example.com",
        password_hash="$argon2id$placeholder",
        first_name="Alice",
        last_name="Smith",
    )
    db_session.add(user1)
    await db_session.flush()

    assert user1.id.version == 7
    assert user1.role == UserRole.CUSTOMER
    assert user1.is_active is True
    assert user1.is_verified is False

    # Duplicate active email must fail uq_users_email_active
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                User(
                    email="alice@example.com",
                    first_name="Alice2",
                    last_name="Smith",
                )
            )
            await db_session.flush()

    # Soft-deleting user1 allows re-registering the exact same email!
    user1.deleted_at = datetime.now(UTC)
    await db_session.flush()

    user2 = User(
        email="alice@example.com",
        first_name="Alice",
        last_name="Reborn",
    )
    db_session.add(user2)
    await db_session.flush()
    assert user2.id != user1.id


async def test_user_email_lowercase_check_constraint(db_session: AsyncSession) -> None:
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                User(
                    email="Bob@Example.com",
                    first_name="Bob",
                    last_name="Jones",
                )
            )
            await db_session.flush()


async def test_user_address_single_default_constraint(db_session: AsyncSession) -> None:
    user = User(email="addr@example.com", first_name="John", last_name="Doe")
    db_session.add(user)
    await db_session.flush()

    addr1 = UserAddress(
        user_id=user.id,
        full_name="John Doe",
        phone="+15550001111",
        line1="123 Main St",
        city="New York",
        postal_code="10001",
        country_code="US",
        is_default=True,
    )
    addr2 = UserAddress(
        user_id=user.id,
        label="Office",
        full_name="John Doe",
        phone="+15550002222",
        line1="456 Park Ave",
        city="New York",
        postal_code="10022",
        country_code="US",
        is_default=False,
    )
    db_session.add_all([addr1, addr2])
    await db_session.flush()

    # A second default address for the same user must be rejected by PostgreSQL
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                UserAddress(
                    user_id=user.id,
                    label="Parents",
                    full_name="John Doe",
                    phone="+15550003333",
                    line1="789 Elm St",
                    city="Boston",
                    postal_code="02101",
                    country_code="US",
                    is_default=True,
                )
            )
            await db_session.flush()


async def test_oauth_account_uniqueness_constraints(db_session: AsyncSession) -> None:
    user1 = User(email="oauth1@example.com", first_name="OAuth", last_name="One")
    user2 = User(email="oauth2@example.com", first_name="OAuth", last_name="Two")
    db_session.add_all([user1, user2])
    await db_session.flush()

    # Same user can link BOTH Google and Facebook
    db_session.add_all(
        [
            UserOAuthAccount(
                user_id=user1.id,
                provider=OAuthProvider.GOOGLE,
                provider_user_id="google-sub-111",
                provider_email="oauth1@example.com",
            ),
            UserOAuthAccount(
                user_id=user1.id,
                provider=OAuthProvider.FACEBOOK,
                provider_user_id="fb-id-222",
                provider_email="oauth1@example.com",
            ),
        ]
    )
    await db_session.flush()

    # Same Google account cannot be linked to a second user
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                UserOAuthAccount(
                    user_id=user2.id,
                    provider=OAuthProvider.GOOGLE,
                    provider_user_id="google-sub-111",
                )
            )
            await db_session.flush()

    # Same user cannot link a second Google account
    with pytest.raises(IntegrityError):
        async with db_session.begin_nested():
            db_session.add(
                UserOAuthAccount(
                    user_id=user1.id,
                    provider=OAuthProvider.GOOGLE,
                    provider_user_id="google-sub-999",
                )
            )
            await db_session.flush()
