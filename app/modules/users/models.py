import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy import Enum as SAEnum
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, SoftDeleteMixin, TimestampMixin, UUIDPrimaryKeyMixin


class UserRole(StrEnum):
    CUSTOMER = "customer"
    ADMIN = "admin"


class OAuthProvider(StrEnum):
    GOOGLE = "google"
    FACEBOOK = "facebook"


def _enum_values(enum_cls: type[StrEnum]) -> list[str]:
    """Store lowercase enum values ('customer', 'google') instead of member names ('CUSTOMER')."""
    return [member.value for member in enum_cls]


class User(UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin, Base):
    __tablename__ = "users"
    __table_args__ = (
        # Guarantees lowercase emails at the DB level (no duplicate Alice@x.com vs alice@x.com)
        CheckConstraint("email = lower(email)", name="email_lowercase"),
        # Partial unique index: unique email ONLY among active (non-deleted) users
        Index(
            "uq_users_email_active",
            "email",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
    )

    email: Mapped[str] = mapped_column(String(255), nullable=False)
    # Nullable so users who register via Google/Facebook OAuth2 don't need a password initially
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True, default=None)

    first_name: Mapped[str] = mapped_column(String(100), nullable=False)
    last_name: Mapped[str] = mapped_column(String(100), nullable=False)
    phone: Mapped[str | None] = mapped_column(String(30), nullable=True, default=None)
    # Stores MinIO object key (e.g., "avatars/0195a...webp"), NOT a hardcoded full URL
    avatar_key: Mapped[str | None] = mapped_column(String(512), nullable=True, default=None)

    role: Mapped[UserRole] = mapped_column(
        SAEnum(
            UserRole,
            native_enum=False,
            length=20,
            values_callable=_enum_values,
        ),
        default=UserRole.CUSTOMER,
        server_default=UserRole.CUSTOMER.value,
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=text("true"),
        nullable=False,
    )
    is_verified: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=text("false"),
        nullable=False,
    )
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    addresses: Mapped[list["UserAddress"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="raise",
    )
    oauth_accounts: Mapped[list["UserOAuthAccount"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="raise",
    )

    @property
    def full_name(self) -> str:
        return f"{self.first_name} {self.last_name}".strip()


class UserAddress(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "user_addresses"
    __table_args__ = (
        CheckConstraint(
            "char_length(country_code) = 2 AND country_code = upper(country_code)",
            name="country_code_iso2",
        ),
        # Partial unique index: PostgreSQL guarantees at most ONE default address per user
        Index(
            "uq_user_addresses_one_default",
            "user_id",
            unique=True,
            postgresql_where=text("is_default IS TRUE"),
        ),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    label: Mapped[str] = mapped_column(
        String(50),
        default="Home",
        server_default="Home",
        nullable=False,
    )
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    phone: Mapped[str] = mapped_column(String(30), nullable=False)
    line1: Mapped[str] = mapped_column(String(255), nullable=False)
    line2: Mapped[str | None] = mapped_column(String(255), nullable=True, default=None)
    city: Mapped[str] = mapped_column(String(100), nullable=False)
    state: Mapped[str | None] = mapped_column(String(100), nullable=True, default=None)
    postal_code: Mapped[str] = mapped_column(String(30), nullable=False)
    # ISO 3166-1 alpha-2 country code (e.g., "US", "GE", "DE")
    country_code: Mapped[str] = mapped_column(String(2), nullable=False)
    is_default: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=text("false"),
        nullable=False,
    )

    user: Mapped["User"] = relationship(back_populates="addresses", lazy="raise")


class UserOAuthAccount(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "user_oauth_accounts"
    __table_args__ = (
        # One external Google/Facebook account can only ever belong to one User
        UniqueConstraint("provider", "provider_user_id", name="uq_oauth_provider_account"),
        # One User can link at most one account per provider (1 Google + 1 Facebook)
        UniqueConstraint("user_id", "provider", name="uq_oauth_user_provider"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    provider: Mapped[OAuthProvider] = mapped_column(
        SAEnum(
            OAuthProvider,
            native_enum=False,
            length=20,
            values_callable=_enum_values,
        ),
        nullable=False,
    )
    # Immutable provider ID (Google 'sub' or Facebook 'id') — never rely only on mutable email
    provider_user_id: Mapped[str] = mapped_column(String(255), nullable=False)
    provider_email: Mapped[str | None] = mapped_column(String(255), nullable=True, default=None)

    user: Mapped["User"] = relationship(back_populates="oauth_accounts", lazy="raise")