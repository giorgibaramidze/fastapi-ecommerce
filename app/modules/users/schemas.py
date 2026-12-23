import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.modules.users.models import OAuthProvider, UserRole


def _clean_required_str(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Field cannot be blank.")
    return cleaned


def _clean_optional_str(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


def _normalize_country_code(value: str) -> str:
    cleaned = value.strip().upper()
    if len(cleaned) != 2 or not cleaned.isalpha():
        raise ValueError("Country code must be a 2-letter ISO 3166-1 alpha-2 code (e.g., GE, US).")
    return cleaned


# --- User Profile & Avatar ---


class UserProfileResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    first_name: str
    last_name: str
    phone: str | None
    avatar_url: str | None
    role: UserRole
    is_verified: bool
    has_password: bool
    last_login_at: datetime | None
    created_at: datetime


class UpdateProfileRequest(BaseModel):
    first_name: str | None = Field(default=None, min_length=1, max_length=100)
    last_name: str | None = Field(default=None, min_length=1, max_length=100)
    phone: str | None = Field(default=None, max_length=30)

    @field_validator("first_name", "last_name")
    @classmethod
    def validate_names(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_required_str(value)

    @field_validator("phone")
    @classmethod
    def validate_phone(cls, value: str | None) -> str | None:
        return _clean_optional_str(value)


class AvatarUploadResponse(BaseModel):
    avatar_url: str
    message: str = "Avatar uploaded successfully. WebP optimization queued."


# --- Shipping Addresses ---


class AddressCreateRequest(BaseModel):
    label: str = Field(default="Home", min_length=1, max_length=50)
    full_name: str = Field(min_length=1, max_length=200)
    phone: str = Field(min_length=1, max_length=30)
    line1: str = Field(min_length=1, max_length=255)
    line2: str | None = Field(default=None, max_length=255)
    city: str = Field(min_length=1, max_length=100)
    state: str | None = Field(default=None, max_length=100)
    postal_code: str = Field(min_length=1, max_length=30)
    country_code: str = Field(
        min_length=2,
        max_length=2,
        description="ISO 3166-1 alpha-2 country code (e.g., GE, US, DE)",
    )
    is_default: bool = False

    @field_validator("label", "full_name", "phone", "line1", "city", "postal_code")
    @classmethod
    def validate_required_fields(cls, value: str) -> str:
        return _clean_required_str(value)

    @field_validator("line2", "state")
    @classmethod
    def validate_optional_fields(cls, value: str | None) -> str | None:
        return _clean_optional_str(value)

    @field_validator("country_code")
    @classmethod
    def validate_country_code(cls, value: str) -> str:
        return _normalize_country_code(value)


class AddressUpdateRequest(BaseModel):
    label: str | None = Field(default=None, min_length=1, max_length=50)
    full_name: str | None = Field(default=None, min_length=1, max_length=200)
    phone: str | None = Field(default=None, min_length=1, max_length=30)
    line1: str | None = Field(default=None, min_length=1, max_length=255)
    line2: str | None = Field(default=None, max_length=255)
    city: str | None = Field(default=None, min_length=1, max_length=100)
    state: str | None = Field(default=None, max_length=100)
    postal_code: str | None = Field(default=None, min_length=1, max_length=30)
    country_code: str | None = Field(default=None, min_length=2, max_length=2)
    is_default: bool | None = None

    @field_validator("label", "full_name", "phone", "line1", "city", "postal_code")
    @classmethod
    def validate_required_fields(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_required_str(value)

    @field_validator("line2", "state")
    @classmethod
    def validate_optional_fields(cls, value: str | None) -> str | None:
        return _clean_optional_str(value)

    @field_validator("country_code")
    @classmethod
    def validate_country_code(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _normalize_country_code(value)


class AddressResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    label: str
    full_name: str
    phone: str
    line1: str
    line2: str | None
    city: str
    state: str | None
    postal_code: str
    country_code: str
    is_default: bool
    created_at: datetime
    updated_at: datetime


# --- Admin User Management ---


class AdminUserResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    first_name: str
    last_name: str
    phone: str | None
    avatar_url: str | None
    role: UserRole
    is_active: bool
    is_verified: bool
    has_password: bool
    last_login_at: datetime | None
    created_at: datetime
    updated_at: datetime


class AdminOAuthAccountItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    provider: OAuthProvider
    provider_email: str | None
    created_at: datetime


class AdminUserDetailResponse(AdminUserResponse):
    addresses: list[AddressResponse]
    oauth_accounts: list[AdminOAuthAccountItem]


class AdminUserUpdateRequest(BaseModel):
    role: UserRole | None = None
    is_active: bool | None = None
    is_verified: bool | None = None
