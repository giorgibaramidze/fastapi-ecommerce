import asyncio
import io
import uuid
from typing import Any

from fastapi import UploadFile
from PIL import Image, UnidentifiedImageError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import get_token_remaining_ttl
from app.managers.minio import MinioManager
from app.modules.auth.repository import AuthRedisRepository
from app.modules.users.exceptions import (
    AddressLimitExceeded,
    AddressNotFound,
    AvatarTooLarge,
    InvalidAvatarFile,
)
from app.modules.users.models import User
from app.modules.users.repository import (
    UserAddressRepository,
    UserCacheRepository,
    UserOAuthRepository,
    UserRepository,
)
from app.modules.users.schemas import (
    AddressCreateRequest,
    AddressResponse,
    AddressUpdateRequest,
    AvatarUploadResponse,
    UpdateProfileRequest,
    UserProfileResponse,
)
from app.modules.users.tasks import MAX_AVATAR_PIXELS, process_user_avatar_webp

AVATAR_MAX_BYTES = min(5 * 1024 * 1024, settings.MAX_UPLOAD_SIZE_BYTES)
MAX_ADDRESSES_PER_USER = 20
ALLOWED_IMAGE_FORMATS: dict[str, tuple[str, str]] = {
    "JPEG": ("jpg", "image/jpeg"),
    "PNG": ("png", "image/png"),
    "WEBP": ("webp", "image/webp"),
}


def _validate_avatar_bytes(raw_bytes: bytes) -> tuple[str, str]:
    """Validate real image magic bytes & structure via Pillow (never trust Content-Type)."""
    Image.MAX_IMAGE_PIXELS = MAX_AVATAR_PIXELS
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            img_format = (img.format or "").upper()
            if img_format not in ALLOWED_IMAGE_FORMATS:
                raise InvalidAvatarFile()
            img.verify()
            return ALLOWED_IMAGE_FORMATS[img_format]
    except InvalidAvatarFile:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
        raise InvalidAvatarFile() from exc


class UserService:
    """Business logic for user profile, Redis profile cache, avatars, and deactivation."""

    def __init__(
        self,
        *,
        db: AsyncSession,
        user_repo: UserRepository,
        oauth_repo: UserOAuthRepository,
        cache_repo: UserCacheRepository,
        auth_repo: AuthRedisRepository,
        minio: MinioManager,
    ) -> None:
        self.db = db
        self.user_repo = user_repo
        self.oauth_repo = oauth_repo
        self.cache_repo = cache_repo
        self.auth_repo = auth_repo
        self.minio = minio

    def _build_profile_response(self, user: User) -> UserProfileResponse:
        return UserProfileResponse(
            id=user.id,
            email=user.email,
            first_name=user.first_name,
            last_name=user.last_name,
            phone=user.phone,
            avatar_url=self.minio.build_public_url(user.avatar_key),
            role=user.role,
            is_verified=user.is_verified,
            has_password=user.password_hash is not None,
            last_login_at=user.last_login_at,
            created_at=user.created_at,
        )

    async def get_profile(self, *, user: User) -> UserProfileResponse:
        """Cache-Aside read: serve serialized profile from Redis, populate on miss."""
        cached = await self.cache_repo.get_profile(user.id)
        if cached is not None:
            return UserProfileResponse.model_validate(cached)

        profile = self._build_profile_response(user)
        await self.cache_repo.set_profile(user.id, profile.model_dump(mode="json"))
        return profile

    async def update_profile(
        self,
        *,
        user: User,
        data: UpdateProfileRequest,
    ) -> UserProfileResponse:
        updates = data.model_dump(exclude_unset=True)
        for required_field in ("first_name", "last_name"):
            if required_field in updates and updates[required_field] is None:
                updates.pop(required_field)

        if updates:
            await self.user_repo.update_profile(user, updates=updates)
            await self.db.commit()
            await self.cache_repo.invalidate_profile(user.id)

        return self._build_profile_response(user)

    async def upload_avatar(
        self,
        *,
        user: User,
        file: UploadFile,
    ) -> AvatarUploadResponse:
        # Bounded read prevents OOM even if an attacker sends a giant multipart stream
        raw_bytes = await file.read(AVATAR_MAX_BYTES + 1)
        if not raw_bytes:
            raise InvalidAvatarFile()
        if len(raw_bytes) > AVATAR_MAX_BYTES:
            raise AvatarTooLarge()

        ext, content_type = await asyncio.to_thread(_validate_avatar_bytes, raw_bytes)

        file_id = uuid.uuid4().hex
        raw_key = f"avatars/{user.id}/{file_id}_raw.{ext}"
        webp_key = f"avatars/{user.id}/{file_id}.webp"
        old_key = user.avatar_key

        await self.minio.aupload_bytes(
            raw_key,
            raw_bytes,
            content_type=content_type,
            private=False,
        )
        await self.user_repo.update_avatar_key(user, raw_key)
        await self.db.commit()

        if old_key and old_key != raw_key:
            await self.minio.adelete_object(old_key, private=False)

        await self.cache_repo.invalidate_profile(user.id)

        process_user_avatar_webp.delay(  # type: ignore[attr-defined]
            user_id=str(user.id),
            raw_key=raw_key,
            webp_key=webp_key,
        )

        avatar_url = self.minio.build_public_url(raw_key) or ""
        return AvatarUploadResponse(avatar_url=avatar_url)

    async def delete_avatar(self, *, user: User) -> None:
        old_key = user.avatar_key
        if old_key is None:
            return

        await self.user_repo.update_avatar_key(user, None)
        await self.db.commit()
        await self.minio.adelete_object(old_key, private=False)
        await self.cache_repo.invalidate_profile(user.id)

    async def deactivate_account(
        self,
        *,
        user: User,
        access_payload: dict[str, Any],
    ) -> None:
        old_avatar = user.avatar_key

        await self.oauth_repo.delete_all_for_user(user.id)
        await self.user_repo.soft_delete(user)
        await self.db.commit()

        # Immediately invalidate current JWT, all device sessions, cache, and stored avatar
        access_jti = str(access_payload["jti"])
        access_ttl = get_token_remaining_ttl(access_payload)
        await self.auth_repo.blacklist_token(access_jti, access_ttl)
        await self.auth_repo.revoke_all_sessions(str(user.id))
        await self.cache_repo.invalidate_profile(user.id)

        if old_avatar:
            await self.minio.adelete_object(old_avatar, private=False)


class AddressService:
    """Business logic for customer shipping addresses & atomic default switching."""

    def __init__(
        self,
        *,
        db: AsyncSession,
        address_repo: UserAddressRepository,
    ) -> None:
        self.db = db
        self.address_repo = address_repo

    async def list_addresses(self, *, user_id: uuid.UUID) -> list[AddressResponse]:
        addresses = await self.address_repo.list_by_user(user_id)
        return [AddressResponse.model_validate(addr) for addr in addresses]

    async def create_address(
        self,
        *,
        user_id: uuid.UUID,
        data: AddressCreateRequest,
    ) -> AddressResponse:
        existing_count = await self.address_repo.count_by_user(user_id)
        if existing_count >= MAX_ADDRESSES_PER_USER:
            raise AddressLimitExceeded()

        payload = data.model_dump()
        # First saved shipping address automatically becomes the default
        if existing_count == 0:
            payload["is_default"] = True
        elif payload["is_default"]:
            await self.address_repo.clear_default(user_id)

        address = await self.address_repo.create(user_id=user_id, data=payload)
        await self.db.commit()
        return AddressResponse.model_validate(address)

    async def update_address(
        self,
        *,
        user_id: uuid.UUID,
        address_id: uuid.UUID,
        data: AddressUpdateRequest,
    ) -> AddressResponse:
        address = await self.address_repo.get_by_id_and_user(
            address_id=address_id,
            user_id=user_id,
        )
        if address is None:
            raise AddressNotFound()

        updates = data.model_dump(exclude_unset=True)
        non_nullable = (
            "label",
            "full_name",
            "phone",
            "line1",
            "city",
            "postal_code",
            "country_code",
            "is_default",
        )
        for field in non_nullable:
            if field in updates and updates[field] is None:
                updates.pop(field)

        if updates.get("is_default") is True and not address.is_default:
            await self.address_repo.clear_default(user_id)

        if updates:
            await self.address_repo.update(address, updates=updates)
            await self.db.commit()

        return AddressResponse.model_validate(address)

    async def set_default_address(
        self,
        *,
        user_id: uuid.UUID,
        address_id: uuid.UUID,
    ) -> AddressResponse:
        address = await self.address_repo.get_by_id_and_user(
            address_id=address_id,
            user_id=user_id,
        )
        if address is None:
            raise AddressNotFound()

        if not address.is_default:
            await self.address_repo.clear_default(user_id)
            await self.address_repo.update(address, updates={"is_default": True})
            await self.db.commit()

        return AddressResponse.model_validate(address)

    async def delete_address(
        self,
        *,
        user_id: uuid.UUID,
        address_id: uuid.UUID,
    ) -> None:
        address = await self.address_repo.get_by_id_and_user(
            address_id=address_id,
            user_id=user_id,
        )
        if address is None:
            raise AddressNotFound()

        was_default = address.is_default
        await self.address_repo.delete(address)

        # If the user deleted their default address, promote the newest remaining one
        if was_default:
            replacement = await self.address_repo.get_latest_for_user(user_id)
            if replacement is not None:
                await self.address_repo.update(replacement, updates={"is_default": True})

        await self.db.commit()
