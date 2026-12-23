import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, Query, Response, UploadFile, status

from app.core.rate_limit import rate_limit
from app.core.schemas import MessageResponse, PaginatedResponse, PaginationDep
from app.core.security import clear_refresh_cookie
from app.modules.auth.dependencies import (
    AccessTokenPayloadDep,
    AdminUserDep,
    CurrentUserDep,
)
from app.modules.users.dependencies import (
    AddressServiceDep,
    AdminUserServiceDep,
    UserServiceDep,
)
from app.modules.users.models import UserRole
from app.modules.users.schemas import (
    AddressCreateRequest,
    AddressResponse,
    AddressUpdateRequest,
    AdminUserDetailResponse,
    AdminUserResponse,
    AdminUserUpdateRequest,
    AvatarUploadResponse,
    UpdateProfileRequest,
    UserProfileResponse,
)

router = APIRouter(prefix="/users", tags=["Users"])


# --- Profile & Account ---


@router.get("/me", response_model=UserProfileResponse)
async def get_my_profile(
    current_user: CurrentUserDep,
    service: UserServiceDep,
) -> UserProfileResponse:
    return await service.get_profile(user=current_user)


@router.patch("/me", response_model=UserProfileResponse)
async def update_my_profile(
    payload: UpdateProfileRequest,
    current_user: CurrentUserDep,
    service: UserServiceDep,
) -> UserProfileResponse:
    return await service.update_profile(user=current_user, data=payload)


@router.delete("/me", response_model=MessageResponse)
async def deactivate_my_account(
    response: Response,
    current_user: CurrentUserDep,
    access_payload: AccessTokenPayloadDep,
    service: UserServiceDep,
) -> MessageResponse:
    await service.deactivate_account(
        user=current_user,
        access_payload=access_payload,
    )
    clear_refresh_cookie(response)
    return MessageResponse(message="Account deactivated successfully.")


# --- Avatar (MinIO + Celery WebP Resize) ---


@router.post(
    "/me/avatar",
    response_model=AvatarUploadResponse,
    dependencies=[
        Depends(rate_limit(scope="users:avatar_upload", max_requests=10, window_seconds=60))
    ],
)
async def upload_my_avatar(
    file: Annotated[UploadFile, File(description="JPEG, PNG, or WebP image (max 5 MB)")],
    current_user: CurrentUserDep,
    service: UserServiceDep,
) -> AvatarUploadResponse:
    return await service.upload_avatar(user=current_user, file=file)


@router.delete("/me/avatar", response_model=MessageResponse)
async def delete_my_avatar(
    current_user: CurrentUserDep,
    service: UserServiceDep,
) -> MessageResponse:
    await service.delete_avatar(user=current_user)
    return MessageResponse(message="Avatar deleted successfully.")


# --- Shipping Addresses ---


@router.get("/me/addresses", response_model=list[AddressResponse])
async def list_my_addresses(
    current_user: CurrentUserDep,
    service: AddressServiceDep,
) -> list[AddressResponse]:
    return await service.list_addresses(user_id=current_user.id)


@router.post(
    "/me/addresses",
    response_model=AddressResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_my_address(
    payload: AddressCreateRequest,
    current_user: CurrentUserDep,
    service: AddressServiceDep,
) -> AddressResponse:
    return await service.create_address(user_id=current_user.id, data=payload)


@router.patch("/me/addresses/{address_id}", response_model=AddressResponse)
async def update_my_address(
    address_id: uuid.UUID,
    payload: AddressUpdateRequest,
    current_user: CurrentUserDep,
    service: AddressServiceDep,
) -> AddressResponse:
    return await service.update_address(
        user_id=current_user.id,
        address_id=address_id,
        data=payload,
    )


@router.post("/me/addresses/{address_id}/default", response_model=AddressResponse)
async def set_default_address(
    address_id: uuid.UUID,
    current_user: CurrentUserDep,
    service: AddressServiceDep,
) -> AddressResponse:
    return await service.set_default_address(
        user_id=current_user.id,
        address_id=address_id,
    )


@router.delete("/me/addresses/{address_id}", response_model=MessageResponse)
async def delete_my_address(
    address_id: uuid.UUID,
    current_user: CurrentUserDep,
    service: AddressServiceDep,
) -> MessageResponse:
    await service.delete_address(user_id=current_user.id, address_id=address_id)
    return MessageResponse(message="Shipping address deleted successfully.")


# --- Admin User Management ---

admin_router = APIRouter(prefix="/admin/users", tags=["Admin - Users"])


@admin_router.get("", response_model=PaginatedResponse[AdminUserResponse])
async def admin_list_users(
    _admin: AdminUserDep,
    pagination: PaginationDep,
    service: AdminUserServiceDep,
    q: Annotated[str | None, Query(max_length=100, description="Search email or name")] = None,
    role: Annotated[UserRole | None, Query()] = None,
    is_active: Annotated[bool | None, Query()] = None,
    is_verified: Annotated[bool | None, Query()] = None,
) -> PaginatedResponse[AdminUserResponse]:
    return await service.list_users(
        pagination=pagination,
        search=q,
        role=role,
        is_active=is_active,
        is_verified=is_verified,
    )


@admin_router.get("/{user_id}", response_model=AdminUserDetailResponse)
async def admin_get_user(
    user_id: uuid.UUID,
    _admin: AdminUserDep,
    service: AdminUserServiceDep,
) -> AdminUserDetailResponse:
    return await service.get_user_detail(user_id=user_id)


@admin_router.patch("/{user_id}", response_model=AdminUserResponse)
async def admin_update_user(
    user_id: uuid.UUID,
    payload: AdminUserUpdateRequest,
    admin: AdminUserDep,
    service: AdminUserServiceDep,
) -> AdminUserResponse:
    return await service.update_user(
        admin=admin,
        user_id=user_id,
        data=payload,
    )