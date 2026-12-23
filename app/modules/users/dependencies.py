from typing import Annotated

from fastapi import Depends

from app.db.session import DBSessionDep
from app.managers.minio import MinioDep
from app.managers.redis import RedisDep
from app.modules.auth.repository import AuthRedisRepository
from app.modules.users.repository import (
    UserAddressRepository,
    UserCacheRepository,
    UserOAuthRepository,
    UserRepository,
)
from app.modules.users.service import AddressService, AdminUserService, UserService


def get_user_service(
    db: DBSessionDep,
    redis: RedisDep,
    minio: MinioDep,
) -> UserService:
    """Assemble UserService with its PostgreSQL, Redis, and MinIO dependencies."""
    return UserService(
        db=db,
        user_repo=UserRepository(db),
        oauth_repo=UserOAuthRepository(db),
        cache_repo=UserCacheRepository(redis),
        auth_repo=AuthRedisRepository(redis),
        minio=minio,
    )


def get_address_service(db: DBSessionDep) -> AddressService:
    """Assemble AddressService with its PostgreSQL repository."""
    return AddressService(
        db=db,
        address_repo=UserAddressRepository(db),
    )


def get_admin_user_service(
    db: DBSessionDep,
    redis: RedisDep,
    minio: MinioDep,
) -> AdminUserService:
    """Assemble AdminUserService with PostgreSQL, Redis, and MinIO dependencies."""
    return AdminUserService(
        db=db,
        user_repo=UserRepository(db),
        cache_repo=UserCacheRepository(redis),
        auth_repo=AuthRedisRepository(redis),
        minio=minio,
    )


AdminUserServiceDep = Annotated[AdminUserService, Depends(get_admin_user_service)]

UserServiceDep = Annotated[UserService, Depends(get_user_service)]
AddressServiceDep = Annotated[AddressService, Depends(get_address_service)]
