from typing import Annotated

from fastapi import Depends

from app.db.session import DBSessionDep
from app.managers.redis import RedisDep
from app.modules.auth.repository import AuthRedisRepository
from app.modules.auth.service import AuthService
from app.modules.users.repository import UserRepository


def get_auth_service(db: DBSessionDep, redis: RedisDep) -> AuthService:
    """Assemble AuthService with its PostgreSQL and Redis repositories."""
    return AuthService(
        db=db,
        user_repo=UserRepository(db),
        auth_repo=AuthRedisRepository(redis),
    )


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
