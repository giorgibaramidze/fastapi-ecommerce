import uuid
from typing import Annotated, Any

import jwt
from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.exceptions import ForbiddenError
from app.core.security import decode_token
from app.db.session import DBSessionDep
from app.managers.redis import RedisDep
from app.modules.auth.exceptions import (
    EmailNotVerified,
    InactiveAccount,
    InvalidAccessToken,
)
from app.modules.auth.oauth import OAuthClient
from app.modules.auth.repository import AuthRedisRepository
from app.modules.auth.service import AuthService, OAuthService, TokenSessionIssuer
from app.modules.users.models import User, UserRole
from app.modules.users.repository import UserOAuthRepository, UserRepository

bearer_scheme = HTTPBearer(auto_error=False)


def get_oauth_client() -> OAuthClient:
    """Provide the OAuth2 HTTP client (easily overridden with MockTransport in tests)."""
    return OAuthClient()


OAuthClientDep = Annotated[OAuthClient, Depends(get_oauth_client)]


def get_auth_service(
    db: DBSessionDep,
    redis: RedisDep,
) -> AuthService:
    """Assemble AuthService with only its PostgreSQL, Redis, and TokenIssuer dependencies."""
    auth_repo = AuthRedisRepository(redis)
    return AuthService(
        db=db,
        user_repo=UserRepository(db),
        auth_repo=auth_repo,
        token_issuer=TokenSessionIssuer(auth_repo),
    )


def get_oauth_service(
    db: DBSessionDep,
    redis: RedisDep,
    oauth_client: OAuthClientDep,
) -> OAuthService:
    """Assemble OAuthService with its PostgreSQL, Redis, OAuthClient, and TokenIssuer deps."""
    auth_repo = AuthRedisRepository(redis)
    return OAuthService(
        db=db,
        user_repo=UserRepository(db),
        auth_repo=auth_repo,
        oauth_repo=UserOAuthRepository(db),
        oauth_client=oauth_client,
        token_issuer=TokenSessionIssuer(auth_repo),
    )


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
OAuthServiceDep = Annotated[OAuthService, Depends(get_oauth_service)]


async def get_access_token_payload(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    redis: RedisDep,
) -> dict[str, Any]:
    """Validate Bearer JWT signature, expiry, token type, and Redis JTI blacklist."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise InvalidAccessToken()

    try:
        payload = decode_token(credentials.credentials, expected_type="access")
    except jwt.InvalidTokenError as exc:
        raise InvalidAccessToken() from exc

    jti = str(payload["jti"])
    if await AuthRedisRepository(redis).is_token_blacklisted(jti):
        raise InvalidAccessToken()

    return payload


AccessTokenPayloadDep = Annotated[dict[str, Any], Depends(get_access_token_payload)]


async def get_current_user(
    payload: AccessTokenPayloadDep,
    db: DBSessionDep,
) -> User:
    """Load the active PostgreSQL User referenced by the validated access token."""
    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise InvalidAccessToken() from exc

    user = await UserRepository(db).get_active_by_id(user_id)
    if user is None:
        raise InvalidAccessToken()

    if not user.is_active:
        raise InactiveAccount()

    return user


CurrentUserDep = Annotated[User, Depends(get_current_user)]


async def get_verified_user(current_user: CurrentUserDep) -> User:
    if not current_user.is_verified:
        raise EmailNotVerified()
    return current_user


VerifiedUserDep = Annotated[User, Depends(get_verified_user)]


async def get_admin_user(current_user: VerifiedUserDep) -> User:
    if current_user.role != UserRole.ADMIN:
        raise ForbiddenError(
            detail="Admin access required.",
            error_code="ADMIN_REQUIRED",
        )
    return current_user


AdminUserDep = Annotated[User, Depends(get_admin_user)]