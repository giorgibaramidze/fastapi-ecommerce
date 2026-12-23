from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.core.config import settings
from app.core.rate_limit import get_client_ip, rate_limit
from app.core.schemas import MessageResponse
from app.core.security import clear_refresh_cookie, set_refresh_cookie
from app.modules.auth.dependencies import (
    AccessTokenPayloadDep,
    AuthServiceDep,
    CurrentUserDep,
    OAuthServiceDep,
)
from app.modules.auth.schemas import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    OAuthAccountResponse,
    OAuthLoginResponse,
    RegisterRequest,
    RegisterResponse,
    ResendVerificationRequest,
    ResetPasswordRequest,
    SessionResponse,
    TokenResponse,
    VerifyEmailRequest,
)
from app.modules.users.models import OAuthProvider

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit(scope="auth:register", max_requests=5, window_seconds=60))],
)
async def register(
    payload: RegisterRequest,
    service: AuthServiceDep,
) -> RegisterResponse:
    user = await service.register(payload)
    return RegisterResponse.model_validate(user)


@router.post(
    "/verify-email",
    response_model=MessageResponse,
    dependencies=[
        Depends(rate_limit(scope="auth:verify_email", max_requests=10, window_seconds=60))
    ],
)
async def verify_email(
    payload: VerifyEmailRequest,
    service: AuthServiceDep,
) -> MessageResponse:
    await service.verify_email(payload)
    return MessageResponse(message="Email verified successfully.")


@router.post(
    "/resend-verification",
    response_model=MessageResponse,
    dependencies=[
        Depends(rate_limit(scope="auth:resend_verify", max_requests=5, window_seconds=60))
    ],
)
async def resend_verification(
    payload: ResendVerificationRequest,
    service: AuthServiceDep,
) -> MessageResponse:
    await service.resend_verification(payload)
    return MessageResponse(
        message=(
            "If an unverified account exists for this email, a verification code has been sent."
        )
    )


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit(scope="auth:login", max_requests=10, window_seconds=60))],
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    service: AuthServiceDep,
) -> TokenResponse:
    token_response, refresh_token = await service.login(
        data=payload,
        client_ip=get_client_ip(request),
        user_agent=request.headers.get("User-Agent", "unknown"),
    )
    set_refresh_cookie(response, refresh_token)
    return token_response


@router.post(
    "/refresh",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit(scope="auth:refresh", max_requests=20, window_seconds=60))],
)
async def refresh_tokens(
    request: Request,
    response: Response,
    service: AuthServiceDep,
) -> TokenResponse:
    refresh_cookie = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    token_response, new_refresh_token = await service.refresh(
        refresh_token=refresh_cookie,
        client_ip=get_client_ip(request),
        user_agent=request.headers.get("User-Agent", "unknown"),
    )
    set_refresh_cookie(response, new_refresh_token)
    return token_response


@router.post("/logout", response_model=MessageResponse)
async def logout(
    request: Request,
    response: Response,
    _current_user: CurrentUserDep,
    access_payload: AccessTokenPayloadDep,
    service: AuthServiceDep,
) -> MessageResponse:
    refresh_cookie = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    await service.logout(
        access_payload=access_payload,
        refresh_token=refresh_cookie,
    )
    clear_refresh_cookie(response)
    return MessageResponse(message="Logged out successfully.")


@router.post("/logout-all", response_model=MessageResponse)
async def logout_all(
    response: Response,
    current_user: CurrentUserDep,
    access_payload: AccessTokenPayloadDep,
    service: AuthServiceDep,
) -> MessageResponse:
    await service.logout_all(
        user_id=current_user.id,
        access_payload=access_payload,
    )
    clear_refresh_cookie(response)
    return MessageResponse(message="Logged out from all devices.")


@router.get("/sessions", response_model=list[SessionResponse])
async def list_sessions(
    request: Request,
    current_user: CurrentUserDep,
    service: AuthServiceDep,
) -> list[SessionResponse]:
    refresh_cookie = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    return await service.list_sessions(
        user_id=current_user.id,
        refresh_token=refresh_cookie,
    )


@router.delete("/sessions/{session_id}", response_model=MessageResponse)
async def revoke_session(
    session_id: str,
    current_user: CurrentUserDep,
    service: AuthServiceDep,
) -> MessageResponse:
    await service.revoke_session(
        user_id=current_user.id,
        session_id=session_id,
    )
    return MessageResponse(message="Session revoked successfully.")


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    dependencies=[
        Depends(rate_limit(scope="auth:forgot_password", max_requests=5, window_seconds=60))
    ],
)
async def forgot_password(
    payload: ForgotPasswordRequest,
    service: AuthServiceDep,
) -> MessageResponse:
    await service.forgot_password(payload)
    return MessageResponse(
        message="If an active account exists for this email, a password reset code has been sent."
    )


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    dependencies=[
        Depends(rate_limit(scope="auth:reset_password", max_requests=10, window_seconds=60))
    ],
)
async def reset_password(
    payload: ResetPasswordRequest,
    response: Response,
    service: AuthServiceDep,
) -> MessageResponse:
    await service.reset_password(payload)
    clear_refresh_cookie(response)
    return MessageResponse(message="Password has been reset successfully. Please log in again.")


@router.post(
    "/change-password",
    response_model=MessageResponse,
    dependencies=[
        Depends(rate_limit(scope="auth:change_password", max_requests=5, window_seconds=60))
    ],
)
async def change_password(
    payload: ChangePasswordRequest,
    response: Response,
    current_user: CurrentUserDep,
    access_payload: AccessTokenPayloadDep,
    service: AuthServiceDep,
) -> MessageResponse:
    await service.change_password(
        user=current_user,
        data=payload,
        access_payload=access_payload,
    )
    clear_refresh_cookie(response)
    return MessageResponse(message="Password changed successfully. Please log in again.")


@router.get("/oauth/accounts", response_model=list[OAuthAccountResponse])
async def list_oauth_accounts(
    current_user: CurrentUserDep,
    service: OAuthServiceDep,
) -> list[OAuthAccountResponse]:
    return await service.list_oauth_accounts(user_id=current_user.id)


@router.get(
    "/oauth/{provider}/login",
    response_model=OAuthLoginResponse,
    dependencies=[
        Depends(rate_limit(scope="auth:oauth_login", max_requests=20, window_seconds=60))
    ],
)
async def oauth_login(
    provider: OAuthProvider,
    service: OAuthServiceDep,
) -> OAuthLoginResponse:
    return await service.get_oauth_login_url(provider=provider)


@router.get(
    "/oauth/{provider}/callback",
    response_model=TokenResponse,
    dependencies=[
        Depends(rate_limit(scope="auth:oauth_callback", max_requests=20, window_seconds=60))
    ],
)
async def oauth_callback(
    provider: OAuthProvider,
    code: Annotated[str, Query(min_length=1, max_length=2048)],
    state: Annotated[str, Query(min_length=1, max_length=256)],
    request: Request,
    response: Response,
    service: OAuthServiceDep,
) -> TokenResponse:
    token_response, refresh_token = await service.oauth_callback(
        provider=provider,
        code=code,
        state=state,
        client_ip=get_client_ip(request),
        user_agent=request.headers.get("User-Agent", "unknown"),
    )
    set_refresh_cookie(response, refresh_token)
    return token_response


@router.delete("/oauth/{provider}", response_model=MessageResponse)
async def unlink_oauth_account(
    provider: OAuthProvider,
    current_user: CurrentUserDep,
    service: OAuthServiceDep,
) -> MessageResponse:
    await service.unlink_oauth_account(user=current_user, provider=provider)
    return MessageResponse(message=f"{provider.value.capitalize()} account unlinked successfully.")
