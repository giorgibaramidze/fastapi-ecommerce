from fastapi import APIRouter, Depends, status

from app.core.rate_limit import rate_limit
from app.core.schemas import MessageResponse
from app.modules.auth.dependencies import AuthServiceDep
from app.modules.auth.schemas import (
    RegisterRequest,
    RegisterResponse,
    ResendVerificationRequest,
    VerifyEmailRequest,
)

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[
        Depends(rate_limit(scope="auth:register", max_requests=5, window_seconds=60))
    ],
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
            "If an unverified account exists for this email, "
            "a verification code has been sent."
        )
    )
