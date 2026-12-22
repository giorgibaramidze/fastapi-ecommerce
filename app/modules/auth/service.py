from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import ahash_password, generate_otp_code
from app.modules.auth.exceptions import (
    EmailAlreadyRegistered,
    EmailAlreadyVerified,
    InvalidVerificationCode,
    VerificationResendCooldown,
)
from app.modules.auth.repository import AuthRedisRepository
from app.modules.auth.schemas import (
    RegisterRequest,
    ResendVerificationRequest,
    VerifyEmailRequest,
)
from app.modules.auth.tasks import send_verification_otp_email
from app.modules.users.models import User
from app.modules.users.repository import UserRepository

EMAIL_VERIFY_NAMESPACE = "email_verify"


class AuthService:
    """Business logic orchestrator for authentication workflows."""

    def __init__(
        self,
        *,
        db: AsyncSession,
        user_repo: UserRepository,
        auth_repo: AuthRedisRepository,
    ) -> None:
        self.db = db
        self.user_repo = user_repo
        self.auth_repo = auth_repo

    async def register(self, data: RegisterRequest) -> User:
        existing = await self.user_repo.get_active_by_email(data.email)
        if existing is not None:
            raise EmailAlreadyRegistered()

        password_hash = await ahash_password(data.password)

        try:
            user = await self.user_repo.create(
                email=data.email,
                password_hash=password_hash,
                first_name=data.first_name,
                last_name=data.last_name,
                phone=data.phone,
            )
            # Commit BEFORE dispatching Celery so the DB row is durable first
            await self.db.commit()
        except IntegrityError as exc:
            # Guards against two concurrent /register requests with the same email
            await self.db.rollback()
            raise EmailAlreadyRegistered() from exc

        otp_code = generate_otp_code(6)
        await self.auth_repo.store_otp(
            namespace=EMAIL_VERIFY_NAMESPACE,
            email=user.email,
            code=otp_code,
            ttl_seconds=settings.OTP_EXPIRE_SECONDS,
        )
        await self.auth_repo.acquire_otp_cooldown(
            namespace=EMAIL_VERIFY_NAMESPACE,
            email=user.email,
            cooldown_seconds=settings.OTP_RESEND_COOLDOWN_SECONDS,
        )

        send_verification_otp_email.delay(  # type: ignore[attr-defined]
            to_email=user.email,
            first_name=user.first_name,
            otp_code=otp_code,
        )
        return user

    async def verify_email(self, data: VerifyEmailRequest) -> None:
        user = await self.user_repo.get_active_by_email(data.email)
        if user is None:
            # Same error as wrong OTP to prevent email enumeration
            raise InvalidVerificationCode()

        if user.is_verified:
            raise EmailAlreadyVerified()

        is_valid = await self.auth_repo.verify_otp(
            namespace=EMAIL_VERIFY_NAMESPACE,
            email=user.email,
            code=data.code,
            max_attempts=settings.OTP_MAX_ATTEMPTS,
            ttl_seconds=settings.OTP_EXPIRE_SECONDS,
        )
        if not is_valid:
            raise InvalidVerificationCode()

        await self.user_repo.mark_verified(user)
        await self.db.commit()

    async def resend_verification(self, data: ResendVerificationRequest) -> None:
        user = await self.user_repo.get_active_by_email(data.email)
        if user is None:
            # Silent success prevents email enumeration
            return

        if user.is_verified:
            raise EmailAlreadyVerified()

        acquired = await self.auth_repo.acquire_otp_cooldown(
            namespace=EMAIL_VERIFY_NAMESPACE,
            email=user.email,
            cooldown_seconds=settings.OTP_RESEND_COOLDOWN_SECONDS,
        )
        if not acquired:
            retry_after = await self.auth_repo.get_otp_cooldown_ttl(
                namespace=EMAIL_VERIFY_NAMESPACE,
                email=user.email,
            )
            raise VerificationResendCooldown(retry_after=retry_after)

        otp_code = generate_otp_code(6)
        await self.auth_repo.store_otp(
            namespace=EMAIL_VERIFY_NAMESPACE,
            email=user.email,
            code=otp_code,
            ttl_seconds=settings.OTP_EXPIRE_SECONDS,
        )
        send_verification_otp_email.delay(  # type: ignore[attr-defined]
            to_email=user.email,
            first_name=user.first_name,
            otp_code=otp_code,
        )
