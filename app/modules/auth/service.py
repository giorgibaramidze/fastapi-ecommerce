import logging
import secrets
import uuid
from functools import lru_cache
from typing import Any

import jwt
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    ahash_password,
    averify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_otp_code,
    get_token_remaining_ttl,
    hash_password,
    password_needs_rehash,
)
from app.modules.auth.exceptions import (
    CannotUnlinkLastAuthMethod,
    EmailAlreadyRegistered,
    EmailAlreadyVerified,
    EmailNotVerified,
    InactiveAccount,
    IncorrectCurrentPassword,
    InvalidCredentials,
    InvalidOAuthState,
    InvalidRefreshToken,
    InvalidResetCode,
    InvalidVerificationCode,
    OAuthAccountNotFound,
    OAuthExchangeError,
    PasswordResetCooldown,
    RefreshTokenRevoked,
    SessionNotFound,
    VerificationResendCooldown,
)
from app.modules.auth.oauth import OAuthClient
from app.modules.auth.repository import AuthRedisRepository
from app.modules.auth.schemas import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    OAuthAccountResponse,
    OAuthLoginResponse,
    RegisterRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    SessionResponse,
    TokenResponse,
    VerifyEmailRequest,
)
from app.modules.auth.tasks import send_password_reset_otp_email, send_verification_otp_email
from app.modules.users.models import OAuthProvider, User
from app.modules.users.repository import UserOAuthRepository, UserRepository

EMAIL_VERIFY_NAMESPACE = "email_verify"
PWD_RESET_NAMESPACE = "pwd_reset"

logger = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def _get_dummy_password_hash() -> str:
    """Cached valid Argon2id hash used to equalize login timing on unknown emails."""
    return hash_password("timing-attack-mitigation-placeholder")


class TokenSessionIssuer:
    """Shared JWT pair + Redis device-session issuer used by AuthService and OAuthService."""

    def __init__(self, auth_repo: AuthRedisRepository) -> None:
        self.auth_repo = auth_repo

    async def issue_token_pair(
        self,
        *,
        user: User,
        client_ip: str,
        user_agent: str,
    ) -> tuple[TokenResponse, str]:
        """Create access + refresh JWTs and persist the device session in Redis."""
        access_token, _, access_ttl = create_access_token(
            subject=str(user.id),
            role=user.role.value,
        )
        refresh_token, refresh_jti, refresh_ttl = create_refresh_token(
            subject=str(user.id),
        )
        await self.auth_repo.create_session(
            user_id=str(user.id),
            jti=refresh_jti,
            ip=client_ip,
            user_agent=user_agent,
            ttl_seconds=refresh_ttl,
        )
        return (
            TokenResponse(access_token=access_token, expires_in=access_ttl),
            refresh_token,
        )


class AuthService:
    """Business logic for core credentials, OTP verification, passwords, and sessions."""

    def __init__(
        self,
        *,
        db: AsyncSession,
        user_repo: UserRepository,
        auth_repo: AuthRedisRepository,
        token_issuer: TokenSessionIssuer,
    ) -> None:
        self.db = db
        self.user_repo = user_repo
        self.auth_repo = auth_repo
        self.token_issuer = token_issuer

    # --- Registration & Email Verification ---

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
            await self.db.commit()
        except IntegrityError as exc:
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

    # --- Login, Refresh Rotation & Multi-Device Sessions ---

    async def login(
        self,
        *,
        data: LoginRequest,
        client_ip: str,
        user_agent: str,
    ) -> tuple[TokenResponse, str]:
        user = await self.user_repo.get_active_by_email(data.email)
        if user is None or user.password_hash is None:
            await averify_password(data.password, _get_dummy_password_hash())
            raise InvalidCredentials()

        if not await averify_password(data.password, user.password_hash):
            raise InvalidCredentials()

        if not user.is_active:
            raise InactiveAccount()

        if not user.is_verified:
            raise EmailNotVerified()

        # Silently upgrade Argon2id hash if security parameters were strengthened
        if password_needs_rehash(user.password_hash):
            upgraded_hash = await ahash_password(data.password)
            await self.user_repo.update_password_hash(user, upgraded_hash)

        await self.user_repo.update_last_login(user)
        await self.db.commit()

        return await self.token_issuer.issue_token_pair(
            user=user,
            client_ip=client_ip,
            user_agent=user_agent,
        )

    async def refresh(
        self,
        *,
        refresh_token: str | None,
        client_ip: str,
        user_agent: str,
    ) -> tuple[TokenResponse, str]:
        if not refresh_token:
            raise InvalidRefreshToken()

        try:
            payload = decode_token(refresh_token, expected_type="refresh")
            user_id_str = str(payload["sub"])
            jti = str(payload["jti"])
            user_id = uuid.UUID(user_id_str)
        except (jwt.InvalidTokenError, ValueError) as exc:
            raise InvalidRefreshToken() from exc

        remaining_ttl = get_token_remaining_ttl(payload)

        # Atomic reuse detection: if this refresh JTI was already rotated before -> THEFT!
        first_use = await self.auth_repo.blacklist_token_once(jti, remaining_ttl)
        if not first_use:
            logger.warning(
                "Refresh token reuse detected for user %s (jti=%s) — revoking all sessions.",
                user_id_str,
                jti,
            )
            await self.auth_repo.revoke_all_sessions(user_id_str)
            raise RefreshTokenRevoked()

        # Confirm this device session wasn't logged out or kicked remotely
        if not await self.auth_repo.session_exists(user_id=user_id_str, jti=jti):
            raise RefreshTokenRevoked()

        await self.auth_repo.delete_session(user_id=user_id_str, jti=jti)

        # Reload fresh User from PostgreSQL so role changes / bans apply immediately
        user = await self.user_repo.get_active_by_id(user_id)
        if user is None:
            raise InvalidRefreshToken()

        if not user.is_active:
            await self.auth_repo.revoke_all_sessions(user_id_str)
            raise InactiveAccount()

        if not user.is_verified:
            raise EmailNotVerified()

        return await self.token_issuer.issue_token_pair(
            user=user,
            client_ip=client_ip,
            user_agent=user_agent,
        )

    async def logout(
        self,
        *,
        access_payload: dict[str, Any],
        refresh_token: str | None,
    ) -> None:
        # Immediately invalidate the current short-lived access token
        access_jti = str(access_payload["jti"])
        access_ttl = get_token_remaining_ttl(access_payload)
        await self.auth_repo.blacklist_token(access_jti, access_ttl)

        # Remove only this device's refresh session (other devices stay logged in)
        if refresh_token:
            try:
                refresh_payload = decode_token(refresh_token, expected_type="refresh")
                if str(refresh_payload["sub"]) == str(access_payload["sub"]):
                    await self.auth_repo.delete_session(
                        user_id=str(access_payload["sub"]),
                        jti=str(refresh_payload["jti"]),
                    )
            except jwt.InvalidTokenError:
                pass

    async def logout_all(
        self,
        *,
        user_id: uuid.UUID,
        access_payload: dict[str, Any],
    ) -> None:
        access_jti = str(access_payload["jti"])
        access_ttl = get_token_remaining_ttl(access_payload)
        await self.auth_repo.blacklist_token(access_jti, access_ttl)
        await self.auth_repo.revoke_all_sessions(str(user_id))

    async def list_sessions(
        self,
        *,
        user_id: uuid.UUID,
        refresh_token: str | None,
    ) -> list[SessionResponse]:
        current_jti: str | None = None
        if refresh_token:
            try:
                refresh_payload = decode_token(refresh_token, expected_type="refresh")
                if str(refresh_payload["sub"]) == str(user_id):
                    current_jti = str(refresh_payload["jti"])
            except jwt.InvalidTokenError:
                pass

        raw_sessions = await self.auth_repo.list_sessions(str(user_id))
        return [
            SessionResponse(
                session_id=item["session_id"],
                ip=item["ip"],
                user_agent=item["user_agent"],
                created_at=item["created_at"],
                is_current=(item["session_id"] == current_jti),
            )
            for item in raw_sessions
        ]

    async def revoke_session(self, *, user_id: uuid.UUID, session_id: str) -> None:
        deleted = await self.auth_repo.delete_session(
            user_id=str(user_id),
            jti=session_id,
        )
        if not deleted:
            raise SessionNotFound()

    # --- Password Reset (6-Digit OTP) & Change Password ---
    async def forgot_password(self, data: ForgotPasswordRequest) -> None:
        # Enforce cooldown BEFORE checking user existence so attackers cannot
        # distinguish existing vs non-existent emails by hitting 429 vs 200!
        acquired = await self.auth_repo.acquire_otp_cooldown(
            namespace=PWD_RESET_NAMESPACE,
            email=data.email,
            cooldown_seconds=settings.OTP_RESEND_COOLDOWN_SECONDS,
        )
        if not acquired:
            retry_after = await self.auth_repo.get_otp_cooldown_ttl(
                namespace=PWD_RESET_NAMESPACE,
                email=data.email,
            )
            raise PasswordResetCooldown(retry_after=retry_after)
        user = await self.user_repo.get_active_by_email(data.email)
        if user is None or not user.is_active:
            return
        otp_code = generate_otp_code(6)
        await self.auth_repo.store_otp(
            namespace=PWD_RESET_NAMESPACE,
            email=user.email,
            code=otp_code,
            ttl_seconds=settings.OTP_EXPIRE_SECONDS,
        )
        send_password_reset_otp_email.delay(  # type: ignore[attr-defined]
            to_email=user.email,
            first_name=user.first_name,
            otp_code=otp_code,
        )

    async def reset_password(self, data: ResetPasswordRequest) -> None:
        user = await self.user_repo.get_active_by_email(data.email)
        if user is None or not user.is_active:
            raise InvalidResetCode()
        is_valid = await self.auth_repo.verify_otp(
            namespace=PWD_RESET_NAMESPACE,
            email=user.email,
            code=data.code,
            max_attempts=settings.OTP_MAX_ATTEMPTS,
            ttl_seconds=settings.OTP_EXPIRE_SECONDS,
        )
        if not is_valid:
            raise InvalidResetCode()
        new_hash = await ahash_password(data.new_password)
        await self.user_repo.update_password_hash(user, new_hash)
        if not user.is_verified:
            # Proving inbox ownership via reset OTP also confirms email ownership
            await self.user_repo.mark_verified(user)
        await self.db.commit()
        # Revoke every active device session immediately after password reset
        await self.auth_repo.revoke_all_sessions(str(user.id))
        logger.info("Password reset completed for user %s — all sessions revoked.", user.id)

    async def change_password(
        self,
        *,
        user: User,
        data: ChangePasswordRequest,
        access_payload: dict[str, Any],
    ) -> None:
        if user.password_hash is not None:
            if not data.current_password:
                raise IncorrectCurrentPassword()
            if not await averify_password(data.current_password, user.password_hash):
                raise IncorrectCurrentPassword()
        new_hash = await ahash_password(data.new_password)
        await self.user_repo.update_password_hash(user, new_hash)
        await self.db.commit()
        # Invalidate current access token + all refresh sessions so every device re-authenticates
        access_jti = str(access_payload["jti"])
        access_ttl = get_token_remaining_ttl(access_payload)
        await self.auth_repo.blacklist_token(access_jti, access_ttl)
        await self.auth_repo.revoke_all_sessions(str(user.id))


class OAuthService:
    """Dedicated business logic for Social OAuth2 login, account linking, and unlinking."""

    def __init__(
        self,
        *,
        db: AsyncSession,
        user_repo: UserRepository,
        auth_repo: AuthRedisRepository,
        oauth_repo: UserOAuthRepository,
        oauth_client: OAuthClient,
        token_issuer: TokenSessionIssuer,
    ) -> None:
        self.db = db
        self.user_repo = user_repo
        self.auth_repo = auth_repo
        self.oauth_repo = oauth_repo
        self.oauth_client = oauth_client
        self.token_issuer = token_issuer

    async def get_oauth_login_url(
        self,
        *,
        provider: OAuthProvider,
    ) -> OAuthLoginResponse:
        state = secrets.token_urlsafe(32)
        authorization_url = self.oauth_client.build_authorization_url(
            provider=provider,
            state=state,
        )
        await self.auth_repo.store_oauth_state(
            state=state,
            provider=provider.value,
            ttl_seconds=settings.OAUTH_STATE_EXPIRE_SECONDS,
        )
        return OAuthLoginResponse(
            provider=provider,
            authorization_url=authorization_url,
        )

    async def oauth_callback(
        self,
        *,
        provider: OAuthProvider,
        code: str,
        state: str,
        client_ip: str,
        user_agent: str,
    ) -> tuple[TokenResponse, str]:
        # 1. Atomically consume one-time CSRF state BEFORE hitting Google/Facebook
        valid_state = await self.auth_repo.consume_oauth_state(
            state=state,
            provider=provider.value,
        )
        if not valid_state:
            raise InvalidOAuthState()

        # 2. Server-to-server code -> token -> normalized verified profile
        profile = await self.oauth_client.exchange_code_for_profile(
            provider=provider,
            code=code,
        )

        # 3. Resolve existing linked account, auto-link by verified email, or create new user
        try:
            oauth_account = await self.oauth_repo.get_by_provider_account(
                provider=provider,
                provider_user_id=profile.provider_user_id,
            )

            if oauth_account is not None:
                user = await self.user_repo.get_active_by_id(oauth_account.user_id)
                if user is None or not user.is_active:
                    raise InactiveAccount()
                if oauth_account.provider_email != profile.email:
                    await self.oauth_repo.update_provider_email(
                        oauth_account,
                        profile.email,
                    )
            else:
                user = await self.user_repo.get_active_by_email(profile.email)
                if user is not None:
                    if not user.is_active:
                        raise InactiveAccount()
                    if not user.is_verified:
                        await self.user_repo.mark_verified(user)
                else:
                    user = await self.user_repo.create(
                        email=profile.email,
                        password_hash=None,
                        first_name=profile.first_name,
                        last_name=profile.last_name,
                        is_verified=True,
                    )

                await self.oauth_repo.create(
                    user_id=user.id,
                    provider=provider,
                    provider_user_id=profile.provider_user_id,
                    provider_email=profile.email,
                )

            await self.user_repo.update_last_login(user)
            await self.db.commit()
        except IntegrityError as exc:
            await self.db.rollback()
            raise OAuthExchangeError() from exc

        return await self.token_issuer.issue_token_pair(
            user=user,
            client_ip=client_ip,
            user_agent=user_agent,
        )

    async def list_oauth_accounts(
        self,
        *,
        user_id: uuid.UUID,
    ) -> list[OAuthAccountResponse]:
        accounts = await self.oauth_repo.list_by_user(user_id)
        return [OAuthAccountResponse.model_validate(acc) for acc in accounts]

    async def unlink_oauth_account(
        self,
        *,
        user: User,
        provider: OAuthProvider,
    ) -> None:
        accounts = await self.oauth_repo.list_by_user(user.id)
        target = next((acc for acc in accounts if acc.provider == provider), None)
        if target is None:
            raise OAuthAccountNotFound()

        # Account Lockout Guard: never leave a user with zero login methods
        if user.password_hash is None and len(accounts) <= 1:
            raise CannotUnlinkLastAuthMethod()

        await self.oauth_repo.delete(target)
        await self.db.commit()
