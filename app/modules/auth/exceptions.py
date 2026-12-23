from fastapi import status

from app.core.exceptions import (
    AppException,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
    UnauthorizedError,
)


class EmailAlreadyRegistered(ConflictError):
    error_code = "EMAIL_ALREADY_REGISTERED"
    detail = "Email is already registered."


class InvalidCredentials(UnauthorizedError):
    error_code = "INVALID_CREDENTIALS"
    detail = "Invalid email or password."


class InactiveAccount(ForbiddenError):
    error_code = "INACTIVE_ACCOUNT"
    detail = "User account is inactive."


class InvalidAccessToken(UnauthorizedError):
    error_code = "INVALID_ACCESS_TOKEN"
    detail = "Could not validate credentials."


class InvalidRefreshToken(UnauthorizedError):
    error_code = "INVALID_REFRESH_TOKEN"
    detail = "Invalid or expired refresh token."


class RefreshTokenRevoked(UnauthorizedError):
    error_code = "REFRESH_TOKEN_REVOKED"
    detail = "Refresh token has been revoked."


class EmailNotVerified(ForbiddenError):
    error_code = "EMAIL_NOT_VERIFIED"
    detail = "Email address is not verified."


class EmailAlreadyVerified(BadRequestError):
    error_code = "EMAIL_ALREADY_VERIFIED"
    detail = "Email address is already verified."


class InvalidVerificationCode(BadRequestError):
    error_code = "INVALID_VERIFICATION_CODE"
    detail = "Invalid or expired verification code."


class VerificationResendCooldown(RateLimitError):
    error_code = "VERIFICATION_RESEND_COOLDOWN"
    detail = "Please wait before requesting a new verification code."


class SessionNotFound(NotFoundError):
    error_code = "SESSION_NOT_FOUND"
    detail = "Session not found."


class InvalidResetCode(BadRequestError):
    error_code = "INVALID_RESET_CODE"
    detail = "Invalid or expired password reset code."


class PasswordResetCooldown(RateLimitError):
    error_code = "PASSWORD_RESET_COOLDOWN"
    detail = "Please wait before requesting a new password reset code."


class IncorrectCurrentPassword(BadRequestError):
    error_code = "INCORRECT_CURRENT_PASSWORD"
    detail = "Current password is incorrect."


class OAuthProviderNotConfigured(AppException):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    error_code = "OAUTH_PROVIDER_NOT_CONFIGURED"
    detail = "This social login provider is not configured."


class InvalidOAuthState(BadRequestError):
    error_code = "INVALID_OAUTH_STATE"
    detail = "Invalid or expired OAuth state token."


class OAuthExchangeError(AppException):
    status_code = status.HTTP_502_BAD_GATEWAY
    error_code = "OAUTH_EXCHANGE_ERROR"
    detail = "Failed to authenticate with the social login provider."


class OAuthEmailUnavailable(BadRequestError):
    error_code = "OAUTH_EMAIL_UNAVAILABLE"
    detail = "A verified email address is required from the social login provider."


class OAuthAccountNotFound(NotFoundError):
    error_code = "OAUTH_ACCOUNT_NOT_FOUND"
    detail = "Linked social account not found."


class CannotUnlinkLastAuthMethod(BadRequestError):
    error_code = "CANNOT_UNLINK_LAST_AUTH_METHOD"
    detail = (
        "Cannot unlink your only login method. Set a password first or link another provider."
    )