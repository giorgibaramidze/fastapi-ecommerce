import html

from app.core.celery_app import celery_app
from app.core.config import settings
from app.managers.email import email_manager


@celery_app.task(
    name="auth.send_verification_otp_email",
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_kwargs={"max_retries": 3},
)
def send_verification_otp_email(
    *,
    to_email: str,
    first_name: str,
    otp_code: str,
) -> None:
    """Send 6-digit email verification OTP asynchronously via SMTP/Mailpit."""
    expires_minutes = settings.OTP_EXPIRE_SECONDS // 60
    safe_name = html.escape(first_name)

    text_body = (
        f"Hi {first_name},\n\n"
        f"Welcome to {settings.PROJECT_NAME}!\n"
        f"Your email verification code is: {otp_code}\n\n"
        f"This code expires in {expires_minutes} minutes.\n"
        f"If you did not create an account, you can safely ignore this email.\n"
    )
    html_body = (
        f"<p>Hi {safe_name},</p>"
        f"<p>Welcome to <strong>{html.escape(settings.PROJECT_NAME)}</strong>!</p>"
        f"<p>Your email verification code is:</p>"
        f"<h2 style='letter-spacing: 6px; font-family: monospace;'>{otp_code}</h2>"
        f"<p>This code expires in {expires_minutes} minutes.</p>"
        f"<p style='color: #666;'>If you did not create an account, you can ignore this email.</p>"
    )

    email_manager.send_email(
        to_email=to_email,
        subject=f"{otp_code} is your verification code",
        text_body=text_body,
        html_body=html_body,
    )


@celery_app.task(
    name="auth.send_password_reset_otp_email",
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_kwargs={"max_retries": 3},
)
def send_password_reset_otp_email(
    *,
    to_email: str,
    first_name: str,
    otp_code: str,
) -> None:
    """Send 6-digit password reset OTP asynchronously via SMTP/Mailpit."""
    expires_minutes = settings.OTP_EXPIRE_SECONDS // 60
    safe_name = html.escape(first_name)

    text_body = (
        f"Hi {first_name},\n\n"
        f"We received a request to reset your {settings.PROJECT_NAME} password.\n"
        f"Your password reset code is: {otp_code}\n\n"
        f"This code expires in {expires_minutes} minutes.\n"
        f"If you did not request a password reset, please ignore this email.\n"
    )
    html_body = (
        f"<p>Hi {safe_name},</p>"
        f"<p>We received a request to reset your "
        f"<strong>{html.escape(settings.PROJECT_NAME)}</strong> password.</p>"
        f"<p>Your password reset code is:</p>"
        f"<h2 style='letter-spacing: 6px; font-family: monospace;'>{otp_code}</h2>"
        f"<p>This code expires in {expires_minutes} minutes.</p>"
        f"<p style='color: #666;'>If you did not request this, you can safely ignore it.</p>"
    )

    email_manager.send_email(
        to_email=to_email,
        subject=f"{otp_code} is your password reset code",
        text_body=text_body,
        html_body=html_body,
    )
