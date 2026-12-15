import logging
import smtplib
from email.message import EmailMessage
from email.utils import formataddr

from app.core.config import settings

logger = logging.getLogger(__name__)


class EmailManager:
    """Zero-Jinja2 SMTP email sender (works with local Mailpit and production SMTP)."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        user: str,
        password: str,
        from_email: str,
        from_name: str,
        use_starttls: bool,
        use_ssl_tls: bool,
        timeout: int = 10,
    ) -> None:
        self._host = host
        self._port = port
        self._user = user
        self._password = password
        self._from_email = from_email
        self._from_name = from_name
        self._use_starttls = use_starttls
        self._use_ssl_tls = use_ssl_tls
        self._timeout = timeout

    def send_email(
        self,
        *,
        to_email: str,
        subject: str,
        text_body: str,
        html_body: str | None = None,
    ) -> None:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = formataddr((self._from_name, self._from_email))
        msg["To"] = to_email
        msg.set_content(text_body)
        if html_body:
            msg.add_alternative(html_body, subtype="html")

        smtp_cls = smtplib.SMTP_SSL if self._use_ssl_tls else smtplib.SMTP
        with smtp_cls(self._host, self._port, timeout=self._timeout) as server:
            if self._use_starttls and not self._use_ssl_tls:
                server.starttls()
            if self._user and self._password:
                server.login(self._user, self._password)
            server.send_message(msg)

        logger.info("Email sent to %s (subject=%r)", to_email, subject)


email_manager = EmailManager(
    host=settings.SMTP_HOST,
    port=settings.SMTP_PORT,
    user=settings.SMTP_USER,
    password=settings.SMTP_PASSWORD,
    from_email=settings.SMTP_FROM_EMAIL,
    from_name=settings.SMTP_FROM_NAME,
    use_starttls=settings.SMTP_STARTTLS,
    use_ssl_tls=settings.SMTP_SSL_TLS,
)