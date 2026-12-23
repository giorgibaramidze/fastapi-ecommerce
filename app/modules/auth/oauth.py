import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from app.core.config import settings
from app.modules.auth.exceptions import (
    OAuthEmailUnavailable,
    OAuthExchangeError,
    OAuthProviderNotConfigured,
)
from app.modules.users.models import OAuthProvider

logger = logging.getLogger(__name__)

GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"

FACEBOOK_AUTHORIZE_URL = "https://www.facebook.com/v21.0/dialog/oauth"
FACEBOOK_TOKEN_URL = "https://graph.facebook.com/v21.0/oauth/access_token"
FACEBOOK_USERINFO_URL = "https://graph.facebook.com/v21.0/me"


@dataclass(frozen=True, slots=True)
class OAuthProfile:
    """Normalized identity returned by any supported OAuth2 provider."""

    provider: OAuthProvider
    provider_user_id: str
    email: str
    first_name: str
    last_name: str


def _extract_names(
    *,
    first_name: str | None,
    last_name: str | None,
    full_name: str | None,
    email: str,
) -> tuple[str, str]:
    """Guarantee a non-empty first_name even if a provider omits name fields."""
    first = (first_name or "").strip()
    last = (last_name or "").strip()

    if not first and full_name:
        parts = full_name.strip().split(maxsplit=1)
        first = parts[0]
        if not last and len(parts) > 1:
            last = parts[1]

    if not first:
        first = email.split("@", maxsplit=1)[0]

    return first[:100], last[:100]


# --- Strategy Interface (Abstract Base Class) ---


class OAuthProviderStrategy(ABC):
    """Contract encapsulating provider-specific OAuth2 URLs, params, and profile parsing."""

    provider: OAuthProvider
    authorize_url: str
    token_url: str
    userinfo_url: str
    scope: str

    @abstractmethod
    def get_credentials(self) -> tuple[str, str, str]:
        """Return (client_id, client_secret, redirect_uri) or raise OAuthProviderNotConfigured."""

    def extra_auth_params(self) -> dict[str, str]:
        """Optional provider-specific query params added to the consent-screen URL."""
        return {}

    def userinfo_params(self) -> dict[str, str]:
        """Optional provider-specific query params sent to the userinfo endpoint."""
        return {}

    @abstractmethod
    def parse_profile(self, data: dict[str, Any]) -> OAuthProfile:
        """Validate & normalize raw provider JSON into a uniform OAuthProfile."""


# --- Concrete Strategies ---


class GoogleOAuthStrategy(OAuthProviderStrategy):
    provider = OAuthProvider.GOOGLE
    authorize_url = GOOGLE_AUTHORIZE_URL
    token_url = GOOGLE_TOKEN_URL
    userinfo_url = GOOGLE_USERINFO_URL
    scope = "openid email profile"

    def get_credentials(self) -> tuple[str, str, str]:
        client_id = settings.GOOGLE_CLIENT_ID.strip()
        client_secret = settings.GOOGLE_CLIENT_SECRET.strip()
        if not client_id or not client_secret:
            raise OAuthProviderNotConfigured()
        return client_id, client_secret, settings.GOOGLE_REDIRECT_URI

    def extra_auth_params(self) -> dict[str, str]:
        return {
            "access_type": "online",
            "prompt": "select_account",
        }

    def parse_profile(self, data: dict[str, Any]) -> OAuthProfile:
        provider_user_id = str(data.get("sub") or "").strip()
        raw_email = data.get("email")
        email_verified = data.get("email_verified") is True
        if not provider_user_id:
            raise OAuthExchangeError()
        if not isinstance(raw_email, str) or not raw_email.strip() or not email_verified:
            raise OAuthEmailUnavailable()

        email = raw_email.strip().lower()
        first_name, last_name = _extract_names(
            first_name=data.get("given_name"),
            last_name=data.get("family_name"),
            full_name=data.get("name"),
            email=email,
        )
        return OAuthProfile(
            provider=self.provider,
            provider_user_id=provider_user_id,
            email=email,
            first_name=first_name,
            last_name=last_name,
        )


class FacebookOAuthStrategy(OAuthProviderStrategy):
    provider = OAuthProvider.FACEBOOK
    authorize_url = FACEBOOK_AUTHORIZE_URL
    token_url = FACEBOOK_TOKEN_URL
    userinfo_url = FACEBOOK_USERINFO_URL
    scope = "email,public_profile"

    def get_credentials(self) -> tuple[str, str, str]:
        client_id = settings.FACEBOOK_CLIENT_ID.strip()
        client_secret = settings.FACEBOOK_CLIENT_SECRET.strip()
        if not client_id or not client_secret:
            raise OAuthProviderNotConfigured()
        return client_id, client_secret, settings.FACEBOOK_REDIRECT_URI

    def userinfo_params(self) -> dict[str, str]:
        return {"fields": "id,email,first_name,last_name,name"}

    def parse_profile(self, data: dict[str, Any]) -> OAuthProfile:
        provider_user_id = str(data.get("id") or "").strip()
        raw_email = data.get("email")
        if not provider_user_id:
            raise OAuthExchangeError()
        if not isinstance(raw_email, str) or not raw_email.strip():
            raise OAuthEmailUnavailable()

        email = raw_email.strip().lower()
        first_name, last_name = _extract_names(
            first_name=data.get("first_name"),
            last_name=data.get("last_name"),
            full_name=data.get("name"),
            email=email,
        )
        return OAuthProfile(
            provider=self.provider,
            provider_user_id=provider_user_id,
            email=email,
            first_name=first_name,
            last_name=last_name,
        )


# --- Strategy Registry & Context Client ---

DEFAULT_OAUTH_STRATEGIES: dict[OAuthProvider, OAuthProviderStrategy] = {
    OAuthProvider.GOOGLE: GoogleOAuthStrategy(),
    OAuthProvider.FACEBOOK: FacebookOAuthStrategy(),
}


class OAuthClient:
    """Provider-agnostic OAuth2 HTTP client delegating quirks to OAuthProviderStrategy."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
        strategies: dict[OAuthProvider, OAuthProviderStrategy] | None = None,
    ) -> None:
        self._timeout = httpx.Timeout(timeout_seconds)
        self._transport = transport
        self._strategies = (
            strategies if strategies is not None else DEFAULT_OAUTH_STRATEGIES
        )

    def _resolve_strategy(self, provider: OAuthProvider) -> OAuthProviderStrategy:
        strategy = self._strategies.get(provider)
        if strategy is None:
            raise OAuthProviderNotConfigured()
        return strategy

    def build_authorization_url(self, *, provider: OAuthProvider, state: str) -> str:
        """Build the provider consent-screen URL carrying our one-time CSRF state."""
        strategy = self._resolve_strategy(provider)
        client_id, _, redirect_uri = strategy.get_credentials()
        params: dict[str, str] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": strategy.scope,
            "state": state,
            **strategy.extra_auth_params(),
        }
        return f"{strategy.authorize_url}?{urlencode(params)}"

    async def exchange_code_for_profile(
        self,
        *,
        provider: OAuthProvider,
        code: str,
    ) -> OAuthProfile:
        """Server-to-server: exchange OAuth code for access token, then fetch profile."""
        strategy = self._resolve_strategy(provider)
        client_id, client_secret, redirect_uri = strategy.get_credentials()

        token_data = {
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
            ) as client:
                token_resp = await client.post(
                    strategy.token_url,
                    data=token_data,
                    headers={"Accept": "application/json"},
                )
                token_resp.raise_for_status()
                token_payload: dict[str, Any] = token_resp.json()

                provider_access_token = token_payload.get("access_token")
                if not isinstance(provider_access_token, str) or not provider_access_token:
                    raise OAuthExchangeError()

                profile_resp = await client.get(
                    strategy.userinfo_url,
                    params=strategy.userinfo_params(),
                    headers={
                        "Authorization": f"Bearer {provider_access_token}",
                        "Accept": "application/json",
                    },
                )
                profile_resp.raise_for_status()
                profile_payload: dict[str, Any] = profile_resp.json()
        except OAuthExchangeError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("OAuth2 exchange failed for provider %s: %s", provider.value, exc)
            raise OAuthExchangeError() from exc

        return strategy.parse_profile(profile_payload)
