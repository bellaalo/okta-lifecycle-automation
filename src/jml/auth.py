"""Okta authentication for the Management API.

Production automation should use an OAuth 2.0 service app and the
``private_key_jwt`` client authentication method. Okta does not accept a
client id and secret on the org authorization server for this grant.

An SSWS API token is implemented only so a local demo can run before OAuth is
wired. Okta documents that API tokens are not scoped and carry the permissions
of the administrator who created them. Prefer OAuth.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Protocol
from urllib.parse import urlparse

import jwt

if TYPE_CHECKING:
    from jml.okta_client import OktaClient

_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class Authenticator(Protocol):
    scheme: str

    def bind(self, client: OktaClient) -> None: ...

    def authorization_header(self) -> str: ...

    def invalidate(self) -> bool: ...


class SswsAuth:
    """SSWS API token. Discouraged. See the module docstring."""

    scheme = "SSWS"

    def __init__(self, token: str) -> None:
        if not token or token.startswith("SSWS "):
            raise ValueError("Pass the raw API token, without the SSWS prefix")
        self._token = token

    def bind(self, client: OktaClient) -> None:
        return None

    def authorization_header(self) -> str:
        return f"SSWS {self._token}"

    def invalidate(self) -> bool:
        return False


class PrivateKeyJwtAuth:
    """Client-credentials auth with a private-key JWT.

    The JWT ``aud`` is ``{org}/oauth2/v1/token``. ``iss`` and ``sub`` are the
    service app client id. ``exp`` is five minutes out, inside Okta's one-hour
    maximum. The private key stays in this process and is used only to sign
    the assertion.
    """

    scheme = "Bearer"

    def __init__(
        self,
        *,
        client_id: str,
        private_key_pem: str,
        scopes: list[str],
        kid: str | None = None,
        clock=None,
    ) -> None:
        if not client_id:
            raise ValueError("client_id is required")
        if "BEGIN PRIVATE KEY" not in private_key_pem:
            raise ValueError("private key must be an unencrypted PKCS#8 PEM")
        if not scopes:
            raise ValueError("at least one OAuth scope is required")
        self._client_id = client_id
        self._private_key = private_key_pem
        self._scopes = list(scopes)
        self._kid = kid
        self._clock = clock or _epoch
        self._client: OktaClient | None = None
        self._token: str | None = None
        self._expiry: float = 0

    def bind(self, client: OktaClient) -> None:
        self._client = client

    def authorization_header(self) -> str:
        self._ensure_token()
        return f"Bearer {self._token}"

    def invalidate(self) -> bool:
        if not self._token:
            return False
        self._token = None
        self._expiry = 0
        return True

    def _ensure_token(self) -> None:
        now = float(self._clock())
        if self._token and now < self._expiry - 60:
            return
        if self._client is None:
            raise RuntimeError("authenticator is not bound to a client")
        assertion = self._sign(int(now))
        response = self._client.request(
            "POST",
            f"{self._client.org_url}/oauth2/v1/token",
            form={
                "grant_type": "client_credentials",
                "scope": " ".join(self._scopes),
                "client_assertion_type": _ASSERTION_TYPE,
                "client_assertion": assertion,
            },
            authenticated=False,
            expected=(200,),
        )
        body = response.json()
        access_token = body.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise RuntimeError("token endpoint returned no access_token")
        self._token = access_token
        self._expiry = now + float(body.get("expires_in") or 3600)

    def _sign(self, now: int) -> str:
        if self._client is None:
            raise RuntimeError("authenticator is not bound to a client")
        payload = {
            "iss": self._client_id,
            "sub": self._client_id,
            "aud": f"{self._client.org_url}/oauth2/v1/token",
            "iat": now,
            "exp": now + 300,
            "jti": str(uuid.uuid4()),
        }
        headers = {"kid": self._kid} if self._kid else None
        token = jwt.encode(payload, self._private_key, algorithm="RS256", headers=headers)
        if isinstance(token, bytes):
            return token.decode("ascii")
        return token


def validate_org_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or (parsed.path not in ("", "/"))
    ):
        raise ValueError("Okta org URL must be an https origin such as https://dev-123456.okta.com")
    return url.strip().rstrip("/")


def _epoch() -> float:
    import time

    return time.time()
