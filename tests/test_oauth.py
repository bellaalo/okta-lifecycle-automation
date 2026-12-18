from urllib.parse import unquote

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from jml.auth import PrivateKeyJwtAuth, validate_org_url
from jml.okta_client import OktaClient


def _pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    return key, pem


def test_private_key_jwt_uses_the_org_token_audience():
    key, pem = _pem()
    captured = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        if request.url.path.endswith("/oauth2/v1/token"):
            return httpx.Response(
                200,
                json={"access_token": "access-token-do-not-log", "expires_in": 3600},
                headers={"x-rate-limit-remaining": "50", "x-rate-limit-limit": "100"},
            )
        return httpx.Response(
            200,
            json={"id": "00u1", "status": "ACTIVE", "profile": {"login": "a@example.com"}},
            headers={"x-rate-limit-remaining": "49", "x-rate-limit-limit": "100"},
        )

    auth = PrivateKeyJwtAuth(
        client_id="0oalifecycle",
        private_key_pem=pem,
        scopes=["okta.users.manage", "okta.groups.manage"],
        kid="jml-lifecycle-signing",
        clock=lambda: 1_700_000_000,
    )
    client = OktaClient(
        "https://dev-123456.okta.com",
        auth,
        transport=httpx.MockTransport(handler),
    )
    user = client.get_user("00u1")
    client.get_user("00u1")
    assert user is not None
    token_request = captured[0]
    form = dict(pair.split("=", 1) for pair in token_request.content.decode().split("&"))
    assertion = unquote(form["client_assertion"])
    assert unquote(form["client_assertion_type"]).startswith(
        "urn:ietf:params:oauth:client-assertion-type"
    )
    assert "okta.users.manage" in unquote(form["scope"])
    claims = jwt.decode(
        assertion,
        key.public_key(),
        algorithms=["RS256"],
        audience="https://dev-123456.okta.com/oauth2/v1/token",
        options={"verify_exp": False},
    )
    assert claims["iss"] == "0oalifecycle"
    assert claims["sub"] == "0oalifecycle"
    assert claims["exp"] - claims["iat"] == 300
    assert captured[1].headers["authorization"] == "Bearer access-token-do-not-log"
    assert len([item for item in captured if item.url.path.endswith("/token")]) == 1


def test_org_url_must_be_an_https_origin():
    with pytest.raises(ValueError):
        validate_org_url("http://dev-123456.okta.com")
    with pytest.raises(ValueError):
        validate_org_url("https://user:pw@dev-123456.okta.com")
    assert validate_org_url("https://dev-123456.okta.com/") == "https://dev-123456.okta.com"
