import io

import httpx

from jml.audit import AuditLog
from jml.auth import SswsAuth
from jml.okta_client import USER_AGENT, OktaClient, _next_link
from jml.rate_limit import RateLimiter


def test_audit_redacts_credentials():
    stream = io.StringIO()
    audit = AuditLog(stream)
    audit.emit(
        "user.create",
        "success",
        detail={
            "private_key": "-----BEGIN PRIVATE KEY-----\nabc",
            "note": "SSWS super-secret-token",
            "department": "Engineering",
        },
    )
    text = stream.getvalue()
    assert "BEGIN PRIVATE" not in text
    assert "super-secret-token" not in text
    assert "Engineering" in text
    assert "[redacted]" in text


def test_next_link_reads_the_rel_next_url():
    header = (
        '<https://dev-123456.okta.com/api/v1/users?after=00u1&limit=1>; rel="self", '
        '<https://dev-123456.okta.com/api/v1/users?after=00u2&limit=1>; rel="next"'
    )
    assert _next_link(header) == "https://dev-123456.okta.com/api/v1/users?after=00u2&limit=1"
    assert _next_link(None) is None


def test_pagination_follows_the_link_header():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        headers = {
            "x-rate-limit-limit": "100",
            "x-rate-limit-remaining": "90",
            "x-rate-limit-reset": "1893456000",
        }
        if "after" not in str(request.url):
            headers["link"] = (
                '<https://dev-123456.okta.com/api/v1/users?after=00u1&limit=1>; rel="next"'
            )
            body = [{"id": "00u1", "status": "ACTIVE", "profile": {"login": "a@example.com"}}]
        else:
            body = [{"id": "00u2", "status": "ACTIVE", "profile": {"login": "b@example.com"}}]
        return httpx.Response(200, json=body, headers=headers)

    client = OktaClient(
        "https://dev-123456.okta.com",
        SswsAuth("token"),
        transport=httpx.MockTransport(handler),
    )
    users = list(client.iter_users())
    assert [user.id for user in users] == ["00u1", "00u2"]
    assert seen[0].endswith("/api/v1/users?limit=200")
    assert "after=00u1" in seen[1]
    assert handler and USER_AGENT


def test_retries_http_429_until_the_window_resets():
    calls = {"n": 0}
    sleeps = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        headers = {
            "x-rate-limit-limit": "100",
            "x-rate-limit-remaining": "0",
            "x-rate-limit-reset": "1004",
            "x-okta-request-id": "req-limited",
        }
        if calls["n"] == 1:
            return httpx.Response(
                429,
                json={"errorCode": "E0000047", "errorSummary": "API call exceeded rate limit"},
                headers=headers,
            )
        return httpx.Response(
            200,
            json={"id": "00u1", "status": "ACTIVE", "profile": {"login": "a@example.com"}},
            headers={**headers, "x-rate-limit-remaining": "99"},
        )

    client = OktaClient(
        "https://dev-123456.okta.com",
        SswsAuth("token"),
        transport=httpx.MockTransport(handler),
        limiter=RateLimiter(
            low_watermark=0,
            sleeper=sleeps.append,
            clock=lambda: 1000,
            rng=lambda: 0,
        ),
    )
    user = client.get_user("00u1")
    assert user is not None and user.id == "00u1"
    assert sleeps == [4]
    assert calls["n"] == 2


def test_low_remaining_count_waits_before_the_next_call():
    sleeps = []

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"id": "00u1", "status": "ACTIVE", "profile": {"login": "a@example.com"}},
            headers={
                "x-rate-limit-limit": "100",
                "x-rate-limit-remaining": "1",
                "x-rate-limit-reset": "1006",
            },
        )

    client = OktaClient(
        "https://dev-123456.okta.com",
        SswsAuth("token"),
        transport=httpx.MockTransport(handler),
        limiter=RateLimiter(
            low_watermark=10,
            sleeper=sleeps.append,
            clock=lambda: 1000,
            rng=lambda: 0,
        ),
    )
    client.get_user("00u1")
    client.get_user("00u1")
    assert sleeps == [6]
