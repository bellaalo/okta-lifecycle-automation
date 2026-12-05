"""Okta event hook receiver.

Okta sends one GET to prove the endpoint is yours. The request carries
``x-okta-verification-challenge``. The response is
``{"verification": "<header value>"}``.

After that, Okta POSTs batches of events. This receiver checks the
``Authorization`` header with a constant-time compare, writes an audit line
per event, and returns 204. Okta retries once and times out at about three
seconds, so a production receiver acknowledges first and queues the work.
Parsing a few events is fast enough that this demo does the audit inline.

Subscribe to lifecycle events such as:

* ``user.lifecycle.create``
* ``user.lifecycle.activate``
* ``user.lifecycle.suspend``
* ``user.lifecycle.unsuspend``
* ``user.lifecycle.deactivate``
* ``group.user_membership.add``
* ``group.user_membership.remove``

See https://developer.okta.com/docs/concepts/event-hooks/
"""

from __future__ import annotations

import hmac
import json
from collections.abc import Mapping

from jml.audit import AuditLog

_MAX_CHALLENGE = 1024


class EventHookApp:
    def __init__(self, expected_authorization: str, audit: AuditLog) -> None:
        if not expected_authorization:
            raise ValueError("event hook authorization secret is required")
        self._expected = expected_authorization.encode("utf-8")
        self.audit = audit

    def handle(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        del path
        if not _authorized(headers, self._expected):
            self.audit.emit("event_hook.request", "denied", detail={"method": method})
            return 401, [], b""
        if method == "GET":
            return self._verify(headers)
        if method != "POST":
            return 405, [], b""
        return self._deliver(body)

    def _verify(self, headers: Mapping[str, str]) -> tuple[int, list[tuple[str, str]], bytes]:
        challenge = _header(headers, "x-okta-verification-challenge")
        if not challenge or len(challenge) > _MAX_CHALLENGE:
            return 400, [], b""
        payload = json.dumps({"verification": challenge}).encode("utf-8")
        self.audit.emit("event_hook.verify", "success")
        return 200, [("Content-Type", "application/json")], payload

    def _deliver(self, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return 400, [], b""
        events = (payload.get("data") or {}).get("events") if isinstance(payload, dict) else None
        if not isinstance(events, list):
            return 400, [], b""
        for event in events:
            if not isinstance(event, dict):
                continue
            target = _user_target(event.get("target"))
            self.audit.emit(
                "event_hook.event",
                "accepted",
                target=target,
                detail={
                    "eventType": event.get("eventType"),
                    "uuid": event.get("uuid"),
                    "outcome": (event.get("outcome") or {}).get("result"),
                },
            )
        return 204, [], b""


def _authorized(headers: Mapping[str, str], expected: bytes) -> bool:
    presented = _header(headers, "authorization") or ""
    return hmac.compare_digest(presented.encode("utf-8"), expected)


def _header(headers: Mapping[str, str], name: str) -> str | None:
    for key, value in headers.items():
        if str(key).lower() == name:
            return str(value)
    return None


def _user_target(targets) -> dict[str, str]:
    if not isinstance(targets, list):
        return {}
    for target in targets:
        if isinstance(target, dict) and target.get("type") == "User":
            return {
                "oktaUserId": str(target.get("id") or ""),
                "login": str(target.get("alternateId") or ""),
            }
    return {}
