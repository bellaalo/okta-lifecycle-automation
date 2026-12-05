"""One-line JSON audit log.

The log is the record of what the automation did. It stores HR attributes that
a reviewer needs and refuses credential material. Protect the file: it is
personal data even when the people are fictional.
"""

from __future__ import annotations

import json
import re
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

_SECRET_KEY = re.compile(
    r"(authorization|token|password|secret|assertion|privatekey|apikey|credential)",
    re.IGNORECASE,
)


class AuditLog:
    def __init__(self, stream: TextIO) -> None:
        self._stream = stream
        self._lock = threading.Lock()

    @classmethod
    def open(cls, destination: str) -> AuditLog:
        if destination == "-":
            return cls(sys.stdout)
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = path.open("a", encoding="utf-8")
        return cls(handle)

    def emit(
        self,
        action: str,
        outcome: str,
        *,
        target: dict | None = None,
        detail: dict | None = None,
        okta_request_id: str | None = None,
    ) -> dict:
        record = {
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "action": action,
            "outcome": outcome,
            "actor": "jml-reference",
            "target": _scrub(target or {}),
            "detail": _scrub(detail or {}),
        }
        if okta_request_id:
            record["oktaRequestId"] = _scrub_text(okta_request_id)
        line = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            self._stream.write(line + "\n")
            self._stream.flush()
        return record


def _scrub(value):
    if isinstance(value, dict):
        scrubbed = {}
        for key, item in value.items():
            if _SECRET_KEY.search(str(key).replace("_", "")):
                scrubbed[key] = "[redacted]"
            else:
                scrubbed[key] = _scrub(item)
        return scrubbed
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, str):
        return _scrub_text(value)
    return value


def _scrub_text(value: str) -> str:
    lowered = value.lower()
    if (
        value.startswith("SSWS ")
        or value.startswith("Bearer ")
        or "begin private" in lowered
        or "begin rsa" in lowered
    ):
        return "[redacted]"
    return value.replace("\r", " ").replace("\n", " ")
