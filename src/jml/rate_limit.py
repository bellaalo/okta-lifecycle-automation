"""Okta rate-limit handling.

Okta returns three headers on Management API responses:

* ``X-Rate-Limit-Limit`` is the ceiling for the current bucket.
* ``X-Rate-Limit-Remaining`` is how many calls are left in the window.
* ``X-Rate-Limit-Reset`` is the UTC epoch second when the window resets.

A HTTP 429 is a violation. When both the limit and the remaining headers are
``0``, Okta is reporting the concurrent request limiter instead, and the reset
value is only a suggestion. This limiter still waits, and it caps the wait so
a bad clock cannot stall a run.

See https://developer.okta.com/docs/reference/rl-best-practices/
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable

import httpx


class RateLimiter:
    def __init__(
        self,
        *,
        low_watermark: int = 10,
        max_retries: int = 5,
        max_sleep: float = 60.0,
        jitter: float = 0.25,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
        rng: Callable[[], float] | None = None,
    ) -> None:
        self.low_watermark = low_watermark
        self.max_retries = max_retries
        self.max_sleep = max_sleep
        self.jitter = jitter
        self._sleeper = sleeper
        self._clock = clock
        self._rng = rng or random.random
        self._remaining: int | None = None
        self._reset: int | None = None
        self._limit: int | None = None

    def before_request(self) -> None:
        if self._remaining is None or self._reset is None:
            return
        if self._remaining > self.low_watermark:
            return
        self._sleep_until(self._reset)
        # The stored remaining count is stale once we have waited.
        self._remaining = None

    def observe(self, response: httpx.Response) -> None:
        remaining = _header_int(response, "x-rate-limit-remaining")
        reset = _header_int(response, "x-rate-limit-reset")
        limit = _header_int(response, "x-rate-limit-limit")
        if remaining is not None:
            self._remaining = remaining
        if reset is not None:
            self._reset = reset
        if limit is not None:
            self._limit = limit

    def sleep_for_retry(self, response: httpx.Response, attempt: int) -> None:
        retry_after = _header_int(response, "retry-after")
        if retry_after is not None:
            delay = float(retry_after)
        elif self._reset is not None:
            delay = self._reset - self._clock()
        else:
            delay = float(min(self.max_sleep, 2**attempt))
        self._pause(delay)

    def _sleep_until(self, reset_epoch: int) -> None:
        self._pause(reset_epoch - self._clock())

    def _pause(self, delay: float) -> None:
        if delay < 0:
            delay = 0
        delay = min(float(delay), self.max_sleep)
        delay += self._rng() * self.jitter
        if delay > 0:
            self._sleeper(delay)


def _header_int(response: httpx.Response, name: str) -> int | None:
    raw = response.headers.get(name)
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None
