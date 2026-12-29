#!/usr/bin/env python3
"""Token-bucket rate limiter - the single most important compliance control for
any active mode.

A program that allows automated tools almost always caps the request rate (Hack
CERT Polska: 5 req/s; most H1 programs 2-10 req/s). `acquire(host)` blocks until
a request is allowed, so any number of worker threads never exceed `rate` req/s
*combined*. Per-host by default, because the cap is usually per target host.

This has no network side effects and is fully unit-testable, which is the point:
the thing that keeps you inside the rules must be the thing you can prove works.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict


class RateLimiter:
    def __init__(self, rate_per_sec: float, per_host: bool = True,
                 burst: float | None = None):
        if rate_per_sec <= 0:
            raise ValueError("rate_per_sec must be > 0")
        self.rate = float(rate_per_sec)
        self.per_host = per_host
        # A burst of 1 means strictly spaced requests; never let it exceed the
        # per-second rate, or a flat program cap could be momentarily breached.
        self.capacity = float(burst) if burst is not None else max(1.0, self.rate)
        self.capacity = min(self.capacity, max(1.0, self.rate))
        self._lock = threading.Lock()
        self._tokens: dict[str, float] = defaultdict(lambda: self.capacity)
        self._last: dict[str, float] = defaultdict(time.monotonic)

    def _key(self, host: str) -> str:
        return host.lower() if (self.per_host and host) else "*"

    def acquire(self, host: str = "*") -> None:
        """Block until one token is available for `host`, then consume it."""
        key = self._key(host)
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self._last[key]
                self._last[key] = now
                self._tokens[key] = min(self.capacity,
                                        self._tokens[key] + elapsed * self.rate)
                if self._tokens[key] >= 1.0:
                    self._tokens[key] -= 1.0
                    return
                wait = (1.0 - self._tokens[key]) / self.rate
            time.sleep(min(max(wait, 0.0), 1.0))
