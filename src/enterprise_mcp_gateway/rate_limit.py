"""Per-caller token-bucket rate limiter protecting upstream ERP/CRM services."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass


@dataclass
class _Bucket:
    tokens: float
    last_refill: float


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a single rate-limit check."""

    allowed: bool
    remaining: int
    retry_after_seconds: float


class TokenBucketRateLimiter:
    """In-memory per-key token bucket supporting deterministic clocks in tests."""

    def __init__(
        self,
        *,
        capacity: int = 20,
        window_seconds: float = 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self._capacity = float(capacity)
        self._refill_rate = float(capacity) / window_seconds
        self._clock = clock or time.monotonic
        self._buckets: dict[str, _Bucket] = {}

    def check(self, key: str, *, cost: float = 1.0) -> RateLimitResult:
        """Attempt to consume cost tokens for key and report remaining budget."""
        now = self._clock()
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _Bucket(tokens=self._capacity, last_refill=now)
            self._buckets[key] = bucket
        else:
            elapsed = max(0.0, now - bucket.last_refill)
            bucket.tokens = min(self._capacity, bucket.tokens + elapsed * self._refill_rate)
            bucket.last_refill = now

        if bucket.tokens >= cost:
            bucket.tokens -= cost
            return RateLimitResult(
                allowed=True,
                remaining=int(bucket.tokens),
                retry_after_seconds=0.0,
            )

        deficit = cost - bucket.tokens
        retry_after = round(deficit / self._refill_rate, 2)
        return RateLimitResult(
            allowed=False,
            remaining=0,
            retry_after_seconds=retry_after,
        )
