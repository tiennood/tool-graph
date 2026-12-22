"""daemon_rate_limiter.py -- Thread-safe token-bucket rate limiter & concurrency guard.

Pure Python standard library only. Uses `time.monotonic()` + `threading.Lock()`
for drift-free admission control with zero external dependencies and zero
hand-tuned heuristics:
  * When `rate_per_sec is None` and `max_inflight is None`, operates as a
    zero-overhead pass-through (`enabled = False`).
  * Checks concurrency limit before consuming rate-limit tokens so in-flight
    rejections never burn bucket capacity.
  * Computes exact `retry_after_s = (cost - tokens) / rate_per_sec` on rate
    rejection.
  * Reads optional `REWB_DAEMON_RPS`, `REWB_DAEMON_BURST`, and
    `REWB_DAEMON_MAX_INFLIGHT` via `TokenBucketLimiter.from_env()`.
"""
from __future__ import annotations

import math
import os
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "TokenBucketLimiter",
]

SCHEMA_VERSION = "rewb.rate_limit.v1"


def _parse_optional_float(raw: str | None, name: str) -> float | None:
    if raw is None or not raw.strip():
        return None
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive finite float, got {raw!r}") from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"{name} must be a positive finite float, got {raw!r}")
    return val


def _parse_optional_int(raw: str | None, name: str) -> int | None:
    if raw is None or not raw.strip():
        return None
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}") from exc
    if val < 1:
        raise ValueError(f"{name} must be >= 1, got {raw!r}")
    return val


class TokenBucketLimiter:
    """Thread-safe exact token-bucket rate limiter and concurrency admission guard."""

    def __init__(
        self,
        rate_per_sec: float | None = None,
        burst: int | None = None,
        max_inflight: int | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if rate_per_sec is not None:
            if isinstance(rate_per_sec, bool) or not isinstance(rate_per_sec, (int, float)):
                raise TypeError(f"rate_per_sec must be float | None, got {type(rate_per_sec).__name__}")
            rate_val = float(rate_per_sec)
            if not math.isfinite(rate_val) or rate_val <= 0.0:
                raise ValueError(f"rate_per_sec must be positive and finite, got {rate_per_sec!r}")
            self.rate_per_sec: float | None = rate_val
            if burst is None:
                self.burst: int | None = max(1, math.ceil(rate_val))
            else:
                if isinstance(burst, bool) or not isinstance(burst, int) or burst < 1:
                    raise ValueError(f"burst must be int >= 1, got {burst!r}")
                self.burst = burst
        else:
            if burst is not None and (isinstance(burst, bool) or not isinstance(burst, int) or burst < 1):
                raise ValueError(f"burst must be int >= 1, got {burst!r}")
            self.rate_per_sec = None
            self.burst = None

        if max_inflight is not None:
            if isinstance(max_inflight, bool) or not isinstance(max_inflight, int) or max_inflight < 1:
                raise ValueError(f"max_inflight must be int >= 1, got {max_inflight!r}")
            self.max_inflight: int | None = max_inflight
        else:
            self.max_inflight = None

        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        self._enabled: bool = self.rate_per_sec is not None or self.max_inflight is not None
        self._tokens: float = float(self.burst) if self.burst is not None else 0.0
        self._last_refill: float = self._clock()
        self._inflight: int = 0
        self._allowed_total: int = 0
        self._rejected_rate_total: int = 0
        self._rejected_inflight_total: int = 0

    @property
    def enabled(self) -> bool:
        return self._enabled

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> TokenBucketLimiter:
        env = os.environ if environ is None else environ
        rps = _parse_optional_float(env.get("REWB_DAEMON_RPS"), "REWB_DAEMON_RPS")
        burst = _parse_optional_int(env.get("REWB_DAEMON_BURST"), "REWB_DAEMON_BURST")
        max_inflight = _parse_optional_int(env.get("REWB_DAEMON_MAX_INFLIGHT"), "REWB_DAEMON_MAX_INFLIGHT")
        return cls(rate_per_sec=rps, burst=burst, max_inflight=max_inflight)

    def _refill_locked(self, now: float) -> None:
        if self.rate_per_sec is None or self.burst is None:
            return
        elapsed = now - self._last_refill
        if elapsed > 0.0:
            self._tokens = min(float(self.burst), self._tokens + elapsed * self.rate_per_sec)
            self._last_refill = now

    def try_acquire(self, cost: int = 1) -> tuple[bool, float, str]:
        """Attempt admission. Returns `(allowed, retry_after_s, reason)`."""
        if isinstance(cost, bool) or not isinstance(cost, int) or cost < 1:
            raise ValueError(f"cost must be int >= 1, got {cost!r}")
        if not self._enabled:
            return True, 0.0, "ok"

        with self._lock:
            if self.max_inflight is not None and self._inflight >= self.max_inflight:
                self._rejected_inflight_total += 1
                return False, 0.0, "concurrency_limited"

            if self.rate_per_sec is not None and self.burst is not None:
                now = self._clock()
                self._refill_locked(now)
                if self._tokens + 1e-12 < float(cost):
                    retry_after = (float(cost) - self._tokens) / self.rate_per_sec
                    self._rejected_rate_total += 1
                    return False, retry_after, "rate_limited"
                self._tokens = max(0.0, self._tokens - float(cost))

            if self.max_inflight is not None:
                self._inflight += 1
            self._allowed_total += 1
            return True, 0.0, "ok"

    def release_inflight(self) -> None:
        """Release one in-flight concurrency slot."""
        if self.max_inflight is None:
            return
        with self._lock:
            if self._inflight > 0:
                self._inflight -= 1

    @contextmanager
    def guard(self, cost: int = 1) -> Iterator[tuple[bool, float, str]]:
        """Context manager acquiring admission and releasing inflight slot on exit."""
        allowed, retry_after_s, reason = self.try_acquire(cost=cost)
        try:
            yield allowed, retry_after_s, reason
        finally:
            if allowed:
                self.release_inflight()

    def stats(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of admission counters and current capacity."""
        with self._lock:
            if self.rate_per_sec is not None and self.burst is not None:
                self._refill_locked(self._clock())
                tokens: float | None = round(self._tokens, 6)
            else:
                tokens = None
            return {
                "schema_version": SCHEMA_VERSION,
                "enabled": self._enabled,
                "rate_per_sec": self.rate_per_sec,
                "burst": self.burst,
                "max_inflight": self.max_inflight,
                "allowed_total": self._allowed_total,
                "rejected_rate_total": self._rejected_rate_total,
                "rejected_inflight_total": self._rejected_inflight_total,
                "inflight": self._inflight,
                "tokens": tokens,
            }
