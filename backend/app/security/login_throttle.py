"""Process-local throttling for failed login attempts."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from math import ceil

FAILED_LOGIN_LIMIT = 5
FAILED_LOGIN_WINDOW_SECONDS = 15 * 60
MAX_TRACKED_CLIENTS = 10_000
_EXPIRED_ENTRY_SWEEP_SECONDS = 60


class LoginAttemptLimiter:
    """Track a bounded sliding window of failed logins per client address."""

    def __init__(
        self,
        *,
        max_attempts: int = FAILED_LOGIN_LIMIT,
        window_seconds: int = FAILED_LOGIN_WINDOW_SECONDS,
        max_clients: int = MAX_TRACKED_CLIENTS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_attempts < 1 or window_seconds < 1 or max_clients < 1:
            raise ValueError("login limiter limits must be positive")
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._clock = clock
        self._lock = threading.Lock()
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._next_sweep = 0.0

    def retry_after(self, client_address: str) -> int:
        """Return the remaining block time, or zero when the address is not limited."""
        now = self._clock()
        with self._lock:
            self._sweep_if_due(now)
            attempts = self._get_active_attempts(client_address, now)
            if attempts is None or len(attempts) < self.max_attempts:
                return 0
            return self._retry_after_oldest(attempts, now)

    def record_failure(self, client_address: str) -> int:
        """Record one failed login and return a retry delay once the limit is reached."""
        now = self._clock()
        with self._lock:
            self._sweep_if_due(now)
            attempts = self._get_active_attempts(client_address, now)
            if attempts is not None and len(attempts) >= self.max_attempts:
                return self._retry_after_oldest(attempts, now)

            if attempts is None:
                if len(self._failures) >= self.max_clients:
                    self._sweep_expired(now)
                while len(self._failures) >= self.max_clients:
                    self._failures.popitem(last=False)
                attempts = deque()
                self._failures[client_address] = attempts

            attempts.append(now)
            self._failures.move_to_end(client_address)
            if len(attempts) >= self.max_attempts:
                return self._retry_after_oldest(attempts, now)
            return 0

    def record_success(self, client_address: str) -> None:
        """Successful authentication clears prior failures for the client address."""
        now = self._clock()
        with self._lock:
            self._sweep_if_due(now)
            self._failures.pop(client_address, None)

    def _sweep_if_due(self, now: float) -> None:
        if now >= self._next_sweep:
            self._sweep_expired(now)
            self._next_sweep = now + min(
                _EXPIRED_ENTRY_SWEEP_SECONDS, self.window_seconds
            )

    def _sweep_expired(self, now: float) -> None:
        for address, attempts in list(self._failures.items()):
            self._expire_attempts(attempts, now)
            if not attempts:
                del self._failures[address]

    def _get_active_attempts(self, address: str, now: float) -> deque[float] | None:
        attempts = self._failures.get(address)
        if attempts is None:
            return None
        self._expire_attempts(attempts, now)
        if not attempts:
            del self._failures[address]
            return None
        self._failures.move_to_end(address)
        return attempts

    def _expire_attempts(self, attempts: deque[float], now: float) -> None:
        while attempts and now - attempts[0] >= self.window_seconds:
            attempts.popleft()

    def _retry_after_oldest(self, attempts: deque[float], now: float) -> int:
        remaining = attempts[0] + self.window_seconds - now
        return max(1, ceil(remaining))
