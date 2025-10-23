"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

Circuit breaker pattern implementation for fault tolerance.
"""

from __future__ import annotations

from typing import Any, Callable

import asyncio
import logging
import time

log = logging.getLogger(__name__)


class CircuitBreakerError(Exception):
    """Raised when circuit breaker is open."""

    pass


class CircuitBreaker:
    """Simple circuit breaker implementation for fault tolerance.

    The circuit breaker has three states:
    - CLOSED: Normal operation, requests pass through
    - OPEN: Too many failures, requests are blocked immediately
    - HALF_OPEN: Testing if service recovered, allows limited requests

    This pattern prevents cascading failures by failing fast when a service
    is unavailable, rather than waiting for timeouts.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 60.0,
        success_threshold: int = 2,
    ) -> None:
        """Initialize circuit breaker.

        Args:
            failure_threshold: Number of consecutive failures before opening the circuit
            recovery_timeout: Time in seconds before attempting recovery (transition to half-open)
            success_threshold: Number of successes in half-open state needed to close circuit
        """
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout
        self._success_threshold = success_threshold
        self._failure_count = 0
        self._success_count = 0
        self._last_failure_time: float | None = None
        self._state = "CLOSED"  # CLOSED, OPEN, HALF_OPEN
        self._lock = asyncio.Lock()

    async def call(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Execute function with circuit breaker protection.

        Args:
            func: Async function to execute
            *args: Positional arguments to pass to func
            **kwargs: Keyword arguments to pass to func

        Returns:
            Result of the function call

        Raises:
            CircuitBreakerError: If circuit is open and recovery timeout hasn't elapsed
            Exception: Any exception raised by the wrapped function
        """
        async with self._lock:
            if self._state == "OPEN":
                if (
                    self._last_failure_time is not None
                    and time.time() - self._last_failure_time >= self._recovery_timeout
                ):
                    log.info("Circuit breaker transitioning from OPEN to HALF_OPEN")
                    self._state = "HALF_OPEN"
                    self._success_count = 0
                else:
                    raise CircuitBreakerError("Circuit breaker is OPEN")

        try:
            result = await func(*args, **kwargs)
            await self._on_success()
            return result
        except Exception:
            await self._on_failure()
            raise

    async def _on_success(self) -> None:
        """Handle successful call."""
        async with self._lock:
            self._failure_count = 0
            if self._state == "HALF_OPEN":
                self._success_count += 1
                if self._success_count >= self._success_threshold:
                    log.info("Circuit breaker transitioning from HALF_OPEN to CLOSED")
                    self._state = "CLOSED"
                    self._success_count = 0

    async def _on_failure(self) -> None:
        """Handle failed call."""
        async with self._lock:
            self._failure_count += 1
            self._last_failure_time = time.time()

            if self._state == "HALF_OPEN":
                log.error("Circuit breaker transitioning from HALF_OPEN to OPEN after failure")
                self._state = "OPEN"
                self._success_count = 0
            elif self._failure_count >= self._failure_threshold:
                log.error(
                    "Circuit breaker transitioning from CLOSED to OPEN after %d failures",
                    self._failure_count
                )
                self._state = "OPEN"

