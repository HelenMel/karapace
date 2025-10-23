"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

JWKS (JSON Web Key Set) client with caching and resilience features.
"""

from __future__ import annotations

from aiohttp import ClientSession
from karapace.core.circuit_breaker import CircuitBreaker, CircuitBreakerError
from karapace.core.oidc_metrics import OIDCAuthMetrics
from typing import Any

import asyncio
import logging
import time

log = logging.getLogger(__name__)


class JWKSClient:
    """Client for fetching and caching JWKS from OIDC provider.

    Features:
    - TTL-based caching to reduce network requests
    - Single-flight pattern to prevent cache stampede
    - Circuit breaker for resilience against provider failures
    """

    DEFAULT_JWKS_TTL = 3600  # Default TTL in seconds if not in Cache-Control header

    def __init__(
        self,
        jwks_url: str,
        session: ClientSession,
        circuit_breaker: CircuitBreaker,
        metrics: OIDCAuthMetrics | None = None,
    ) -> None:
        """Initialize JWKS client.

        Args:
            jwks_url: URL of the JWKS endpoint
            session: aiohttp ClientSession for making requests
            circuit_breaker: Circuit breaker for resilience
            metrics: Optional metrics instance
        """
        self.jwks_url = jwks_url
        self._session = session
        self._circuit_breaker = circuit_breaker
        self._metrics = metrics

        # Single-flight mechanism: track in-flight JWKS fetch tasks
        self._inflight_jwks_task: asyncio.Task[dict[str, Any]] | None = None
        self._inflight_lock = asyncio.Lock()

        # JWKS cache
        self._jwks_cache: dict[str, Any] | None = None
        self._jwks_cache_expiry: float | None = None

    async def get_jwks(self) -> dict[str, Any]:
        """Get JWKS with caching and single-flight mechanism.

        This method ensures only one concurrent fetch operation happens at a time.
        Multiple concurrent requests will await the same in-flight task.

        Returns:
            The JWKS data as a dictionary

        Raises:
            CircuitBreakerError: If the circuit breaker is open
            Exception: For fetch failures
        """
        # Check if cache is still valid
        if self._is_cache_valid():
            self._record_cache_hit()
            return self._jwks_cache  # type: ignore

        # Record cache miss
        self._record_cache_miss()

        # Use lock to implement single-flight
        async with self._inflight_lock:
            # Double-check cache after acquiring lock
            if self._is_cache_valid():
                return self._jwks_cache  # type: ignore

            # Check if there's already an in-flight request
            if self._inflight_jwks_task is not None and not self._inflight_jwks_task.done():
                # Wait for the in-flight request to complete
                try:
                    return await self._inflight_jwks_task
                except Exception:
                    # If the in-flight task failed, we'll create a new one
                    pass

            # Create a new fetch task
            async def fetch_with_circuit_breaker() -> dict[str, Any]:
                return await self._circuit_breaker.call(self._fetch_jwks)

            self._inflight_jwks_task = asyncio.create_task(fetch_with_circuit_breaker())

        # Wait for the task to complete (outside the lock)
        try:
            result = await self._inflight_jwks_task
            return result
        except Exception:
            # Clean up failed task
            async with self._inflight_lock:
                if self._inflight_jwks_task and self._inflight_jwks_task.done():
                    self._inflight_jwks_task = None
            raise

    async def prewarm_cache(self) -> None:
        """Pre-warm the cache by fetching JWKS on startup.

        This ensures the first authentication request doesn't need to wait
        for JWKS fetch.
        """
        try:
            await self.get_jwks()
            log.info("Successfully pre-warmed JWKS cache")
        except Exception as e:
            log.error("Failed to pre-warm JWKS cache: %s", e)

    def _is_cache_valid(self) -> bool:
        """Check if cached JWKS is still valid.

        Returns:
            True if cache is valid, False otherwise
        """
        return (
            self._jwks_cache is not None
            and self._jwks_cache_expiry is not None
            and time.time() < self._jwks_cache_expiry
        )

    def _parse_cache_control(self, cache_control: str | None) -> int:
        """Parse Cache-Control header to extract max-age.

        Args:
            cache_control: Cache-Control header value

        Returns:
            TTL in seconds, or DEFAULT_JWKS_TTL if not found
        """
        if not cache_control:
            return self.DEFAULT_JWKS_TTL

        # Parse max-age directive
        for directive in cache_control.split(","):
            directive = directive.strip()
            if directive.startswith("max-age="):
                try:
                    return int(directive.split("=")[1])
                except (ValueError, IndexError):
                    pass

        return self.DEFAULT_JWKS_TTL

    async def _fetch_jwks(self) -> dict[str, Any]:
        """Fetch JWKS from the OIDC provider.

        This method fetches the JWKS from the configured endpoint and updates
        the cache with the result.

        Returns:
            The JWKS data as a dictionary

        Raises:
            ValueError: If the response is not valid JSON or has invalid status
            Exception: For network errors, timeouts, or other failures
        """
        try:
            async with self._session.get(self.jwks_url) as response:
                if response.status != 200:
                    error_msg = f"Failed to fetch JWKS: HTTP {response.status}"
                    log.error(error_msg)
                    self._record_fetch_failure()
                    raise ValueError(error_msg)

                jwks_data = await response.json()

                # Extract TTL from Cache-Control header
                cache_control = response.headers.get("Cache-Control")
                ttl = self._parse_cache_control(cache_control)

                # Update cache
                self._jwks_cache = jwks_data
                self._jwks_cache_expiry = time.time() + ttl

                # Record successful fetch
                self._record_fetch_success()

                log.info("Successfully fetched JWKS, TTL: %d seconds", ttl)
                return jwks_data

        except asyncio.TimeoutError:
            log.error("Timeout while fetching JWKS from %s", self.jwks_url)
            self._record_fetch_failure()
            raise
        except Exception as e:
            if not isinstance(e, ValueError):
                log.error("Error fetching JWKS from %s: %s", self.jwks_url, e)
                self._record_fetch_failure()
            raise

    def _record_cache_hit(self) -> None:
        """Record JWKS cache hit in metrics."""
        if self._metrics:
            self._metrics.jwks_cache_total.add(1, {"result": "hit"})

    def _record_cache_miss(self) -> None:
        """Record JWKS cache miss in metrics."""
        if self._metrics:
            self._metrics.jwks_cache_total.add(1, {"result": "miss"})

    def _record_fetch_success(self) -> None:
        """Record successful JWKS fetch in metrics."""
        if self._metrics:
            self._metrics.jwks_fetch_total.add(1, {"result": "success"})

    def _record_fetch_failure(self) -> None:
        """Record failed JWKS fetch in metrics."""
        if self._metrics:
            self._metrics.jwks_fetch_total.add(1, {"result": "failure"})

