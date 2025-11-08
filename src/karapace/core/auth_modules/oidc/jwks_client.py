"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Protocol, TYPE_CHECKING

from aiohttp import ClientSession, ClientError, ClientResponseError

from karapace.core.auth_modules.errors import JWKSFetchError, JWKSConfigurationError
from karapace.core.auth_modules.oidc.types import JWKSDict, OIDCConfig
if TYPE_CHECKING:  # avoid circular import at runtime
    from karapace.core.instrumentation.oidc_metrics import OIDCAuthMetrics  # pragma: no cover

LOG = logging.getLogger(__name__)


class _CircuitCaller(Protocol):
    async def call(self, func: "_AsyncNoArg") -> JWKSDict:
        ...


class _AsyncNoArg(Protocol):
    async def __call__(self) -> JWKSDict:  # pragma: no cover - protocol
        ...


class JWKSClient:
    """JWKS fetcher with TTL cache and single-flight protection."""

    def __init__(
        self,
        *,
        oidc_config: OIDCConfig,
        session: ClientSession,
        metrics: "OIDCAuthMetrics | None",
        default_ttl: int,
        circuit_caller: _CircuitCaller,
    ) -> None:
        self._oidc_config = oidc_config
        self._session = session
        self._metrics = metrics
        self._default_ttl = default_ttl
        self._circuit = circuit_caller

        self._jwks_cache: JWKSDict | None = None
        self._jwks_cache_expiry: float | None = None
        self._inflight_task: asyncio.Task[JWKSDict] | None = None
        self._inflight_lock = asyncio.Lock()

    @property
    def cache(self) -> JWKSDict | None:
        return self._jwks_cache

    @cache.setter
    def cache(self, value: JWKSDict | None) -> None:
        self._jwks_cache = value

    @property
    def expiry(self) -> float | None:
        return self._jwks_cache_expiry

    @expiry.setter
    def expiry(self, value: float | None) -> None:
        self._jwks_cache_expiry = value

    def _parse_cache_control(self, cache_control: str | None) -> int:
        if not cache_control:
            return self._default_ttl
        for directive in cache_control.split(","):
            directive = directive.strip()
            if directive.startswith("max-age="):
                try:
                    return int(directive.split("=")[1])
                except (ValueError, IndexError):
                    pass
        return self._default_ttl

    async def _fetch(self) -> JWKSDict:
        """Fetch JWKS from the configured endpoint."""
        url = self._oidc_config.jwks_endpoint_url
        if not url:
            raise JWKSConfigurationError("JWKS endpoint URL is not configured")

        try:
            async with self._session.get(url) as response:
                if response.status != 200:
                    if self._metrics:
                        self._metrics.jwks_fetch_total.add(1, {"result": "failure"})
                    raise JWKSFetchError(f"Failed to fetch JWKS: HTTP {response.status}")

                try:
                    jwks_data = await response.json()
                except (ValueError, TypeError) as e:
                    if self._metrics:
                        self._metrics.jwks_fetch_total.add(1, {"result": "failure"})
                    raise JWKSFetchError(f"Failed to parse JWKS JSON response: {e}") from e

                ttl = self._parse_cache_control(response.headers.get("Cache-Control"))
                self._jwks_cache = jwks_data
                self._jwks_cache_expiry = time.time() + ttl

                if self._metrics:
                    self._metrics.jwks_fetch_total.add(1, {"result": "success"})

                LOG.info("Successfully fetched JWKS, TTL: %d seconds", ttl)
                return jwks_data
        except (ClientError, ClientResponseError, asyncio.TimeoutError) as e:
            if self._metrics:
                self._metrics.jwks_fetch_total.add(1, {"result": "failure"})
            raise JWKSFetchError(f"Network error while fetching JWKS: {e}") from e
        except JWKSFetchError:
            # Re-raise domain errors as-is
            raise
        except Exception as e:
            # Catch-all for unexpected errors, wrap them in domain error
            if self._metrics:
                self._metrics.jwks_fetch_total.add(1, {"result": "failure"})
            LOG.error("Unexpected error fetching JWKS: %s", e)
            raise JWKSFetchError(f"Unexpected error fetching JWKS: {e}") from e

    async def get(self) -> JWKSDict:
        # Cache hit
        if self._jwks_cache is not None and self._jwks_cache_expiry and time.time() < self._jwks_cache_expiry:
            if self._metrics:
                self._metrics.jwks_cache_total.add(1, {"result": "hit"})
            return self._jwks_cache

        if self._metrics:
            self._metrics.jwks_cache_total.add(1, {"result": "miss"})

        async with self._inflight_lock:
            # Double-check cache under lock
            if self._jwks_cache is not None and self._jwks_cache_expiry and time.time() < self._jwks_cache_expiry:
                return self._jwks_cache

            if self._inflight_task and not self._inflight_task.done():
                return await self._inflight_task

            async def fetch_wrapped() -> JWKSDict:
                return await self._circuit.call(self._fetch)

            self._inflight_task = asyncio.create_task(fetch_wrapped())

        try:
            return await self._inflight_task
        finally:
            # Clean up finished task
            async with self._inflight_lock:
                if self._inflight_task and self._inflight_task.done():
                    self._inflight_task = None


