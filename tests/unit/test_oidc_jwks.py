"""
Test OIDC JWKS fetching, caching, and circuit breaker

Copyright (c) 2025 Aiven Ltd
See LICENSE for details
"""

import aiohttp
import asyncio
import json
import tempfile

from collections.abc import Iterator
from datetime import datetime, timedelta
from karapace.core.auth import CircuitBreaker, CircuitBreakerError, HTTPAuthorizer, OIDCAuthorizer
from karapace.core.config import Config
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


@pytest.fixture
def mock_config() -> Config:
    """Create a mock config with OIDC settings."""
    return Config(
        sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
        sasl_oauthbearer_expected_issuer="https://example.com",
        sasl_oauthbearer_expected_audience="karapace-api",
    )


@pytest.fixture
def mock_http_authorizer() -> Iterator[HTTPAuthorizer]:
    """Create a mock HTTPAuthorizer with OIDC role mappings."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [{"username": "test", "algorithm": "sha256", "salt": "salt", "password_hash": "hash"}],
            "permissions": [{"username": "test", "operation": "Read", "resource": ".*"}],
            "oidc_role_mappings": [{"role": "admin", "permissions": ["schema:read", "schema:write"]}],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    http_authorizer = HTTPAuthorizer(auth_file=auth_file)
    http_authorizer._load_authfile()
    
    yield http_authorizer
    
    Path(auth_file).unlink()


@pytest.fixture
def sample_jwks() -> dict[str, Any]:
    """Create a sample JWKS response."""
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "kid": "test-key-1",
                "n": "test-modulus",
                "e": "AQAB",
            }
        ]
    }


class TestCircuitBreaker:
    """Test circuit breaker functionality."""

    @pytest.mark.asyncio
    async def test_circuit_breaker_closed_initially(self) -> None:
        """Test that circuit breaker starts in CLOSED state."""
        cb = CircuitBreaker(failure_threshold=3, recovery_timeout=60.0)
        assert cb.state == "CLOSED"
        assert not cb.is_open()

    @pytest.mark.asyncio
    async def test_circuit_breaker_opens_after_failures(self) -> None:
        """Test that circuit breaker opens after threshold failures."""
        cb = CircuitBreaker(failure_threshold=3, recovery_timeout=60.0, expected_exception=ValueError)

        async def failing_func() -> None:
            raise ValueError("Test failure")

        # Record failures
        for i in range(3):
            with pytest.raises(ValueError):
                await cb.call(failing_func)
        
        # Circuit should now be open
        assert cb.state == "OPEN"
        assert cb.is_open()

    @pytest.mark.asyncio
    async def test_circuit_breaker_blocks_when_open(self) -> None:
        """Test that circuit breaker blocks requests when open."""
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=60.0, expected_exception=ValueError)

        async def failing_func() -> None:
            raise ValueError("Test failure")

        # Open the circuit
        for i in range(2):
            with pytest.raises(ValueError):
                await cb.call(failing_func)

        # Next call should be blocked
        with pytest.raises(CircuitBreakerError):
            await cb.call(failing_func)

    @pytest.mark.asyncio
    async def test_circuit_breaker_recovers_after_timeout(self) -> None:
        """Test that circuit breaker enters half-open state after recovery timeout."""
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=0.1, expected_exception=ValueError)

        async def failing_func() -> None:
            raise ValueError("Test failure")

        # Open the circuit
        for i in range(2):
            with pytest.raises(ValueError):
                await cb.call(failing_func)

        assert cb.state == "OPEN"

        # Wait for recovery timeout
        await asyncio.sleep(0.15)

        # Circuit should enter half-open state
        assert not cb.is_open()  # This will transition to HALF_OPEN

    @pytest.mark.asyncio
    async def test_circuit_breaker_closes_on_success(self) -> None:
        """Test that circuit breaker closes on successful call."""
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout=60.0)

        async def successful_func() -> str:
            return "success"

        result = await cb.call(successful_func)
        assert result == "success"
        assert cb.state == "CLOSED"
        assert cb.failure_count == 0


class TestOIDCAuthorizerJWKS:
    """Test OIDC authorizer JWKS fetching functionality."""

    @pytest.mark.asyncio
    async def test_oidc_authorizer_initialization(self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer) -> None:
        """Test that OIDCAuthorizer initializes correctly."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        assert authorizer.config == mock_config
        assert authorizer.http_authorizer == mock_http_authorizer
        assert authorizer._session is None
        assert authorizer._circuit_breaker is not None
        assert authorizer._inflight_jwks_fetch is None

    @pytest.mark.asyncio
    async def test_fetch_jwks_success(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test successful JWKS fetching."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Mock the aiohttp session
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.headers = {"Cache-Control": "max-age=3600"}
        mock_response.json = AsyncMock(return_value=sample_jwks)
        
        mock_session = AsyncMock()
        mock_session.get = MagicMock(return_value=mock_response)
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=None)
        
        authorizer._session = mock_session
        
        # Fetch JWKS
        result = await authorizer._fetch_jwks()
        
        assert result == sample_jwks
        assert authorizer._jwks_cache == sample_jwks
        assert authorizer._jwks_cache_expiry is not None

    @pytest.mark.asyncio
    async def test_fetch_jwks_uses_cache_control_ttl(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that JWKS fetching respects Cache-Control header."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Mock the aiohttp session with specific TTL
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.headers = {"Cache-Control": "max-age=7200"}  # 2 hours
        mock_response.json = AsyncMock(return_value=sample_jwks)
        
        mock_session = AsyncMock()
        mock_session.get = MagicMock(return_value=mock_response)
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=None)
        
        authorizer._session = mock_session
        before_fetch = datetime.now()
        
        await authorizer._fetch_jwks()
        
        # Check that TTL is approximately 2 hours
        time_diff = (authorizer._jwks_cache_expiry - before_fetch).total_seconds()
        assert 7190 < time_diff < 7210  # Allow some variance

    @pytest.mark.asyncio
    async def test_fetch_jwks_handles_http_error(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer
    ) -> None:
        """Test that JWKS fetching handles HTTP errors."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Mock a 404 response
        mock_response = AsyncMock()
        mock_response.status = 404
        mock_response.request_info = MagicMock()
        mock_response.history = []
        
        mock_session = AsyncMock()
        mock_session.get = MagicMock(return_value=mock_response)
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=None)
        
        authorizer._session = mock_session
        
        with pytest.raises(aiohttp.ClientResponseError):
            await authorizer._fetch_jwks()

    @pytest.mark.asyncio
    async def test_fetch_jwks_handles_network_error(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer
    ) -> None:
        """Test that JWKS fetching handles network errors."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Mock a network error
        mock_session = AsyncMock()
        mock_session.get = MagicMock(side_effect=aiohttp.ClientError("Network error"))
        
        authorizer._session = mock_session
        
        with pytest.raises(aiohttp.ClientError):
            await authorizer._fetch_jwks()

    @pytest.mark.asyncio
    async def test_cache_prevents_redundant_fetches(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that cache prevents redundant JWKS fetches."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Set up cached JWKS
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        # First call should return cached value
        result = await authorizer._get_jwks_with_single_flight()
        assert result == sample_jwks
        
        # Session should not have been used (no fetch occurred)
        assert authorizer._session is None

    @pytest.mark.asyncio
    async def test_cache_expires_and_refetches(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that expired cache triggers a refetch."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Set up expired cache
        authorizer._jwks_cache = {"old": "data"}
        authorizer._jwks_cache_expiry = datetime.now() - timedelta(hours=1)  # Expired
        
        # Mock the aiohttp session for refetch
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.headers = {"Cache-Control": "max-age=3600"}
        mock_response.json = AsyncMock(return_value=sample_jwks)
        
        mock_session = AsyncMock()
        mock_session.get = MagicMock(return_value=mock_response)
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=None)
        
        authorizer._session = mock_session
        
        # Should trigger refetch
        result = await authorizer._get_jwks_with_single_flight()
        assert result == sample_jwks

    @pytest.mark.asyncio
    async def test_single_flight_prevents_concurrent_fetches(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that single-flight mechanism prevents concurrent JWKS fetches."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        fetch_count = 0

        async def mock_fetch() -> dict[str, Any]:
            nonlocal fetch_count
            fetch_count += 1
            await asyncio.sleep(0.1)  # Simulate network delay
            return sample_jwks

        # Mock the fetch method
        authorizer._fetch_jwks = mock_fetch  # type: ignore
        
        # Initialize session
        authorizer._session = MagicMock()
        
        # Launch multiple concurrent requests
        tasks = [authorizer._get_jwks_with_single_flight() for _ in range(5)]
        results = await asyncio.gather(*tasks)
        
        # All should get the same result
        assert all(r == sample_jwks for r in results)
        
        # But only one fetch should have occurred
        assert fetch_count == 1

    @pytest.mark.asyncio
    async def test_single_flight_retries_after_failure(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that failed single-flight request allows retry."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        fetch_attempt = 0

        async def mock_fetch() -> dict[str, Any]:
            nonlocal fetch_attempt
            fetch_attempt += 1
            if fetch_attempt == 1:
                raise aiohttp.ClientError("Network error")
            return sample_jwks

        authorizer._fetch_jwks = mock_fetch  # type: ignore
        authorizer._session = MagicMock()
        
        # First attempt should fail
        with pytest.raises(aiohttp.ClientError):
            await authorizer._get_jwks_with_single_flight()
        
        # Second attempt should succeed
        result = await authorizer._get_jwks_with_single_flight()
        assert result == sample_jwks
        assert fetch_attempt == 2

    @pytest.mark.asyncio
    async def test_parse_cache_control_ttl(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer
    ) -> None:
        """Test Cache-Control header parsing."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Test valid max-age
        assert authorizer._parse_cache_control_ttl("max-age=3600") == 3600
        assert authorizer._parse_cache_control_ttl("public, max-age=7200, must-revalidate") == 7200
        
        # Test minimum TTL enforcement
        assert authorizer._parse_cache_control_ttl("max-age=30") == 60  # Minimum 60 seconds
        
        # Test default TTL for missing or invalid headers
        assert authorizer._parse_cache_control_ttl(None) == authorizer.DEFAULT_JWKS_TTL_SECONDS
        assert authorizer._parse_cache_control_ttl("no-cache") == authorizer.DEFAULT_JWKS_TTL_SECONDS
        assert authorizer._parse_cache_control_ttl("max-age=invalid") == authorizer.DEFAULT_JWKS_TTL_SECONDS

    @pytest.mark.asyncio
    async def test_start_prewarms_cache(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that start() method pre-warms the JWKS cache."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Mock successful JWKS fetch
        with patch.object(authorizer, "_get_jwks_with_single_flight", return_value=sample_jwks) as mock_get:
            from karapace.core.stats import StatsClient
            stats = StatsClient(config=mock_config)
            await authorizer.start(stats)
            
            # Verify cache was pre-warmed
            mock_get.assert_called_once()
            assert authorizer._session is not None

    @pytest.mark.asyncio
    async def test_close_cleanup(self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer) -> None:
        """Test that close() method cleans up resources."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Set up some state
        mock_session = AsyncMock()
        authorizer._session = mock_session
        authorizer._inflight_jwks_fetch = asyncio.create_task(asyncio.sleep(10))
        
        # Close the authorizer
        await authorizer.close()
        
        # Verify cleanup
        mock_session.close.assert_called_once()
        assert authorizer._session is None
        assert authorizer._inflight_jwks_fetch.cancelled() or authorizer._inflight_jwks_fetch.done()
