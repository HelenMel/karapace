"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

Tests for OIDC JWKS client functionality: fetching, caching, circuit breaker, single-flight.
"""

from dataclasses import dataclass

import asyncio
import pytest

from karapace.core.auth import CircuitBreakerError, JWKSFetchError, OIDCAuthorizer
from karapace.core.config import Config
from karapace.core.stats import StatsClient
from typing import Any, Callable
from unittest.mock import AsyncMock, MagicMock, patch


@dataclass
class CacheControlTestCase:
    """Test case for Cache-Control header parsing."""
    test_id: str
    cache_control_header: str | None
    expected_ttl: int
    description: str = ""


@dataclass
class FetchErrorTestCase:
    """Test case for JWKS fetch error handling."""
    test_id: str
    exception: Exception
    expected_error_message: str
    description: str = ""


def create_mock_jwks_response(
    status: int = 200,
    jwks_data: dict[str, Any] | None = None,
    cache_control: str = "max-age=3600",
) -> MagicMock:
    """Helper to create a mock aiohttp response for JWKS endpoint."""
    mock_response = MagicMock()
    mock_response.status = status
    if jwks_data is not None:
        mock_response.json = AsyncMock(return_value=jwks_data)
    mock_response.headers = {"Cache-Control": cache_control}
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    return mock_response


def create_mock_session(get_side_effect: Any = None, get_return_value: Any = None) -> MagicMock:
    """Helper to create a mock aiohttp ClientSession."""
    mock_session = MagicMock()
    if get_side_effect is not None:
        mock_session.get = MagicMock(side_effect=get_side_effect)
    elif get_return_value is not None:
        mock_session.get = MagicMock(return_value=get_return_value)
    else:
        mock_session.get = MagicMock()
    mock_session.close = AsyncMock()
    return mock_session


@pytest.mark.asyncio
async def test_fetch_jwks_success(config_with_jwks: Config, mock_stats: StatsClient, sample_jwks: dict[str, Any]) -> None:
    """Test that _fetch_jwks correctly fetches and parses a valid JWKS."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp response
    mock_response = create_mock_jwks_response(
        status=200,
        jwks_data=sample_jwks,
        cache_control="max-age=7200"
    )
    mock_session = create_mock_session(get_return_value=mock_response)
    authorizer._session = mock_session
    
    # Fetch JWKS
    result = await authorizer._fetch_jwks()
    
    # Verify the result
    assert result == sample_jwks
    assert authorizer._jwks_cache == sample_jwks
    assert authorizer._jwks_cache_expiry is not None
    
    # Verify the session was called correctly
    mock_session.get.assert_called_once_with(config_with_jwks.sasl_oauthbearer_jwks_endpoint_url)


@pytest.mark.asyncio
async def test_fetch_jwks_non_200_status(config_with_jwks: Config) -> None:
    """Test that _fetch_jwks handles non-200 status codes."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp session with 404 response
    mock_response = create_mock_jwks_response(status=404)
    mock_session = create_mock_session(get_return_value=mock_response)
    authorizer._session = mock_session
    
    # Fetch JWKS should raise JWKSFetchError
    with pytest.raises(JWKSFetchError, match="Failed to fetch JWKS: HTTP 404"):
        await authorizer._fetch_jwks()


@pytest.mark.parametrize(
    "test_case",
    [
        FetchErrorTestCase(
            test_id="timeout_error",
            exception=asyncio.TimeoutError(),
            expected_error_message="Network error while fetching JWKS",
            description="TimeoutError is wrapped in JWKSFetchError"
        ),
        FetchErrorTestCase(
            test_id="generic_network_error",
            exception=Exception("Network error"),
            expected_error_message="Unexpected error fetching JWKS",
            description="Generic exception is wrapped in JWKSFetchError"
        ),
    ],
    ids=lambda tc: tc.test_id,
)
@pytest.mark.asyncio
async def test_fetch_jwks_handles_errors(
    config_with_jwks: Config,
    test_case: FetchErrorTestCase,
) -> None:
    """Test that _fetch_jwks handles various network errors."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp session to raise the specified exception
    mock_session = create_mock_session(get_side_effect=test_case.exception)
    authorizer._session = mock_session
    
    # Fetch JWKS should raise JWKSFetchError (wrapping the original exception)
    with pytest.raises(JWKSFetchError, match=test_case.expected_error_message):
        await authorizer._fetch_jwks()


@pytest.mark.asyncio
async def test_caching_works(config_with_jwks: Config, mock_stats: StatsClient, sample_jwks: dict[str, Any]) -> None:
    """Test that caching works: a second call within the TTL period should not trigger a network request."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp response
    mock_response = create_mock_jwks_response(
        status=200,
        jwks_data=sample_jwks,
        cache_control="max-age=3600"
    )
    mock_session = create_mock_session(get_return_value=mock_response)
    
    with patch("karapace.core.auth.ClientSession", return_value=mock_session):
        await authorizer.start(mock_stats)
    
    # First call should hit the network (from pre-warming)
    assert mock_session.get.call_count == 1
    
    # Second call should use cache
    result1 = await authorizer._get_jwks_with_single_flight()
    assert result1 == sample_jwks
    assert mock_session.get.call_count == 1  # Still 1, no additional call
    
    # Third call should also use cache
    result2 = await authorizer._get_jwks_with_single_flight()
    assert result2 == sample_jwks
    assert mock_session.get.call_count == 1  # Still 1
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_cache_expiry_triggers_refetch(config_with_jwks: Config, sample_jwks: dict[str, Any]) -> None:
    """Test that cache expiry triggers a new fetch."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp response with short TTL
    mock_response = create_mock_jwks_response(
        status=200,
        jwks_data=sample_jwks,
        cache_control="max-age=1"
    )
    mock_session = create_mock_session(get_return_value=mock_response)
    
    with patch("karapace.core.auth.ClientSession", return_value=mock_session):
        await authorizer.start(MagicMock())
    
    # First call (pre-warming)
    assert mock_session.get.call_count == 1
    
    # Wait for cache to expire
    await asyncio.sleep(1.1)
    
    # Second call should trigger a new fetch
    result = await authorizer._get_jwks_with_single_flight()
    assert result == sample_jwks
    assert mock_session.get.call_count == 2
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_circuit_breaker_opens_after_failures() -> None:
    """Test that circuit breaker opens after a series of failed requests."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    # Create authorizer with low failure threshold
    authorizer = OIDCAuthorizer(
        config=config,
        circuit_breaker_failure_threshold=3,
        circuit_breaker_recovery_timeout=1.0,
    )
    
    # Mock the aiohttp session to always fail
    mock_session = create_mock_session(get_side_effect=Exception("Network error"))
    authorizer._session = mock_session
    
    # Make 3 failed requests to open the circuit
    for i in range(3):
        with pytest.raises(Exception):
            await authorizer._get_jwks_with_single_flight()
    
    # Circuit should now be open
    with pytest.raises(CircuitBreakerError, match="Circuit breaker is OPEN"):
        await authorizer._get_jwks_with_single_flight()
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_circuit_breaker_closes_after_success() -> None:
    """Test that circuit breaker closes after successful requests in half-open state."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    sample_jwks = {"keys": [{"kty": "RSA"}]}
    
    # Create authorizer with low thresholds
    authorizer = OIDCAuthorizer(
        config=config,
        circuit_breaker_failure_threshold=2,
        circuit_breaker_recovery_timeout=0.5,
        circuit_breaker_success_threshold=1,
    )
    
    # Mock the aiohttp session to fail then succeed
    call_count = 0
    
    def mock_get_with_context(*args: Any, **kwargs: Any) -> MagicMock:
        nonlocal call_count
        call_count += 1
        
        if call_count <= 2:
            raise Exception("Network error")
        
        return create_mock_jwks_response(
            status=200,
            jwks_data=sample_jwks,
            cache_control="max-age=3600"
        )
    
    mock_session = create_mock_session()
    mock_session.get = mock_get_with_context
    authorizer._session = mock_session
    
    # Make 2 failed requests to open the circuit
    for i in range(2):
        with pytest.raises(Exception):
            await authorizer._get_jwks_with_single_flight()
    
    # Circuit should be open
    with pytest.raises(CircuitBreakerError):
        await authorizer._get_jwks_with_single_flight()
    
    # Wait for recovery timeout
    await asyncio.sleep(0.6)
    
    # Next request should succeed (circuit is now half-open)
    result = await authorizer._get_jwks_with_single_flight()
    assert result == sample_jwks
    
    # Circuit should now be closed
    # Subsequent requests should succeed
    result2 = await authorizer._get_jwks_with_single_flight()
    assert result2 == sample_jwks
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_single_flight_mechanism() -> None:
    """Test that multiple concurrent requests result in only one network call."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    sample_jwks = {"keys": [{"kty": "RSA"}]}
    
    authorizer = OIDCAuthorizer(config=config)
    
    call_count = 0
    
    def mock_get_with_delay(*args: Any, **kwargs: Any) -> MagicMock:
        nonlocal call_count
        call_count += 1
        
        # Create a mock that simulates async behavior
        mock_response = create_mock_jwks_response(
            status=200,
            jwks_data=sample_jwks,
            cache_control="max-age=1"
        )
        
        async def aenter_with_delay(*args: Any, **kwargs: Any) -> MagicMock:
            await asyncio.sleep(0.1)  # Simulate network delay
            return mock_response
        
        mock_response.__aenter__ = aenter_with_delay
        return mock_response
    
    mock_session = create_mock_session()
    mock_session.get = mock_get_with_delay
    authorizer._session = mock_session
    
    # Make multiple concurrent requests
    tasks = [authorizer._get_jwks_with_single_flight() for _ in range(5)]
    results = await asyncio.gather(*tasks)
    
    # All results should be the same
    assert all(r == sample_jwks for r in results)
    
    # Only one network call should have been made
    assert call_count == 1
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_single_flight_failure_handling() -> None:
    """Test that if the first Task fails, a subsequent request can retry."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    sample_jwks = {"keys": [{"kty": "RSA"}]}
    
    authorizer = OIDCAuthorizer(config=config)
    
    call_count = 0
    
    def mock_get_with_failure(*args: Any, **kwargs: Any) -> MagicMock:
        nonlocal call_count
        call_count += 1
        
        if call_count == 1:
            # First call fails
            raise Exception("Network error")
        
        # Second call succeeds
        return create_mock_jwks_response(
            status=200,
            jwks_data=sample_jwks,
            cache_control="max-age=3600"
        )
    
    mock_session = create_mock_session()
    mock_session.get = mock_get_with_failure
    authorizer._session = mock_session
    
    # First request should fail
    with pytest.raises(Exception, match="Network error"):
        await authorizer._get_jwks_with_single_flight()
    
    assert call_count == 1
    
    # Second request should succeed (retry)
    result = await authorizer._get_jwks_with_single_flight()
    assert result == sample_jwks
    assert call_count == 2
    
    await authorizer.close()


@pytest.mark.parametrize(
    "test_case",
    [
        CacheControlTestCase(
            test_id="max_age_7200",
            cache_control_header="max-age=7200",
            expected_ttl=7200,
            description="Simple max-age directive"
        ),
        CacheControlTestCase(
            test_id="public_with_max_age",
            cache_control_header="public, max-age=3600",
            expected_ttl=3600,
            description="Public directive with max-age"
        ),
        CacheControlTestCase(
            test_id="max_age_with_must_revalidate",
            cache_control_header="max-age=1800, must-revalidate",
            expected_ttl=1800,
            description="Max-age with must-revalidate"
        ),
        CacheControlTestCase(
            test_id="public_only",
            cache_control_header="public",
            expected_ttl=OIDCAuthorizer.DEFAULT_JWKS_TTL,
            description="Public directive without max-age uses default"
        ),
        CacheControlTestCase(
            test_id="none_header",
            cache_control_header=None,
            expected_ttl=OIDCAuthorizer.DEFAULT_JWKS_TTL,
            description="None header uses default TTL"
        ),
        CacheControlTestCase(
            test_id="empty_header",
            cache_control_header="",
            expected_ttl=OIDCAuthorizer.DEFAULT_JWKS_TTL,
            description="Empty header uses default TTL"
        ),
        CacheControlTestCase(
            test_id="invalid_max_age_value",
            cache_control_header="max-age=invalid",
            expected_ttl=OIDCAuthorizer.DEFAULT_JWKS_TTL,
            description="Invalid max-age value uses default"
        ),
        CacheControlTestCase(
            test_id="empty_max_age_value",
            cache_control_header="max-age=",
            expected_ttl=OIDCAuthorizer.DEFAULT_JWKS_TTL,
            description="Empty max-age value uses default"
        ),
    ],
    ids=lambda tc: tc.test_id,
)
@pytest.mark.asyncio
async def test_parse_cache_control(test_case: CacheControlTestCase) -> None:
    """Test parsing of Cache-Control header with various formats."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    authorizer = OIDCAuthorizer(config=config)
    
    result = authorizer._parse_cache_control(test_case.cache_control_header)
    assert result == test_case.expected_ttl, test_case.description


@pytest.mark.asyncio
async def test_start_prewarms_cache(config_with_jwks: Config, mock_stats: StatsClient, sample_jwks: dict[str, Any]) -> None:
    """Test that start() pre-warms the cache."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp response
    mock_response = create_mock_jwks_response(
        status=200,
        jwks_data=sample_jwks,
        cache_control="max-age=3600"
    )
    mock_session = create_mock_session(get_return_value=mock_response)
    
    with patch("karapace.core.auth.ClientSession", return_value=mock_session):
        await authorizer.start(mock_stats)
    
    # Cache should be pre-warmed
    assert authorizer._jwks_cache == sample_jwks
    assert authorizer._jwks_cache_expiry is not None
    assert mock_session.get.call_count == 1
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_start_continues_on_prewarm_failure(config_with_jwks: Config, mock_stats: StatsClient) -> None:
    """Test that start() continues even if pre-warming fails."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp session to fail
    mock_session = create_mock_session(get_side_effect=Exception("Network error"))
    
    with patch("karapace.core.auth.ClientSession", return_value=mock_session):
        # Should not raise an exception
        await authorizer.start(mock_stats)
    
    # Cache should not be populated
    assert authorizer._jwks_cache is None
    
    await authorizer.close()

