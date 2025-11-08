"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

Tests for OIDC authentication metrics.
"""

import pytest
import time

from karapace.core.auth import AuthenticationError, JWKSFetchError, OIDCAuthMetrics, OIDCAuthorizer, Operation
from karapace.core.config import Config
from tests.unit.auth.conftest import create_test_user, create_valid_token
from typing import Any
from unittest.mock import AsyncMock, MagicMock, call


def test_oidc_auth_metrics_initialization(mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]) -> None:
    """Test OIDCAuthMetrics initialization."""
    mock_meter, _, _ = mock_metrics_setup
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    
    # Verify all metrics are created
    assert metrics.token_validation_total is not None
    assert metrics.token_validation_duration_seconds is not None
    assert metrics.jwks_fetch_total is not None
    assert metrics.jwks_cache_total is not None
    assert metrics.authorization_total is not None
    
    # Verify meter methods were called correctly
    assert mock_meter.create_counter.call_count == 4  # 4 counters
    assert mock_meter.create_histogram.call_count == 1  # 1 histogram


@pytest.mark.asyncio
async def test_oidc_authorizer_metrics_jwks_cache_hit(
    oidc_authorizer_with_metrics: OIDCAuthorizer,
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Test that JWKS cache hit is recorded in metrics."""
    _, mock_counter, _ = mock_metrics_setup
    
    # Pre-populate cache
    oidc_authorizer_with_metrics._jwks_cache = {"keys": []}
    oidc_authorizer_with_metrics._jwks_cache_expiry = 9999999999.0  # Far future
    
    # Call method that checks cache
    result = await oidc_authorizer_with_metrics._get_jwks_with_single_flight()
    
    # Verify cache hit was recorded
    assert result == {"keys": []}
    mock_counter.add.assert_called_with(1, {"result": "hit"})


@pytest.mark.asyncio
async def test_oidc_authorizer_metrics_jwks_cache_miss(
    oidc_authorizer_with_metrics: OIDCAuthorizer,
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Test that JWKS cache miss is recorded in metrics."""
    _, mock_counter, _ = mock_metrics_setup
    
    # Mock session and response
    mock_response = AsyncMock()
    mock_response.status = 200
    mock_response.json = AsyncMock(return_value={"keys": []})
    mock_response.headers = {"Cache-Control": "max-age=3600"}
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_response)
    oidc_authorizer_with_metrics._session = mock_session
    
    # Call method with empty cache
    await oidc_authorizer_with_metrics._get_jwks_with_single_flight()
    
    # Verify cache miss and fetch success were recorded
    calls = [call[0] for call in mock_counter.add.call_args_list]
    assert (1, {"result": "miss"}) in calls
    assert (1, {"result": "success"}) in calls


@pytest.mark.asyncio
async def test_oidc_authorizer_metrics_jwks_fetch_failure(
    oidc_authorizer_with_metrics: OIDCAuthorizer,
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Test that JWKS fetch failure is recorded in metrics."""
    _, mock_counter, _ = mock_metrics_setup
    
    # Mock session with failed response
    mock_response = AsyncMock()
    mock_response.status = 500
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_response)
    oidc_authorizer_with_metrics._session = mock_session
    
    # Call method and expect failure
    with pytest.raises(JWKSFetchError, match="Failed to fetch JWKS: HTTP 500"):
        await oidc_authorizer_with_metrics._fetch_jwks()
    
    # Verify fetch failure was recorded
    mock_counter.add.assert_called_with(1, {"result": "failure"})


def test_oidc_authorizer_metrics_token_validation_success(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Test that successful token validation is recorded in metrics."""
    mock_meter, mock_counter, mock_histogram = mock_metrics_setup
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth, metrics=metrics)
    
    # Set up JWKS cache with real key
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
    # Create a real valid JWT token
    token = create_valid_token(
        rsa_keys,
        username="test-user",
        issuer="https://issuer.example.com",
        audience="my-audience"
    )
    
    # Call authenticate with real token
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user was returned
    assert user is not None
    assert user.username == "test-user"
    
    # Verify metrics were recorded
    calls = [call[0] for call in mock_counter.add.call_args_list]
    assert (1, {"result": "success"}) in calls
    
    # Verify duration was recorded
    assert mock_histogram.record.called
    duration_call = mock_histogram.record.call_args
    assert duration_call[0][1] == {"result": "success"}


def test_oidc_authorizer_metrics_token_validation_failure_missing_kid(
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Test that token validation failure (missing kid) is recorded in metrics."""
    mock_meter, mock_counter, mock_histogram = mock_metrics_setup
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=Config(), metrics=metrics)
    
    # Set up JWKS cache with a valid key
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
    # Create a real token without kid in header
    token = create_valid_token(rsa_keys, kid=None)
    
    # Call authenticate and expect failure
    with pytest.raises(AuthenticationError, match="Token missing key ID"):
        authorizer.authenticate(username="", password=token)
    
    # Verify metrics were recorded
    calls = [call[0] for call in mock_counter.add.call_args_list]
    assert (1, {"result": "failure", "failure_reason": "missing_kid"}) in calls
    
    # Verify duration was recorded
    assert mock_histogram.record.called


def test_oidc_authorizer_metrics_token_validation_failure_expired(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Test that token validation failure (expired) is recorded in metrics."""
    mock_meter, mock_counter, _ = mock_metrics_setup
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth, metrics=metrics)
    
    # Set up JWKS cache with real key
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
    # Create a real expired JWT token (expired 1 hour ago)
    token = create_valid_token(
        rsa_keys,
        username="test-user",
        issuer="https://issuer.example.com",
        audience="my-audience",
        expiry_delta=-3600
    )
    
    # Call authenticate and expect failure
    with pytest.raises(AuthenticationError, match="Token has expired"):
        authorizer.authenticate(username="", password=token)
    
    # Verify metrics were recorded
    calls = [call[0] for call in mock_counter.add.call_args_list]
    assert (1, {"result": "failure", "failure_reason": "expired"}) in calls


def test_oidc_authorizer_metrics_authorization_granted(
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Test that authorization granted is recorded in metrics."""
    mock_meter, mock_counter, _ = mock_metrics_setup
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=Config(), metrics=metrics)
    
    # Set up role mappings
    authorizer._oidc_role_mappings = {
        "admin": ["read:*", "write:*"]
    }
    
    # Create user with admin role
    user = create_test_user(roles=["admin"])
    
    # Check authorization
    result = authorizer.check_authorization(user, Operation.Read, "Subject:test")
    
    # Verify authorization was granted
    assert result is True
    
    # Verify metrics were recorded
    mock_counter.add.assert_called_with(1, {"result": "granted"})


@pytest.mark.parametrize(
    "user,expected_reason",
    [
        (None, "no_user"),
        (create_test_user(), "no_roles"),
    ],
    ids=["no_user", "no_roles"],
)
def test_oidc_authorizer_metrics_authorization_denied(
    user: Any | None,
    expected_reason: str,
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Test that authorization denied reasons are recorded in metrics."""
    mock_meter, mock_counter, _ = mock_metrics_setup
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=Config(), metrics=metrics)
    
    # Set up role mappings
    authorizer._oidc_role_mappings = {"admin": ["read:*"]}
    
    # Check authorization
    result = authorizer.check_authorization(user, Operation.Read, "Subject:test")
    
    # Verify authorization was denied
    assert result is False
    
    # Verify metrics were recorded
    mock_counter.add.assert_called_with(1, {"result": "denied", "reason": expected_reason})


def test_oidc_authorizer_metrics_authorization_denied_no_matching_permission(
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Test that authorization denied (no matching permission) is recorded in metrics."""
    mock_meter, mock_counter, _ = mock_metrics_setup
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=Config(), metrics=metrics)
    
    # Set up role mappings
    authorizer._oidc_role_mappings = {
        "reader": ["read:Subject:allowed"]
    }
    
    # Create user with reader role
    user = create_test_user(roles=["reader"])
    
    # Check authorization for a different resource
    result = authorizer.check_authorization(user, Operation.Read, "Subject:denied")
    
    # Verify authorization was denied
    assert result is False
    
    # Verify metrics were recorded
    mock_counter.add.assert_called_with(1, {"result": "denied", "reason": "no_matching_permission"})

