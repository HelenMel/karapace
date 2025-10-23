"""
Copyright (c) 2024 Aiven Ltd
See LICENSE for details
"""

import asyncio
import json
import pytest
import re
import tempfile

from karapace.core.auth import (
    ACLAuthorizer,
    ACLEntry,
    HashAlgorithm,
    HTTPAuthorizer,
    NoAuthAndAuthz,
    OIDCAuthorizer,
    User,
    get_authorizer,
    hash_password,
)
from karapace.core.circuit_breaker import CircuitBreakerError
from karapace.core.config import Config, InvalidConfiguration
from karapace.core.oidc_metrics import OIDCAuthMetrics
from karapace.core.permission_matcher import Operation
from karapace.core.stats import StatsClient
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch


def test_empty_acl_authorizer() -> None:
    authorizer = ACLAuthorizer()
    admin_password_hash = hash_password(algorithm=HashAlgorithm.SHA256, salt="salt", plaintext_password="password")
    assert False is authorizer.check_authorization(
        user=User(username="admin", algorithm=HashAlgorithm.SHA256, salt="salt", password_hash=admin_password_hash),
        operation=Operation.Read,
        resource="Subject:*",
    )


def test_acl_authorizer() -> None:
    admin_password_hash = hash_password(
        algorithm=HashAlgorithm.SHA256,
        salt="salt",
        plaintext_password="admin_password",
    )
    read_user_password_hash = hash_password(
        algorithm=HashAlgorithm.SHA256,
        salt="salt",
        plaintext_password="read_password",
    )
    write_user_password_hash = hash_password(
        algorithm=HashAlgorithm.SHA256,
        salt="salt",
        plaintext_password="write_password",
    )
    readwrite_user_password_hash = hash_password(
        algorithm=HashAlgorithm.SHA256,
        salt="salt",
        plaintext_password="readwrite_password",
    )

    admin_user = User(
        username="admin",
        algorithm=HashAlgorithm.SHA256,
        salt="salt",
        password_hash=admin_password_hash,
    )
    read_user = User(
        username="read",
        algorithm=HashAlgorithm.SHA256,
        salt="salt",
        password_hash=read_user_password_hash,
    )
    write_user = User(
        username="write",
        algorithm=HashAlgorithm.SHA256,
        salt="salt",
        password_hash=write_user_password_hash,
    )
    readwrite_user = User(
        username="readwrite",
        algorithm=HashAlgorithm.SHA256,
        salt="salt",
        password_hash=readwrite_user_password_hash,
    )

    authorizer = ACLAuthorizer(
        user_db={
            "admin": admin_user,
            "read": read_user,
            "write": write_user,
            "readwrite": readwrite_user,
        },
        permissions=[
            ACLEntry("admin", Operation.Read, re.compile("Subject:.*")),
            ACLEntry("admin", Operation.Write, re.compile("Subject:.*")),
            ACLEntry("admin", Operation.Read, re.compile("Config:.*")),
            ACLEntry("admin", Operation.Write, re.compile("Config:.*")),
            ACLEntry("read", Operation.Read, re.compile("Subject:read_subject")),
            ACLEntry("write", Operation.Write, re.compile("Subject:write_subject")),
            ACLEntry("readwrite", Operation.Read, re.compile("Subject:readwrite_subject")),
            ACLEntry("readwrite", Operation.Write, re.compile("Subject:readwrite_subject")),
        ],
    )

    assert True is authorizer.check_authorization(
        user=admin_user,
        operation=Operation.Read,
        resource="Subject:any_subject",
    )
    assert True is authorizer.check_authorization(
        user=admin_user,
        operation=Operation.Read,
        resource="Config:any_config",
    )
    assert True is authorizer.check_authorization_any(
        user=admin_user,
        operation=Operation.Read,
        resources=[
            "Config:any_config",
            "Subject:any_subject",
            "Unknown:resource",
        ],
    )

    assert True is authorizer.check_authorization(
        user=read_user,
        operation=Operation.Read,
        resource="Subject:read_subject",
    )
    assert False is authorizer.check_authorization(
        user=read_user,
        operation=Operation.Read,
        resource="Subject:any_subject",
    )
    assert False is authorizer.check_authorization(
        user=read_user,
        operation=Operation.Write,
        resource="Subject:read_subject",
    )
    assert False is authorizer.check_authorization(
        user=read_user,
        operation=Operation.Write,
        resource="Subject:write_subject",
    )
    assert False is authorizer.check_authorization_any(
        user=read_user,
        operation=Operation.Read,
        resources=[
            "Config:any_config",
            "Subject:any_subject",
            "Unknown:resource",
        ],
    )
    assert True is authorizer.check_authorization_any(
        user=read_user,
        operation=Operation.Read,
        resources=[
            "Config:any_config",
            "Subject:any_subject",
            "Unknown:resource",
            "Subject:read_subject",
        ],
    )

    assert True is authorizer.check_authorization(
        user=write_user,
        operation=Operation.Write,
        resource="Subject:write_subject",
    )
    assert False is authorizer.check_authorization(
        user=write_user,
        operation=Operation.Write,
        resource="Subject:any_subject",
    )
    assert False is authorizer.check_authorization(
        user=write_user,
        operation=Operation.Write,
        resource="Subject:read_subject",
    )
    assert False is authorizer.check_authorization(
        user=write_user,
        operation=Operation.Read,
        resource="Subject:read_subject",
    )
    assert False is authorizer.check_authorization_any(
        user=write_user,
        operation=Operation.Write,
        resources=[
            "Config:any_config",
            "Subject:any_subject",
            "Unknown:resource",
        ],
    )
    assert True is authorizer.check_authorization_any(
        user=write_user,
        operation=Operation.Write,
        resources=[
            "Config:any_config",
            "Subject:any_subject",
            "Unknown:resource",
            "Subject:write_subject",
        ],
    )

    assert True is authorizer.check_authorization(
        user=readwrite_user,
        operation=Operation.Write,
        resource="Subject:readwrite_subject",
    )
    assert True is authorizer.check_authorization(
        user=readwrite_user,
        operation=Operation.Read,
        resource="Subject:readwrite_subject",
    )
    assert False is authorizer.check_authorization(
        user=readwrite_user,
        operation=Operation.Write,
        resource="Subject:any_subject",
    )
    assert False is authorizer.check_authorization(
        user=readwrite_user,
        operation=Operation.Write,
        resource="Subject:read_subject",
    )
    assert False is authorizer.check_authorization_any(
        user=readwrite_user,
        operation=Operation.Write,
        resources=[
            "Config:any_config",
            "Subject:any_subject",
            "Unknown:resource",
        ],
    )
    assert True is authorizer.check_authorization_any(
        user=readwrite_user,
        operation=Operation.Write,
        resources=[
            "Config:any_config",
            "Subject:any_subject",
            "Unknown:resource",
            "Subject:readwrite_subject",
        ],
    )


def test_http_authorizer_loads_oidc_role_mappings() -> None:
    """Test that HTTPAuthorizer correctly loads OIDC role mappings from auth file."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*", "write:*"]},
            {"role": "viewer", "permissions": ["read:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        authorizer = HTTPAuthorizer(auth_file)
        authorizer._load_authfile()
        
        assert len(authorizer.oidc_role_mappings) == 2
        assert "admin" in authorizer.oidc_role_mappings
        assert "viewer" in authorizer.oidc_role_mappings
        assert authorizer.oidc_role_mappings["admin"] == ["read:*", "write:*"]
        assert authorizer.oidc_role_mappings["viewer"] == ["read:*"]
    finally:
        import os
        os.unlink(auth_file)


def test_http_authorizer_validates_oidc_role_mappings_missing_role() -> None:
    """Test validation of OIDC role mappings with missing 'role' field."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"permissions": ["read:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        authorizer = HTTPAuthorizer(auth_file)
        with pytest.raises(InvalidConfiguration, match="missing 'role' field"):
            authorizer._load_authfile()
    finally:
        import os
        os.unlink(auth_file)


def test_http_authorizer_validates_oidc_role_mappings_missing_permissions() -> None:
    """Test validation of OIDC role mappings with missing 'permissions' field."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin"},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        authorizer = HTTPAuthorizer(auth_file)
        with pytest.raises(InvalidConfiguration, match="missing 'permissions' field"):
            authorizer._load_authfile()
    finally:
        import os
        os.unlink(auth_file)


def test_http_authorizer_validates_oidc_role_mappings_empty_role() -> None:
    """Test validation of OIDC role mappings with empty 'role' string."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "", "permissions": ["read:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        authorizer = HTTPAuthorizer(auth_file)
        with pytest.raises(InvalidConfiguration, match="'role' cannot be empty"):
            authorizer._load_authfile()
    finally:
        import os
        os.unlink(auth_file)


def test_http_authorizer_validates_oidc_role_mappings_empty_permissions() -> None:
    """Test validation of OIDC role mappings with empty permissions list."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": []},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        authorizer = HTTPAuthorizer(auth_file)
        with pytest.raises(InvalidConfiguration, match="'permissions' cannot be empty"):
            authorizer._load_authfile()
    finally:
        import os
        os.unlink(auth_file)


def test_http_authorizer_validates_oidc_role_mappings_duplicate_role() -> None:
    """Test validation of OIDC role mappings with duplicate roles."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*"]},
            {"role": "admin", "permissions": ["write:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        authorizer = HTTPAuthorizer(auth_file)
        with pytest.raises(InvalidConfiguration, match="duplicate role 'admin'"):
            authorizer._load_authfile()
    finally:
        import os
        os.unlink(auth_file)


def test_http_authorizer_validates_oidc_role_mappings_invalid_permission_type() -> None:
    """Test validation of OIDC role mappings with invalid permission type."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*", 123]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        authorizer = HTTPAuthorizer(auth_file)
        with pytest.raises(InvalidConfiguration, match="permission at index .* must be a string"):
            authorizer._load_authfile()
    finally:
        import os
        os.unlink(auth_file)


def test_oidc_authorizer_initialization() -> None:
    """Test OIDCAuthorizer initialization."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    config.sasl_oauthbearer_expected_issuer = "https://issuer.example.com"
    config.sasl_oauthbearer_expected_audience = "my-audience"
    
    authorizer = OIDCAuthorizer(config=config)
    assert authorizer.config == config
    assert authorizer.auth_file is None
    assert authorizer.get_oidc_role_mappings() == {}


def test_oidc_authorizer_with_auth_file() -> None:
    """Test OIDCAuthorizer with auth file containing OIDC role mappings."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*", "write:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        assert authorizer.auth_file == auth_file
    finally:
        import os
        os.unlink(auth_file)


def test_http_authorizer_backward_compatibility_without_oidc_role_mappings() -> None:
    """Test that auth files without oidc_role_mappings still work (backward compatibility)."""
    auth_data = {
        "users": [
            {
                "username": "testuser",
                "algorithm": "sha256",
                "salt": "testsalt",
                "password_hash": hash_password(HashAlgorithm.SHA256, "testsalt", "testpass")
            }
        ],
        "permissions": [
            {
                "username": "testuser",
                "operation": "Read",
                "resource": "Subject:.*"
            }
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        authorizer = HTTPAuthorizer(auth_file)
        authorizer._load_authfile()
        
        # Should load successfully without oidc_role_mappings
        assert len(authorizer.user_db) == 1
        assert "testuser" in authorizer.user_db
        assert len(authorizer.permissions) == 1
        assert len(authorizer.oidc_role_mappings) == 0
    finally:
        import os
        os.unlink(auth_file)


def test_http_authorizer_loads_sample_auth_files() -> None:
    """Test that sample auth files can be loaded correctly."""
    import os
    
    # Test the main sample auth file
    auth_file = "tests/integration/config/karapace.auth.json"
    if os.path.exists(auth_file):
        authorizer = HTTPAuthorizer(auth_file)
        authorizer._load_authfile()
        
        # Should have users, permissions, and OIDC role mappings
        assert len(authorizer.user_db) == 3
        assert len(authorizer.permissions) == 3
        assert len(authorizer.oidc_role_mappings) == 3
        assert "karapace-admin" in authorizer.oidc_role_mappings
        assert "karapace-writer" in authorizer.oidc_role_mappings
        assert "karapace-reader" in authorizer.oidc_role_mappings


def test_http_authorizer_loads_google_auth_file() -> None:
    """Test loading Google-style OIDC auth file."""
    import os
    
    auth_file = "tests/integration/config/karapace.auth.google.json"
    if os.path.exists(auth_file):
        authorizer = HTTPAuthorizer(auth_file)
        authorizer._load_authfile()
        
        # Should have only OIDC role mappings
        assert len(authorizer.user_db) == 0
        assert len(authorizer.permissions) == 0
        assert len(authorizer.oidc_role_mappings) == 3
        assert "roles/karapace.admin" in authorizer.oidc_role_mappings
        assert authorizer.oidc_role_mappings["roles/karapace.admin"] == ["read:*", "write:*", "admin:*"]


def test_http_authorizer_loads_azure_auth_file() -> None:
    """Test loading Azure-style OIDC auth file."""
    import os
    
    auth_file = "tests/integration/config/karapace.auth.azure.json"
    if os.path.exists(auth_file):
        authorizer = HTTPAuthorizer(auth_file)
        authorizer._load_authfile()
        
        # Should have only OIDC role mappings
        assert len(authorizer.user_db) == 0
        assert len(authorizer.permissions) == 0
        assert len(authorizer.oidc_role_mappings) == 3
        assert "Karapace.Admin" in authorizer.oidc_role_mappings
        assert authorizer.oidc_role_mappings["Karapace.Admin"] == ["read:*", "write:*", "admin:*"]


def test_http_authorizer_loads_keycloak_auth_file() -> None:
    """Test loading Keycloak-style OIDC auth file."""
    import os
    
    auth_file = "tests/integration/config/karapace.auth.keycloak.json"
    if os.path.exists(auth_file):
        authorizer = HTTPAuthorizer(auth_file)
        authorizer._load_authfile()
        
        # Should have only OIDC role mappings
        assert len(authorizer.user_db) == 0
        assert len(authorizer.permissions) == 0
        assert len(authorizer.oidc_role_mappings) == 4
        assert "karapace-admin" in authorizer.oidc_role_mappings
        assert "schema-registry-admin" in authorizer.oidc_role_mappings


# JWKS fetching tests


@pytest.fixture
def mock_stats() -> StatsClient:
    """Create a mock StatsClient."""
    return MagicMock(spec=StatsClient)


@pytest.fixture
def config_with_jwks() -> Config:
    """Create a config with JWKS endpoint."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    config.sasl_oauthbearer_expected_issuer = "https://issuer.example.com"
    config.sasl_oauthbearer_expected_audience = "my-audience"
    return config


@pytest.fixture
def sample_jwks() -> dict[str, Any]:
    """Sample JWKS data for testing."""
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


@pytest.mark.asyncio
async def test_fetch_jwks_success(config_with_jwks: Config, mock_stats: StatsClient, sample_jwks: dict[str, Any]) -> None:
    """Test that _fetch_jwks correctly fetches and parses a valid JWKS."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    await authorizer.start(mock_stats)
    
    # Mock the aiohttp response
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.json = AsyncMock(return_value=sample_jwks)
    mock_response.headers = {"Cache-Control": "max-age=7200"}
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    
    # Mock the session.get to return the response
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_response)
    
    authorizer._jwks_client._session = mock_session
    
    # Fetch JWKS
    result = await authorizer._jwks_client._fetch_jwks()
    
    # Verify the result
    assert result == sample_jwks
    assert authorizer._jwks_client._jwks_cache == sample_jwks
    assert authorizer._jwks_client._jwks_cache_expiry is not None
    
    # Verify the session was called correctly
    mock_session.get.assert_called_once_with(config_with_jwks.sasl_oauthbearer_jwks_endpoint_url)
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_fetch_jwks_non_200_status(config_with_jwks: Config) -> None:
    """Test that _fetch_jwks handles non-200 status codes."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    await authorizer.start(MagicMock())
    
    # Mock the aiohttp session with 404 response
    mock_response = MagicMock()
    mock_response.status = 404
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_response)
    
    authorizer._jwks_client._session = mock_session
    
    # Fetch JWKS should raise ValueError
    with pytest.raises(ValueError, match="Failed to fetch JWKS: HTTP 404"):
        await authorizer._jwks_client._fetch_jwks()
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_fetch_jwks_timeout(config_with_jwks: Config) -> None:
    """Test that _fetch_jwks handles timeouts."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    await authorizer.start(MagicMock())
    
    # Mock the aiohttp session to raise TimeoutError
    mock_session = MagicMock()
    mock_session.get = MagicMock(side_effect=asyncio.TimeoutError())
    
    authorizer._jwks_client._session = mock_session
    
    # Fetch JWKS should raise TimeoutError
    with pytest.raises(asyncio.TimeoutError):
        await authorizer._jwks_client._fetch_jwks()
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_fetch_jwks_network_error(config_with_jwks: Config) -> None:
    """Test that _fetch_jwks handles network errors."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    await authorizer.start(MagicMock())
    
    # Mock the aiohttp session to raise an exception
    mock_session = MagicMock()
    mock_session.get = MagicMock(side_effect=Exception("Network error"))
    
    authorizer._jwks_client._session = mock_session
    
    # Fetch JWKS should raise the exception
    with pytest.raises(Exception, match="Network error"):
        await authorizer._jwks_client._fetch_jwks()
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_caching_works(config_with_jwks: Config, mock_stats: StatsClient, sample_jwks: dict[str, Any]) -> None:
    """Test that caching works: a second call within the TTL period should not trigger a network request."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp response
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.json = AsyncMock(return_value=sample_jwks)
    mock_response.headers = {"Cache-Control": "max-age=3600"}
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    
    # Create a proper mock session
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_response)
    mock_session.close = AsyncMock()
    
    with patch("karapace.core.auth.ClientSession", return_value=mock_session):
        await authorizer.start(mock_stats)
    
    # First call should hit the network (from pre-warming)
    assert mock_session.get.call_count == 1
    
    # Second call should use cache
    result1 = await authorizer._jwks_client.get_jwks()
    assert result1 == sample_jwks
    assert mock_session.get.call_count == 1  # Still 1, no additional call
    
    # Third call should also use cache
    result2 = await authorizer._jwks_client.get_jwks()
    assert result2 == sample_jwks
    assert mock_session.get.call_count == 1  # Still 1
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_cache_expiry_triggers_refetch(config_with_jwks: Config, sample_jwks: dict[str, Any]) -> None:
    """Test that cache expiry triggers a new fetch."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp response
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.json = AsyncMock(return_value=sample_jwks)
    mock_response.headers = {"Cache-Control": "max-age=1"}  # Short TTL
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_response)
    mock_session.close = AsyncMock()
    
    with patch("karapace.core.auth.ClientSession", return_value=mock_session):
        await authorizer.start(MagicMock())
    
    # First call (pre-warming)
    assert mock_session.get.call_count == 1
    
    # Wait for cache to expire
    await asyncio.sleep(1.1)
    
    # Second call should trigger a new fetch
    result = await authorizer._jwks_client.get_jwks()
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
    
    await authorizer.start(MagicMock())
    
    # Mock the aiohttp session to always fail
    mock_session = MagicMock()
    mock_session.get = MagicMock(side_effect=Exception("Network error"))
    mock_session.close = AsyncMock()
    
    authorizer._jwks_client._session = mock_session
    
    # Make 3 failed requests to open the circuit
    for i in range(3):
        with pytest.raises(Exception):
            await authorizer._jwks_client.get_jwks()
    
    # Circuit should now be open
    with pytest.raises(CircuitBreakerError, match="Circuit breaker is OPEN"):
        await authorizer._jwks_client.get_jwks()
    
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
    
    await authorizer.start(MagicMock())
    
    # Mock the aiohttp session to fail then succeed
    call_count = 0
    
    def mock_get_with_context(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        
        if call_count <= 2:
            raise Exception("Network error")
        
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.json = AsyncMock(return_value=sample_jwks)
        mock_response.headers = {"Cache-Control": "max-age=3600"}
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)
        return mock_response
    
    mock_session = MagicMock()
    mock_session.get = mock_get_with_context
    mock_session.close = AsyncMock()
    
    authorizer._jwks_client._session = mock_session
    
    # Make 2 failed requests to open the circuit
    for i in range(2):
        with pytest.raises(Exception):
            await authorizer._jwks_client.get_jwks()
    
    # Circuit should be open
    with pytest.raises(CircuitBreakerError):
        await authorizer._jwks_client.get_jwks()
    
    # Wait for recovery timeout
    await asyncio.sleep(0.6)
    
    # Next request should succeed (circuit is now half-open)
    result = await authorizer._jwks_client.get_jwks()
    assert result == sample_jwks
    
    # Circuit should now be closed
    # Subsequent requests should succeed
    result2 = await authorizer._jwks_client.get_jwks()
    assert result2 == sample_jwks
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_single_flight_mechanism() -> None:
    """Test that multiple concurrent requests result in only one network call."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    sample_jwks = {"keys": [{"kty": "RSA"}]}
    
    authorizer = OIDCAuthorizer(config=config)
    await authorizer.start(MagicMock())
    
    call_count = 0
    
    def mock_get_with_delay(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        
        # Create a mock that simulates async behavior
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.json = AsyncMock(return_value=sample_jwks)
        mock_response.headers = {"Cache-Control": "max-age=1"}  # Short TTL for testing
        
        async def aenter_with_delay(*args, **kwargs):
            await asyncio.sleep(0.1)  # Simulate network delay
            return mock_response
        
        mock_response.__aenter__ = aenter_with_delay
        mock_response.__aexit__ = AsyncMock(return_value=None)
        return mock_response
    
    mock_session = MagicMock()
    mock_session.get = mock_get_with_delay
    mock_session.close = AsyncMock()
    
    # Clear the cache to force new fetches
    authorizer._jwks_client._jwks_cache = None
    authorizer._jwks_client._session = mock_session
    
    # Make multiple concurrent requests
    tasks = [authorizer._jwks_client.get_jwks() for _ in range(5)]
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
    await authorizer.start(MagicMock())
    
    call_count = 0
    
    def mock_get_with_failure(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        
        if call_count == 1:
            # First call fails
            raise Exception("Network error")
        
        # Second call succeeds
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.json = AsyncMock(return_value=sample_jwks)
        mock_response.headers = {"Cache-Control": "max-age=3600"}
        mock_response.__aenter__ = AsyncMock(return_value=mock_response)
        mock_response.__aexit__ = AsyncMock(return_value=None)
        return mock_response
    
    mock_session = MagicMock()
    mock_session.get = mock_get_with_failure
    mock_session.close = AsyncMock()
    
    authorizer._jwks_client._session = mock_session
    
    # First request should fail
    with pytest.raises(Exception, match="Network error"):
        await authorizer._jwks_client.get_jwks()
    
    assert call_count == 1
    
    # Second request should succeed (retry)
    result = await authorizer._jwks_client.get_jwks()
    assert result == sample_jwks
    assert call_count == 2
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_parse_cache_control() -> None:
    """Test parsing of Cache-Control header."""
    from karapace.core.jwks_client import JWKSClient
    from karapace.core.circuit_breaker import CircuitBreaker
    
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    authorizer = OIDCAuthorizer(config=config)
    await authorizer.start(MagicMock())
    
    # Test with max-age
    assert authorizer._jwks_client._parse_cache_control("max-age=7200") == 7200
    assert authorizer._jwks_client._parse_cache_control("public, max-age=3600") == 3600
    assert authorizer._jwks_client._parse_cache_control("max-age=1800, must-revalidate") == 1800
    
    # Test without max-age
    assert authorizer._jwks_client._parse_cache_control("public") == JWKSClient.DEFAULT_JWKS_TTL
    assert authorizer._jwks_client._parse_cache_control(None) == JWKSClient.DEFAULT_JWKS_TTL
    assert authorizer._jwks_client._parse_cache_control("") == JWKSClient.DEFAULT_JWKS_TTL
    
    # Test with invalid max-age
    assert authorizer._jwks_client._parse_cache_control("max-age=invalid") == JWKSClient.DEFAULT_JWKS_TTL
    assert authorizer._jwks_client._parse_cache_control("max-age=") == JWKSClient.DEFAULT_JWKS_TTL
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_start_prewarms_cache(config_with_jwks: Config, mock_stats: StatsClient, sample_jwks: dict[str, Any]) -> None:
    """Test that start() pre-warms the cache."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp response
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.json = AsyncMock(return_value=sample_jwks)
    mock_response.headers = {"Cache-Control": "max-age=3600"}
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_response)
    mock_session.close = AsyncMock()
    
    with patch("karapace.core.auth.ClientSession", return_value=mock_session):
        await authorizer.start(mock_stats)
    
    # Cache should be pre-warmed
    assert authorizer._jwks_client._jwks_cache == sample_jwks
    assert authorizer._jwks_client._jwks_cache_expiry is not None
    assert mock_session.get.call_count == 1
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_start_continues_on_prewarm_failure(config_with_jwks: Config, mock_stats: StatsClient) -> None:
    """Test that start() continues even if pre-warming fails."""
    authorizer = OIDCAuthorizer(config=config_with_jwks)
    
    # Mock the aiohttp session to fail
    mock_session = MagicMock()
    mock_session.get = MagicMock(side_effect=Exception("Network error"))
    mock_session.close = AsyncMock()
    
    with patch("karapace.core.auth.ClientSession", return_value=mock_session):
        # Should not raise an exception
        await authorizer.start(mock_stats)
    
    # Cache should not be populated (pre-warming failed)
    assert authorizer._jwks_client._jwks_cache is None
    # But the client should still be initialized
    assert authorizer._jwks_client is not None
    
    await authorizer.close()


# JWT Authentication tests


@pytest.fixture
def rsa_keys() -> tuple[Any, Any]:
    """Generate RSA key pair for testing."""
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.asymmetric import rsa
    
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


@pytest.fixture
def jwks_with_real_key(rsa_keys: tuple[Any, Any]) -> dict[str, Any]:
    """Create JWKS with a real RSA key."""
    from jwt.algorithms import RSAAlgorithm
    
    _, public_key = rsa_keys
    
    # Convert public key to JWK format
    jwk = RSAAlgorithm.to_jwk(public_key, as_dict=True)
    jwk["kid"] = "test-key-1"
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    
    return {"keys": [jwk]}


@pytest.fixture
def config_for_jwt_auth() -> Config:
    """Create config for JWT authentication testing."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    config.sasl_oauthbearer_expected_issuer = "https://issuer.example.com"
    config.sasl_oauthbearer_expected_audience = "my-audience"
    return config


def create_valid_token(
    rsa_keys: tuple[Any, Any],
    issuer: str = "https://issuer.example.com",
    audience: str = "my-audience",
    subject: str = "test-user",
    expiry_delta: int = 3600,
    kid: str = "test-key-1",
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Create a valid JWT token for testing."""
    import time
    
    private_key, _ = rsa_keys
    
    payload = {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "exp": int(time.time()) + expiry_delta,
        "iat": int(time.time()),
    }
    
    if extra_claims:
        payload.update(extra_claims)
    
    from jwt import encode as jwt_encode
    
    return jwt_encode(
        payload,
        private_key,
        algorithm="RS256",
        headers={"kid": kid}
    )


def test_authenticate_with_valid_token(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication with a valid token."""
    import asyncio
    import time
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a valid token
    token = create_valid_token(rsa_keys)
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user object
    assert user is not None
    assert user.username == "test-user"
    
    # Cleanup
    loop.run_until_complete(authorizer.close())


def test_authenticate_with_invalid_signature(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails with invalid signature."""
    import time
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.asymmetric import rsa
    from karapace.core.auth import AuthenticationError
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a different key pair (not in JWKS)
    different_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    different_public_key = different_private_key.public_key()
    
    # Create a token signed with the different key
    token = create_valid_token((different_private_key, different_public_key))
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="Invalid token signature"):
        authorizer.authenticate(username="", password=token)


def test_authenticate_with_incorrect_issuer(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails with incorrect issuer."""
    import time
    from karapace.core.auth import AuthenticationError
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with wrong issuer
    token = create_valid_token(rsa_keys, issuer="https://wrong-issuer.example.com")
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="Invalid token issuer"):
        authorizer.authenticate(username="", password=token)


def test_authenticate_with_incorrect_audience(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails with incorrect audience."""
    import time
    from karapace.core.auth import AuthenticationError
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with wrong audience
    token = create_valid_token(rsa_keys, audience="wrong-audience")
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="Invalid token audience"):
        authorizer.authenticate(username="", password=token)


def test_authenticate_with_expired_token(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails with expired token."""
    import time
    from karapace.core.auth import AuthenticationError
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create an expired token (negative expiry delta)
    token = create_valid_token(rsa_keys, expiry_delta=-100)
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="Token has expired"):
        authorizer.authenticate(username="", password=token)


def test_authenticate_with_unknown_key_id(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails with unknown key ID."""
    import time
    from karapace.core.auth import AuthenticationError
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with unknown kid
    token = create_valid_token(rsa_keys, kid="unknown-key-id")
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="Unknown signing key"):
        authorizer.authenticate(username="", password=token)


def test_authenticate_without_jwks_cache(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
) -> None:
    """Test authentication fails when JWKS cache is not available."""
    from karapace.core.auth import AuthenticationError
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    
    # JWKS cache is not set
    token = create_valid_token(rsa_keys)
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="JWKS cache is not available"):
        authorizer.authenticate(username="", password=token)


def test_authenticate_with_malformed_token(
    config_for_jwt_auth: Config,
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails with malformed token."""
    import time
    from karapace.core.auth import AuthenticationError
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Use a malformed token
    token = "not.a.valid.jwt.token"
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="Invalid token format"):
        authorizer.authenticate(username="", password=token)


def test_authenticate_with_missing_kid_in_header(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails when token header is missing kid."""
    import time
    from karapace.core.auth import AuthenticationError
    from jwt import encode as jwt_encode
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    private_key, _ = rsa_keys
    
    payload = {
        "iss": "https://issuer.example.com",
        "aud": "my-audience",
        "sub": "test-user",
        "exp": int(time.time()) + 3600,
    }
    
    # Create token without kid in header
    token = jwt_encode(
        payload,
        private_key,
        algorithm="RS256",
        headers={}  # No kid
    )
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="Token missing key ID"):
        authorizer.authenticate(username="", password=token)


def test_authenticate_with_missing_subject_claim(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails when token is missing subject claim."""
    import time
    from karapace.core.auth import AuthenticationError
    from jwt import encode as jwt_encode
    
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token without 'sub' claim (will fail validation)
    # The jwt.decode will raise MissingRequiredClaimError for 'sub'
    
    private_key, _ = rsa_keys
    
    payload = {
        "iss": "https://issuer.example.com",
        "aud": "my-audience",
        # Missing "sub" claim
        "exp": int(time.time()) + 3600,
    }
    
    token = jwt_encode(
        payload,
        private_key,
        algorithm="RS256",
        headers={"kid": "test-key-1"}
    )
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="Token missing required claim"):
        authorizer.authenticate(username="", password=token)


# Role extraction tests


def test_authenticate_extracts_roles_from_list(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate extracts roles from token when they are in a list."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "roles"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with roles as a list
    token = create_valid_token(
        rsa_keys,
        extra_claims={"roles": ["admin", "user", "viewer"]}
    )
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has roles
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == ["admin", "user", "viewer"]


def test_authenticate_extracts_roles_from_nested_path(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate extracts roles from nested token claims using JMESPath."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "resource_access.karapace.roles"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with nested roles (Keycloak-style)
    token = create_valid_token(
        rsa_keys,
        extra_claims={
            "resource_access": {
                "karapace": {
                    "roles": ["karapace-admin", "karapace-writer"]
                }
            }
        }
    )
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has roles
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == ["karapace-admin", "karapace-writer"]


def test_authenticate_extracts_single_role_as_string(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate handles a single role as a string."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "role"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with a single role as string
    token = create_valid_token(
        rsa_keys,
        extra_claims={"role": "admin"}
    )
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has role
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == ["admin"]


def test_authenticate_handles_missing_roles_claim(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate handles missing roles claim gracefully."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "roles"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token without roles claim
    token = create_valid_token(rsa_keys)
    
    # Authenticate should succeed but with empty roles
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has no roles
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == []


def test_authenticate_handles_invalid_roles_format(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate handles invalid roles format (not list or string)."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "roles"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with roles as a number (invalid)
    token = create_valid_token(
        rsa_keys,
        extra_claims={"roles": 123}
    )
    
    # Authenticate should succeed but with empty roles
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has no roles
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == []


def test_authenticate_filters_non_string_roles(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate filters out non-string values from roles list."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "roles"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with mixed types in roles list
    token = create_valid_token(
        rsa_keys,
        extra_claims={"roles": ["admin", 123, "user", None, "viewer"]}
    )
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify only string roles are kept
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == ["admin", "user", "viewer"]


def test_authenticate_without_roles_claim_path_configured(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate works when roles claim path is not configured."""
    import time
    
    # Don't configure roles claim path
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = None
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with roles
    token = create_valid_token(
        rsa_keys,
        extra_claims={"roles": ["admin", "user"]}
    )
    
    # Authenticate should succeed but without extracting roles
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has no roles
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == []


def test_authenticate_handles_invalid_jmespath_expression(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate handles invalid JMESPath expression gracefully."""
    import time
    
    # Use an invalid JMESPath expression
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "roles[invalid"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with roles
    token = create_valid_token(
        rsa_keys,
        extra_claims={"roles": ["admin"]}
    )
    
    # Authenticate should succeed but with empty roles
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has no roles
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == []


# Authorization tests with roles


@pytest.mark.asyncio
async def test_check_authorization_with_sufficient_permissions() -> None:
    """Test authorization succeeds when user has sufficient permissions."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*", "write:*"]},
            {"role": "viewer", "permissions": ["read:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with admin role
        user = User(
            username="test-user",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["admin"]
        )
        
        # Check authorization for read operation
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test-subject") is True
        
        # Check authorization for write operation
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test-subject") is True
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_insufficient_permissions() -> None:
    """Test authorization fails when user has insufficient permissions."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "viewer", "permissions": ["read:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with viewer role
        user = User(
            username="test-user",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["viewer"]
        )
        
        # Check authorization for read operation (should succeed)
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test-subject") is True
        
        # Check authorization for write operation (should fail)
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test-subject") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_no_permissions() -> None:
    """Test authorization fails when user has no permissions."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*", "write:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with no roles
        user = User(
            username="test-user",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=[]
        )
        
        # Check authorization should fail
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test-subject") is False
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test-subject") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_unmapped_role() -> None:
    """Test authorization when user has a role not in the auth file mappings."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*", "write:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with an unmapped role
        user = User(
            username="test-user",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["unknown-role"]
        )
        
        # Check authorization should fail
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test-subject") is False
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test-subject") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_without_role_mappings() -> None:
    """Test authorization when auth file doesn't contain OIDC role mappings."""
    auth_data = {
        "users": [],
        "permissions": [],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with roles
        user = User(
            username="test-user",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["admin"]
        )
        
        # Check authorization should fail (no role mappings configured)
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test-subject") is False
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test-subject") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_resource_patterns() -> None:
    """Test authorization with different resource patterns."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "subject-admin", "permissions": ["write:Subject:*"]},
            {"role": "config-reader", "permissions": ["read:Config:*"]},
            {"role": "specific-writer", "permissions": ["write:Subject:my-subject"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Test subject-admin role
        user1 = User(
            username="user1",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["subject-admin"]
        )
        assert authorizer.check_authorization(user1, Operation.Write, "Subject:any-subject") is True
        assert authorizer.check_authorization(user1, Operation.Read, "Subject:any-subject") is True
        assert authorizer.check_authorization(user1, Operation.Read, "Config:any-config") is False
        
        # Test config-reader role
        user2 = User(
            username="user2",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["config-reader"]
        )
        assert authorizer.check_authorization(user2, Operation.Read, "Config:any-config") is True
        assert authorizer.check_authorization(user2, Operation.Write, "Config:any-config") is False
        assert authorizer.check_authorization(user2, Operation.Read, "Subject:any-subject") is False
        
        # Test specific-writer role
        user3 = User(
            username="user3",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["specific-writer"]
        )
        assert authorizer.check_authorization(user3, Operation.Write, "Subject:my-subject") is True
        assert authorizer.check_authorization(user3, Operation.Read, "Subject:my-subject") is True
        assert authorizer.check_authorization(user3, Operation.Write, "Subject:other-subject") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_any_with_roles() -> None:
    """Test check_authorization_any with roles."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["write:Subject:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with admin role
        user = User(
            username="test-user",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["admin"]
        )
        
        # Check authorization for any resource in the list
        assert authorizer.check_authorization_any(
            user,
            Operation.Write,
            ["Config:test", "Subject:test", "Unknown:test"]
        ) is True
        
        # Check authorization when no resource matches
        assert authorizer.check_authorization_any(
            user,
            Operation.Write,
            ["Config:test", "Unknown:test"]
        ) is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_multiple_roles() -> None:
    """Test authorization when user has multiple roles."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "reader", "permissions": ["read:Subject:*"]},
            {"role": "writer", "permissions": ["write:Config:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with multiple roles
        user = User(
            username="test-user",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["reader", "writer"]
        )
        
        # User should have permissions from both roles
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test") is True
        assert authorizer.check_authorization(user, Operation.Write, "Config:test") is True
        assert authorizer.check_authorization(user, Operation.Read, "Config:test") is True  # Write implies Read
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)

def test_authenticate_extracts_roles_from_list(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate extracts roles from token when they are in a list."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "roles"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with roles claim
    token = create_valid_token(rsa_keys, extra_claims={"roles": ["admin", "user"]})
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify roles were extracted
    assert user is not None
    assert user.roles == ["admin", "user"]


def test_authenticate_extracts_roles_from_string(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate extracts roles from token when they are a single string."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "role"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with a single role as string
    token = create_valid_token(rsa_keys, extra_claims={"role": "admin"})
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify role was extracted
    assert user is not None
    assert user.roles == ["admin"]


def test_authenticate_extracts_nested_roles(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate extracts roles from nested token claims using JMESPath."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "resource_access.karapace.roles"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with nested roles claim (Keycloak-style)
    token = create_valid_token(
        rsa_keys,
        extra_claims={
            "resource_access": {
                "karapace": {
                    "roles": ["admin", "writer"]
                }
            }
        }
    )
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify roles were extracted
    assert user is not None
    assert user.roles == ["admin", "writer"]


def test_authenticate_handles_missing_roles_claim(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate handles missing roles claim gracefully."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "roles"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token without roles claim
    token = create_valid_token(rsa_keys)
    
    # Authenticate should still succeed
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has no roles
    assert user is not None
    assert user.roles == []


def test_authenticate_handles_invalid_roles_format(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate handles invalid roles format gracefully."""
    import time
    
    config_for_jwt_auth.sasl_oauthbearer_roles_claim_path = "roles"
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with invalid roles format (number)
    token = create_valid_token(rsa_keys, extra_claims={"roles": 123})
    
    # Authenticate should still succeed
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has no roles
    assert user is not None
    assert user.roles == []


def test_authenticate_without_roles_claim_path(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate works when roles_claim_path is not configured."""
    import time
    
    # Don't set roles_claim_path
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    # Initialize components
    asyncio.run(authorizer.start(MagicMock()))
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_client._jwks_cache = jwks_with_real_key
    authorizer._jwks_client._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with roles claim
    token = create_valid_token(rsa_keys, extra_claims={"roles": ["admin"]})
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify no roles were extracted
    assert user is not None
    assert user.roles == []


# Authorization tests


@pytest.mark.asyncio
async def test_check_authorization_with_sufficient_permissions() -> None:
    """Test authorization succeeds when user has sufficient permissions."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*", "write:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with admin role
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["admin"]
        )
        
        # Check authorization for read
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test") is True
        
        # Check authorization for write
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test") is True
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_insufficient_permissions() -> None:
    """Test authorization fails when user has insufficient permissions."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "reader", "permissions": ["read:Subject:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with reader role
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["reader"]
        )
        
        # Check authorization for read (should succeed)
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test") is True
        
        # Check authorization for write (should fail)
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_no_permissions() -> None:
    """Test authorization fails when user has no permissions."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with no roles
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=[]
        )
        
        # Check authorization (should fail)
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_unmapped_role() -> None:
    """Test authorization when user has a role not in the auth file."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with unmapped role
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["unknown-role"]
        )
        
        # Check authorization (should fail)
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_without_role_mappings() -> None:
    """Test authorization when auth file doesn't contain OIDC role mappings."""
    auth_data = {
        "users": [],
        "permissions": [],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with roles
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["admin"]
        )
        
        # Check authorization (should fail due to no role mappings)
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_pattern_matching() -> None:
    """Test authorization with various resource patterns."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["read:Subject:*", "write:Subject:test-*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with admin role
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["admin"]
        )
        
        # Test wildcard matching for read
        assert authorizer.check_authorization(user, Operation.Read, "Subject:anything") is True
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test") is True
        
        # Test prefix matching for write
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test-1") is True
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test-abc") is True
        assert authorizer.check_authorization(user, Operation.Write, "Subject:other") is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_any_with_multiple_resources() -> None:
    """Test check_authorization_any with multiple resources."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "reader", "permissions": ["read:Subject:allowed"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with reader role
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["reader"]
        )
        
        # Test with one allowed resource
        assert authorizer.check_authorization_any(
            user,
            Operation.Read,
            ["Subject:denied", "Subject:allowed", "Subject:other"]
        ) is True
        
        # Test with no allowed resources
        assert authorizer.check_authorization_any(
            user,
            Operation.Read,
            ["Subject:denied", "Subject:other"]
        ) is False
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_admin_permission() -> None:
    """Test that admin permission grants all operations."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["admin:*"]},
        ],
    }
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        config = Config()
        authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
        await authorizer.start(MagicMock())
        
        # Create a user with admin role
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash="",
            roles=["admin"]
        )
        
        # Admin should be able to read
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test") is True
        
        # Admin should be able to write
        assert authorizer.check_authorization(user, Operation.Write, "Subject:test") is True
        
        await authorizer.close()
    finally:
        import os
        os.unlink(auth_file)


@pytest.mark.asyncio
async def test_check_authorization_with_null_user() -> None:
    """Test that authorization fails with null user."""
    config = Config()
    authorizer = OIDCAuthorizer(config=config)
    
    # Check authorization with None user (should fail)
    assert authorizer.check_authorization(None, Operation.Read, "Subject:test") is False


def test_get_authorizer_returns_oidc_when_configured() -> None:
    """Test that get_authorizer returns OIDCAuthorizer when JWKS endpoint is configured."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://issuer.example.com/jwks"
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump({"users": {}, "permissions": []}, f)
        auth_file = f.name
    
    try:
        http_authorizer = HTTPAuthorizer(auth_file=auth_file)
        no_auth_authorizer = NoAuthAndAuthz()
        oidc_authorizer = OIDCAuthorizer(config=config)
        
        result = get_authorizer(
            config=config,
            http_authorizer=http_authorizer,
            no_auth_authorizer=no_auth_authorizer,
            oidc_authorizer=oidc_authorizer,
        )
        
        assert result is oidc_authorizer
    finally:
        import os
        os.unlink(auth_file)


def test_get_authorizer_returns_http_when_auth_file_configured() -> None:
    """Test that get_authorizer returns HTTPAuthorizer when auth file is configured but not OIDC."""
    config = Config()
    config.registry_authfile = "tests/integration/config/karapace.auth.json"
    
    http_authorizer = HTTPAuthorizer(auth_file=config.registry_authfile)
    no_auth_authorizer = NoAuthAndAuthz()
    oidc_authorizer = OIDCAuthorizer(config=config)
    
    result = get_authorizer(
        config=config,
        http_authorizer=http_authorizer,
        no_auth_authorizer=no_auth_authorizer,
        oidc_authorizer=oidc_authorizer,
    )
    
    assert result is http_authorizer


def test_get_authorizer_returns_no_auth_when_nothing_configured() -> None:
    """Test that get_authorizer returns NoAuthAndAuthz when neither OIDC nor auth file is configured."""
    config = Config()
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump({"users": {}, "permissions": []}, f)
        auth_file = f.name
    
    try:
        http_authorizer = HTTPAuthorizer(auth_file=auth_file)
        no_auth_authorizer = NoAuthAndAuthz()
        oidc_authorizer = OIDCAuthorizer(config=config)
        
        result = get_authorizer(
            config=config,
            http_authorizer=http_authorizer,
            no_auth_authorizer=no_auth_authorizer,
            oidc_authorizer=oidc_authorizer,
        )
        
        assert result is no_auth_authorizer
    finally:
        import os
        os.unlink(auth_file)


def test_get_authorizer_oidc_takes_precedence_over_http() -> None:
    """Test that OIDC authorizer takes precedence when both OIDC and auth file are configured."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://issuer.example.com/jwks"
    config.registry_authfile = "tests/integration/config/karapace.auth.json"
    
    http_authorizer = HTTPAuthorizer(auth_file=config.registry_authfile)
    no_auth_authorizer = NoAuthAndAuthz()
    oidc_authorizer = OIDCAuthorizer(config=config)
    
    result = get_authorizer(
        config=config,
        http_authorizer=http_authorizer,
        no_auth_authorizer=no_auth_authorizer,
        oidc_authorizer=oidc_authorizer,
    )
    
    assert result is oidc_authorizer


def test_oidc_auth_metrics_initialization() -> None:
    """Test OIDCAuthMetrics initialization."""
    mock_meter = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=MagicMock())
    mock_meter.create_histogram = MagicMock(return_value=MagicMock())
    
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
async def test_oidc_authorizer_metrics_jwks_cache_hit() -> None:
    """Test that JWKS cache hit is recorded in metrics."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    await authorizer.start(MagicMock())
    
    # Pre-populate cache
    authorizer._jwks_client._jwks_cache = {"keys": []}
    authorizer._jwks_client._jwks_cache_expiry = 9999999999.0  # Far future
    
    # Call method that checks cache
    result = await authorizer._jwks_client.get_jwks()
    
    # Verify cache hit was recorded
    assert result == {"keys": []}
    mock_counter.add.assert_called_with(1, {"result": "hit"})
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_oidc_authorizer_metrics_jwks_cache_miss() -> None:
    """Test that JWKS cache miss is recorded in metrics."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    await authorizer.start(MagicMock())
    
    # Mock session and response
    mock_response = AsyncMock()
    mock_response.status = 200
    mock_response.json = AsyncMock(return_value={"keys": []})
    mock_response.headers = {"Cache-Control": "max-age=3600"}
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_response)
    authorizer._jwks_client._session = mock_session
    
    # Call method with empty cache
    await authorizer._jwks_client.get_jwks()
    
    # Verify cache miss and fetch success were recorded
    calls = [call[0] for call in mock_counter.add.call_args_list]
    assert (1, {"result": "miss"}) in calls
    assert (1, {"result": "success"}) in calls
    
    await authorizer.close()


@pytest.mark.asyncio
async def test_oidc_authorizer_metrics_jwks_fetch_failure() -> None:
    """Test that JWKS fetch failure is recorded in metrics."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    
    # Mock session with failed response
    mock_response = AsyncMock()
    mock_response.status = 500
    mock_response.__aenter__ = AsyncMock(return_value=mock_response)
    mock_response.__aexit__ = AsyncMock(return_value=None)
    
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_response)
    authorizer._session = mock_session
    
    # Call method and expect failure
    with pytest.raises(ValueError):
        await authorizer._fetch_jwks()
    
    # Verify fetch failure was recorded
    mock_counter.add.assert_called_with(1, {"result": "failure"})


def test_oidc_authorizer_metrics_token_validation_success() -> None:
    """Test that successful token validation is recorded in metrics."""
    config = Config()
    config.sasl_oauthbearer_expected_issuer = "https://issuer.example.com"
    config.sasl_oauthbearer_expected_audience = "my-audience"
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    
    # Mock JWKS cache
    authorizer._jwks_cache = {
        "keys": [
            {
                "kty": "RSA",
                "kid": "test-key-id",
                "use": "sig",
                "n": "test-n",
                "e": "AQAB"
            }
        ]
    }
    
    # Mock JWT decoding
    with patch("karapace.core.oidc_token_validator.PyJWKSet") as mock_jwks_class, \
         patch("karapace.core.oidc_token_validator.get_unverified_header") as mock_get_header, \
         patch("karapace.core.oidc_token_validator.jwt_decode") as mock_jwt_decode:
        
        mock_jwks = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = "test-key"
        mock_jwks.__getitem__ = MagicMock(return_value=mock_signing_key)
        mock_jwks_class.from_dict = MagicMock(return_value=mock_jwks)
        
        mock_get_header.return_value = {"kid": "test-key-id"}
        mock_jwt_decode.return_value = {
            "sub": "test-user",
            "iss": "https://issuer.example.com",
            "aud": "my-audience",
        }
        
        # Call authenticate
        user = authorizer.authenticate(username="", password="test-token")
        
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


def test_oidc_authorizer_metrics_token_validation_failure_missing_kid() -> None:
    """Test that token validation failure (missing kid) is recorded in metrics."""
    config = Config()
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    
    # Mock JWKS cache
    authorizer._jwks_cache = {"keys": []}
    
    # Mock JWT header without kid
    with patch("karapace.core.oidc_token_validator.PyJWKSet"), \
         patch("karapace.core.oidc_token_validator.get_unverified_header") as mock_get_header:
        
        mock_get_header.return_value = {}  # No kid
        
        # Call authenticate and expect failure
        from karapace.core.auth import AuthenticationError
        with pytest.raises(AuthenticationError):
            authorizer.authenticate(username="", password="test-token")
        
        # Verify metrics were recorded
        calls = [call[0] for call in mock_counter.add.call_args_list]
        assert (1, {"result": "failure", "failure_reason": "missing_kid"}) in calls
        
        # Verify duration was recorded
        assert mock_histogram.record.called


def test_oidc_authorizer_metrics_token_validation_failure_expired() -> None:
    """Test that token validation failure (expired) is recorded in metrics."""
    config = Config()
    config.sasl_oauthbearer_expected_issuer = "https://issuer.example.com"
    config.sasl_oauthbearer_expected_audience = "my-audience"
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    
    # Mock JWKS cache
    authorizer._jwks_cache = {"keys": [{"kid": "test-key-id"}]}
    
    # Mock JWT decoding to raise ExpiredSignatureError
    from jwt.exceptions import ExpiredSignatureError
    with patch("karapace.core.oidc_token_validator.PyJWKSet") as mock_jwks_class, \
         patch("karapace.core.oidc_token_validator.get_unverified_header") as mock_get_header, \
         patch("karapace.core.oidc_token_validator.jwt_decode") as mock_jwt_decode:
        
        mock_jwks = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = "test-key"
        mock_jwks.__getitem__ = MagicMock(return_value=mock_signing_key)
        mock_jwks_class.from_dict = MagicMock(return_value=mock_jwks)
        
        mock_get_header.return_value = {"kid": "test-key-id"}
        mock_jwt_decode.side_effect = ExpiredSignatureError("Token expired")
        
        # Call authenticate and expect failure
        from karapace.core.auth import AuthenticationError
        with pytest.raises(AuthenticationError):
            authorizer.authenticate(username="", password="test-token")
        
        # Verify metrics were recorded
        calls = [call[0] for call in mock_counter.add.call_args_list]
        assert (1, {"result": "failure", "failure_reason": "expired"}) in calls


def test_oidc_authorizer_metrics_authorization_granted() -> None:
    """Test that authorization granted is recorded in metrics."""
    config = Config()
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    
    # Set up role mappings
    authorizer._oidc_role_mappings = {
        "admin": ["read:*", "write:*"]
    }
    
    # Create user with admin role
    user = User(
        username="test-user",
        algorithm=HashAlgorithm.SHA256,
        salt="",
        password_hash="",
        roles=["admin"]
    )
    
    # Check authorization
    result = authorizer.check_authorization(user, Operation.Read, "Subject:test")
    
    # Verify authorization was granted
    assert result is True
    
    # Verify metrics were recorded
    mock_counter.add.assert_called_with(1, {"result": "granted"})


def test_oidc_authorizer_metrics_authorization_denied_no_user() -> None:
    """Test that authorization denied (no user) is recorded in metrics."""
    config = Config()
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    
    # Check authorization with no user
    result = authorizer.check_authorization(None, Operation.Read, "Subject:test")
    
    # Verify authorization was denied
    assert result is False
    
    # Verify metrics were recorded
    mock_counter.add.assert_called_with(1, {"result": "denied", "reason": "no_user"})


def test_oidc_authorizer_metrics_authorization_denied_no_roles() -> None:
    """Test that authorization denied (no roles) is recorded in metrics."""
    config = Config()
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    
    # Set up role mappings
    authorizer._oidc_role_mappings = {"admin": ["read:*"]}
    
    # Create user with no roles
    user = User(
        username="test-user",
        algorithm=HashAlgorithm.SHA256,
        salt="",
        password_hash="",
        roles=[]
    )
    
    # Check authorization
    result = authorizer.check_authorization(user, Operation.Read, "Subject:test")
    
    # Verify authorization was denied
    assert result is False
    
    # Verify metrics were recorded
    mock_counter.add.assert_called_with(1, {"result": "denied", "reason": "no_roles"})


def test_oidc_authorizer_metrics_authorization_denied_no_matching_permission() -> None:
    """Test that authorization denied (no matching permission) is recorded in metrics."""
    config = Config()
    
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    
    metrics = OIDCAuthMetrics(meter=mock_meter)
    authorizer = OIDCAuthorizer(config=config, metrics=metrics)
    
    # Set up role mappings
    authorizer._oidc_role_mappings = {
        "reader": ["read:Subject:allowed"]
    }
    
    # Create user with reader role
    user = User(
        username="test-user",
        algorithm=HashAlgorithm.SHA256,
        salt="",
        password_hash="",
        roles=["reader"]
    )
    
    # Check authorization for a different resource
    result = authorizer.check_authorization(user, Operation.Read, "Subject:denied")
    
    # Verify authorization was denied
    assert result is False
    
    # Verify metrics were recorded
    mock_counter.add.assert_called_with(1, {"result": "denied", "reason": "no_matching_permission"})
