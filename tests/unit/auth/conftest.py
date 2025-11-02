"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

Shared fixtures and helpers for OIDC authentication tests.
"""

import json
import pytest
import tempfile

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import encode as jwt_encode
from jwt.algorithms import RSAAlgorithm
from karapace.core.auth import HashAlgorithm, OIDCAuthMetrics, OIDCAuthorizer, User
from karapace.core.config import Config
from karapace.core.stats import StatsClient
from typing import Any
from unittest.mock import MagicMock


@pytest.fixture
def mock_stats() -> StatsClient:
    """Create a mock StatsClient for testing."""
    return MagicMock(spec=StatsClient)


@pytest.fixture
def rsa_keys() -> tuple[Any, Any]:
    """Generate RSA key pair for JWT testing."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


@pytest.fixture
def jwks_with_real_key(rsa_keys: tuple[Any, Any]) -> dict[str, Any]:
    """Create JWKS with a real RSA key for testing."""
    _, public_key = rsa_keys
    
    # Convert public key to JWK format
    jwk = RSAAlgorithm.to_jwk(public_key, as_dict=True)
    jwk["kid"] = "test-key-1"
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    
    return {"keys": [jwk]}


@pytest.fixture
def sample_jwks() -> dict[str, Any]:
    """Sample JWKS data for testing (minimal structure)."""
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


@pytest.fixture
def config_with_jwks() -> Config:
    """Create a config with JWKS endpoint configured."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    config.sasl_oauthbearer_expected_issuer = "https://issuer.example.com"
    config.sasl_oauthbearer_expected_audience = "my-audience"
    return config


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
    kid: str | None = "test-key-1",
    extra_claims: dict[str, Any] | None = None,
    username: str | None = None,
) -> str:
    """Create a valid JWT token for testing.
    
    Args:
        rsa_keys: RSA private/public key pair
        issuer: Token issuer
        audience: Token audience
        subject: Token subject (username)
        expiry_delta: Seconds until expiration (can be negative for expired tokens)
        kid: Key ID in token header (None to omit kid)
        extra_claims: Additional claims to include in token
        username: Alias for subject (for backward compatibility)
    
    Returns:
        Encoded JWT token string
    """
    import time
    
    private_key, _ = rsa_keys
    
    # Support both username and subject parameters
    actual_subject = username if username else subject
    
    payload = {
        "iss": issuer,
        "aud": audience,
        "sub": actual_subject,
        "exp": int(time.time()) + expiry_delta,
        "iat": int(time.time()),
    }
    
    if extra_claims:
        payload.update(extra_claims)
    
    headers = {"kid": kid} if kid is not None else {}
    
    return jwt_encode(
        payload,
        private_key,
        algorithm="RS256",
        headers=headers
    )


def create_temp_auth_file(auth_data: dict[str, Any]) -> str:
    """Create a temporary auth file with the given data.
    
    Args:
        auth_data: Auth file content as dictionary
    
    Returns:
        Path to the temporary file (caller should delete after use)
    """
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        return f.name


@pytest.fixture
def mock_metrics_setup() -> tuple[MagicMock, MagicMock, MagicMock]:
    """Create mock meter with counter and histogram for metrics testing.
    
    Returns:
        Tuple of (mock_meter, mock_counter, mock_histogram)
    """
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    return mock_meter, mock_counter, mock_histogram


@pytest.fixture
def oidc_metrics(mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]) -> OIDCAuthMetrics:
    """Create OIDCAuthMetrics with mock meter."""
    mock_meter, _, _ = mock_metrics_setup
    return OIDCAuthMetrics(meter=mock_meter)


@pytest.fixture
def oidc_authorizer_with_metrics(
    config_with_jwks: Config,
    mock_metrics_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> OIDCAuthorizer:
    """Create OIDCAuthorizer with config and mocked metrics."""
    mock_meter, _, _ = mock_metrics_setup
    metrics = OIDCAuthMetrics(meter=mock_meter)
    return OIDCAuthorizer(config=config_with_jwks, metrics=metrics)


def create_test_user(username: str = "test-user", roles: list[str] | None = None) -> User:
    """Create a test user with default values."""
    return User(
        username=username,
        algorithm=HashAlgorithm.SHA256,
        salt="",
        password_hash="",
        roles=roles or []
    )


@pytest.fixture
def oidc_authorizer_with_auth_file():
    """Context fixture for creating OIDCAuthorizer with auth file and cleanup."""
    import contextlib
    import os
    from karapace.core.auth import OIDCAuthorizer
    from unittest.mock import MagicMock
    
    @contextlib.asynccontextmanager
    async def _create_authorizer(auth_data: dict[str, Any]):
        """Create and manage OIDCAuthorizer lifecycle."""
        auth_file = create_temp_auth_file(auth_data)
        try:
            config = Config()
            authorizer = OIDCAuthorizer(config=config, auth_file=auth_file)
            await authorizer.start(MagicMock())
            yield authorizer
            await authorizer.close()
        finally:
            if os.path.exists(auth_file):
                os.unlink(auth_file)
    
    return _create_authorizer

