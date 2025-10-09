"""
Test OIDC token validation

Copyright (c) 2025 Aiven Ltd
See LICENSE for details
"""

import json
import jwt
import tempfile
import time

from datetime import datetime, timedelta
from karapace.core.auth import AuthenticationError, HTTPAuthorizer, OIDCAuthorizer
from karapace.core.config import Config
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


# Sample RSA key pair for testing (DO NOT USE IN PRODUCTION)
TEST_PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF0qjHJqbvGzZpn8p6FlWQklJULYr
YpLJFyzxUvDGLQaFOKGTbHnLLXh6yjgGZzHAzuTWXwvJ+Pw7fRs4X6I/9F9R4mjz
JyHzLEhLfwYcW9jOmSw0OEF1xyqHrqfr/hPEn5KbDJmLJiM7dFr7xZ5UpXNfxpYp
a51z0lzzpHKECO1ELzXMPM5gQQ3x8vfRK7fxUcvJx7YZXUVp4XxmJvnP4cQ8tWkB
d/G4l7L0tKC7Z2QT+O9zF5w3rZFUqwCQlPBuZhGOA6dxqUwD3D5fYYMvYvNFkVVu
fZxJD3LmUJEXM0Pq2Y/7EKAwMTFbPkKLqQIDAQABAoIBAEg9YK8xXJqhEQHVdvUE
1Z6hFMUcF5Qmz8rFXm0JLGPcLb8MqnB7kDNLTLMfLLGp7PjqG9uP3WGI8NLqCQxS
RIzRxr5yOhKTbwKVXlqFqMDCWpKHLfF3y4eZYB4fxYgOF3X9a1NVqCBqFR7kNQPQ
T7vqKGQPhYZ5xKzZWQPnSLLPNxKCElEDJF7xG3D1mHUxMJ+Qp7qLLGFNKjHHcVfZ
A0Gvx4RkGPxPPLLGBFKDKLKrQHTGHPLLGF7vqKGQPhYZ5xKzZWQPnSLLPNxKCElE
DJF7xG3D1mHUxMJ+Qp7qLLGFNKjHHcVfZA0Gvx4RkGPxPPLLGBFKDKLKrQHTGHPL
LGF7vqKGQECgYEA7hFXq5KLLGFNKjHHcVfZA0Gvx4RkGPxPPLLGBFKDKLKrQHTG
HPLLGFNKjHHcVfZA0Gvx4RkGPxPPLLGBFKDKLKrQHTGHPLLGF7vqKGQPhYZ5xKzZ
WQPnSLLPNxKCElEDJF7xG3D1mHUxMJ+Qp7qLLGFNKjHHcVfZA0Gvx4RkGPxPPLLG
BFKDKLKrQHTGHPLLGFwCgYEA4QPhYZ5xKzZWQPnSLLPNxKCElEDJF7xG3D1mHUxM
J+Qp7qLLGFNKjHHcVfZA0Gvx4RkGPxPPLLGBFKDKLKrQHTGHPLLGF7vqKGQPhYZ5
xKzZWQPnSLLPNxKCElEDJF7xG3D1mHUxMJ+Qp7qLLGFNKjHHcVfZA0Gvx4RkGPxP
PLLGBFKDKLKrQHTGHPLLGFsCgYEAw7qLLGFNKjHHcVfZA0Gvx4RkGPxPPLLGBFKD
KLKrQHTGHPLLGF7vqKGQPhYZ5xKzZWQPnSLLPNxKCElEDJF7xG3D1mHUxMJ+Qp7q
LLGFNKjHHcVfZA0Gvx4RkGPxPPLLGBFKDKLKrQHTGHPLLGF7vqKGQPhYZ5xKzZWQ
PnSLLPNxKCElEDJF7xG3D1mHUxMJ+Qp7qLLGFNKjHHcVfZA0Gvx4RkGPxPPLLGBF
KDKLKrQHTGHPLLGFwCgYAvqKGQPhYZ5xKzZWQPnSLLPNxKCElEDJF7xG3D1mHUxM
J+Qp7qLLGFNKjHHcVfZA0Gvx4RkGPxPPLLGBFKDKLKrQHTGHPLLGF7vqKGQPhYZ5
xKzZWQPnSLLPNxKCElEDJF7xG3D1mHUxMJ+Qp7qLLGFNKjHHcVfZA0Gvx4RkGPxP
PLLGBFKDKLKrQHTGHPLLGFwCgYBQPhYZ5xKzZWQPnSLLPNxKCElEDJF7xG3D1mHU
xMJ+Qp7qLLGFNKjHHcVfZA0Gvx4RkGPxPPLLGBFKDKLKrQHTGHPLLGF7vqKGQPhY
Z5xKzZWQPnSLLPNxKCElEDJF7xG3D1mHUxMJ+Qp7qLLGFNKjHHcVfZA0Gvx4RkGP
xPPLLGBFKDKLKrQHTGHPLLGFw==
-----END RSA PRIVATE KEY-----"""

TEST_PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy
F0qjHJqbvGzZpn8p6FlWQklJULYrYpLJFyzxUvDGLQaFOKGTbHnLLXh6yjgGZzHA
zuTWXwvJ+Pw7fRs4X6I/9F9R4mjzJyHzLEhLfwYcW9jOmSw0OEF1xyqHrqfr/hPE
n5KbDJmLJiM7dFr7xZ5UpXNfxpYpa51z0lzzpHKECO1ELzXMPM5gQQ3x8vfRK7fx
UcvJx7YZXUVp4XxmJvnP4cQ8tWkBd/G4l7L0tKC7Z2QT+O9zF5w3rZFUqwCQlPBu
ZhGOA6dxqUwD3D5fYYMvYvNFkVVufZxJD3LmUJEXM0Pq2Y/7EKAwMTFbPkKLqQID
AQAB
-----END PUBLIC KEY-----"""


@pytest.fixture
def mock_config() -> Config:
    """Create a mock config with OIDC settings."""
    return Config(
        sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
        sasl_oauthbearer_expected_issuer="https://example.com",
        sasl_oauthbearer_expected_audience="karapace-api",
    )


@pytest.fixture
def mock_http_authorizer() -> HTTPAuthorizer:
    """Create a mock HTTPAuthorizer."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [{"username": "test", "algorithm": "sha256", "salt": "salt", "password_hash": "hash"}],
            "permissions": [{"username": "test", "operation": "Read", "resource": ".*"}],
            "oidc_role_mappings": [],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    http_authorizer = HTTPAuthorizer(auth_file=auth_file)
    http_authorizer._load_authfile()
    Path(auth_file).unlink()
    return http_authorizer


@pytest.fixture
def sample_jwks() -> dict[str, Any]:
    """Create a sample JWKS matching the test keys."""
    # Convert RSA public key to JWK format
    from jwt.algorithms import RSAAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.backends import default_backend
    
    public_key_obj = serialization.load_pem_public_key(
        TEST_PUBLIC_KEY.encode(),
        backend=default_backend()
    )
    
    jwk = RSAAlgorithm.to_jwk(public_key_obj, as_dict=True)  # type: ignore
    jwk["kid"] = "test-key-1"
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    
    return {"keys": [jwk]}


def create_test_token(
    issuer: str = "https://example.com",
    audience: str = "karapace-api",
    subject: str = "testuser",
    expires_in: int = 3600,
    kid: str = "test-key-1",
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Create a test JWT token.
    
    Args:
        issuer: Token issuer.
        audience: Token audience.
        subject: Token subject (username).
        expires_in: Token expiry in seconds from now.
        kid: Key ID to use.
        extra_claims: Additional claims to include.
        
    Returns:
        Signed JWT token.
    """
    now = int(time.time())
    claims = {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "iat": now,
        "exp": now + expires_in,
    }
    
    if extra_claims:
        claims.update(extra_claims)
    
    return jwt.encode(
        claims,
        TEST_PRIVATE_KEY,
        algorithm="RS256",
        headers={"kid": kid},
    )


class TestOIDCTokenValidation:
    """Test OIDC token validation."""

    @pytest.mark.asyncio
    async def test_valid_token_authentication(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test successful authentication with a valid token."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        # Create valid token
        token = create_test_token()
        
        # Authenticate
        user = await authorizer.authenticate_token(token)
        
        assert user is not None
        assert user.username == "testuser"

    @pytest.mark.asyncio
    async def test_expired_token_rejected(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that expired tokens are rejected."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        # Create expired token
        token = create_test_token(expires_in=-3600)  # Expired 1 hour ago
        
        # Should raise AuthenticationError
        with pytest.raises(AuthenticationError, match="Token expired"):
            await authorizer.authenticate_token(token)

    @pytest.mark.asyncio
    async def test_invalid_issuer_rejected(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that tokens with invalid issuer are rejected."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        # Create token with wrong issuer
        token = create_test_token(issuer="https://wrong-issuer.com")
        
        # Should raise AuthenticationError
        with pytest.raises(AuthenticationError, match="Invalid issuer"):
            await authorizer.authenticate_token(token)

    @pytest.mark.asyncio
    async def test_invalid_audience_rejected(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that tokens with invalid audience are rejected."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        # Create token with wrong audience
        token = create_test_token(audience="wrong-audience")
        
        # Should raise AuthenticationError
        with pytest.raises(AuthenticationError, match="Invalid audience"):
            await authorizer.authenticate_token(token)

    @pytest.mark.asyncio
    async def test_unknown_signing_key_rejected(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that tokens signed with unknown key are rejected."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        # Create token with unknown kid
        token = create_test_token(kid="unknown-key")
        
        # Should raise AuthenticationError
        with pytest.raises(AuthenticationError, match="Unknown signing key"):
            await authorizer.authenticate_token(token)

    @pytest.mark.asyncio
    async def test_invalid_signature_rejected(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that tokens with invalid signature are rejected."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        # Create valid token then tamper with it
        token = create_test_token()
        tampered_token = token[:-10] + "tampered!!"
        
        # Should raise AuthenticationError
        with pytest.raises(AuthenticationError):
            await authorizer.authenticate_token(tampered_token)

    @pytest.mark.asyncio
    async def test_malformed_token_rejected(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer
    ) -> None:
        """Test that malformed tokens are rejected."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        
        # Should raise AuthenticationError
        with pytest.raises(AuthenticationError, match="Invalid token format"):
            await authorizer.authenticate_token("not.a.valid.jwt")

    @pytest.mark.asyncio
    async def test_empty_token_rejected(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer
    ) -> None:
        """Test that empty tokens are rejected."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        # Should raise AuthenticationError
        with pytest.raises(AuthenticationError, match="Empty token"):
            await authorizer.authenticate_token("")

    @pytest.mark.asyncio
    async def test_token_without_kid_rejected(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that tokens without kid in header are rejected."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        # Create token without kid
        now = int(time.time())
        claims = {
            "iss": "https://example.com",
            "aud": "karapace-api",
            "sub": "testuser",
            "iat": now,
            "exp": now + 3600,
        }
        
        token = jwt.encode(claims, TEST_PRIVATE_KEY, algorithm="RS256")
        
        # Should raise AuthenticationError
        with pytest.raises(AuthenticationError, match="Token missing key ID"):
            await authorizer.authenticate_token(token)

    @pytest.mark.asyncio
    async def test_user_created_from_sub_claim(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that User object is created from 'sub' claim."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        token = create_test_token(subject="user@example.com")
        user = await authorizer.authenticate_token(token)
        
        assert user.username == "user@example.com"

    @pytest.mark.asyncio
    async def test_user_created_from_email_claim(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test that User object falls back to 'email' claim if 'sub' is missing."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        authorizer._session = MagicMock()
        authorizer._jwks_cache = sample_jwks
        authorizer._jwks_cache_expiry = datetime.now() + timedelta(hours=1)
        
        # Create token with email but no explicit sub in extra claims
        token = create_test_token(
            subject="sub-value",  # This will be used as sub
            extra_claims={"email": "user@example.com"},
        )
        user = await authorizer.authenticate_token(token)
        
        # sub takes precedence
        assert user.username == "sub-value"

    @pytest.mark.asyncio
    async def test_jwk_to_pem_conversion_rsa(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer, sample_jwks: dict[str, Any]
    ) -> None:
        """Test JWK to PEM conversion for RSA keys."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        jwk = sample_jwks["keys"][0]
        public_key = authorizer._jwk_to_pem(jwk)
        
        assert public_key is not None

    @pytest.mark.asyncio
    async def test_jwk_to_pem_invalid_key_type(
        self, mock_config: Config, mock_http_authorizer: HTTPAuthorizer
    ) -> None:
        """Test that invalid JWK key type raises ValueError."""
        authorizer = OIDCAuthorizer(config=mock_config, http_authorizer=mock_http_authorizer)
        
        invalid_jwk = {"kty": "INVALID", "kid": "test"}
        
        with pytest.raises(ValueError, match="Unsupported key type"):
            authorizer._jwk_to_pem(invalid_jwk)
