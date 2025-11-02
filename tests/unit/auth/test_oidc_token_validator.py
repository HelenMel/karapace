"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

Tests for OIDC token validation functionality.
"""

import pytest
import time

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa
from dataclasses import dataclass
from jwt import encode as jwt_encode
from jwt.exceptions import ExpiredSignatureError, InvalidSignatureError
from karapace.core.auth import AuthenticationError, OIDCAuthorizer
from karapace.core.config import Config
from tests.unit.auth.conftest import create_valid_token
from typing import Any


def test_authenticate_with_valid_token(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication with a valid token."""
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    
    # Set the JWKS cache manually (simulating successful fetch)
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
    # Create a valid token
    token = create_valid_token(rsa_keys)
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user object
    assert user is not None
    assert user.username == "test-user"


def test_authenticate_with_invalid_signature(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails with invalid signature."""
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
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


@dataclass
class TokenClaimTestCase:
    """Test case for invalid token claim validation."""
    test_id: str
    issuer: str | None = None
    audience: str | None = None
    expected_error: str = ""


@pytest.mark.parametrize(
    "test_case",
    [
        TokenClaimTestCase(
            test_id="wrong_issuer",
            issuer="https://wrong-issuer.example.com",
            expected_error="Invalid token issuer"
        ),
        TokenClaimTestCase(
            test_id="empty_issuer",
            issuer="",
            expected_error="Invalid token issuer"
        ),
        TokenClaimTestCase(
            test_id="different_issuer",
            issuer="https://different.example.com",
            expected_error="Invalid token issuer"
        ),
        TokenClaimTestCase(
            test_id="wrong_audience",
            audience="wrong-audience",
            expected_error="Invalid token audience"
        ),
        TokenClaimTestCase(
            test_id="different_audience",
            audience="different-service",
            expected_error="Invalid token audience"
        ),
        TokenClaimTestCase(
            test_id="empty_audience",
            audience="",
            expected_error="Token missing required claim"
        ),
    ],
    ids=lambda tc: tc.test_id,
)
def test_authenticate_with_invalid_claims(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
    test_case: TokenClaimTestCase,
) -> None:
    """Test authentication fails with incorrect issuer or audience claims."""
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
    # Create a token with invalid claim(s)
    token_kwargs = {}
    if test_case.issuer is not None:
        token_kwargs["issuer"] = test_case.issuer
    if test_case.audience is not None:
        token_kwargs["audience"] = test_case.audience
    
    token = create_valid_token(rsa_keys, **token_kwargs)
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match=test_case.expected_error):
        authorizer.authenticate(username="", password=token)


def test_authenticate_with_expired_token(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails with expired token."""
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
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
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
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
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    
    # JWKS cache is not set
    token = create_valid_token(rsa_keys)
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match="JWKS cache is not available"):
        authorizer.authenticate(username="", password=token)


@pytest.mark.parametrize(
    "malformed_token,expected_error",
    [
        ("not.a.valid.jwt.token", "Invalid token format"),
        ("invalid", "Invalid token format"),
        ("a.b", "Invalid token format"),
        ("", "Invalid token format"),
    ],
)
def test_authenticate_with_malformed_token(
    config_for_jwt_auth: Config,
    jwks_with_real_key: dict[str, Any],
    malformed_token: str,
    expected_error: str,
) -> None:
    """Test authentication fails with malformed token."""
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
    # Authenticate should fail
    with pytest.raises(AuthenticationError, match=expected_error):
        authorizer.authenticate(username="", password=malformed_token)


def test_authenticate_with_missing_kid_in_header(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test authentication fails when token header is missing kid."""
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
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
    authorizer = OIDCAuthorizer(config=config_for_jwt_auth)
    authorizer._jwks_cache = jwks_with_real_key
    authorizer._jwks_cache_expiry = time.time() + 3600
    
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

