"""
Test config

Copyright (c) 2023 Aiven Ltd
See LICENSE for details
"""

from karapace.core.config import Config
from karapace.core.constants import DEFAULT_AIOHTTP_CLIENT_MAX_SIZE, DEFAULT_PRODUCER_MAX_REQUEST

import os


def test_http_request_max_size() -> None:
    config = Config()
    config.karapace_rest = False
    config.producer_max_request_size = DEFAULT_PRODUCER_MAX_REQUEST + 1024
    assert config.get_max_request_size() == DEFAULT_AIOHTTP_CLIENT_MAX_SIZE

    config = Config()
    config.karapace_rest = False
    config.http_request_max_size = 1024
    assert config.get_max_request_size() == 1024

    config = Config()
    config.karapace_rest = True
    assert config.get_max_request_size() == DEFAULT_AIOHTTP_CLIENT_MAX_SIZE

    config = Config()
    config.karapace_rest = True
    config.producer_max_request_size = 1024
    assert config.get_max_request_size() == DEFAULT_AIOHTTP_CLIENT_MAX_SIZE

    config = Config()
    config.karapace_rest = True
    config.producer_max_request_size = DEFAULT_PRODUCER_MAX_REQUEST + 1024
    assert config.get_max_request_size() == DEFAULT_PRODUCER_MAX_REQUEST + 1024 + DEFAULT_AIOHTTP_CLIENT_MAX_SIZE

    config = Config()
    config.karapace_rest = True
    config.http_request_max_size = 1024
    config.producer_max_request_size = DEFAULT_PRODUCER_MAX_REQUEST + 1024
    assert config.get_max_request_size() == 1024


def test_oidc_config_defaults() -> None:
    """Test that OIDC configuration fields have correct default values."""
    config = Config()
    assert config.sasl_oauthbearer_jwks_endpoint_url == ""
    assert config.sasl_oauthbearer_expected_issuer == ""
    assert config.sasl_oauthbearer_expected_audience == ""
    assert config.sasl_oauthbearer_roles_claim_path is None


def test_oidc_config_types() -> None:
    """Test that OIDC configuration fields have correct types."""
    config = Config()
    config.sasl_oauthbearer_jwks_endpoint_url = "https://example.com/jwks"
    config.sasl_oauthbearer_expected_issuer = "https://issuer.example.com"
    config.sasl_oauthbearer_expected_audience = "my-audience"
    config.sasl_oauthbearer_roles_claim_path = "roles"
    
    assert isinstance(config.sasl_oauthbearer_jwks_endpoint_url, str)
    assert isinstance(config.sasl_oauthbearer_expected_issuer, str)
    assert isinstance(config.sasl_oauthbearer_expected_audience, str)
    assert isinstance(config.sasl_oauthbearer_roles_claim_path, str)
    
    assert config.sasl_oauthbearer_jwks_endpoint_url == "https://example.com/jwks"
    assert config.sasl_oauthbearer_expected_issuer == "https://issuer.example.com"
    assert config.sasl_oauthbearer_expected_audience == "my-audience"
    assert config.sasl_oauthbearer_roles_claim_path == "roles"


def test_oidc_config_env_override() -> None:
    """Test that OIDC configuration can be overridden via environment variables."""
    # Set environment variables
    os.environ["KARAPACE_SASL_OAUTHBEARER_JWKS_ENDPOINT_URL"] = "https://env.example.com/jwks"
    os.environ["KARAPACE_SASL_OAUTHBEARER_EXPECTED_ISSUER"] = "https://env-issuer.example.com"
    os.environ["KARAPACE_SASL_OAUTHBEARER_EXPECTED_AUDIENCE"] = "env-audience"
    os.environ["KARAPACE_SASL_OAUTHBEARER_ROLES_CLAIM_PATH"] = "custom.roles"
    
    try:
        config = Config()
        assert config.sasl_oauthbearer_jwks_endpoint_url == "https://env.example.com/jwks"
        assert config.sasl_oauthbearer_expected_issuer == "https://env-issuer.example.com"
        assert config.sasl_oauthbearer_expected_audience == "env-audience"
        assert config.sasl_oauthbearer_roles_claim_path == "custom.roles"
    finally:
        # Clean up environment variables
        os.environ.pop("KARAPACE_SASL_OAUTHBEARER_JWKS_ENDPOINT_URL", None)
        os.environ.pop("KARAPACE_SASL_OAUTHBEARER_EXPECTED_ISSUER", None)
        os.environ.pop("KARAPACE_SASL_OAUTHBEARER_EXPECTED_AUDIENCE", None)
        os.environ.pop("KARAPACE_SASL_OAUTHBEARER_ROLES_CLAIM_PATH", None)
