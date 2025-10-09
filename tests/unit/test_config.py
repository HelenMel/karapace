"""
Test config

Copyright (c) 2023 Aiven Ltd
See LICENSE for details
"""

from karapace.core.config import Config, InvalidConfiguration, validate_config
from karapace.core.constants import DEFAULT_AIOHTTP_CLIENT_MAX_SIZE, DEFAULT_PRODUCER_MAX_REQUEST

import pytest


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


def test_oidc_config_fields() -> None:
    """Test that OIDC configuration fields can be set and have correct defaults."""
    config = Config()
    assert config.sasl_oauthbearer_jwks_endpoint_url is None
    assert config.sasl_oauthbearer_expected_issuer is None
    assert config.sasl_oauthbearer_expected_audience is None
    assert config.sasl_oauthbearer_roles_claim_path is None

    config = Config(
        sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
        sasl_oauthbearer_expected_issuer="https://example.com",
        sasl_oauthbearer_expected_audience="karapace-api",
        sasl_oauthbearer_roles_claim_path="roles",
    )
    assert config.sasl_oauthbearer_jwks_endpoint_url == "https://example.com/jwks"
    assert config.sasl_oauthbearer_expected_issuer == "https://example.com"
    assert config.sasl_oauthbearer_expected_audience == "karapace-api"
    assert config.sasl_oauthbearer_roles_claim_path == "roles"


def test_oidc_config_validation_missing_issuer() -> None:
    """Test that OIDC validation fails when issuer is missing."""
    config = Config(
        sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
        sasl_oauthbearer_expected_audience="karapace-api",
    )
    with pytest.raises(InvalidConfiguration, match="sasl_oauthbearer_expected_issuer"):
        validate_config(config)


def test_oidc_config_validation_missing_audience() -> None:
    """Test that OIDC validation fails when audience is missing."""
    config = Config(
        sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
        sasl_oauthbearer_expected_issuer="https://example.com",
    )
    with pytest.raises(InvalidConfiguration, match="sasl_oauthbearer_expected_audience"):
        validate_config(config)


def test_oidc_config_validation_success() -> None:
    """Test that OIDC validation passes when all mandatory fields are provided."""
    config = Config(
        sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
        sasl_oauthbearer_expected_issuer="https://example.com",
        sasl_oauthbearer_expected_audience="karapace-api",
    )
    # Should not raise an exception
    validate_config(config)


def test_oidc_config_validation_with_optional_roles_claim() -> None:
    """Test that OIDC validation passes with optional roles_claim_path."""
    config = Config(
        sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
        sasl_oauthbearer_expected_issuer="https://example.com",
        sasl_oauthbearer_expected_audience="karapace-api",
        sasl_oauthbearer_roles_claim_path="custom.roles.path",
    )
    # Should not raise an exception
    validate_config(config)
