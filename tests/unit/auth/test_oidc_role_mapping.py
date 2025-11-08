"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

Tests for OIDC role extraction from JWT tokens.
"""

from dataclasses import dataclass

import pytest
import time

from karapace.core.auth import OIDCAuthorizer
from karapace.core.config import Config
from tests.unit.auth.conftest import create_valid_token
from typing import Any


@dataclass
class RoleExtractionTestCase:
    """Test case for role extraction from JWT tokens."""
    test_id: str
    roles_claim_path: str
    extra_claims: dict[str, Any]
    expected_roles: list[str]
    description: str = ""


@dataclass
class InvalidRolesTestCase:
    """Test case for invalid roles format handling."""
    test_id: str
    invalid_roles: Any
    expected_result: list[str]
    description: str = ""


def setup_authorizer_with_jwks(
    config: Config,
    jwks: dict[str, Any],
    roles_claim_path: str | None = "roles",
) -> OIDCAuthorizer:
    """Helper to create and configure an OIDCAuthorizer with JWKS cache."""
    config.sasl_oauthbearer_roles_claim_path = roles_claim_path
    authorizer = OIDCAuthorizer(config=config)
    authorizer._jwks_cache = jwks
    authorizer._jwks_cache_expiry = time.time() + 3600
    return authorizer


@pytest.mark.parametrize(
    "test_case",
    [
        RoleExtractionTestCase(
            test_id="roles_as_list",
            roles_claim_path="roles",
            extra_claims={"roles": ["admin", "user", "viewer"]},
            expected_roles=["admin", "user", "viewer"],
            description="Roles as a list at top level"
        ),
        RoleExtractionTestCase(
            test_id="single_role_in_list",
            roles_claim_path="roles",
            extra_claims={"roles": ["karapace-admin"]},
            expected_roles=["karapace-admin"],
            description="Single role in a list"
        ),
        RoleExtractionTestCase(
            test_id="role_as_string",
            roles_claim_path="role",
            extra_claims={"role": "admin"},
            expected_roles=["admin"],
            description="Single role as string"
        ),
        RoleExtractionTestCase(
            test_id="viewer_role_as_string",
            roles_claim_path="role",
            extra_claims={"role": "viewer"},
            expected_roles=["viewer"],
            description="Viewer role as string"
        ),
        RoleExtractionTestCase(
            test_id="keycloak_nested_roles",
            roles_claim_path="resource_access.karapace.roles",
            extra_claims={
                "resource_access": {
                    "karapace": {
                        "roles": ["karapace-admin", "karapace-writer"]
                    }
                }
            },
            expected_roles=["karapace-admin", "karapace-writer"],
            description="Nested roles in Keycloak style"
        ),
        RoleExtractionTestCase(
            test_id="google_style_groups",
            roles_claim_path="groups",
            extra_claims={"groups": ["roles/karapace.admin", "roles/karapace.writer"]},
            expected_roles=["roles/karapace.admin", "roles/karapace.writer"],
            description="Nested roles in Google style groups"
        ),
        RoleExtractionTestCase(
            test_id="azure_style_roles",
            roles_claim_path="roles",
            extra_claims={"roles": ["Karapace.Admin", "Karapace.Writer"]},
            expected_roles=["Karapace.Admin", "Karapace.Writer"],
            description="Azure-style role names"
        ),
    ],
    ids=lambda tc: tc.test_id,
)
def test_authenticate_extracts_roles_from_various_formats(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
    test_case: RoleExtractionTestCase,
) -> None:
    """Test that authenticate extracts roles from various token claim formats."""
    authorizer = setup_authorizer_with_jwks(
        config_for_jwt_auth,
        jwks_with_real_key,
        test_case.roles_claim_path
    )
    
    # Create a token with roles
    token = create_valid_token(rsa_keys, extra_claims=test_case.extra_claims)
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify roles were extracted correctly
    assert user is not None, test_case.description
    assert user.username == "test-user", test_case.description
    assert user.roles == test_case.expected_roles, test_case.description


def test_authenticate_handles_missing_roles_claim(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate handles missing roles claim gracefully."""
    authorizer = setup_authorizer_with_jwks(config_for_jwt_auth, jwks_with_real_key)
    
    # Create a token without roles claim
    token = create_valid_token(rsa_keys)
    
    # Authenticate should succeed but with empty roles
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has no roles
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == []


@pytest.mark.parametrize(
    "test_case",
    [
        InvalidRolesTestCase(
            test_id="roles_as_integer",
            invalid_roles=123,
            expected_result=[],
            description="Invalid roles format: integer"
        ),
        InvalidRolesTestCase(
            test_id="roles_as_dict",
            invalid_roles={"key": "value"},
            expected_result=[],
            description="Invalid roles format: dictionary"
        ),
        InvalidRolesTestCase(
            test_id="roles_as_none",
            invalid_roles=None,
            expected_result=[],
            description="Invalid roles format: None"
        ),
        InvalidRolesTestCase(
            test_id="roles_as_boolean",
            invalid_roles=True,
            expected_result=[],
            description="Invalid roles format: boolean"
        ),
        InvalidRolesTestCase(
            test_id="roles_as_float",
            invalid_roles=3.14,
            expected_result=[],
            description="Invalid roles format: float"
        ),
    ],
    ids=lambda tc: tc.test_id,
)
def test_authenticate_handles_invalid_roles_format(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
    test_case: InvalidRolesTestCase,
) -> None:
    """Test that authenticate handles invalid roles format (not list or string)."""
    authorizer = setup_authorizer_with_jwks(config_for_jwt_auth, jwks_with_real_key)
    
    # Create a token with invalid roles format
    token = create_valid_token(rsa_keys, extra_claims={"roles": test_case.invalid_roles})
    
    # Authenticate should succeed but with empty roles
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has no roles
    assert user is not None, test_case.description
    assert user.username == "test-user", test_case.description
    assert user.roles == test_case.expected_result, test_case.description


def test_authenticate_filters_non_string_roles(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate filters out non-string values from roles list."""
    authorizer = setup_authorizer_with_jwks(config_for_jwt_auth, jwks_with_real_key)
    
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
    authorizer = setup_authorizer_with_jwks(
        config_for_jwt_auth,
        jwks_with_real_key,
        roles_claim_path=None
    )
    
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
    authorizer = setup_authorizer_with_jwks(
        config_for_jwt_auth,
        jwks_with_real_key,
        roles_claim_path="roles[invalid"
    )
    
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


def test_authenticate_extracts_empty_roles_list(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate handles empty roles list correctly."""
    authorizer = setup_authorizer_with_jwks(config_for_jwt_auth, jwks_with_real_key)
    
    # Create a token with empty roles list
    token = create_valid_token(rsa_keys, extra_claims={"roles": []})
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify user has no roles
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == []


def test_authenticate_handles_deeply_nested_roles(
    config_for_jwt_auth: Config,
    rsa_keys: tuple[Any, Any],
    jwks_with_real_key: dict[str, Any],
) -> None:
    """Test that authenticate extracts deeply nested roles using JMESPath."""
    authorizer = setup_authorizer_with_jwks(
        config_for_jwt_auth,
        jwks_with_real_key,
        roles_claim_path="data.user.permissions.roles"
    )
    
    # Create a token with deeply nested roles
    token = create_valid_token(
        rsa_keys,
        extra_claims={
            "data": {
                "user": {
                    "permissions": {
                        "roles": ["admin", "operator"]
                    }
                }
            }
        }
    )
    
    # Authenticate
    user = authorizer.authenticate(username="", password=token)
    
    # Verify roles were extracted
    assert user is not None
    assert user.username == "test-user"
    assert user.roles == ["admin", "operator"]

