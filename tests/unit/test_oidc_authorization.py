"""
Test OIDC role extraction and authorization

Copyright (c) 2025 Aiven Ltd
See LICENSE for details
"""

import json
import tempfile

from datetime import datetime, timedelta
from karapace.core.auth import HTTPAuthorizer, OIDCAuthorizer, Operation, User, HashAlgorithm
from karapace.core.config import Config
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest


@pytest.fixture
def mock_config_with_roles() -> Config:
    """Create a mock config with OIDC settings including roles path."""
    return Config(
        sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
        sasl_oauthbearer_expected_issuer="https://example.com",
        sasl_oauthbearer_expected_audience="karapace-api",
        sasl_oauthbearer_roles_claim_path="roles",
    )


@pytest.fixture
def mock_http_authorizer_with_mappings() -> HTTPAuthorizer:
    """Create a mock HTTPAuthorizer with OIDC role mappings."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [{"username": "test", "algorithm": "sha256", "salt": "salt", "password_hash": "hash"}],
            "permissions": [{"username": "test", "operation": "Read", "resource": ".*"}],
            "oidc_role_mappings": [
                {"role": "schema-reader", "permissions": ["schema:read"]},
                {"role": "schema-writer", "permissions": ["schema:read", "schema:write"]},
                {"role": "subject-manager", "permissions": ["subject:read", "subject:write", "subject:delete"]},
                {"role": "admin", "permissions": ["schema:read", "schema:write", "subject:read", "subject:write", "config:read", "config:write"]},
            ],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    http_authorizer = HTTPAuthorizer(auth_file=auth_file)
    http_authorizer._load_authfile()
    Path(auth_file).unlink()
    return http_authorizer


class TestRoleExtraction:
    """Test OIDC role extraction from token claims."""

    def test_extract_roles_simple_path(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test extracting roles from simple path."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        claims = {"roles": ["admin", "user"]}
        roles = authorizer._extract_roles_from_claims(claims)
        
        assert roles == ["admin", "user"]

    def test_extract_roles_nested_path(self, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test extracting roles from nested path."""
        config = Config(
            sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
            sasl_oauthbearer_expected_issuer="https://example.com",
            sasl_oauthbearer_expected_audience="karapace-api",
            sasl_oauthbearer_roles_claim_path="realm_access.roles",
        )
        authorizer = OIDCAuthorizer(config=config, http_authorizer=mock_http_authorizer_with_mappings)
        
        claims = {"realm_access": {"roles": ["schema-reader", "schema-writer"]}}
        roles = authorizer._extract_roles_from_claims(claims)
        
        assert roles == ["schema-reader", "schema-writer"]

    def test_extract_roles_deeply_nested_path(self, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test extracting roles from deeply nested path."""
        config = Config(
            sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
            sasl_oauthbearer_expected_issuer="https://example.com",
            sasl_oauthbearer_expected_audience="karapace-api",
            sasl_oauthbearer_roles_claim_path="resource_access.karapace.roles",
        )
        authorizer = OIDCAuthorizer(config=config, http_authorizer=mock_http_authorizer_with_mappings)
        
        claims = {"resource_access": {"karapace": {"roles": ["admin"]}}}
        roles = authorizer._extract_roles_from_claims(claims)
        
        assert roles == ["admin"]

    def test_extract_roles_missing_path(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test extracting roles when path doesn't exist in claims."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        claims = {"other_field": "value"}
        roles = authorizer._extract_roles_from_claims(claims)
        
        assert roles == []

    def test_extract_roles_no_path_configured(self, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test extracting roles when no path is configured."""
        config = Config(
            sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
            sasl_oauthbearer_expected_issuer="https://example.com",
            sasl_oauthbearer_expected_audience="karapace-api",
        )
        authorizer = OIDCAuthorizer(config=config, http_authorizer=mock_http_authorizer_with_mappings)
        
        claims = {"roles": ["admin"]}
        roles = authorizer._extract_roles_from_claims(claims)
        
        assert roles == []

    def test_extract_roles_single_string(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test extracting roles when value is a single string instead of list."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        claims = {"roles": "admin"}
        roles = authorizer._extract_roles_from_claims(claims)
        
        assert roles == ["admin"]

    def test_extract_roles_invalid_type(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test extracting roles when value has invalid type."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        claims = {"roles": 123}  # Invalid type
        roles = authorizer._extract_roles_from_claims(claims)
        
        assert roles == []


class TestAuthorization:
    """Test OIDC authorization logic."""

    def test_authorize_read_with_read_permission(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test that read permission allows read operation."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["schema-reader"],
        )
        
        assert authorizer.check_authorization(user, Operation.Read, "Schema:my-schema")

    def test_authorize_read_with_write_permission(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test that write permission implicitly allows read operation."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["schema-writer"],
        )
        
        assert authorizer.check_authorization(user, Operation.Read, "Schema:my-schema")

    def test_authorize_write_with_write_permission(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test that write permission allows write operation."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["schema-writer"],
        )
        
        assert authorizer.check_authorization(user, Operation.Write, "Schema:my-schema")

    def test_deny_write_with_only_read_permission(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test that read permission does not allow write operation."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["schema-reader"],
        )
        
        assert not authorizer.check_authorization(user, Operation.Write, "Schema:my-schema")

    def test_deny_access_no_matching_resource(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test that permission for one resource type doesn't grant access to another."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["schema-reader"],
        )
        
        # User has schema:read but tries to access subject
        assert not authorizer.check_authorization(user, Operation.Read, "Subject:my-subject")

    def test_deny_access_no_roles(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test that user with no roles is denied access."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=[],
        )
        
        assert not authorizer.check_authorization(user, Operation.Read, "Schema:my-schema")

    def test_deny_access_unknown_role(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test that user with unknown role is denied access."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["unknown-role"],
        )
        
        assert not authorizer.check_authorization(user, Operation.Read, "Schema:my-schema")

    def test_deny_access_none_user(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test that None user is denied access."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        assert not authorizer.check_authorization(None, Operation.Read, "Schema:my-schema")

    def test_authorize_with_multiple_roles(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test authorization with user having multiple roles."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["schema-reader", "subject-manager"],
        )
        
        # Should have schema:read from schema-reader role
        assert authorizer.check_authorization(user, Operation.Read, "Schema:my-schema")
        
        # Should have subject:write from subject-manager role
        assert authorizer.check_authorization(user, Operation.Write, "Subject:my-subject")

    def test_check_authorization_any(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test check_authorization_any with multiple resources."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["schema-reader"],
        )
        
        # At least one resource (schema) should be accessible
        assert authorizer.check_authorization_any(
            user,
            Operation.Read,
            ["Config:global", "Schema:my-schema", "Subject:my-subject"],
        )

    def test_check_authorization_any_no_access(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test check_authorization_any when no resources are accessible."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["schema-reader"],
        )
        
        # None of these resources should be accessible
        assert not authorizer.check_authorization_any(
            user,
            Operation.Read,
            ["Config:global", "Subject:my-subject"],
        )

    def test_extract_resource_type(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test resource type extraction."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        assert authorizer._extract_resource_type("Schema:my-schema") == "schema"
        assert authorizer._extract_resource_type("Subject:my-subject") == "subject"
        assert authorizer._extract_resource_type("Config:global") == "config"
        assert authorizer._extract_resource_type("no-colon") == "unknown"

    def test_check_permission_match(self, mock_config_with_roles: Config, mock_http_authorizer_with_mappings: HTTPAuthorizer) -> None:
        """Test permission matching logic."""
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=mock_http_authorizer_with_mappings)
        
        # Read permission matches read operation
        assert authorizer._check_permission_match(["schema:read"], Operation.Read, "schema")
        
        # Write permission matches write operation
        assert authorizer._check_permission_match(["schema:write"], Operation.Write, "schema")
        
        # Write permission matches read operation (implicit)
        assert authorizer._check_permission_match(["schema:write"], Operation.Read, "schema")
        
        # Read permission does not match write operation
        assert not authorizer._check_permission_match(["schema:read"], Operation.Write, "schema")
        
        # Wrong resource type
        assert not authorizer._check_permission_match(["subject:read"], Operation.Read, "schema")

    def test_authorize_no_role_mappings(self, mock_config_with_roles: Config) -> None:
        """Test authorization when auth file has no OIDC role mappings."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            auth_data = {
                "users": [{"username": "test", "algorithm": "sha256", "salt": "salt", "password_hash": "hash"}],
                "permissions": [{"username": "test", "operation": "Read", "resource": ".*"}],
                # No oidc_role_mappings
            }
            json.dump(auth_data, f)
            auth_file = f.name

        http_authorizer = HTTPAuthorizer(auth_file=auth_file)
        http_authorizer._load_authfile()
        Path(auth_file).unlink()
        
        authorizer = OIDCAuthorizer(config=mock_config_with_roles, http_authorizer=http_authorizer)
        
        user = User(
            username="testuser",
            algorithm=HashAlgorithm.SHA256,
            salt="oidc",
            password_hash="oidc",
            roles=["admin"],
        )
        
        # Should be denied due to no role mappings
        assert not authorizer.check_authorization(user, Operation.Read, "Schema:my-schema")
