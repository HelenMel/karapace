"""
Copyright (c) 2024 Aiven Ltd
See LICENSE for details
"""

import json
import os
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
    Operation,
    User,
    get_authorizer,
    hash_password,
)
from karapace.core.config import Config, InvalidConfiguration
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
        os.unlink(auth_file)


@pytest.mark.parametrize(
    "auth_data,expected_error",
    [
        (
            {"users": [], "permissions": [], "oidc_role_mappings": [{"permissions": ["read:*"]}]},
            "missing 'role' field"
        ),
        (
            {"users": [], "permissions": [], "oidc_role_mappings": [{"role": "admin"}]},
            "missing 'permissions' field"
        ),
        (
            {"users": [], "permissions": [], "oidc_role_mappings": [{"role": "", "permissions": ["read:*"]}]},
            "'role' cannot be empty"
        ),
        (
            {"users": [], "permissions": [], "oidc_role_mappings": [{"role": "admin", "permissions": []}]},
            "'permissions' cannot be empty"
        ),
        (
            {
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:*"]},
                    {"role": "admin", "permissions": ["write:*"]},
                ]
            },
            "duplicate role 'admin'"
        ),
        (
            {"users": [], "permissions": [], "oidc_role_mappings": [{"role": "admin", "permissions": ["read:*", 123]}]},
            "permission at index .* must be a string"
        ),
    ],
)
def test_http_authorizer_validates_oidc_role_mappings(auth_data: dict, expected_error: str) -> None:
    """Test validation of OIDC role mappings with various error conditions."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        auth_file = f.name
    
    try:
        authorizer = HTTPAuthorizer(auth_file)
        with pytest.raises(InvalidConfiguration, match=expected_error):
            authorizer._load_authfile()
    finally:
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
        os.unlink(auth_file)


def test_http_authorizer_loads_sample_auth_files() -> None:
    """Test that sample auth files can be loaded correctly."""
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


@pytest.mark.parametrize(
    "auth_file,expected_role,expected_permissions",
    [
        (
            "tests/integration/config/karapace.auth.google.json",
            "roles/karapace.admin",
            ["read:*", "write:*", "admin:*"]
        ),
        (
            "tests/integration/config/karapace.auth.azure.json",
            "Karapace.Admin",
            ["read:*", "write:*", "admin:*"]
        ),
    ],
)
def test_http_authorizer_loads_provider_specific_auth_files(
    auth_file: str,
    expected_role: str,
    expected_permissions: list[str],
) -> None:
    """Test loading provider-specific OIDC auth files (Google, Azure, etc.)."""
    if os.path.exists(auth_file):
        authorizer = HTTPAuthorizer(auth_file)
        authorizer._load_authfile()
        
        # Should have only OIDC role mappings
        assert len(authorizer.user_db) == 0
        assert len(authorizer.permissions) == 0
        assert len(authorizer.oidc_role_mappings) == 3
        assert expected_role in authorizer.oidc_role_mappings
        assert authorizer.oidc_role_mappings[expected_role] == expected_permissions


def test_http_authorizer_loads_keycloak_auth_file() -> None:
    """Test loading Keycloak-style OIDC auth file."""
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


# OIDC Authorizer Initialization Tests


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
        os.unlink(auth_file)


# Authorizer Factory Tests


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
