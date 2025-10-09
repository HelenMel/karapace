"""
Copyright (c) 2024 Aiven Ltd
See LICENSE for details
"""

import json
import re
import tempfile

from karapace.core.auth import (
    ACLAuthorizer,
    ACLEntry,
    HashAlgorithm,
    HTTPAuthorizer,
    OIDCAuthorizer,
    Operation,
    User,
    hash_password,
)
from karapace.core.config import Config, InvalidConfiguration
from pathlib import Path

import pytest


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
            ACLEntry("admin", Operation.Read, re.compile("Subject:*")),
            ACLEntry("admin", Operation.Write, re.compile("Subject:*")),
            ACLEntry("admin", Operation.Read, re.compile("Config:*")),
            ACLEntry("admin", Operation.Write, re.compile("Config:*")),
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
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [
                {
                    "username": "testuser",
                    "algorithm": "sha256",
                    "salt": "salt",
                    "password_hash": hash_password(HashAlgorithm.SHA256, "salt", "password"),
                }
            ],
            "permissions": [{"username": "testuser", "operation": "Read", "resource": ".*"}],
            "oidc_role_mappings": [
                {"role": "reader", "permissions": ["schema:read"]},
                {"role": "writer", "permissions": ["schema:read", "schema:write"]},
                {"role": "admin", "permissions": ["schema:read", "schema:write", "subject:delete"]},
            ],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    try:
        authorizer = HTTPAuthorizer(auth_file=auth_file)
        authorizer._load_authfile()

        assert len(authorizer.oidc_role_mappings) == 3
        assert authorizer.oidc_role_mappings["reader"] == ["schema:read"]
        assert authorizer.oidc_role_mappings["writer"] == ["schema:read", "schema:write"]
        assert authorizer.oidc_role_mappings["admin"] == ["schema:read", "schema:write", "subject:delete"]
    finally:
        Path(auth_file).unlink()


def test_http_authorizer_loads_auth_file_without_oidc_mappings() -> None:
    """Test that HTTPAuthorizer works with auth files that don't have OIDC role mappings (backward compatibility)."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [
                {
                    "username": "testuser",
                    "algorithm": "sha256",
                    "salt": "salt",
                    "password_hash": hash_password(HashAlgorithm.SHA256, "salt", "password"),
                }
            ],
            "permissions": [{"username": "testuser", "operation": "Read", "resource": ".*"}],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    try:
        authorizer = HTTPAuthorizer(auth_file=auth_file)
        authorizer._load_authfile()

        assert len(authorizer.oidc_role_mappings) == 0
        assert len(authorizer.user_db) == 1
        assert len(authorizer.permissions) == 1
    finally:
        Path(auth_file).unlink()


def test_http_authorizer_validates_empty_role_name() -> None:
    """Test that HTTPAuthorizer rejects OIDC role mappings with empty role names."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [
                {
                    "username": "testuser",
                    "algorithm": "sha256",
                    "salt": "salt",
                    "password_hash": hash_password(HashAlgorithm.SHA256, "salt", "password"),
                }
            ],
            "permissions": [{"username": "testuser", "operation": "Read", "resource": ".*"}],
            "oidc_role_mappings": [{"role": "", "permissions": ["schema:read"]}],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    try:
        authorizer = HTTPAuthorizer(auth_file=auth_file)
        with pytest.raises(InvalidConfiguration, match="empty role name"):
            authorizer._load_authfile()
    finally:
        Path(auth_file).unlink()


def test_http_authorizer_validates_empty_permissions_list() -> None:
    """Test that HTTPAuthorizer rejects OIDC role mappings with empty permissions list."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [
                {
                    "username": "testuser",
                    "algorithm": "sha256",
                    "salt": "salt",
                    "password_hash": hash_password(HashAlgorithm.SHA256, "salt", "password"),
                }
            ],
            "permissions": [{"username": "testuser", "operation": "Read", "resource": ".*"}],
            "oidc_role_mappings": [{"role": "reader", "permissions": []}],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    try:
        authorizer = HTTPAuthorizer(auth_file=auth_file)
        with pytest.raises(InvalidConfiguration, match="empty permissions list"):
            authorizer._load_authfile()
    finally:
        Path(auth_file).unlink()


def test_http_authorizer_validates_invalid_permission_type() -> None:
    """Test that HTTPAuthorizer rejects OIDC role mappings with invalid permission types."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [
                {
                    "username": "testuser",
                    "algorithm": "sha256",
                    "salt": "salt",
                    "password_hash": hash_password(HashAlgorithm.SHA256, "salt", "password"),
                }
            ],
            "permissions": [{"username": "testuser", "operation": "Read", "resource": ".*"}],
            "oidc_role_mappings": [{"role": "reader", "permissions": ["schema:read", ""]}],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    try:
        authorizer = HTTPAuthorizer(auth_file=auth_file)
        with pytest.raises(InvalidConfiguration, match="invalid permission"):
            authorizer._load_authfile()
    finally:
        Path(auth_file).unlink()


def test_oidc_authorizer_initialization() -> None:
    """Test that OIDCAuthorizer can be initialized properly."""
    config = Config(
        sasl_oauthbearer_jwks_endpoint_url="https://example.com/jwks",
        sasl_oauthbearer_expected_issuer="https://example.com",
        sasl_oauthbearer_expected_audience="karapace-api",
    )

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [
                {
                    "username": "testuser",
                    "algorithm": "sha256",
                    "salt": "salt",
                    "password_hash": hash_password(HashAlgorithm.SHA256, "salt", "password"),
                }
            ],
            "permissions": [{"username": "testuser", "operation": "Read", "resource": ".*"}],
            "oidc_role_mappings": [{"role": "admin", "permissions": ["schema:read", "schema:write"]}],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    try:
        http_authorizer = HTTPAuthorizer(auth_file=auth_file)
        http_authorizer._load_authfile()

        oidc_authorizer = OIDCAuthorizer(config=config, http_authorizer=http_authorizer)

        assert oidc_authorizer.config == config
        assert oidc_authorizer.http_authorizer == http_authorizer
    finally:
        Path(auth_file).unlink()


def test_oidc_authorizer_get_role_mappings() -> None:
    """Test that OIDCAuthorizer can access role mappings from HTTPAuthorizer."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        auth_data = {
            "users": [
                {
                    "username": "testuser",
                    "algorithm": "sha256",
                    "salt": "salt",
                    "password_hash": hash_password(HashAlgorithm.SHA256, "salt", "password"),
                }
            ],
            "permissions": [{"username": "testuser", "operation": "Read", "resource": ".*"}],
            "oidc_role_mappings": [
                {"role": "admin", "permissions": ["schema:read", "schema:write"]},
                {"role": "reader", "permissions": ["schema:read"]},
            ],
        }
        json.dump(auth_data, f)
        auth_file = f.name

    try:
        http_authorizer = HTTPAuthorizer(auth_file=auth_file)
        http_authorizer._load_authfile()

        config = Config()
        oidc_authorizer = OIDCAuthorizer(config=config, http_authorizer=http_authorizer)

        role_mappings = oidc_authorizer.get_oidc_role_mappings()
        assert len(role_mappings) == 2
        assert role_mappings["admin"] == ["schema:read", "schema:write"]
        assert role_mappings["reader"] == ["schema:read"]
    finally:
        Path(auth_file).unlink()
