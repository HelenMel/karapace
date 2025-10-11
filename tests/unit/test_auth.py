"""
Copyright (c) 2024 Aiven Ltd
See LICENSE for details
"""

import json
import pytest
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


def test_oidc_authorizer_placeholder_methods() -> None:
    """Test OIDCAuthorizer placeholder method implementations."""
    config = Config()
    authorizer = OIDCAuthorizer(config=config)
    
    # Test authenticate returns a User object
    user = authorizer.authenticate(username="testuser", password="token")
    assert user is not None
    assert isinstance(user, User)
    assert user.username == "testuser"
    
    # Test get_user returns a User object
    user = authorizer.get_user("testuser")
    assert user is not None
    assert isinstance(user, User)
    assert user.username == "testuser"
    
    # Test check_authorization returns False (placeholder)
    result = authorizer.check_authorization(user, Operation.Read, "Subject:test")
    assert result is False
    
    # Test check_authorization_any returns False (placeholder)
    result = authorizer.check_authorization_any(user, Operation.Read, ["Subject:test"])
    assert result is False
