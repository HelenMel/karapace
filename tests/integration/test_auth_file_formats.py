"""
Test auth file formats with OIDC role mappings

Copyright (c) 2025 Aiven Ltd
See LICENSE for details
"""

from karapace.core.auth import HTTPAuthorizer
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    "auth_file",
    [
        "karapace.auth.json",
        "karapace.auth.google.json",
        "karapace.auth.azure.json",
        "karapace.auth.keycloak.json",
    ],
)
def test_sample_auth_files_load_successfully(auth_file: str) -> None:
    """Test that all sample auth files can be loaded successfully.
    
    This verifies that the auth file format is correct and includes
    proper OIDC role mappings.
    
    Args:
        auth_file: Name of the auth file to test.
    """
    config_dir = Path(__file__).parent / "config"
    auth_file_path = str(config_dir / auth_file)

    # Create authorizer and load the auth file
    authorizer = HTTPAuthorizer(auth_file=auth_file_path)
    authorizer._load_authfile()

    # Verify basic structure is loaded
    assert len(authorizer.user_db) > 0, f"No users loaded from {auth_file}"
    assert len(authorizer.permissions) > 0, f"No permissions loaded from {auth_file}"
    
    # Verify OIDC role mappings are loaded
    assert len(authorizer.oidc_role_mappings) > 0, f"No OIDC role mappings loaded from {auth_file}"
    
    # Verify all role mappings have non-empty roles and permissions
    for role, permissions in authorizer.oidc_role_mappings.items():
        assert role, f"Empty role name in {auth_file}"
        assert len(permissions) > 0, f"Empty permissions list for role '{role}' in {auth_file}"
        assert all(isinstance(p, str) and p for p in permissions), \
            f"Invalid permission in role '{role}' in {auth_file}"


def test_google_auth_file_role_mappings() -> None:
    """Test that Google auth file has expected role mappings."""
    config_dir = Path(__file__).parent / "config"
    auth_file_path = str(config_dir / "karapace.auth.google.json")

    authorizer = HTTPAuthorizer(auth_file=auth_file_path)
    authorizer._load_authfile()

    # Verify expected Google roles are present
    assert "viewer" in authorizer.oidc_role_mappings
    assert "editor" in authorizer.oidc_role_mappings
    assert "owner" in authorizer.oidc_role_mappings

    # Verify role hierarchies make sense
    viewer_perms = set(authorizer.oidc_role_mappings["viewer"])
    editor_perms = set(authorizer.oidc_role_mappings["editor"])
    owner_perms = set(authorizer.oidc_role_mappings["owner"])

    # Editor should have all viewer permissions plus more
    assert viewer_perms.issubset(editor_perms), "Editor should have all viewer permissions"
    
    # Owner should have all editor permissions plus more
    assert editor_perms.issubset(owner_perms), "Owner should have all editor permissions"


def test_azure_auth_file_role_mappings() -> None:
    """Test that Azure auth file has expected role mappings."""
    config_dir = Path(__file__).parent / "config"
    auth_file_path = str(config_dir / "karapace.auth.azure.json")

    authorizer = HTTPAuthorizer(auth_file=auth_file_path)
    authorizer._load_authfile()

    # Verify expected Azure role naming convention
    assert "SchemaRegistry.Reader" in authorizer.oidc_role_mappings
    assert "SchemaRegistry.Contributor" in authorizer.oidc_role_mappings
    assert "SchemaRegistry.Administrator" in authorizer.oidc_role_mappings

    # Verify role permissions
    reader_perms = authorizer.oidc_role_mappings["SchemaRegistry.Reader"]
    contributor_perms = authorizer.oidc_role_mappings["SchemaRegistry.Contributor"]
    admin_perms = authorizer.oidc_role_mappings["SchemaRegistry.Administrator"]

    # Reader should only have read permissions
    assert all("read" in perm.lower() for perm in reader_perms), \
        "Reader role should only have read permissions"
    
    # Contributor should have write permissions
    assert any("write" in perm.lower() for perm in contributor_perms), \
        "Contributor role should have write permissions"
    
    # Administrator should have delete permissions
    assert any("delete" in perm.lower() for perm in admin_perms), \
        "Administrator role should have delete permissions"


def test_keycloak_auth_file_role_mappings() -> None:
    """Test that Keycloak auth file has expected role mappings."""
    config_dir = Path(__file__).parent / "config"
    auth_file_path = str(config_dir / "karapace.auth.keycloak.json")

    authorizer = HTTPAuthorizer(auth_file=auth_file_path)
    authorizer._load_authfile()

    # Verify expected Keycloak roles with prefix
    assert "karapace-schema-reader" in authorizer.oidc_role_mappings
    assert "karapace-schema-writer" in authorizer.oidc_role_mappings
    assert "karapace-subject-reader" in authorizer.oidc_role_mappings
    assert "karapace-subject-manager" in authorizer.oidc_role_mappings
    assert "karapace-admin" in authorizer.oidc_role_mappings

    # Verify granular permission model
    schema_reader = authorizer.oidc_role_mappings["karapace-schema-reader"]
    subject_reader = authorizer.oidc_role_mappings["karapace-subject-reader"]
    
    # Schema reader should only have schema:read
    assert schema_reader == ["schema:read"], "Schema reader should only have schema:read permission"
    
    # Subject reader should only have subject:read
    assert subject_reader == ["subject:read"], "Subject reader should only have subject:read permission"
    
    # Admin should have all permissions
    admin_perms = authorizer.oidc_role_mappings["karapace-admin"]
    assert len(admin_perms) >= 7, "Admin should have comprehensive permissions"


def test_backward_compatibility_without_oidc_mappings() -> None:
    """Test that auth files without OIDC mappings still work (backward compatibility)."""
    import json
    import tempfile
    from pathlib import Path

    # Create a minimal auth file without OIDC mappings
    auth_data = {
        "users": [
            {
                "username": "testuser",
                "algorithm": "sha256",
                "salt": "testsalt",
                "password_hash": "testhash123",
            }
        ],
        "permissions": [
            {"username": "testuser", "operation": "Read", "resource": ".*"}
        ],
    }

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(auth_data, f)
        temp_auth_file = f.name

    try:
        authorizer = HTTPAuthorizer(auth_file=temp_auth_file)
        authorizer._load_authfile()

        # Verify it loads successfully
        assert len(authorizer.user_db) == 1
        assert len(authorizer.permissions) == 1
        
        # OIDC role mappings should be empty but not cause errors
        assert len(authorizer.oidc_role_mappings) == 0
    finally:
        Path(temp_auth_file).unlink()

