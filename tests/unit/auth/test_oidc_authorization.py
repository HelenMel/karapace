"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

Tests for OIDC authorization with role-based permissions.
"""

import pytest

from dataclasses import dataclass
from karapace.core.auth import OIDCAuthorizer, Operation
from tests.unit.auth.conftest import create_test_user
from typing import Any


@dataclass
class AuthorizationTestCase:
    """Test case for basic authorization checks."""
    test_id: str
    auth_data: dict[str, Any]
    user_roles: list[str]
    operation: Operation
    resource: str
    expected: bool
    description: str = ""


@pytest.mark.parametrize(
    "test_case",
    [
        AuthorizationTestCase(
            test_id="admin_can_read",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:*", "write:*"]},
                    {"role": "viewer", "permissions": ["read:*"]},
                ],
            },
            user_roles=["admin"],
            operation=Operation.Read,
            resource="Subject:test-subject",
            expected=True,
            description="Admin with read permissions can read"
        ),
        AuthorizationTestCase(
            test_id="admin_can_write",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:*", "write:*"]},
                    {"role": "viewer", "permissions": ["read:*"]},
                ],
            },
            user_roles=["admin"],
            operation=Operation.Write,
            resource="Subject:test-subject",
            expected=True,
            description="Admin with write permissions can write"
        ),
        AuthorizationTestCase(
            test_id="viewer_can_read",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "viewer", "permissions": ["read:*"]},
                ],
            },
            user_roles=["viewer"],
            operation=Operation.Read,
            resource="Subject:test-subject",
            expected=True,
            description="Viewer with read-only permissions can read"
        ),
        AuthorizationTestCase(
            test_id="viewer_cannot_write",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "viewer", "permissions": ["read:*"]},
                ],
            },
            user_roles=["viewer"],
            operation=Operation.Write,
            resource="Subject:test-subject",
            expected=False,
            description="Viewer without write permissions cannot write"
        ),
        AuthorizationTestCase(
            test_id="no_roles_cannot_read",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:*", "write:*"]},
                ],
            },
            user_roles=[],
            operation=Operation.Read,
            resource="Subject:test-subject",
            expected=False,
            description="User with no roles cannot read"
        ),
        AuthorizationTestCase(
            test_id="no_roles_cannot_write",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:*", "write:*"]},
                ],
            },
            user_roles=[],
            operation=Operation.Write,
            resource="Subject:test-subject",
            expected=False,
            description="User with no roles cannot write"
        ),
        AuthorizationTestCase(
            test_id="unmapped_role_cannot_read",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:*", "write:*"]},
                ],
            },
            user_roles=["unknown-role"],
            operation=Operation.Read,
            resource="Subject:test-subject",
            expected=False,
            description="User with unmapped role cannot read"
        ),
        AuthorizationTestCase(
            test_id="unmapped_role_cannot_write",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:*", "write:*"]},
                ],
            },
            user_roles=["unknown-role"],
            operation=Operation.Write,
            resource="Subject:test-subject",
            expected=False,
            description="User with unmapped role cannot write"
        ),
        AuthorizationTestCase(
            test_id="no_mappings_cannot_read",
            auth_data={
                "users": [],
                "permissions": [],
            },
            user_roles=["admin"],
            operation=Operation.Read,
            resource="Subject:test-subject",
            expected=False,
            description="User fails when no role mappings configured"
        ),
        AuthorizationTestCase(
            test_id="no_mappings_cannot_write",
            auth_data={
                "users": [],
                "permissions": [],
            },
            user_roles=["admin"],
            operation=Operation.Write,
            resource="Subject:test-subject",
            expected=False,
            description="User fails when no role mappings configured"
        ),
    ],
    ids=lambda tc: tc.test_id,
)
@pytest.mark.asyncio
async def test_check_authorization_basic(
    oidc_authorizer_with_auth_file,
    test_case: AuthorizationTestCase
) -> None:
    """Test basic authorization scenarios with different roles and permissions."""
    async with oidc_authorizer_with_auth_file(test_case.auth_data) as authorizer:
        user = create_test_user(roles=test_case.user_roles)
        result = authorizer.check_authorization(user, test_case.operation, test_case.resource)
        assert result is test_case.expected, test_case.description


@pytest.mark.asyncio
async def test_check_authorization_with_resource_patterns(oidc_authorizer_with_auth_file) -> None:
    """Test authorization with different resource patterns."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "subject-admin", "permissions": ["write:Subject:*"]},
            {"role": "config-reader", "permissions": ["read:Config:*"]},
            {"role": "specific-writer", "permissions": ["write:Subject:my-subject"]},
        ],
    }
    
    async with oidc_authorizer_with_auth_file(auth_data) as authorizer:
        # Test subject-admin role
        user1 = create_test_user(username="user1", roles=["subject-admin"])
        assert authorizer.check_authorization(user1, Operation.Write, "Subject:any-subject") is True
        assert authorizer.check_authorization(user1, Operation.Read, "Subject:any-subject") is True
        assert authorizer.check_authorization(user1, Operation.Read, "Config:any-config") is False
        
        # Test config-reader role
        user2 = create_test_user(username="user2", roles=["config-reader"])
        assert authorizer.check_authorization(user2, Operation.Read, "Config:any-config") is True
        assert authorizer.check_authorization(user2, Operation.Write, "Config:any-config") is False
        assert authorizer.check_authorization(user2, Operation.Read, "Subject:any-subject") is False
        
        # Test specific-writer role
        user3 = create_test_user(username="user3", roles=["specific-writer"])
        assert authorizer.check_authorization(user3, Operation.Write, "Subject:my-subject") is True
        assert authorizer.check_authorization(user3, Operation.Read, "Subject:my-subject") is True
        assert authorizer.check_authorization(user3, Operation.Write, "Subject:other-subject") is False


@pytest.mark.asyncio
async def test_check_authorization_any_with_roles(oidc_authorizer_with_auth_file) -> None:
    """Test check_authorization_any with roles."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "admin", "permissions": ["write:Subject:*"]},
        ],
    }
    
    async with oidc_authorizer_with_auth_file(auth_data) as authorizer:
        # Create a user with admin role
        user = create_test_user(roles=["admin"])
        
        # Check authorization for any resource in the list
        assert authorizer.check_authorization_any(
            user,
            Operation.Write,
            ["Config:test", "Subject:test", "Unknown:test"]
        ) is True
        
        # Check authorization when no resource matches
        assert authorizer.check_authorization_any(
            user,
            Operation.Write,
            ["Config:test", "Unknown:test"]
        ) is False


@pytest.mark.asyncio
async def test_check_authorization_with_multiple_roles(oidc_authorizer_with_auth_file) -> None:
    """Test authorization when user has multiple roles."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "reader", "permissions": ["read:Subject:*"]},
            {"role": "writer", "permissions": ["write:Config:*"]},
        ],
    }
    
    async with oidc_authorizer_with_auth_file(auth_data) as authorizer:
        # Create a user with multiple roles
        user = create_test_user(roles=["reader", "writer"])
        
        # User should have permissions from both roles
        assert authorizer.check_authorization(user, Operation.Read, "Subject:test") is True
        assert authorizer.check_authorization(user, Operation.Write, "Config:test") is True
        assert authorizer.check_authorization(user, Operation.Read, "Config:test") is True  # Write implies Read


@pytest.mark.parametrize(
    "test_case",
    [
        AuthorizationTestCase(
            test_id="wildcard_read_anything",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:Subject:*", "write:Subject:test-*"]},
                ],
            },
            user_roles=["admin"],
            operation=Operation.Read,
            resource="Subject:anything",
            expected=True,
            description="Wildcard allows reading any subject"
        ),
        AuthorizationTestCase(
            test_id="wildcard_read_test",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:Subject:*", "write:Subject:test-*"]},
                ],
            },
            user_roles=["admin"],
            operation=Operation.Read,
            resource="Subject:test",
            expected=True,
            description="Wildcard allows reading test subject"
        ),
        AuthorizationTestCase(
            test_id="prefix_write_test_1",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:Subject:*", "write:Subject:test-*"]},
                ],
            },
            user_roles=["admin"],
            operation=Operation.Write,
            resource="Subject:test-1",
            expected=True,
            description="Prefix pattern allows writing test-1"
        ),
        AuthorizationTestCase(
            test_id="prefix_write_test_abc",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:Subject:*", "write:Subject:test-*"]},
                ],
            },
            user_roles=["admin"],
            operation=Operation.Write,
            resource="Subject:test-abc",
            expected=True,
            description="Prefix pattern allows writing test-abc"
        ),
        AuthorizationTestCase(
            test_id="prefix_write_other_denied",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["read:Subject:*", "write:Subject:test-*"]},
                ],
            },
            user_roles=["admin"],
            operation=Operation.Write,
            resource="Subject:other",
            expected=False,
            description="Prefix pattern denies writing non-matching resource"
        ),
        AuthorizationTestCase(
            test_id="admin_permission_read",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["admin:*"]},
                ],
            },
            user_roles=["admin"],
            operation=Operation.Read,
            resource="Subject:test",
            expected=True,
            description="Admin permission grants read access"
        ),
        AuthorizationTestCase(
            test_id="admin_permission_write",
            auth_data={
                "users": [],
                "permissions": [],
                "oidc_role_mappings": [
                    {"role": "admin", "permissions": ["admin:*"]},
                ],
            },
            user_roles=["admin"],
            operation=Operation.Write,
            resource="Subject:test",
            expected=True,
            description="Admin permission grants write access"
        ),
    ],
    ids=lambda tc: tc.test_id,
)
@pytest.mark.asyncio
async def test_check_authorization_pattern_matching(
    oidc_authorizer_with_auth_file,
    test_case: AuthorizationTestCase
) -> None:
    """Test authorization with wildcard, prefix patterns, and admin permissions."""
    async with oidc_authorizer_with_auth_file(test_case.auth_data) as authorizer:
        user = create_test_user(roles=test_case.user_roles)
        result = authorizer.check_authorization(user, test_case.operation, test_case.resource)
        assert result is test_case.expected, test_case.description


@pytest.mark.asyncio
async def test_check_authorization_with_null_user() -> None:
    """Test that authorization fails with null user."""
    from karapace.core.config import Config
    
    config = Config()
    authorizer = OIDCAuthorizer(config=config)
    
    # Check authorization with None user (should fail)
    assert authorizer.check_authorization(None, Operation.Read, "Subject:test") is False


@pytest.mark.asyncio
async def test_check_authorization_any_with_multiple_resources(oidc_authorizer_with_auth_file) -> None:
    """Test check_authorization_any with multiple resources."""
    auth_data = {
        "users": [],
        "permissions": [],
        "oidc_role_mappings": [
            {"role": "reader", "permissions": ["read:Subject:allowed"]},
        ],
    }
    
    async with oidc_authorizer_with_auth_file(auth_data) as authorizer:
        # Create a user with reader role
        user = create_test_user(username="testuser", roles=["reader"])
        
        # Test with one allowed resource
        assert authorizer.check_authorization_any(
            user,
            Operation.Read,
            ["Subject:denied", "Subject:allowed", "Subject:other"]
        ) is True
        
        # Test with no allowed resources
        assert authorizer.check_authorization_any(
            user,
            Operation.Read,
            ["Subject:denied", "Subject:other"]
        ) is False

