"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

Permission matching logic for authorization.
"""

from __future__ import annotations

from enum import Enum

import logging
import re

log = logging.getLogger(__name__)


class Operation(Enum):
    """Supported operations for authorization."""

    Read = "Read"
    Write = "Write"


class PermissionMatcher:
    """Handles permission matching logic for OIDC authorization.

    Permissions follow the format "operation:resource_pattern" where:
    - operation: read, write, or admin
    - resource_pattern: glob-style pattern (* and ? wildcards supported)

    Examples:
        - "read:*" - Read access to all resources
        - "write:Subject:*" - Write access to all subjects
        - "read:Subject:my-subject" - Read access to specific subject
        - "admin:*" - Admin access (all operations) to all resources
    """

    @staticmethod
    def check_permission(
        permission: str,
        operation: Operation,
        resource: str,
        username: str,
    ) -> bool:
        """Check if a permission allows the given operation on the resource.

        Args:
            permission: Permission string in format "operation:resource_pattern"
            operation: Operation being performed (Read or Write)
            resource: Resource being accessed
            username: Username for logging purposes

        Returns:
            True if permission allows the operation, False otherwise
        """
        parts = permission.split(":", 1)
        if len(parts) != 2:
            log.warning("Invalid permission format '%s' for user '%s'", permission, username)
            return False

        perm_operation, perm_resource_pattern = parts

        # Check operation match
        if not PermissionMatcher._check_operation_match(perm_operation, operation):
            return False

        # Check resource match using pattern matching
        return PermissionMatcher._check_resource_match(
            perm_resource_pattern, resource, permission, username
        )

    @staticmethod
    def _check_operation_match(perm_operation: str, operation: Operation) -> bool:
        """Check if permission operation matches the requested operation.

        Args:
            perm_operation: Operation from permission (read, write, admin)
            operation: Requested operation (Read or Write)

        Returns:
            True if operations match, False otherwise
        """
        perm_op_lower = perm_operation.lower()

        # "read" permission allows Read operations only
        if perm_op_lower == "read" and operation == Operation.Read:
            return True

        # "write" permission allows both Read and Write operations
        if perm_op_lower == "write":
            return True

        # "admin" permission allows all operations
        if perm_op_lower == "admin":
            return True

        return False

    @staticmethod
    def _check_resource_match(
        pattern: str,
        resource: str,
        permission: str,
        username: str,
    ) -> bool:
        """Check if resource matches the pattern using glob-style matching.

        Args:
            pattern: Resource pattern with optional wildcards (* and ?)
            resource: Resource being accessed
            permission: Full permission string for logging
            username: Username for logging purposes

        Returns:
            True if resource matches pattern, False otherwise
        """
        try:
            # Escape special regex characters except * and ?
            regex_pattern = re.escape(pattern)
            # Replace escaped wildcards with regex equivalents
            regex_pattern = regex_pattern.replace(r"\*", ".*").replace(r"\?", ".")
            # Anchor the pattern to match the entire string
            regex_pattern = f"^{regex_pattern}$"

            if re.match(regex_pattern, resource):
                return True
        except re.error as e:
            log.error(
                "Invalid resource pattern '%s' in permission '%s': %s",
                pattern,
                permission,
                e
            )

        return False

    @staticmethod
    def match_any_permission(
        permissions: set[str],
        operation: Operation,
        resource: str,
        username: str,
    ) -> bool:
        """Check if any permission in the set allows the operation on the resource.

        Args:
            permissions: Set of permission strings
            operation: Operation being performed
            resource: Resource being accessed
            username: Username for logging purposes

        Returns:
            True if any permission matches, False otherwise
        """
        for permission in permissions:
            if PermissionMatcher.check_permission(permission, operation, resource, username):
                return True
        return False

