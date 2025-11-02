"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

OIDC role mapping and extraction.
"""

import logging

import jmespath

from karapace.core.config import InvalidConfiguration
from karapace.core.auth_modules.oidc.types import JWTClaims, OIDCRoleMappingData

LOG = logging.getLogger(__name__)


def validate_and_build_oidc_role_mappings(mappings: list[OIDCRoleMappingData]) -> dict[str, list[str]]:
    """Validate OIDC role mappings and build a dict for easy lookup.

    Args:
        mappings: List of role mapping objects from auth file

    Returns:
        Mapping of role -> permissions
    """
    result: dict[str, list[str]] = {}
    for idx, mapping in enumerate(mappings):
        if not isinstance(mapping, dict):
            raise InvalidConfiguration(f"OIDC role mapping at index {idx} must be a dictionary")
        if "role" not in mapping:
            raise InvalidConfiguration(f"OIDC role mapping at index {idx} is missing 'role' field")
        if "permissions" not in mapping:
            raise InvalidConfiguration(f"OIDC role mapping at index {idx} is missing 'permissions' field")

        role = mapping["role"]
        permissions = mapping["permissions"]

        if not isinstance(role, str):
            raise InvalidConfiguration(f"OIDC role mapping at index {idx}: 'role' must be a string")
        if not role:
            raise InvalidConfiguration(f"OIDC role mapping at index {idx}: 'role' cannot be empty")
        if not isinstance(permissions, list):
            raise InvalidConfiguration(f"OIDC role mapping at index {idx}: 'permissions' must be a list")
        if not permissions:
            raise InvalidConfiguration(f"OIDC role mapping at index {idx}: 'permissions' cannot be empty")
        for perm_idx, perm in enumerate(permissions):
            if not isinstance(perm, str):
                raise InvalidConfiguration(
                    f"OIDC role mapping at index {idx}: permission at index {perm_idx} must be a string"
                )

        if role in result:
            raise InvalidConfiguration(f"OIDC role mapping: duplicate role '{role}'")
        result[role] = permissions

    return result


def extract_roles(decoded_token: JWTClaims, roles_claim_path: str | None, subject_for_log: str) -> list[str]:
    """Extract roles from a decoded token using an optional JMESPath expression.

    Args:
        decoded_token: JWT claims (well-typed, no runtime validation needed)
        roles_claim_path: JMESPath expression or None
        subject_for_log: Subject used for logging context
    """
    roles: list[str] = []
    if not roles_claim_path:
        return roles

    try:
        roles_data = jmespath.search(roles_claim_path, decoded_token)

        if roles_data is not None:
            if isinstance(roles_data, list):
                roles = [str(role) for role in roles_data if isinstance(role, str)]
                if len(roles) != len(roles_data):
                    LOG.warning("Some roles in token are not strings and were ignored for user '%s'", subject_for_log)
            elif isinstance(roles_data, str):
                roles = [roles_data]
            else:
                LOG.warning("Roles claim has unexpected format (not list or string) for user '%s'", subject_for_log)
        else:
            LOG.warning(
                "Roles claim path '%s' did not match any data in token for user '%s'",
                roles_claim_path,
                subject_for_log,
            )
    except jmespath.exceptions.JMESPathError as e:
        LOG.error("Invalid JMESPath expression '%s': %s", roles_claim_path, e)

    return roles


