"""
Copyright (c) 2023 Aiven Ltd
See LICENSE for details
"""

from __future__ import annotations

from base64 import b64encode
from dataclasses import dataclass, field
from enum import Enum, unique
from hmac import compare_digest
from karapace.core.config import Config, InvalidConfiguration
from karapace.core.stats import StatsClient
from karapace.core.utils import json_decode, json_encode
from typing import Protocol
from typing_extensions import override, TypedDict
from watchfiles import awatch, Change

import argparse
import asyncio
import base64
import hashlib
import logging
import os
import re
import secrets
import sys

log = logging.getLogger(__name__)


class AuthenticationError(Exception):
    pass


@unique
class Operation(Enum):
    Read = "Read"
    Write = "Write"


@unique
class HashAlgorithm(Enum):
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    SCRYPT = "scrypt"


def hash_password(algorithm: HashAlgorithm, salt: str, plaintext_password: str) -> str:
    if algorithm in [HashAlgorithm.SHA1, HashAlgorithm.SHA256, HashAlgorithm.SHA512]:
        return b64encode(
            hashlib.pbkdf2_hmac(algorithm.value, bytearray(plaintext_password, "UTF-8"), bytearray(salt, "UTF-8"), 5000)
        ).decode("ascii")
    if algorithm == HashAlgorithm.SCRYPT:
        return str(
            base64.b64encode(
                hashlib.scrypt(bytearray(plaintext_password, "utf-8"), salt=bytearray(salt, "utf-8"), n=16384, r=8, p=1)
            ),
            encoding="utf-8",
        )
    raise NotImplementedError(f"Hash algorithm '{algorithm}' is not implemented")


@dataclass
class User:
    username: str
    algorithm: HashAlgorithm
    salt: str
    password_hash: str = field(repr=False)

    def compare_password(self, plaintext_password: str) -> bool:
        return compare_digest(self.password_hash, hash_password(self.algorithm, self.salt, plaintext_password))


@dataclass(frozen=True)
class ACLEntry:
    username: str
    operation: Operation
    resource: re.Pattern


class UserData(TypedDict):
    username: str
    algorithm: str
    salt: str
    password_hash: str


class ACLEntryData(TypedDict):
    username: str
    operation: str
    resource: str


class OIDCRoleMappingData(TypedDict):
    role: str
    permissions: list[str]


class AuthData(TypedDict, total=False):
    users: list[UserData]
    permissions: list[ACLEntryData]
    oidc_role_mappings: list[OIDCRoleMappingData]


class AuthenticateProtocol(Protocol):
    def authenticate(self, *, username: str, password: str) -> User | None: ...


class AuthorizeProtocol(Protocol):
    def get_user(self, username: str) -> User | None: ...

    def check_authorization(self, user: User | None, operation: Operation, resource: str) -> bool: ...

    def check_authorization_any(self, user: User | None, operation: Operation, resources: list[str]) -> bool: ...


class AuthenticatorAndAuthorizer(AuthenticateProtocol, AuthorizeProtocol):
    MUST_AUTHENTICATE: bool = True

    async def close(self) -> None: ...

    async def start(self, stats: StatsClient) -> None: ...


class NoAuthAndAuthz(AuthenticatorAndAuthorizer):
    MUST_AUTHENTICATE: bool = False

    @override
    def authenticate(self, *, username: str, password: str) -> User | None:
        return None

    @override
    def get_user(self, username: str) -> User | None:
        return None

    @override
    def check_authorization(self, user: User | None, operation: Operation, resource: str) -> bool:
        return True

    @override
    def check_authorization_any(self, user: User | None, operation: Operation, resources: list[str]) -> bool:
        return True

    @override
    async def close(self) -> None:
        pass

    @override
    async def start(self, stats: StatsClient) -> None:
        pass


class ACLAuthorizer(AuthorizeProtocol):
    def __init__(self, *, user_db: dict[str, User] | None = None, permissions: list[ACLEntry] | None = None) -> None:
        self.user_db = user_db or {}
        self.permissions = permissions or []

    def get_user(self, username: str) -> User | None:
        return self.user_db.get(username)

    def _check_resources(self, resources: list[str], aclentry: ACLEntry) -> bool:
        for resource in resources:
            if aclentry.resource.match(resource) is not None:
                return True
        return False

    def _check_operation(self, operation: Operation, aclentry: ACLEntry) -> bool:
        """Does ACL entry allow given operation.

        An entry at minimum gives Read permission. Write permission implies Read."""
        return operation == Operation.Read or aclentry.operation == Operation.Write

    @override
    def check_authorization(self, user: User | None, operation: Operation, resource: str) -> bool:
        if user is None:
            return False

        for aclentry in self.permissions:
            if (
                aclentry.username == user.username
                and self._check_operation(operation, aclentry)
                and self._check_resources([resource], aclentry)
            ):
                return True
        return False

    @override
    def check_authorization_any(self, user: User | None, operation: Operation, resources: list[str]) -> bool:
        """Checks that user is authorized to one of the resources in the list.

        If any resource in the list matches the permission the function returns True. This indicates only that
        one resource matches the permission and other resources may not.
        """
        if user is None:
            return False

        for aclentry in self.permissions:
            if (
                aclentry.username == user.username
                and self._check_operation(operation, aclentry)
                and self._check_resources(resources, aclentry)
            ):
                return True
        return False


class HTTPAuthorizer(ACLAuthorizer, AuthenticatorAndAuthorizer):
    def __init__(self, auth_file: str) -> None:
        super().__init__()
        self._auth_filename: str = auth_file
        self._auth_mtime: float = -1
        self._refresh_auth_task: asyncio.Task | None = None
        self._refresh_auth_awatch_stop_event = asyncio.Event()
        self.oidc_role_mappings: dict[str, list[str]] = {}

    @property
    def authfile_last_modified(self) -> float:
        return self._auth_mtime

    @override
    async def start(self, stats: StatsClient) -> None:
        """Start authfile refresher task"""
        self._load_authfile()

        async def _refresh_authfile() -> None:
            """Reload authfile, but keep old auth data if loading fails"""
            while True:
                try:
                    async for changes in awatch(self._auth_filename, stop_event=self._refresh_auth_awatch_stop_event):
                        try:
                            self._load_authfile()
                        except InvalidConfiguration as e:
                            log.warning("Could not load authentication file: %s", e)

                        if Change.deleted in {change for change, _ in changes}:
                            # Reset watch after delete event (e.g. file is replaced)
                            break
                except asyncio.CancelledError:
                    log.info("Closing schema registry ACL refresh task")
                    return
                except Exception as ex:
                    log.exception("Schema registry auth file could not be loaded")
                    stats.unexpected_exception(ex=ex, where="schema_registry_authfile_reloader")
                    return

        self._refresh_auth_task = asyncio.create_task(_refresh_authfile())

    @override
    async def close(self) -> None:
        if self._refresh_auth_task is not None:
            self._refresh_auth_awatch_stop_event.set()
            self._refresh_auth_task.cancel()
            self._refresh_auth_task = None

    def _validate_and_build_oidc_role_mappings(self, mappings: list[OIDCRoleMappingData]) -> dict[str, list[str]]:
        """Validate OIDC role mappings and build a dict for easy lookup."""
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

    def _load_authfile(self) -> None:
        try:
            statinfo = os.stat(self._auth_filename)
            with open(self._auth_filename) as authfile:
                authdata = json_decode(authfile, AuthData)

                users = {
                    user["username"]: User(
                        username=user["username"],
                        algorithm=HashAlgorithm(user["algorithm"]),
                        salt=user["salt"],
                        password_hash=user["password_hash"],
                    )
                    for user in authdata.get("users", [])
                }
                permissions = [
                    ACLEntry(entry["username"], Operation(entry["operation"]), re.compile(entry["resource"]))
                    for entry in authdata.get("permissions", [])
                ]
                
                # Load and validate OIDC role mappings if present
                oidc_role_mappings: dict[str, list[str]] = {}
                if "oidc_role_mappings" in authdata:
                    oidc_role_mappings = self._validate_and_build_oidc_role_mappings(
                        authdata["oidc_role_mappings"]
                    )
                
                self.user_db = users
                self.permissions = permissions
                self.oidc_role_mappings = oidc_role_mappings
                
                log.info("Successfully loaded auth file with %d users, %d permissions, %d OIDC role mappings", 
                         len(users), len(permissions), len(oidc_role_mappings))
            self._auth_mtime = statinfo.st_mtime
        except InvalidConfiguration:
            raise
        except Exception as ex:
            raise InvalidConfiguration("Failed to load auth file") from ex

    @override
    def authenticate(self, *, username: str, password: str) -> User | None:
        user = self.get_user(username)
        if user is None or not user.compare_password(password):
            raise AuthenticationError()

        return user


class OIDCAuthorizer(AuthenticatorAndAuthorizer):
    """OIDC-based authenticator and authorizer.
    
    This class provides authentication using OIDC tokens and authorization based on role mappings.
    Role mappings are loaded from the auth file.
    """
    
    def __init__(self, config: Config, auth_file: str | None = None) -> None:
        """Initialize the OIDC authorizer.
        
        Args:
            config: Karapace configuration containing OIDC settings
            auth_file: Optional path to auth file containing OIDC role mappings
        """
        self.config = config
        self.auth_file = auth_file
        self._oidc_role_mappings: dict[str, list[str]] = {}
        self._http_authorizer: HTTPAuthorizer | None = None
        
        # Load OIDC role mappings from auth file if provided
        if auth_file:
            self._http_authorizer = HTTPAuthorizer(auth_file)
    
    async def start(self, stats: StatsClient) -> None:
        """Start the authorizer and load role mappings."""
        if self._http_authorizer:
            await self._http_authorizer.start(stats)
            self._oidc_role_mappings = self._http_authorizer.oidc_role_mappings
    
    async def close(self) -> None:
        """Close the authorizer and cleanup resources."""
        if self._http_authorizer:
            await self._http_authorizer.close()
    
    def authenticate(self, *, username: str, password: str) -> User | None:
        """Authenticate a user using OIDC token.
        
        This is a placeholder implementation. Actual token validation will be added later.
        
        Args:
            username: The username (subject) from the OIDC token
            password: The OIDC token (JWT)
        
        Returns:
            A User object representing the authenticated user, or None if authentication fails
        """
        # Placeholder: return a temporary User object for type-correctness
        # Actual implementation will validate the JWT token and extract user information
        return User(
            username=username,
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash=""
        )
    
    def get_user(self, username: str) -> User | None:
        """Get a user by username.
        
        This is a placeholder implementation.
        
        Args:
            username: The username to look up
        
        Returns:
            A User object or None if not found
        """
        # Placeholder: return a temporary User object for type-correctness
        return User(
            username=username,
            algorithm=HashAlgorithm.SHA256,
            salt="",
            password_hash=""
        )
    
    def check_authorization(self, user: User | None, operation: Operation, resource: str) -> bool:
        """Check if a user is authorized to perform an operation on a resource.
        
        This is a placeholder implementation. Actual authorization logic will be added later.
        
        Args:
            user: The user to check authorization for
            operation: The operation to perform (Read or Write)
            resource: The resource to access
        
        Returns:
            True if authorized, False otherwise
        """
        # Placeholder: always return False until actual implementation
        return False
    
    def check_authorization_any(self, user: User | None, operation: Operation, resources: list[str]) -> bool:
        """Check if a user is authorized to perform an operation on any of the given resources.
        
        This is a placeholder implementation. Actual authorization logic will be added later.
        
        Args:
            user: The user to check authorization for
            operation: The operation to perform (Read or Write)
            resources: The list of resources to check
        
        Returns:
            True if authorized for at least one resource, False otherwise
        """
        # Placeholder: always return False until actual implementation
        return False
    
    def get_oidc_role_mappings(self) -> dict[str, list[str]]:
        """Get the OIDC role mappings loaded from the auth file.
        
        Returns:
            A dictionary mapping role names to lists of permissions
        """
        return self._oidc_role_mappings


def get_authorizer(
    config: Config,
    http_authorizer: HTTPAuthorizer,
    no_auth_authorizer: NoAuthAndAuthz,
) -> AuthenticatorAndAuthorizer:
    return http_authorizer if config.registry_authfile else no_auth_authorizer


def main() -> int:
    parser = argparse.ArgumentParser(prog="karapace_mkpasswd", description="Karapace password hasher")
    parser.add_argument("-u", "--user", help="Username", type=str)
    parser.add_argument(
        "-a", "--algorithm", help="Hash algorithm", choices=["sha1", "sha256", "sha512", "scrypt"], default="sha512"
    )
    parser.add_argument(metavar="password", dest="plaintext_password", help="Password to hash", type=str)
    parser.add_argument("salt", help="Salt for hashing, random generated if not given", nargs="?", type=str)
    args = parser.parse_args()
    salt: str = args.salt or secrets.token_urlsafe(nbytes=16)
    result = {}
    if args.user:
        result["username"] = args.user
    result["algorithm"] = args.algorithm
    result["salt"] = salt
    result["password_hash"] = hash_password(HashAlgorithm(args.algorithm), salt, args.plaintext_password)

    print(json_encode(result, compact=False, indent=4))
    return 0


if __name__ == "__main__":
    sys.exit(main())
