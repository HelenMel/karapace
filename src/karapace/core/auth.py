"""
Copyright (c) 2023 Aiven Ltd
See LICENSE for details
"""

from __future__ import annotations

from aiohttp import ClientSession, ClientTimeout
from base64 import b64encode
from dataclasses import dataclass, field
from enum import Enum, unique
from hmac import compare_digest
from karapace.core.circuit_breaker import CircuitBreaker
from karapace.core.config import Config, InvalidConfiguration
from karapace.core.jwks_client import JWKSClient
from karapace.core.oidc_metrics import OIDCAuthMetrics
from karapace.core.oidc_token_validator import OIDCTokenValidator, TokenValidationError
from karapace.core.permission_matcher import Operation, PermissionMatcher
from karapace.core.stats import StatsClient
from karapace.core.utils import json_decode, json_encode
from typing import Any, Protocol
from typing_extensions import override, TypedDict
from watchfiles import awatch, Change

import argparse
import asyncio
import base64
import hashlib
import jmespath
import logging
import os
import re
import secrets
import sys
import time

log = logging.getLogger(__name__)


class OIDCAuthMetrics:
    """Metrics for OIDC authentication and authorization operations.
    
    This class encapsulates all OIDC-related metrics using OpenTelemetry.
    """
    
    def __init__(self, meter: Meter) -> None:
        """Initialize OIDC authentication metrics.
        
        Args:
            meter: OpenTelemetry meter instance for creating metrics
        """
        self._meter = meter
        
        # Token validation metrics
        self.token_validation_total: Counter = self._meter.create_counter(
            name="karapace_oidc_token_validation_total",
            description="Total number of OIDC token validation attempts",
            unit="1",
        )
        
        self.token_validation_duration_seconds: Histogram = self._meter.create_histogram(
            name="karapace_oidc_token_validation_duration_seconds",
            description="Duration of OIDC token validation operations",
            unit="s",
        )
        
        # JWKS fetch metrics
        self.jwks_fetch_total: Counter = self._meter.create_counter(
            name="karapace_oidc_jwks_fetch_total",
            description="Total number of JWKS fetch attempts",
            unit="1",
        )
        
        # JWKS cache metrics
        self.jwks_cache_total: Counter = self._meter.create_counter(
            name="karapace_oidc_jwks_cache_total",
            description="Total number of JWKS cache lookups",
            unit="1",
        )
        
        # Authorization metrics
        self.authorization_total: Counter = self._meter.create_counter(
            name="karapace_oidc_authorization_total",
            description="Total number of OIDC authorization checks",
            unit="1",
        )


class AuthenticationError(Exception):
    """Exception raised when authentication fails."""

    pass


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
    roles: list[str] = field(default_factory=list)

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

    def __init__(
        self,
        config: Config,
        auth_file: str | None = None,
        *,
        metrics: OIDCAuthMetrics | None = None,
        circuit_breaker_failure_threshold: int = 5,
        circuit_breaker_recovery_timeout: float = 60.0,
        circuit_breaker_success_threshold: int = 2,
    ) -> None:
        """Initialize the OIDC authorizer.

        Args:
            config: Karapace configuration containing OIDC settings
            auth_file: Optional path to auth file containing OIDC role mappings
            metrics: Optional OIDCAuthMetrics instance for recording metrics
            circuit_breaker_failure_threshold: Number of failures before opening circuit
            circuit_breaker_recovery_timeout: Time in seconds before attempting recovery
            circuit_breaker_success_threshold: Number of successes to close circuit
        """
        self.config = config
        self.auth_file = auth_file
        self._metrics = metrics
        self._oidc_role_mappings: dict[str, list[str]] = {}
        self._http_authorizer: HTTPAuthorizer | None = None

        # Initialize HTTP client session (will be set in start())
        self._session: ClientSession | None = None

        # Initialize circuit breaker
        self._circuit_breaker = CircuitBreaker(
            failure_threshold=circuit_breaker_failure_threshold,
            recovery_timeout=circuit_breaker_recovery_timeout,
            success_threshold=circuit_breaker_success_threshold,
        )

        # JWKS client and token validator (will be initialized in start())
        self._jwks_client: JWKSClient | None = None
        self._token_validator: OIDCTokenValidator | None = None

        # Load OIDC role mappings from auth file if provided
        if auth_file:
            self._http_authorizer = HTTPAuthorizer(auth_file)

    async def start(self, stats: StatsClient) -> None:
        """Start the authorizer and load role mappings."""
        # Initialize aiohttp ClientSession
        timeout = ClientTimeout(total=30)
        self._session = ClientSession(timeout=timeout)

        # Start HTTP authorizer if present
        if self._http_authorizer:
            await self._http_authorizer.start(stats)
            self._oidc_role_mappings = self._http_authorizer.oidc_role_mappings

        # Initialize JWKS client and token validator
        if self.config.sasl_oauthbearer_jwks_endpoint_url:
            self._jwks_client = JWKSClient(
                jwks_url=self.config.sasl_oauthbearer_jwks_endpoint_url,
                session=self._session,
                circuit_breaker=self._circuit_breaker,
                metrics=self._metrics,
            )

            self._token_validator = OIDCTokenValidator(
                expected_issuer=self.config.sasl_oauthbearer_expected_issuer,
                expected_audience=self.config.sasl_oauthbearer_expected_audience,
                roles_claim_path=self.config.sasl_oauthbearer_roles_claim_path,
                metrics=self._metrics,
            )

            # Pre-warm the cache by fetching JWKS
            await self._jwks_client.prewarm_cache()

    async def close(self) -> None:
        """Close the authorizer and cleanup resources."""
        # Close aiohttp session
        if self._session:
            await self._session.close()
            self._session = None

        # Close HTTP authorizer
        if self._http_authorizer:
            await self._http_authorizer.close()

    def authenticate(self, *, username: str, password: str) -> User | None:
        """Authenticate a user using OIDC token.

        Args:
            username: Not used for OIDC authentication (kept for interface compatibility)
            password: The OIDC token (JWT) to validate

        Returns:
            A User object representing the authenticated user with claims from the token

        Raises:
            AuthenticationError: If token validation fails for any reason
        """
        token = password

        # Validate required components are initialized
        if self._jwks_client is None or self._token_validator is None:
            log.error("OIDC components not initialized. Call start() first.")
            raise AuthenticationError("OIDC components not initialized")

        try:
            # Fetch JWKS (uses caching and single-flight)
            # Create a new event loop if there isn't one (for sync context)
            try:
                loop = asyncio.get_running_loop()
                # We're already in an async context, shouldn't happen for sync authenticate
                raise RuntimeError("authenticate() called from async context - this is unexpected")
            except RuntimeError as e:
                # No running loop (expected for sync calls), create one for this operation
                if "no running event loop" not in str(e).lower() and "There is no current event loop" not in str(e):
                    raise  # Re-raise if it's not the "no loop" error
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                try:
                    jwks_data = loop.run_until_complete(self._jwks_client.get_jwks())
                finally:
                    loop.close()
                    asyncio.set_event_loop(None)

            # Validate token and extract user information
            subject, roles = self._token_validator.validate_token(token, jwks_data)

            # Create and return User object
            return User(
                username=subject,
                algorithm=HashAlgorithm.SHA256,
                salt="",
                password_hash="",
                roles=roles
            )

        except TokenValidationError as e:
            # Token validation failed - convert to AuthenticationError
            log.error("Token validation failed: %s", e)
            raise AuthenticationError(str(e))
        except Exception as e:
            # Unexpected error
            log.error("Unexpected error during authentication: %s", e)
            raise AuthenticationError("Authentication failed")
    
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

        This method uses OIDC role mappings to determine if the user has the required
        permissions. The user's roles (extracted from the token) are translated into
        permissions using the role mappings from the auth file.

        Args:
            user: The user to check authorization for
            operation: The operation to perform (Read or Write)
            resource: The resource to access

        Returns:
            True if authorized, False otherwise
        """
        if user is None:
            log.error("Authorization check failed: user is None")
            if self._metrics:
                self._metrics.authorization_total.add(1, {"result": "denied", "reason": "no_user"})
            return False

        # Refresh role mappings from HTTPAuthorizer if available
        if self._http_authorizer:
            self._oidc_role_mappings = self._http_authorizer.oidc_role_mappings

        # If no role mappings are configured, deny access
        if not self._oidc_role_mappings:
            log.error("Authorization check failed for user '%s': no OIDC role mappings configured", user.username)
            if self._metrics:
                self._metrics.authorization_total.add(1, {"result": "denied", "reason": "no_role_mappings"})
            return False

        # If user has no roles, deny access
        if not user.roles:
            log.error("Authorization check failed for user '%s': user has no roles", user.username)
            if self._metrics:
                self._metrics.authorization_total.add(1, {"result": "denied", "reason": "no_roles"})
            return False

        # Collect all permissions from user's roles
        user_permissions: set[str] = self._collect_user_permissions(user)

        # If user has no permissions after mapping, deny access
        if not user_permissions:
            log.error("Authorization check failed for user '%s': no permissions after role mapping", user.username)
            if self._metrics:
                self._metrics.authorization_total.add(1, {"result": "denied", "reason": "no_permissions"})
            return False

        # Check if any permission matches the requested operation and resource
        if PermissionMatcher.match_any_permission(user_permissions, operation, resource, user.username):
            log.info(
                "Authorization granted for user '%s': operation=%s, resource='%s'",
                user.username,
                operation.value,
                resource
            )
            if self._metrics:
                self._metrics.authorization_total.add(1, {"result": "granted"})
            return True

        log.error("Authorization denied for user '%s': operation=%s, resource='%s'",
                 user.username, operation.value, resource)
        if self._metrics:
            self._metrics.authorization_total.add(1, {"result": "denied", "reason": "no_matching_permission"})
        return False

    def _collect_user_permissions(self, user: User) -> set[str]:
        """Collect all permissions for a user based on their roles.

        Args:
            user: The user whose permissions to collect

        Returns:
            Set of permission strings
        """
        user_permissions: set[str] = set()
        for role in user.roles:
            if role in self._oidc_role_mappings:
                user_permissions.update(self._oidc_role_mappings[role])
            else:
                log.warning("User '%s' has role '%s' which is not in OIDC role mappings", user.username, role)
        return user_permissions
    
    def check_authorization_any(self, user: User | None, operation: Operation, resources: list[str]) -> bool:
        """Check if a user is authorized to perform an operation on any of the given resources.
        
        This method checks if the user is authorized for at least one of the provided resources.
        It uses the same authorization logic as check_authorization but returns True as soon
        as any resource matches.
        
        Args:
            user: The user to check authorization for
            operation: The operation to perform (Read or Write)
            resources: The list of resources to check
        
        Returns:
            True if authorized for at least one resource, False otherwise
        """
        if user is None:
            log.error("Authorization check failed: user is None")
            return False
        
        # Check each resource
        for resource in resources:
            if self.check_authorization(user, operation, resource):
                return True
        
        return False
    
    def get_oidc_role_mappings(self) -> dict[str, list[str]]:
        """Get the OIDC role mappings loaded from the auth file.
        
        This method also refreshes the role mappings from HTTPAuthorizer if available.
        
        Returns:
            A dictionary mapping role names to lists of permissions
        """
        # Refresh role mappings from HTTPAuthorizer if available
        if self._http_authorizer:
            self._oidc_role_mappings = self._http_authorizer.oidc_role_mappings
        
        return self._oidc_role_mappings


def get_authorizer(
    config: Config,
    http_authorizer: HTTPAuthorizer,
    no_auth_authorizer: NoAuthAndAuthz,
    oidc_authorizer: OIDCAuthorizer,
) -> AuthenticatorAndAuthorizer:
    # If OIDC is configured, use OIDCAuthorizer
    if config.sasl_oauthbearer_jwks_endpoint_url:
        return oidc_authorizer
    # Otherwise, fall back to HTTP authorizer or no auth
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
