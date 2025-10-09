"""
Copyright (c) 2023 Aiven Ltd
See LICENSE for details
"""

from __future__ import annotations

from async_lru import alru_cache
from base64 import b64encode
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum, unique
from hmac import compare_digest
from karapace.core.config import Config, InvalidConfiguration
from karapace.core.stats import StatsClient
from karapace.core.utils import json_decode, json_encode
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
from typing import Any, Protocol
from typing_extensions import NotRequired, override, TypedDict
from watchfiles import awatch, Change

import aiohttp
import argparse
import asyncio
import base64
import hashlib
import json
import jwt
import logging
import os
import re
import secrets
import sys

log = logging.getLogger(__name__)


class AuthenticationError(Exception):
    pass


class CircuitBreakerError(Exception):
    """Raised when circuit breaker is open."""

    pass


class CircuitBreaker:
    """Simple circuit breaker implementation for OIDC JWKS fetching.
    
    States:
    - CLOSED: Normal operation, requests are allowed
    - OPEN: Too many failures, requests are blocked
    - HALF_OPEN: Testing if service recovered, one request allowed
    """

    def __init__(
        self, failure_threshold: int = 5, recovery_timeout: float = 60.0, expected_exception: type[Exception] = Exception
    ) -> None:
        """Initialize circuit breaker.
        
        Args:
            failure_threshold: Number of failures before opening circuit.
            recovery_timeout: Seconds to wait before attempting recovery.
            expected_exception: Exception type to count as failure.
        """
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.expected_exception = expected_exception
        self.failure_count = 0
        self.last_failure_time: datetime | None = None
        self.state: str = "CLOSED"  # CLOSED, OPEN, HALF_OPEN

    def record_success(self) -> None:
        """Record a successful operation."""
        self.failure_count = 0
        self.state = "CLOSED"
        self.last_failure_time = None

    def record_failure(self) -> None:
        """Record a failed operation."""
        self.failure_count += 1
        self.last_failure_time = datetime.now()
        
        if self.failure_count >= self.failure_threshold:
            self.state = "OPEN"
            log.error(
                "Circuit breaker opened after %d failures",
                self.failure_count,
            )

    def is_open(self) -> bool:
        """Check if circuit breaker is open."""
        if self.state == "CLOSED":
            return False
        
        if self.state == "OPEN":
            # Check if recovery timeout has passed
            if self.last_failure_time:
                time_since_failure = (datetime.now() - self.last_failure_time).total_seconds()
                if time_since_failure >= self.recovery_timeout:
                    self.state = "HALF_OPEN"
                    log.info("Circuit breaker entering half-open state for recovery test")
                    return False
            return True
        
        # HALF_OPEN state allows one request through
        return False

    async def call(self, func, *args, **kwargs):
        """Execute function with circuit breaker protection.
        
        Args:
            func: Async function to execute.
            *args: Positional arguments for function.
            **kwargs: Keyword arguments for function.
            
        Returns:
            Result of function call.
            
        Raises:
            CircuitBreakerError: If circuit is open.
        """
        if self.is_open():
            raise CircuitBreakerError("Circuit breaker is open")
        
        try:
            result = await func(*args, **kwargs)
            self.record_success()
            return result
        except self.expected_exception as e:
            self.record_failure()
            raise e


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
    """OIDC role to permissions mapping data structure."""

    role: str
    permissions: list[str]


class AuthData(TypedDict):
    """Authentication file data structure.
    
    users and permissions are required fields.
    oidc_role_mappings is optional.
    """

    users: list[UserData]
    permissions: list[ACLEntryData]
    oidc_role_mappings: NotRequired[list[OIDCRoleMappingData]]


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
        user = self.user_db.get(username)
        if not user:
            raise ValueError("No user found")
        return user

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
                    for user in authdata["users"]
                }
                permissions = [
                    ACLEntry(entry["username"], Operation(entry["operation"]), re.compile(entry["resource"]))
                    for entry in authdata["permissions"]
                ]
                
                # Load OIDC role mappings if present
                oidc_role_mappings: dict[str, list[str]] = {}
                if "oidc_role_mappings" in authdata:
                    for mapping in authdata["oidc_role_mappings"]:
                        role = mapping.get("role", "").strip()
                        permissions_list = mapping.get("permissions", [])
                        
                        # Validate role name
                        if not role:
                            raise InvalidConfiguration("OIDC role mapping has empty role name")
                        
                        # Validate permissions list
                        if not isinstance(permissions_list, list):
                            raise InvalidConfiguration(f"OIDC role '{role}' has invalid permissions (must be a list)")
                        
                        if not permissions_list:
                            raise InvalidConfiguration(f"OIDC role '{role}' has empty permissions list")
                        
                        # Validate each permission string
                        for perm in permissions_list:
                            if not isinstance(perm, str) or not perm.strip():
                                raise InvalidConfiguration(
                                    f"OIDC role '{role}' has invalid permission (must be non-empty string)"
                                )
                        
                        # Store the validated mapping
                        oidc_role_mappings[role] = permissions_list
                
                self.user_db = users
                log.info(
                    "Loaded schema registry users: %s",
                    users,
                )
                self.permissions = permissions
                log.info(
                    "Loaded schema registry access control rules: %s",
                    [(entry.username, entry.operation.value, entry.resource.pattern) for entry in permissions],
                )
                self.oidc_role_mappings = oidc_role_mappings
                if oidc_role_mappings:
                    log.info("Loaded OIDC role mappings: %s", list(oidc_role_mappings.keys()))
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
    """OIDC token-based authenticator and authorizer.
    
    This authorizer validates OIDC tokens, extracts user roles from claims,
    and maps those roles to Karapace permissions using the auth file system.
    
    Features:
    - Asynchronous JWKS fetching with TTL-based caching
    - Circuit breaker for resilience
    - Single-flight mechanism to prevent cache stampede
    """

    # Default TTL for JWKS cache (24 hours)
    DEFAULT_JWKS_TTL_SECONDS = 86400

    def __init__(self, config: Config, http_authorizer: HTTPAuthorizer) -> None:
        """Initialize OIDC authorizer.
        
        Args:
            config: Application configuration containing OIDC settings.
            http_authorizer: HTTP authorizer for accessing role mappings from auth files.
        """
        self.config = config
        self.http_authorizer = http_authorizer
        
        # HTTP session for JWKS fetching
        self._session: aiohttp.ClientSession | None = None
        
        # Circuit breaker for JWKS endpoint
        self._circuit_breaker = CircuitBreaker(
            failure_threshold=5,
            recovery_timeout=60.0,
            expected_exception=aiohttp.ClientError,
        )
        
        # Single-flight mechanism: tracks in-flight JWKS fetch tasks
        self._inflight_jwks_fetch: asyncio.Task[dict[str, Any]] | None = None
        self._inflight_lock = asyncio.Lock()
        
        # Cache for JWKS (will be set up in start())
        self._jwks_cache: dict[str, Any] | None = None
        self._jwks_cache_expiry: datetime | None = None

    async def start(self, stats: StatsClient) -> None:
        """Start the OIDC authorizer.
        
        Initializes HTTP session and pre-warms the JWKS cache.
        
        Args:
            stats: Stats client for metrics collection.
        """
        # Initialize HTTP session
        timeout = aiohttp.ClientTimeout(total=30)
        self._session = aiohttp.ClientSession(timeout=timeout)
        
        # Pre-warm the cache by fetching JWKS
        if self.config.sasl_oauthbearer_jwks_endpoint_url:
            try:
                await self._get_jwks_with_single_flight()
                log.info("OIDC authorizer started and JWKS cache pre-warmed")
            except Exception as e:
                log.error("Failed to pre-warm JWKS cache: %s", e)

    async def close(self) -> None:
        """Close the OIDC authorizer and cleanup resources.
        
        Closes HTTP session and cancels in-flight tasks.
        """
        # Cancel any in-flight JWKS fetch
        if self._inflight_jwks_fetch and not self._inflight_jwks_fetch.done():
            self._inflight_jwks_fetch.cancel()
            try:
                await self._inflight_jwks_fetch
            except asyncio.CancelledError:
                pass
        
        # Close HTTP session
        if self._session:
            await self._session.close()
            self._session = None
        
        log.info("OIDC authorizer closed")

    def _parse_cache_control_ttl(self, cache_control: str | None) -> int:
        """Parse TTL from Cache-Control header.
        
        Args:
            cache_control: Cache-Control header value.
            
        Returns:
            TTL in seconds, or default TTL if not parseable.
        """
        if not cache_control:
            return self.DEFAULT_JWKS_TTL_SECONDS
        
        # Look for max-age directive
        for directive in cache_control.split(","):
            directive = directive.strip().lower()
            if directive.startswith("max-age="):
                try:
                    max_age = int(directive.split("=")[1])
                    return max(max_age, 60)  # Minimum 60 seconds
                except (ValueError, IndexError):
                    pass
        
        return self.DEFAULT_JWKS_TTL_SECONDS

    async def _fetch_jwks(self) -> dict[str, Any]:
        """Fetch JWKS from OIDC provider.
        
        This method fetches the JSON Web Key Set from the configured
        OIDC provider endpoint. It includes error handling for network
        issues, timeouts, and invalid responses.
        
        Returns:
            Parsed JWKS as a dictionary.
            
        Raises:
            aiohttp.ClientError: On network errors.
            ValueError: On invalid JSON response.
        """
        if not self._session:
            raise RuntimeError("OIDC authorizer not started")
        
        jwks_url = self.config.sasl_oauthbearer_jwks_endpoint_url
        if not jwks_url:
            raise ValueError("OIDC JWKS endpoint URL not configured")
        
        try:
            async with self._session.get(jwks_url) as response:
                # Check for successful response
                if response.status != 200:
                    log.error("JWKS fetch failed with status %d", response.status)
                    raise aiohttp.ClientResponseError(
                        request_info=response.request_info,
                        history=response.history,
                        status=response.status,
                        message=f"JWKS fetch failed with status {response.status}",
                    )
                
                # Parse JSON response
                jwks = await response.json()
                
                # Determine TTL from Cache-Control header
                cache_control = response.headers.get("Cache-Control")
                ttl = self._parse_cache_control_ttl(cache_control)
                
                # Update cache
                self._jwks_cache = jwks
                self._jwks_cache_expiry = datetime.now() + timedelta(seconds=ttl)
                
                log.info("Successfully fetched JWKS (TTL: %d seconds)", ttl)
                return jwks
                
        except aiohttp.ClientError as e:
            log.error("JWKS fetch failed: %s", e)
            raise
        except Exception as e:
            log.error("Unexpected error fetching JWKS: %s", e)
            raise

    async def _get_jwks_with_single_flight(self) -> dict[str, Any]:
        """Get JWKS with single-flight mechanism.
        
        This method ensures that only one concurrent request fetches the JWKS
        when the cache expires. Multiple concurrent callers will await the
        same in-flight task.
        
        Returns:
            Cached or freshly fetched JWKS.
            
        Raises:
            Exception: If JWKS fetch fails.
        """
        # Check if cache is still valid
        if self._jwks_cache and self._jwks_cache_expiry:
            if datetime.now() < self._jwks_cache_expiry:
                return self._jwks_cache
        
        # Use lock to implement single-flight
        async with self._inflight_lock:
            # Double-check cache after acquiring lock
            if self._jwks_cache and self._jwks_cache_expiry:
                if datetime.now() < self._jwks_cache_expiry:
                    return self._jwks_cache
            
            # Check if there's already an in-flight request
            if self._inflight_jwks_fetch and not self._inflight_jwks_fetch.done():
                # Await the existing task
                try:
                    return await self._inflight_jwks_fetch
                except Exception:
                    # If the in-flight task failed, we'll create a new one below
                    pass
            
            # Create new fetch task
            self._inflight_jwks_fetch = asyncio.create_task(
                self._circuit_breaker.call(self._fetch_jwks)
            )
            
            try:
                result = await self._inflight_jwks_fetch
                return result
            finally:
                # Clear the in-flight task reference
                self._inflight_jwks_fetch = None

    async def authenticate_token(self, token: str) -> User:
        """Authenticate and validate an OIDC bearer token.
        
        This method performs complete JWT validation including:
        - Signature verification using JWKS
        - Issuer validation
        - Audience validation  
        - Expiration validation
        
        Args:
            token: The OIDC bearer token (JWT) to validate.
            
        Returns:
            User object created from validated token claims.
            
        Raises:
            AuthenticationError: If token validation fails for any reason.
        """
        if not token:
            log.error("Empty token provided for OIDC authentication")
            raise AuthenticationError("Empty token")
        
        try:
            # Get JWKS for signature verification
            jwks = await self._get_jwks_with_single_flight()
            
            # Decode JWT header to get key ID (kid)
            try:
                unverified_header = jwt.get_unverified_header(token)
            except jwt.DecodeError as e:
                log.error("Failed to decode JWT header: %s", e)
                raise AuthenticationError("Invalid token format") from e
            
            kid = unverified_header.get("kid")
            if not kid:
                log.error("Token missing 'kid' (key ID) in header")
                raise AuthenticationError("Token missing key ID")
            
            # Find the matching key in JWKS
            signing_key = None
            for key in jwks.get("keys", []):
                if key.get("kid") == kid:
                    signing_key = key
                    break
            
            if not signing_key:
                log.error("No matching key found in JWKS for kid: %s", kid)
                raise AuthenticationError("Unknown signing key")
            
            # Convert JWK to PEM format for PyJWT
            public_key = self._jwk_to_pem(signing_key)
            
            # Validate and decode the token
            try:
                claims = jwt.decode(
                    token,
                    public_key,
                    algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"],
                    issuer=self.config.sasl_oauthbearer_expected_issuer,
                    audience=self.config.sasl_oauthbearer_expected_audience,
                    options={
                        "verify_signature": True,
                        "verify_exp": True,
                        "verify_iat": True,
                        "verify_aud": True,
                        "verify_iss": True,
                    },
                )
            except jwt.ExpiredSignatureError as e:
                log.error("Token has expired: %s", e)
                raise AuthenticationError("Token expired") from e
            except jwt.InvalidIssuerError as e:
                log.error("Invalid token issuer: %s", e)
                raise AuthenticationError("Invalid issuer") from e
            except jwt.InvalidAudienceError as e:
                log.error("Invalid token audience: %s", e)
                raise AuthenticationError("Invalid audience") from e
            except jwt.InvalidSignatureError as e:
                log.error("Invalid token signature: %s", e)
                raise AuthenticationError("Invalid signature") from e
            except jwt.DecodeError as e:
                log.error("Failed to decode token: %s", e)
                raise AuthenticationError("Invalid token") from e
            except Exception as e:
                log.error("Unexpected error validating token: %s", e)
                raise AuthenticationError("Token validation failed") from e
            
            # Create User object from validated claims
            username = claims.get("sub") or claims.get("email") or "unknown"
            
            # Extract roles from claims
            roles = self._extract_roles_from_claims(claims)
            
            # For OIDC users, we create a User object without password hash
            # The algorithm, salt, and password_hash are not used for OIDC
            user = User(
                username=username,
                algorithm=HashAlgorithm.SHA256,  # Placeholder
                salt="oidc",  # Placeholder
                password_hash="oidc",  # Placeholder
                roles=roles,
            )
            
            log.info("Successfully authenticated OIDC user: %s with %d roles", username, len(roles))
            return user
            
        except AuthenticationError:
            raise
        except Exception as e:
            log.error("Unexpected error during OIDC authentication: %s", e)
            raise AuthenticationError("Authentication failed") from e

    def _extract_roles_from_claims(self, claims: dict[str, Any]) -> list[str]:
        """Extract roles from token claims using configured path.
        
        Supports dot-notation paths like:
        - "roles" -> claims["roles"]
        - "realm_access.roles" -> claims["realm_access"]["roles"]
        - "resource_access.karapace.roles" -> claims["resource_access"]["karapace"]["roles"]
        
        Args:
            claims: Decoded JWT claims.
            
        Returns:
            List of role strings, empty list if no roles found.
        """
        roles_path = self.config.sasl_oauthbearer_roles_claim_path
        if not roles_path:
            log.info("No roles claim path configured, returning empty roles list")
            return []
        
        try:
            # Navigate the claims dictionary using the path
            value: Any = claims
            for part in roles_path.split("."):
                if isinstance(value, dict):
                    value = value.get(part)
                    if value is None:
                        log.warning("Roles claim path '%s' not found in token", roles_path)
                        return []
                else:
                    log.warning("Invalid roles claim path '%s': expected dict at '%s'", roles_path, part)
                    return []
            
            # Ensure the final value is a list
            if isinstance(value, list):
                # Filter out non-string values
                roles = [str(r) for r in value if r]
                log.info("Extracted %d roles from token: %s", len(roles), roles)
                return roles
            elif isinstance(value, str):
                # Single role as string
                return [value]
            else:
                log.warning("Roles claim at '%s' is not a list or string: %s", roles_path, type(value))
                return []
                
        except Exception as e:
            log.error("Error extracting roles from claims: %s", e)
            return []

    def _jwk_to_pem(self, jwk: dict[str, Any]) -> str:
        """Convert a JWK to PEM format for PyJWT.
        
        Args:
            jwk: JSON Web Key dictionary.
            
        Returns:
            PEM-formatted public key.
            
        Raises:
            ValueError: If JWK format is invalid.
        """
        try:
            from jwt.algorithms import RSAAlgorithm, ECAlgorithm
            
            # Determine key type
            kty = jwk.get("kty", "").upper()
            
            if kty == "RSA":
                public_key = RSAAlgorithm.from_jwk(json.dumps(jwk))
            elif kty == "EC":
                public_key = ECAlgorithm.from_jwk(json.dumps(jwk))
            else:
                raise ValueError(f"Unsupported key type: {kty}")
            
            return public_key  # type: ignore
        except Exception as e:
            log.error("Failed to convert JWK to PEM: %s", e)
            raise ValueError("Invalid JWK format") from e

    def authenticate(self, *, username: str, password: str) -> User | None:
        """Authenticate a user with OIDC token.
        
        Note: This signature matches the AuthenticateProtocol but OIDC uses
        bearer tokens. The actual token validation is done by authenticate_token().
        This method exists for protocol compatibility but should not be used
        directly for OIDC authentication.
        
        Args:
            username: Unused for OIDC.
            password: Should contain the bearer token for OIDC.
            
        Returns:
            None (OIDC uses authenticate_token instead).
        """
        # For protocol compatibility only
        # The web layer should call authenticate_token() directly
        return None

    def get_user(self, username: str) -> User | None:
        """Get user by username.
        
        For OIDC, users are identified by token claims, not username.
        This is a placeholder for protocol compatibility.
        
        Args:
            username: Username to look up.
            
        Returns:
            None (not applicable for OIDC).
        """
        return None

    def check_authorization(self, user: User | None, operation: Operation, resource: str) -> bool:
        """Check if user is authorized to perform operation on resource.
        
        Uses OIDC role mappings from auth file to determine permissions.
        Permission format: "resource_type:operation" (e.g., "schema:read", "subject:write")
        
        Args:
            user: User to check authorization for.
            operation: Operation to authorize (Read or Write).
            resource: Resource to check access to.
            
        Returns:
            True if authorized, False otherwise.
        """
        if user is None:
            return False
        
        # Get OIDC role mappings from auth file
        role_mappings = self.get_oidc_role_mappings()
        if not role_mappings:
            log.warning("No OIDC role mappings available for authorization")
            return False
        
        # Get user's roles
        user_roles = user.roles if hasattr(user, "roles") else []
        if not user_roles:
            log.info("User '%s' has no roles, denying access", user.username)
            return False
        
        # Extract resource type from resource string (e.g., "Subject:my-subject" -> "subject")
        resource_type = self._extract_resource_type(resource)
        
        # Check each role for matching permissions
        for role in user_roles:
            if role not in role_mappings:
                log.debug("Role '%s' not found in OIDC role mappings", role)
                continue
            
            # Get permissions for this role
            permissions = role_mappings[role]
            
            # Check if any permission matches the requested operation and resource
            if self._check_permission_match(permissions, operation, resource_type):
                log.info(
                    "User '%s' with role '%s' authorized for %s on %s",
                    user.username,
                    role,
                    operation.value,
                    resource,
                )
                return True
        
        log.info(
            "User '%s' with roles %s not authorized for %s on %s",
            user.username,
            user_roles,
            operation.value,
            resource,
        )
        return False

    def check_authorization_any(self, user: User | None, operation: Operation, resources: list[str]) -> bool:
        """Check if user is authorized for any of the given resources.
        
        Args:
            user: User to check authorization for.
            operation: Operation to authorize (Read or Write).
            resources: List of resources to check access to.
            
        Returns:
            True if authorized for any resource, False otherwise.
        """
        if user is None:
            return False
        
        # Check each resource
        for resource in resources:
            if self.check_authorization(user, operation, resource):
                return True
        
        return False

    def _extract_resource_type(self, resource: str) -> str:
        """Extract resource type from resource string.
        
        Examples:
        - "Subject:my-subject" -> "subject"
        - "Config:global" -> "config"
        - "Schema:my-schema" -> "schema"
        
        Args:
            resource: Resource string.
            
        Returns:
            Lowercase resource type, or "unknown" if no colon found.
        """
        if ":" in resource:
            return resource.split(":", 1)[0].lower()
        return "unknown"

    def _check_permission_match(self, permissions: list[str], operation: Operation, resource_type: str) -> bool:
        """Check if any permission matches the operation and resource type.
        
        Permission format: "resource_type:operation" (e.g., "schema:read", "subject:write")
        Write permissions implicitly grant Read permissions.
        
        Args:
            permissions: List of permission strings from role mapping.
            operation: Requested operation.
            resource_type: Type of resource being accessed.
            
        Returns:
            True if a matching permission is found, False otherwise.
        """
        for permission in permissions:
            if ":" not in permission:
                log.warning("Invalid permission format (missing colon): %s", permission)
                continue
            
            perm_resource, perm_operation = permission.split(":", 1)
            perm_resource = perm_resource.lower().strip()
            perm_operation = perm_operation.lower().strip()
            
            # Check if resource type matches
            if perm_resource != resource_type:
                continue
            
            # Check if operation matches
            # Write permission implicitly grants Read
            if operation == Operation.Read:
                if perm_operation in ("read", "write"):
                    return True
            elif operation == Operation.Write:
                if perm_operation == "write":
                    return True
        
        return False

    def get_oidc_role_mappings(self) -> dict[str, list[str]]:
        """Get OIDC role mappings from the auth file system.
        
        Returns:
            Dictionary mapping role names to lists of permissions.
        """
        return self.http_authorizer.oidc_role_mappings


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
