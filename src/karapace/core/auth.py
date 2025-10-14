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
from jwt import PyJWKSet, decode as jwt_decode, get_unverified_header
from jwt.exceptions import (
    DecodeError,
    ExpiredSignatureError,
    InvalidAudienceError,
    InvalidIssuerError,
    InvalidSignatureError,
    InvalidTokenError,
    MissingRequiredClaimError,
)
from karapace.core.config import Config, InvalidConfiguration
from karapace.core.stats import StatsClient
from karapace.core.utils import json_decode, json_encode
from opentelemetry.metrics import Counter, Histogram, Meter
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


class CircuitBreakerError(Exception):
    """Raised when circuit breaker is open."""
    pass


class CircuitBreaker:
    """Simple circuit breaker implementation.
    
    The circuit breaker has three states:
    - CLOSED: Normal operation, requests pass through
    - OPEN: Too many failures, requests are blocked
    - HALF_OPEN: Testing if service recovered, allows limited requests
    """
    
    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 60.0,
        success_threshold: int = 2,
    ) -> None:
        """Initialize circuit breaker.
        
        Args:
            failure_threshold: Number of failures before opening the circuit
            recovery_timeout: Time in seconds before attempting recovery
            success_threshold: Number of successes in half-open state to close circuit
        """
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout
        self._success_threshold = success_threshold
        self._failure_count = 0
        self._success_count = 0
        self._last_failure_time: float | None = None
        self._state = "CLOSED"  # CLOSED, OPEN, HALF_OPEN
        self._lock = asyncio.Lock()
    
    async def call(self, func: Any, *args: Any, **kwargs: Any) -> Any:
        """Execute function with circuit breaker protection."""
        async with self._lock:
            if self._state == "OPEN":
                if (
                    self._last_failure_time is not None
                    and time.time() - self._last_failure_time >= self._recovery_timeout
                ):
                    log.info("Circuit breaker transitioning from OPEN to HALF_OPEN")
                    self._state = "HALF_OPEN"
                    self._success_count = 0
                else:
                    raise CircuitBreakerError("Circuit breaker is OPEN")
        
        try:
            result = await func(*args, **kwargs)
            await self._on_success()
            return result
        except Exception:
            await self._on_failure()
            raise
    
    async def _on_success(self) -> None:
        """Handle successful call."""
        async with self._lock:
            self._failure_count = 0
            if self._state == "HALF_OPEN":
                self._success_count += 1
                if self._success_count >= self._success_threshold:
                    log.info("Circuit breaker transitioning from HALF_OPEN to CLOSED")
                    self._state = "CLOSED"
                    self._success_count = 0
    
    async def _on_failure(self) -> None:
        """Handle failed call."""
        async with self._lock:
            self._failure_count += 1
            self._last_failure_time = time.time()
            
            if self._state == "HALF_OPEN":
                log.error("Circuit breaker transitioning from HALF_OPEN to OPEN after failure")
                self._state = "OPEN"
                self._success_count = 0
            elif self._failure_count >= self._failure_threshold:
                log.error(
                    "Circuit breaker transitioning from CLOSED to OPEN after %d failures",
                    self._failure_count
                )
                self._state = "OPEN"


class OIDCAuthorizer(AuthenticatorAndAuthorizer):
    """OIDC-based authenticator and authorizer.
    
    This class provides authentication using OIDC tokens and authorization based on role mappings.
    Role mappings are loaded from the auth file.
    """
    
    DEFAULT_JWKS_TTL = 3600  # Default TTL in seconds if not in Cache-Control header
    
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
        
        # Single-flight mechanism: track in-flight JWKS fetch tasks
        self._inflight_jwks_task: asyncio.Task[dict[str, Any]] | None = None
        self._inflight_lock = asyncio.Lock()
        
        # JWKS cache (will be populated after fetching)
        self._jwks_cache: dict[str, Any] | None = None
        self._jwks_cache_expiry: float | None = None
        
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
        
        # Pre-warm the cache by fetching JWKS
        if self.config.sasl_oauthbearer_jwks_endpoint_url:
            try:
                await self._get_jwks_with_single_flight()
                log.info("Successfully pre-warmed JWKS cache")
            except Exception as e:
                log.error("Failed to pre-warm JWKS cache: %s", e)
    
    async def close(self) -> None:
        """Close the authorizer and cleanup resources."""
        # Close aiohttp session
        if self._session:
            await self._session.close()
            self._session = None
        
        # Close HTTP authorizer
        if self._http_authorizer:
            await self._http_authorizer.close()
    
    def _parse_cache_control(self, cache_control: str | None) -> int:
        """Parse Cache-Control header to extract max-age.
        
        Args:
            cache_control: Cache-Control header value
        
        Returns:
            TTL in seconds, or DEFAULT_JWKS_TTL if not found
        """
        if not cache_control:
            return self.DEFAULT_JWKS_TTL
        
        # Parse max-age directive
        for directive in cache_control.split(","):
            directive = directive.strip()
            if directive.startswith("max-age="):
                try:
                    return int(directive.split("=")[1])
                except (ValueError, IndexError):
                    pass
        
        return self.DEFAULT_JWKS_TTL
    
    async def _fetch_jwks(self) -> dict[str, Any]:
        """Fetch JWKS from the OIDC provider.
        
        This method is wrapped by the circuit breaker and fetches the JWKS
        from the configured endpoint. It handles network errors, timeouts,
        and non-200 status codes.
        
        Returns:
            The JWKS data as a dictionary
        
        Raises:
            ValueError: If the response is not valid JSON or has invalid status
            Exception: For network errors, timeouts, or other failures
        """
        if not self.config.sasl_oauthbearer_jwks_endpoint_url:
            raise ValueError("JWKS endpoint URL is not configured")
        
        if self._session is None:
            raise RuntimeError("HTTP session not initialized. Call start() first.")
        
        url = self.config.sasl_oauthbearer_jwks_endpoint_url
        
        try:
            async with self._session.get(url) as response:
                if response.status != 200:
                    error_msg = f"Failed to fetch JWKS: HTTP {response.status}"
                    log.error(error_msg)
                    # Record fetch failure
                    if self._metrics:
                        self._metrics.jwks_fetch_total.add(1, {"result": "failure"})
                    raise ValueError(error_msg)
                
                jwks_data = await response.json()
                
                # Extract TTL from Cache-Control header
                cache_control = response.headers.get("Cache-Control")
                ttl = self._parse_cache_control(cache_control)
                
                # Update cache
                self._jwks_cache = jwks_data
                self._jwks_cache_expiry = time.time() + ttl
                
                # Record successful fetch
                if self._metrics:
                    self._metrics.jwks_fetch_total.add(1, {"result": "success"})
                
                log.info("Successfully fetched JWKS, TTL: %d seconds", ttl)
                return jwks_data
        
        except asyncio.TimeoutError:
            log.error("Timeout while fetching JWKS from %s", url)
            # Record fetch failure
            if self._metrics:
                self._metrics.jwks_fetch_total.add(1, {"result": "failure"})
            raise
        except Exception as e:
            log.error("Error fetching JWKS from %s: %s", url, e)
            # Record fetch failure (if not already recorded)
            if self._metrics and not isinstance(e, ValueError):
                self._metrics.jwks_fetch_total.add(1, {"result": "failure"})
            raise
    
    async def _get_jwks_with_single_flight(self) -> dict[str, Any]:
        """Get JWKS with single-flight mechanism.
        
        This method ensures only one concurrent fetch operation happens at a time.
        Multiple concurrent requests will await the same in-flight task.
        
        Returns:
            The JWKS data as a dictionary
        
        Raises:
            CircuitBreakerError: If the circuit breaker is open
            Exception: For fetch failures
        """
        # Check if cache is still valid
        if (
            self._jwks_cache is not None
            and self._jwks_cache_expiry is not None
            and time.time() < self._jwks_cache_expiry
        ):
            # Record cache hit
            if self._metrics:
                self._metrics.jwks_cache_total.add(1, {"result": "hit"})
            return self._jwks_cache
        
        # Record cache miss
        if self._metrics:
            self._metrics.jwks_cache_total.add(1, {"result": "miss"})
        
        # Use lock to implement single-flight
        async with self._inflight_lock:
            # Double-check cache after acquiring lock
            if (
                self._jwks_cache is not None
                and self._jwks_cache_expiry is not None
                and time.time() < self._jwks_cache_expiry
            ):
                return self._jwks_cache
            
            # Check if there's already an in-flight request
            if self._inflight_jwks_task is not None and not self._inflight_jwks_task.done():
                # Wait for the in-flight request to complete
                try:
                    return await self._inflight_jwks_task
                except Exception:
                    # If the in-flight task failed, we'll create a new one
                    pass
            
            # Create a new fetch task
            async def fetch_with_circuit_breaker() -> dict[str, Any]:
                return await self._circuit_breaker.call(self._fetch_jwks)
            
            self._inflight_jwks_task = asyncio.create_task(fetch_with_circuit_breaker())
        
        # Wait for the task to complete (outside the lock)
        try:
            result = await self._inflight_jwks_task
            return result
        except Exception:
            # Clean up failed task
            async with self._inflight_lock:
                if self._inflight_jwks_task and self._inflight_jwks_task.done():
                    self._inflight_jwks_task = None
            raise
    
    def authenticate(self, *, username: str, password: str) -> User | None:
        """Authenticate a user using OIDC token.
        
        This method decodes and validates a JWT token using the cached JWKS.
        It performs signature verification and validates all required claims
        including issuer, audience, and expiration.
        
        Args:
            username: Not used for OIDC authentication (kept for interface compatibility)
            password: The OIDC token (JWT) to validate
        
        Returns:
            A User object representing the authenticated user with claims from the token
        
        Raises:
            AuthenticationError: If token validation fails for any reason
        """
        token = password
        start_time = time.time()
        
        # Validate JWKS cache is available
        if self._jwks_cache is None:
            log.error("JWKS cache is not available for token validation")
            if self._metrics:
                duration = time.time() - start_time
                self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "jwks_cache_unavailable"})
            raise AuthenticationError("JWKS cache is not available")
        
        try:
            # Create PyJWKSet from cached JWKS
            jwks = PyJWKSet.from_dict(self._jwks_cache)
            
            # Get the JWT header to extract the key ID (kid)
            header = get_unverified_header(token)
            
            # Get the kid from the header
            kid = header.get("kid")
            if not kid:
                log.error("Token missing 'kid' (key ID) in header")
                if self._metrics:
                    duration = time.time() - start_time
                    self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                    self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "missing_kid"})
                raise AuthenticationError("Token missing key ID")
            
            # Get the signing key from JWKS
            try:
                signing_key = jwks[kid]
            except KeyError:
                log.error("Token signed with unknown key ID: %s", kid)
                if self._metrics:
                    duration = time.time() - start_time
                    self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                    self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "unknown_kid"})
                raise AuthenticationError("Unknown signing key")
            
            # Decode and validate the token with all verifications
            # This performs:
            # - Signature verification using the signing key
            # - Issuer validation
            # - Audience validation  
            # - Expiration validation
            decoded_token = jwt_decode(
                token,
                key=signing_key.key,
                algorithms=["RS256"],
                issuer=self.config.sasl_oauthbearer_expected_issuer,
                audience=self.config.sasl_oauthbearer_expected_audience,
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iss": True,
                    "verify_aud": True,
                    "require": ["exp", "iss", "aud", "sub"],
                }
            )
            
            # Extract username from the 'sub' (subject) claim
            subject = decoded_token.get("sub")
            if not subject:
                log.error("Token missing 'sub' (subject) claim")
                if self._metrics:
                    duration = time.time() - start_time
                    self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                    self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "missing_subject"})
                raise AuthenticationError("Token missing subject claim")
            
            # Extract roles from token using configured path
            roles: list[str] = []
            if self.config.sasl_oauthbearer_roles_claim_path:
                try:
                    # Use jmespath to extract roles from token claims
                    roles_data = jmespath.search(self.config.sasl_oauthbearer_roles_claim_path, decoded_token)
                    
                    # Validate and normalize roles data
                    if roles_data is not None:
                        if isinstance(roles_data, list):
                            # Filter to only string values
                            roles = [str(role) for role in roles_data if isinstance(role, str)]
                            if len(roles) != len(roles_data):
                                log.warning("Some roles in token are not strings and were ignored for user '%s'", subject)
                        elif isinstance(roles_data, str):
                            # Single role as string
                            roles = [roles_data]
                        else:
                            log.warning("Roles claim has unexpected format (not list or string) for user '%s'", subject)
                    else:
                        log.warning("Roles claim path '%s' did not match any data in token for user '%s'",
                                  self.config.sasl_oauthbearer_roles_claim_path, subject)
                except jmespath.exceptions.JMESPathError as e:
                    log.error("Invalid JMESPath expression '%s': %s", 
                             self.config.sasl_oauthbearer_roles_claim_path, e)
                except Exception as e:
                    log.error("Error extracting roles from token for user '%s': %s", subject, e)
            
            # Create and return User object with token claims and roles
            log.info("Successfully authenticated user: %s with %d roles", subject, len(roles))
            
            # Record successful validation
            if self._metrics:
                duration = time.time() - start_time
                self._metrics.token_validation_duration_seconds.record(duration, {"result": "success"})
                self._metrics.token_validation_total.add(1, {"result": "success"})
            
            return User(
                username=subject,
                algorithm=HashAlgorithm.SHA256,
                salt="",
                password_hash="",
                roles=roles
            )
        
        except AuthenticationError:
            # Re-raise AuthenticationError as-is (these are already logged and formatted)
            raise
        except InvalidSignatureError:
            log.error("Token has invalid signature")
            if self._metrics:
                duration = time.time() - start_time
                self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "invalid_signature"})
            raise AuthenticationError("Invalid token signature")
        except ExpiredSignatureError:
            log.error("Token has expired")
            if self._metrics:
                duration = time.time() - start_time
                self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "expired"})
            raise AuthenticationError("Token has expired")
        except InvalidIssuerError:
            log.error("Token has invalid issuer")
            if self._metrics:
                duration = time.time() - start_time
                self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "invalid_issuer"})
            raise AuthenticationError("Invalid token issuer")
        except InvalidAudienceError:
            log.error("Token has invalid audience")
            if self._metrics:
                duration = time.time() - start_time
                self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "invalid_audience"})
            raise AuthenticationError("Invalid token audience")
        except MissingRequiredClaimError as e:
            log.error("Token missing required claim: %s", e)
            if self._metrics:
                duration = time.time() - start_time
                self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "missing_claim"})
            raise AuthenticationError(f"Token missing required claim: {e}")
        except (DecodeError, InvalidTokenError) as e:
            log.error("Token decode error: %s", e)
            if self._metrics:
                duration = time.time() - start_time
                self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "decode_error"})
            raise AuthenticationError("Invalid token format")
        except Exception as e:
            log.error("Unexpected error during token validation: %s", e)
            if self._metrics:
                duration = time.time() - start_time
                self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
                self._metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "unexpected_error"})
            raise AuthenticationError("Token validation failed")
    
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
        user_permissions: set[str] = set()
        for role in user.roles:
            if role in self._oidc_role_mappings:
                user_permissions.update(self._oidc_role_mappings[role])
            else:
                log.warning("User '%s' has role '%s' which is not in OIDC role mappings", user.username, role)
        
        # If user has no permissions after mapping, deny access
        if not user_permissions:
            log.error("Authorization check failed for user '%s': no permissions after role mapping", user.username)
            if self._metrics:
                self._metrics.authorization_total.add(1, {"result": "denied", "reason": "no_permissions"})
            return False
        
        # Check if any permission matches the requested operation and resource
        # Permission format: "operation:resource_pattern"
        # Examples: "read:*", "write:Subject:*", "read:Subject:my-subject"
        for permission in user_permissions:
            parts = permission.split(":", 1)
            if len(parts) != 2:
                log.warning("Invalid permission format '%s' for user '%s'", permission, user.username)
                continue
            
            perm_operation, perm_resource_pattern = parts
            
            # Check operation match
            # "read" permission allows Read operations
            # "write" permission allows both Read and Write operations
            operation_match = False
            if perm_operation.lower() == "read" and operation == Operation.Read:
                operation_match = True
            elif perm_operation.lower() == "write":
                operation_match = True  # Write implies Read
            elif perm_operation.lower() == "admin":
                operation_match = True  # Admin implies all operations
            
            if not operation_match:
                continue
            
            # Check resource match using pattern matching
            # Convert glob-style pattern to regex
            try:
                # Escape special regex characters except * and ?
                pattern = re.escape(perm_resource_pattern)
                # Replace escaped wildcards with regex equivalents
                pattern = pattern.replace(r"\*", ".*").replace(r"\?", ".")
                # Anchor the pattern
                pattern = f"^{pattern}$"
                
                if re.match(pattern, resource):
                    log.info("Authorization granted for user '%s': operation=%s, resource='%s', matched_permission='%s'",
                            user.username, operation.value, resource, permission)
                    if self._metrics:
                        self._metrics.authorization_total.add(1, {"result": "granted"})
                    return True
            except re.error as e:
                log.error("Invalid resource pattern '%s' in permission '%s': %s", 
                         perm_resource_pattern, permission, e)
                continue
        
        log.error("Authorization denied for user '%s': operation=%s, resource='%s'", 
                 user.username, operation.value, resource)
        if self._metrics:
            self._metrics.authorization_total.add(1, {"result": "denied", "reason": "no_matching_permission"})
        return False
    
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
