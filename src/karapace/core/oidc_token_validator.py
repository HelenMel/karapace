"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

OIDC token validation logic.
"""

from __future__ import annotations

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
from karapace.core.oidc_metrics import OIDCAuthMetrics
from typing import Any

import jmespath
import logging
import time

log = logging.getLogger(__name__)


class TokenValidationError(Exception):
    """Base exception for token validation errors."""

    def __init__(self, message: str, failure_reason: str) -> None:
        """Initialize token validation error.

        Args:
            message: Human-readable error message
            failure_reason: Machine-readable failure reason for metrics
        """
        super().__init__(message)
        self.failure_reason = failure_reason


class OIDCTokenValidator:
    """Validates OIDC JWT tokens using JWKS.

    This class handles all aspects of token validation including:
    - Signature verification
    - Issuer and audience validation
    - Expiration checking
    - Role extraction from claims
    """

    def __init__(
        self,
        expected_issuer: str,
        expected_audience: str,
        roles_claim_path: str | None = None,
        metrics: OIDCAuthMetrics | None = None,
    ) -> None:
        """Initialize OIDC token validator.

        Args:
            expected_issuer: Expected issuer (iss) claim value
            expected_audience: Expected audience (aud) claim value
            roles_claim_path: JMESPath expression to extract roles from token claims
            metrics: Optional metrics instance for recording validation results
        """
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience
        self.roles_claim_path = roles_claim_path
        self._metrics = metrics

    def validate_token(
        self,
        token: str,
        jwks_data: dict[str, Any],
    ) -> tuple[str, list[str]]:
        """Validate an OIDC token and extract user information.

        Args:
            token: JWT token string
            jwks_data: JWKS data containing public keys

        Returns:
            Tuple of (username, roles) extracted from token

        Raises:
            TokenValidationError: If token validation fails
        """
        start_time = time.time()

        try:
            # Extract signing key from JWKS
            signing_key = self._get_signing_key(token, jwks_data)

            # Decode and validate token
            decoded_token = self._decode_token(token, signing_key)

            # Extract username from subject claim
            username = self._extract_username(decoded_token)

            # Extract roles from token
            roles = self._extract_roles(decoded_token, username)

            # Record successful validation
            self._record_success(start_time)

            log.info("Successfully authenticated user: %s with %d roles", username, len(roles))
            return username, roles

        except TokenValidationError:
            # Re-raise TokenValidationError as-is
            raise
        except InvalidSignatureError:
            self._record_failure(start_time, "invalid_signature")
            raise TokenValidationError("Invalid token signature", "invalid_signature")
        except ExpiredSignatureError:
            self._record_failure(start_time, "expired")
            raise TokenValidationError("Token has expired", "expired")
        except InvalidIssuerError:
            self._record_failure(start_time, "invalid_issuer")
            raise TokenValidationError("Invalid token issuer", "invalid_issuer")
        except InvalidAudienceError:
            self._record_failure(start_time, "invalid_audience")
            raise TokenValidationError("Invalid token audience", "invalid_audience")
        except MissingRequiredClaimError as e:
            self._record_failure(start_time, "missing_claim")
            raise TokenValidationError(f"Token missing required claim: {e}", "missing_claim")
        except (DecodeError, InvalidTokenError):
            self._record_failure(start_time, "decode_error")
            raise TokenValidationError("Invalid token format", "decode_error")
        except Exception as e:
            log.error("Unexpected error during token validation: %s", e)
            self._record_failure(start_time, "unexpected_error")
            raise TokenValidationError("Token validation failed", "unexpected_error")

    def _get_signing_key(self, token: str, jwks_data: dict[str, Any]) -> Any:
        """Extract signing key from JWKS using token's kid.

        Args:
            token: JWT token string
            jwks_data: JWKS data containing public keys

        Returns:
            Signing key for token validation

        Raises:
            TokenValidationError: If kid is missing or unknown
        """
        try:
            # Create PyJWKSet from JWKS data
            jwks = PyJWKSet.from_dict(jwks_data)

            # Get the JWT header to extract the key ID (kid)
            header = get_unverified_header(token)

            # Get the kid from the header
            kid = header.get("kid")
            if not kid:
                log.error("Token missing 'kid' (key ID) in header")
                raise TokenValidationError("Token missing key ID", "missing_kid")

            # Get the signing key from JWKS
            try:
                return jwks[kid]
            except KeyError:
                log.error("Token signed with unknown key ID: %s", kid)
                raise TokenValidationError("Unknown signing key", "unknown_kid")

        except TokenValidationError:
            raise
        except Exception as e:
            log.error("Error extracting signing key: %s", e)
            raise TokenValidationError("Failed to extract signing key", "key_extraction_error")

    def _decode_token(self, token: str, signing_key: Any) -> dict[str, Any]:
        """Decode and validate token using signing key.

        Args:
            token: JWT token string
            signing_key: Signing key from JWKS

        Returns:
            Decoded token claims

        Raises:
            JWT exceptions for validation failures
        """
        # Decode and validate the token with all verifications
        # This performs:
        # - Signature verification using the signing key
        # - Issuer validation
        # - Audience validation
        # - Expiration validation
        return jwt_decode(
            token,
            key=signing_key.key,
            algorithms=["RS256"],
            issuer=self.expected_issuer,
            audience=self.expected_audience,
            options={
                "verify_signature": True,
                "verify_exp": True,
                "verify_iss": True,
                "verify_aud": True,
                "require": ["exp", "iss", "aud", "sub"],
            }
        )

    def _extract_username(self, decoded_token: dict[str, Any]) -> str:
        """Extract username from token's subject claim.

        Args:
            decoded_token: Decoded token claims

        Returns:
            Username from subject claim

        Raises:
            TokenValidationError: If subject claim is missing
        """
        subject = decoded_token.get("sub")
        if not subject:
            log.error("Token missing 'sub' (subject) claim")
            raise TokenValidationError("Token missing subject claim", "missing_subject")
        return subject

    def _extract_roles(self, decoded_token: dict[str, Any], username: str) -> list[str]:
        """Extract roles from token using configured claim path.

        Args:
            decoded_token: Decoded token claims
            username: Username for logging purposes

        Returns:
            List of role strings extracted from token
        """
        roles: list[str] = []

        if not self.roles_claim_path:
            return roles

        try:
            # Use jmespath to extract roles from token claims
            roles_data = jmespath.search(self.roles_claim_path, decoded_token)

            # Validate and normalize roles data
            if roles_data is not None:
                if isinstance(roles_data, list):
                    # Filter to only string values
                    roles = [str(role) for role in roles_data if isinstance(role, str)]
                    if len(roles) != len(roles_data):
                        log.warning(
                            "Some roles in token are not strings and were ignored for user '%s'",
                            username
                        )
                elif isinstance(roles_data, str):
                    # Single role as string
                    roles = [roles_data]
                else:
                    log.warning(
                        "Roles claim has unexpected format (not list or string) for user '%s'",
                        username
                    )
            else:
                log.warning(
                    "Roles claim path '%s' did not match any data in token for user '%s'",
                    self.roles_claim_path,
                    username
                )
        except jmespath.exceptions.JMESPathError as e:
            log.error("Invalid JMESPath expression '%s': %s", self.roles_claim_path, e)
        except Exception as e:
            log.error("Error extracting roles from token for user '%s': %s", username, e)

        return roles

    def _record_success(self, start_time: float) -> None:
        """Record successful token validation in metrics."""
        if self._metrics:
            duration = time.time() - start_time
            self._metrics.token_validation_duration_seconds.record(duration, {"result": "success"})
            self._metrics.token_validation_total.add(1, {"result": "success"})

    def _record_failure(self, start_time: float, failure_reason: str) -> None:
        """Record failed token validation in metrics.

        Args:
            start_time: Time when validation started
            failure_reason: Reason for validation failure
        """
        if self._metrics:
            duration = time.time() - start_time
            self._metrics.token_validation_duration_seconds.record(duration, {"result": "failure"})
            self._metrics.token_validation_total.add(
                1, {"result": "failure", "failure_reason": failure_reason}
            )

