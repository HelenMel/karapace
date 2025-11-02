"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

JWT token validation with boundary error translation.
All JWT library exceptions are translated to AuthenticationError at the boundary.
"""

from __future__ import annotations

import logging
import time
from typing import Any, cast, TYPE_CHECKING

from jwt.exceptions import (
    DecodeError,
    ExpiredSignatureError,
    InvalidAudienceError,
    InvalidIssuerError,
    InvalidSignatureError,
    InvalidTokenError,
    MissingRequiredClaimError,
)

from karapace.core.auth_modules.errors import AuthenticationError
from karapace.core.auth_modules.oidc.types import JWKSDict, JWTClaims, OIDCConfig
if TYPE_CHECKING:  # avoid circular import at runtime
    from karapace.core.instrumentation.oidc_metrics import OIDCAuthMetrics  # pragma: no cover

LOG = logging.getLogger(__name__)


def validate_token(
    *,
    token: str,
    jwks: JWKSDict,
    oidc_config: OIDCConfig,
    metrics: "OIDCAuthMetrics | None",
    start_time: float | None = None,
) -> JWTClaims:
    """Validate a JWT against given JWKS and configuration.

    Returns the decoded token claims or raises AuthenticationError.
    Records metrics if provided.
    """
    t0 = time.time() if start_time is None else start_time

    try:
        # Import via karapace.core.auth so tests can patch these symbols there
        from karapace.core import auth as core_auth  # local import to avoid circular at import time

        # Cast to dict[str, Any] for JWT library boundary
        jwkset = core_auth.PyJWKSet.from_dict(cast(dict[str, Any], jwks))

        header = core_auth.get_unverified_header(token)
        kid = header.get("kid")
        if not kid:
            if metrics:
                metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "failure"})
                metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "missing_kid"})
            raise AuthenticationError("Token missing key ID")

        try:
            signing_key = jwkset[kid]
        except KeyError:
            if metrics:
                metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "failure"})
                metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "unknown_kid"})
            raise AuthenticationError("Unknown signing key")

        decoded = core_auth.jwt_decode(
            token,
            key=signing_key.key,
            algorithms=["RS256"],
            issuer=oidc_config.expected_issuer,
            audience=oidc_config.expected_audience,
            options={
                "verify_signature": True,
                "verify_exp": True,
                "verify_iss": True,
                "verify_aud": True,
                "require": ["exp", "iss", "aud", "sub"],
            },
        )

        # Success metrics
        if metrics:
            metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "success"})
            metrics.token_validation_total.add(1, {"result": "success"})
        return decoded

    except AuthenticationError:
        raise
    except InvalidSignatureError:
        if metrics:
            metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "failure"})
            metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "invalid_signature"})
        raise AuthenticationError("Invalid token signature")
    except ExpiredSignatureError:
        if metrics:
            metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "failure"})
            metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "expired"})
        raise AuthenticationError("Token has expired")
    except InvalidIssuerError:
        if metrics:
            metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "failure"})
            metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "invalid_issuer"})
        raise AuthenticationError("Invalid token issuer")
    except InvalidAudienceError:
        if metrics:
            metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "failure"})
            metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "invalid_audience"})
        raise AuthenticationError("Invalid token audience")
    except MissingRequiredClaimError as e:
        if metrics:
            metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "failure"})
            metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "missing_claim"})
        raise AuthenticationError(f"Token missing required claim: {e}")
    except DecodeError:
        if metrics:
            metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "failure"})
            metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "invalid_format"})
        raise AuthenticationError("Invalid token format")
    except InvalidTokenError:
        if metrics:
            metrics.token_validation_duration_seconds.record(time.time() - t0, {"result": "failure"})
            metrics.token_validation_total.add(1, {"result": "failure", "failure_reason": "invalid_token"})
        raise AuthenticationError("Token validation failed")


