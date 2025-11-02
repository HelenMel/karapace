"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

OIDC type definitions.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from typing_extensions import TypedDict


class OIDCRoleMappingData(TypedDict):
    role: str
    permissions: list[str]


class JWTClaims(TypedDict, total=False):
    """Decoded JWT token claims.
    
    Standard claims are typed; additional claims allowed via total=False.
    """
    sub: str  # Subject (user identifier)
    iss: str  # Issuer
    aud: str | list[str]  # Audience
    exp: int  # Expiration time (Unix timestamp)
    iat: int  # Issued at (Unix timestamp)
    nbf: int  # Not before (Unix timestamp)
    jti: str  # JWT ID


class JWKSDict(TypedDict, total=False):
    """JSON Web Key Set structure.
    
    Represents the JWKS response from an OIDC provider.
    """
    keys: list[dict[str, Any]]  # Array of JWK objects


@dataclass(frozen=True)
class OIDCConfig:
    """Typed configuration adapter for OIDC settings."""
    
    jwks_endpoint_url: str
    expected_issuer: str
    expected_audience: str
    roles_claim_path: str | None
    
    @classmethod
    def from_config(cls, config: "Config") -> OIDCConfig:  # type: ignore[name-defined]
        """Extract OIDC configuration from main Config object. """
        return cls(
            jwks_endpoint_url=config.sasl_oauthbearer_jwks_endpoint_url,
            expected_issuer=config.sasl_oauthbearer_expected_issuer,
            expected_audience=config.sasl_oauthbearer_expected_audience,
            roles_claim_path=config.sasl_oauthbearer_roles_claim_path,
        )
    
    def is_configured(self) -> bool:
        """Check if OIDC is properly configured. """
        return bool(self.jwks_endpoint_url)


