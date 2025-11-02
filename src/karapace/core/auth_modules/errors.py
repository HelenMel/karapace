"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

Authentication/authorization domain errors.

All third-party exceptions (from HTTP, JSON, JWT libraries) are translated
to these domain errors at module boundaries, keeping the call sites clean.
"""


class AuthenticationError(Exception):
    """Raised when authentication fails (e.g., invalid or expired token)."""


class CircuitBreakerError(Exception):
    """Raised when a circuit breaker is open and a call is short-circuited."""


class JWKSFetchError(Exception):
    """Raised when fetching JWKS from the endpoint fails.
    
    This wraps HTTP errors, network errors, and invalid responses
    from the JWKS endpoint.
    """


class JWKSConfigurationError(Exception):
    """Raised when JWKS configuration is invalid or missing."""


