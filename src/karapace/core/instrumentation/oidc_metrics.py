"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details

OIDC authentication and authorization metrics.
"""

from __future__ import annotations

from opentelemetry.metrics import Counter, Histogram, Meter


class OIDCAuthMetrics:
    """Metrics for OIDC authentication and authorization operations.
    
    This class encapsulates all OIDC-related metrics using OpenTelemetry.
    All metric names and labels are kept unchanged for stability.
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

