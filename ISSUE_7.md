# Task

Add comprehensive metrics and OpenTelemetry support to the `OIDCAuthorizer` for observability. This involves defining OIDC-specific metrics, integrating them into the authorizer, and wiring up dependency injection to enable tracking of token validation, JWKS operations, and authorization checks.

# Plan

- Define OIDC-specific metrics:
  - Create an `OIDCAuthMetrics` class, likely in `src/karapace/core/auth.py`, to encapsulate all OIDC-related metrics.
  - Define the following metrics using the `opentelemetry-python` API:
    - `karapace_oidc_token_validation_total`: A `Counter` to track token validation attempts, with attributes for the result (e.g., `success`, `failure_reason`).
    - `karapace_oidc_token_validation_duration_seconds`: A `Histogram` to measure the latency of token validation.
    - `karapace_oidc_jwks_fetch_total`: A `Counter` for JWKS fetch attempts, with attributes for `success` or `failure`.
    - `karapace_oidc_jwks_cache_total`: A `Counter` for JWKS cache lookups, with an attribute for `hit` or `miss`.
    - `karapace_oidc_authorization_total`: A `Counter` for authorization checks, with attributes for the result (`granted`, `denied`).
- Integrate metrics into `OIDCAuthorizer`:
  - Inject the `OIDCAuthMetrics` instance into the `OIDCAuthorizer`.
  - In the `authenticate` method, record validation duration and outcome.
  - In the JWKS fetching logic (`_fetch_jwks`), instrument cache lookups and fetch operations.
  - In the `check_authorization` method, record the outcome of permission checks.
- Wire up dependency injection:
  - Ensure the `OIDCAuthMetrics` class is instantiated as a singleton and provided by the dependency injection container.

# Quality Gates

- [ ] **Unit Tests:**
  - Test that metrics are correctly recorded for various scenarios (e.g., valid token, invalid token, JWKS fetch failure, cache hit/miss).
  - Verify that metric attributes (labels) are correctly set.
  - Add tests for logic only, without testing logging.
- [ ] **Integration Tests:**
  - Verify that the new metrics are correctly exported to the configured backend (e.g., Prometheus via the OpenTelemetry collector).
- [ ] **Type Checking:** Passes type checking.
- [ ] **Linting:** Passes linting.
- [ ] **Logging:** There are at least one error log for each unhappy case and at most one log for successful completion.
