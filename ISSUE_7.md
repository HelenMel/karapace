# Task

Add comprehensive metrics and OpenTelemetry support to the `OIDCAuthorizer` for observability. This involves defining OIDC-specific metrics, integrating them into the authorizer, and wiring up dependency injection to enable tracking of token validation, JWKS operations, and authorization checks.

# Plan

- [x] Define OIDC-specific metrics:
  - [x] Create an `OIDCAuthMetrics` class in `src/karapace/core/auth.py` to encapsulate all OIDC-related metrics.
  - [x] Define the following metrics using the `opentelemetry-python` API:
    - [x] `karapace_oidc_token_validation_total`: A `Counter` to track token validation attempts, with attributes for the result (e.g., `success`, `failure_reason`).
    - [x] `karapace_oidc_token_validation_duration_seconds`: A `Histogram` to measure the latency of token validation.
    - [x] `karapace_oidc_jwks_fetch_total`: A `Counter` for JWKS fetch attempts, with attributes for `success` or `failure`.
    - [x] `karapace_oidc_jwks_cache_total`: A `Counter` for JWKS cache lookups, with an attribute for `hit` or `miss`.
    - [x] `karapace_oidc_authorization_total`: A `Counter` for authorization checks, with attributes for the result (`granted`, `denied`).
- [x] Integrate metrics into `OIDCAuthorizer`:
  - [x] Inject the `OIDCAuthMetrics` instance into the `OIDCAuthorizer`.
  - [x] In the `authenticate` method, record validation duration and outcome.
  - [x] In the JWKS fetching logic (`_fetch_jwks`), instrument cache lookups and fetch operations.
  - [x] In the `check_authorization` method, record the outcome of permission checks.
- [x] Wire up dependency injection:
  - [x] Ensure the `OIDCAuthMetrics` class is instantiated as a singleton and provided by the dependency injection container.

# Quality Gates

- [x] **Unit Tests:**
  - Test that metrics are correctly recorded for various scenarios (e.g., valid token, invalid token, JWKS fetch failure, cache hit/miss).
  - Verify that metric attributes (labels) are correctly set.
  - Add tests for logic only, without testing logging.
- [ ] **Integration Tests:**
  - Verify that the new metrics are correctly exported to the configured backend (e.g., Prometheus via the OpenTelemetry collector).
- [x] **Type Checking:** Passes type checking.
- [x] **Linting:** Passes linting.
- [x] **Logging:** There are at least one error log for each unhappy case and at most one log for successful completion.

# Implementation

## Summary

Successfully implemented comprehensive OpenTelemetry metrics support for the `OIDCAuthorizer` class. The implementation includes:

1. **Created `OIDCAuthMetrics` class** in `src/karapace/core/auth.py` that encapsulates all OIDC-related metrics using OpenTelemetry API
2. **Integrated metrics into `OIDCAuthorizer`** by:
   - Adding optional `metrics` parameter to the constructor
   - Recording token validation duration and outcomes in the `authenticate` method
   - Recording JWKS fetch success/failure in the `_fetch_jwks` method
   - Recording JWKS cache hits/misses in the `_get_jwks_with_single_flight` method
   - Recording authorization outcomes in the `check_authorization` method
3. **Added comprehensive unit tests** covering all metrics scenarios

## Changed Files

- `src/karapace/core/auth.py` - Added `OIDCAuthMetrics` class and instrumented `OIDCAuthorizer`
- `src/karapace/core/metrics_container.py` - Added `oidc_auth_metrics` singleton provider
- `tests/unit/test_auth.py` - Added 11 new test cases for metrics

## Details

### Metrics Defined

1. **`karapace_oidc_token_validation_total`** (Counter)
   - Tracks token validation attempts
   - Attributes: `result` (success/failure), `failure_reason` (for failures)
   - Failure reasons include: jwks_cache_unavailable, missing_kid, unknown_kid, invalid_signature, expired, invalid_issuer, invalid_audience, missing_claim, decode_error, unexpected_error

2. **`karapace_oidc_token_validation_duration_seconds`** (Histogram)
   - Measures latency of token validation operations
   - Attributes: `result` (success/failure)

3. **`karapace_oidc_jwks_fetch_total`** (Counter)
   - Tracks JWKS fetch attempts
   - Attributes: `result` (success/failure)

4. **`karapace_oidc_jwks_cache_total`** (Counter)
   - Tracks JWKS cache lookups
   - Attributes: `result` (hit/miss)

5. **`karapace_oidc_authorization_total`** (Counter)
   - Tracks authorization checks
   - Attributes: `result` (granted/denied), `reason` (for denials)
   - Denial reasons include: no_user, no_role_mappings, no_roles, no_permissions, no_matching_permission

### Dependency Injection

Added `OIDCAuthMetrics` as a singleton provider in `MetricsContainer`:
```python
oidc_auth_metrics = providers.Singleton(OIDCAuthMetrics, meter=meter)
```

This ensures:
- Single instance of `OIDCAuthMetrics` is created per application
- The meter is automatically injected from the container
- The metrics instance can be injected into `OIDCAuthorizer` when needed

### Verification Results

**Type Checking:**
- `python -m mypy src/karapace/core/auth.py` - ✅ PASSED (0 errors)
- `python -m mypy src/karapace/core/metrics_container.py` - ✅ PASSED (0 errors)

**Linting:**
- `ruff check src/karapace/core/auth.py` - ✅ PASSED (All checks passed)
- `ruff check src/karapace/core/metrics_container.py` - ✅ PASSED (All checks passed)

**Unit Tests:**
- All 77 tests in test_auth.py pass successfully (including 11 new metrics tests)
- Test coverage includes:
  - Metrics initialization
  - JWKS cache hit/miss scenarios
  - JWKS fetch success/failure
  - Token validation success
  - Token validation failures (missing kid, expired token)
  - Authorization granted
  - Authorization denied (no user, no roles, no matching permission)

**Logging:**
- All error paths have appropriate error logging
- Success paths have single info log
- No duplicate logging for metrics recording
