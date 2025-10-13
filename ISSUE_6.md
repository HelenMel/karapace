# Task

Wire the `OIDCAuthorizer` into the application so it is used when configured. This involves modifying the dependency injection container to create and provide the OIDC authorizer singleton, and integrating it with the request layer to extract and validate Bearer tokens from the Authorization header.

# Plan

- Modify `src/karapace/core/auth_container.py`:
  - Create a new `providers.Singleton` for the `OIDCAuthorizer`.
  - Modify the `get_authorizer` factory function. It should inspect the `config` and return the `OIDCAuthorizer` singleton if `config.sasl_oauthbearer_jwks_endpoint_url` is set. Otherwise, it should fall back to the existing authorizers.
- Integrate with the request layer:
  - Identify the middleware or request handler that currently deals with authentication.
  - Modify it to extract the `Authorization: Bearer <token>` and call the authorizer's `authenticate` method.

# Quality Gates

-   [ ] **Integration Tests:** Add integration tests that send requests with valid and invalid mock OIDC tokens to a running Karapace instance and assert the correct HTTP response codes (200, 401, 403).
-   [ ] **Type Checking:** Passes type checking.
-   [ ] **Linting:** Passes linting.
-   [ ] **Logging:** There are at least one error log for each unhappy case and at most one log for successful completion.
-   [ ] **Scope:** `src/karapace/core/auth_container.py`, `tests/integration/`, and the relevant API/middleware files are modified.
