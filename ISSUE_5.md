# Task

Translate the validated token into application-specific permissions using the auth file-based role mapping system. After successful token validation, extract roles from token claims using the configured path pattern, store them on the User object, and implement authorization logic that uses OIDC role mappings from the auth file to determine if requested operations on resources are permitted.

# Plan

- Add role extraction to `authenticate`:
  - After successful token validation, use the `jmespath` library to extract roles from the token claims based on the `sasl_oauthbearer_roles_claim_path` pattern.
  - Store the extracted roles on the `User` object.
- Implement `OIDCAuthorizer.check_authorization`:
  - Access the OIDC role mappings from the auth file system (loaded by `HTTPAuthorizer`).
  - Use these role mappings to translate the user's roles into a set of Karapace `Operation` permissions.
  - Check if the requested operation on the given resource is permitted for the user.
- Implement collaboration with HTTPAuthorizer:
  - Create methods to access the loaded OIDC role mappings from `HTTPAuthorizer`.
  - Ensure proper error handling when auth file doesn't contain OIDC role mappings section.

# Quality Gates

-   [ ] **Unit Tests:**
    -   Test role extraction from various example token payloads.
    -   Test `check_authorization` for users with sufficient, insufficient, and no permissions.
    -   Test the case where a user has a role that is not in the auth file's `oidc_role_mappings`.
    -   Test proper handling when auth file doesn't contain OIDC role mappings section.
    -   Add tests for logic only, without testing logging.
-   [ ] **Type Checking:** Passes type checking.
-   [ ] **Linting:** Passes linting.
-   [ ] **Error Handling:** Handle cases where the roles claim is missing or has an unexpected format, and when role mappings are not available in auth file.
-   [ ] **Logging:** There are at least one error log for each unhappy case and at most one log for successful completion.
