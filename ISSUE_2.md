# Task

Create sample auth files with OIDC role mappings and verify the extended format works correctly.

# Plan

1.  **Create sample auth files with OIDC role mappings**:
    -   Update `tests/integration/config/karapace.auth.json` to include an `oidc_role_mappings` section.
    -   Create additional sample files for different OIDC provider scenarios (Google, Azure, etc.).
    -   Ensure the examples follow the new format defined in Step 1.
2.  **Test auth file loading with OIDC role mappings**:
    -   Verify that `HTTPAuthorizer._load_authfile` correctly loads the extended format.
    -   Test that role mappings are accessible from the loaded auth data.
    -   Test backward compatibility (auth files without `oidc_role_mappings` should still work).
3.  **Add validation for OIDC role mappings**:
    -   Ensure proper validation of role mapping structure.
    -   Test error handling for malformed role mappings.

# Quality Gates

-   [ ] **Unit Tests:**
    -   Test loading auth files with and without OIDC role mappings.
    -   Test validation of role mapping format.
    -   Test error cases (invalid role names, malformed permissions, etc.).
    -   Add tests for logic only, without testing logging.
-   [ ] **Integration Tests:** Test that sample auth files load correctly in a running instance.
-   [ ] **Type Checking:** Passes type checking.
-   [ ] **Linting:** Passes linting.
-   [ ] **Error Handling:** Proper error messages for malformed auth files.
-   [ ] **Logging:** There are at least one error log for each unhappy case and at most one log for successful completion.
-   [ ] **Scope:** Sample auth files, `src/karapace/core/auth.py`, and corresponding test files.
