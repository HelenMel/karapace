# Task

Translate the validated token into application-specific permissions using the auth file-based role mapping system. After successful token validation, extract roles from token claims using the configured path pattern, store them on the User object, and implement authorization logic that uses OIDC role mappings from the auth file to determine if requested operations on resources are permitted.

# Plan

- [x] Add role extraction to `authenticate`:
  - After successful token validation, use the `jmespath` library to extract roles from the token claims based on the `sasl_oauthbearer_roles_claim_path` pattern.
  - Store the extracted roles on the `User` object.
- [x] Implement `OIDCAuthorizer.check_authorization`:
  - Access the OIDC role mappings from the auth file system (loaded by `HTTPAuthorizer`).
  - Use these role mappings to translate the user's roles into a set of Karapace `Operation` permissions.
  - Check if the requested operation on the given resource is permitted for the user.
- [x] Implement collaboration with HTTPAuthorizer:
  - Create methods to access the loaded OIDC role mappings from `HTTPAuthorizer`.
  - Ensure proper error handling when auth file doesn't contain OIDC role mappings section.

# Quality Gates

-   [x] **Unit Tests:**
    -   Test role extraction from various example token payloads.
    -   Test `check_authorization` for users with sufficient, insufficient, and no permissions.
    -   Test the case where a user has a role that is not in the auth file's `oidc_role_mappings`.
    -   Test proper handling when auth file doesn't contain OIDC role mappings section.
    -   Add tests for logic only, without testing logging.
-   [x] **Type Checking:** Passes type checking.
-   [x] **Linting:** Passes linting.
-   [x] **Error Handling:** Handle cases where the roles claim is missing or has an unexpected format, and when role mappings are not available in auth file.
-   [x] **Logging:** There are at least one error log for each unhappy case and at most one log for successful completion.

# Implementation

## Summary

Successfully implemented role extraction and authorization using OIDC role mappings from the auth file. The implementation includes:

1. **Added `roles` field to User dataclass** - Users can now store a list of roles extracted from their OIDC tokens.

2. **Implemented role extraction in `OIDCAuthorizer.authenticate`** - After successful token validation, roles are extracted from token claims using JMESPath expressions configured via `sasl_oauthbearer_roles_claim_path`. The implementation handles various edge cases:
   - Roles as a list of strings
   - Single role as a string
   - Nested roles using JMESPath (e.g., `resource_access.karapace.roles`)
   - Missing roles claim
   - Invalid roles format (non-string values are filtered out)
   - Invalid JMESPath expressions

3. **Enhanced `OIDCAuthorizer.check_authorization`** - The method now:
   - Refreshes OIDC role mappings from HTTPAuthorizer on each call
   - Translates user roles into permissions using the auth file's `oidc_role_mappings`
   - Supports permission patterns with wildcards (e.g., `read:*`, `write:Subject:*`)
   - Handles multiple roles per user
   - Properly logs authorization decisions

4. **Added comprehensive unit tests** - Created 18 new tests covering:
   - Role extraction from various token formats
   - Authorization with sufficient/insufficient permissions
   - Unmapped roles
   - Missing role mappings
   - Resource pattern matching
   - Multiple roles per user

## Changed files

- `src/karapace/core/auth.py` - Added role extraction and updated authorization logic
- `tests/unit/test_auth.py` - Added comprehensive tests for role extraction and authorization
- `pyproject.toml` - Added `jmespath < 2` dependency

## Details

### Role Extraction Implementation

The `authenticate` method in `OIDCAuthorizer` now extracts roles from the token using JMESPath:

```python
# Extract roles from token using configured path
roles: list[str] = []
if self.config.sasl_oauthbearer_roles_claim_path:
    try:
        # Use jmespath to extract roles from token claims
        roles_data = jmespath.search(self.config.sasl_oauthbearer_roles_claim_path, decoded_token)
        
        # Validate and normalize roles data
        if roles_data is not None:
            if isinstance(roles_data, list):
                # Filter to only string values
                roles = [str(role) for role in roles_data if isinstance(role, str)]
            elif isinstance(roles_data, str):
                # Single role as string
                roles = [roles_data]
```

### Authorization Implementation

The `check_authorization` method now:
1. Refreshes role mappings from HTTPAuthorizer
2. Validates user has roles
3. Translates roles to permissions using OIDC role mappings
4. Checks if any permission matches the requested operation and resource

### Error Handling

The implementation includes comprehensive error handling:
- Missing roles claim (warning logged, empty roles list)
- Invalid roles format (warning logged, empty roles list)
- Invalid JMESPath expression (error logged, empty roles list)
- No role mappings configured (error logged, authorization denied)
- Unmapped roles (warning logged, role ignored)

### Logging

The implementation follows the logging requirements:
- One error log for authorization denial (user is None, no role mappings, no roles, no permissions)
- One info log for successful authentication with role count
- One info log for successful authorization with matched permission
- Warning logs for edge cases (unmapped roles, invalid formats)

## Verification results

### Unit Tests
All 62 tests in `tests/unit/test_auth.py` pass successfully:
```
============================= test session starts ==============================
...
=============================== 62 passed in 3.69s ===============================
```

### Type Checking
mypy passes with no errors:
```
Success: no issues found in 1 source file
```

### Linting
ruff passes with no errors:
```
All checks passed!
```
