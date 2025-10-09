# Auth File Examples for OIDC Integration

This directory contains sample authentication files demonstrating OIDC role mapping configurations for different identity providers.

## Files

### `karapace.auth.json`
General-purpose authentication file with basic OIDC role mappings suitable for testing and simple deployments.

**OIDC Roles:**
- `schema-reader`: Read-only access to schemas
- `schema-writer`: Read and write access to schemas
- `karapace-admin`: Full administrative access

**Use Case:** Development, testing, and simple production setups.

---

### `karapace.auth.google.json`
Authentication file configured for Google Cloud Identity / Google Workspace integration.

**OIDC Roles:**
- `viewer`: Read-only access to schemas and subjects
- `editor`: Read and write access to schemas and subjects
- `owner`: Full administrative access including config management

**Use Case:** Organizations using Google Workspace or Google Cloud Identity Platform.

**Example Configuration:**
```json
{
  "sasl_oauthbearer_jwks_endpoint_url": "https://www.googleapis.com/oauth2/v3/certs",
  "sasl_oauthbearer_expected_issuer": "https://accounts.google.com",
  "sasl_oauthbearer_expected_audience": "your-client-id.apps.googleusercontent.com",
  "sasl_oauthbearer_roles_claim_path": "roles"
}
```

---

### `karapace.auth.azure.json`
Authentication file configured for Azure Active Directory (Azure AD) integration.

**OIDC Roles:**
- `SchemaRegistry.Reader`: Read-only access to schemas and subjects
- `SchemaRegistry.Contributor`: Read and write access to schemas and subjects
- `SchemaRegistry.Administrator`: Full administrative access

**Use Case:** Organizations using Azure AD / Microsoft Entra ID.

**Example Configuration:**
```json
{
  "sasl_oauthbearer_jwks_endpoint_url": "https://login.microsoftonline.com/{tenant-id}/discovery/v2.0/keys",
  "sasl_oauthbearer_expected_issuer": "https://login.microsoftonline.com/{tenant-id}/v2.0",
  "sasl_oauthbearer_expected_audience": "api://{application-id}",
  "sasl_oauthbearer_roles_claim_path": "roles"
}
```

**Notes:**
- Replace `{tenant-id}` with your Azure AD tenant ID
- Replace `{application-id}` with your registered application ID
- Azure AD role names follow the `{ResourceType}.{RoleName}` convention

---

### `karapace.auth.keycloak.json`
Authentication file configured for Keycloak / Red Hat SSO integration.

**OIDC Roles:**
- `karapace-schema-reader`: Read-only access to schemas
- `karapace-schema-writer`: Read and write access to schemas
- `karapace-subject-reader`: Read-only access to subjects
- `karapace-subject-manager`: Full access to subjects including delete
- `karapace-admin`: Full administrative access to all resources

**Use Case:** Organizations using Keycloak or Red Hat SSO for identity management.

**Example Configuration:**
```json
{
  "sasl_oauthbearer_jwks_endpoint_url": "https://keycloak.example.com/realms/{realm}/protocol/openid-connect/certs",
  "sasl_oauthbearer_expected_issuer": "https://keycloak.example.com/realms/{realm}",
  "sasl_oauthbearer_expected_audience": "karapace-api",
  "sasl_oauthbearer_roles_claim_path": "realm_access.roles"
}
```

**Notes:**
- Replace `{realm}` with your Keycloak realm name
- Keycloak supports granular role definitions for fine-grained access control
- Role names use the `karapace-` prefix to avoid conflicts with other applications

---

## Auth File Structure

All auth files follow this structure:

```json
{
  "users": [
    {
      "username": "...",
      "algorithm": "scrypt|sha512|sha256|sha1",
      "salt": "...",
      "password_hash": "..."
    }
  ],
  "permissions": [
    {
      "username": "...",
      "operation": "Read|Write",
      "resource": "regex-pattern"
    }
  ],
  "oidc_role_mappings": [
    {
      "role": "role-name-from-oidc-token",
      "permissions": ["permission:action", ...]
    }
  ]
}
```

### OIDC Role Mappings

The `oidc_role_mappings` section is **optional** and provides backward compatibility with existing auth files.

**Fields:**
- `role` (required): The role name as it appears in the OIDC token claims
- `permissions` (required): Array of permission strings in the format `resource:action`

**Supported Permissions:**
- `schema:read` - Read schema definitions
- `schema:write` - Create/update schema definitions
- `subject:read` - Read subject information
- `subject:write` - Create/update subjects
- `subject:delete` - Delete subjects
- `config:read` - Read configuration settings
- `config:write` - Update configuration settings

---

## Validation Rules

Auth files with OIDC role mappings must satisfy:

1. **Role names** must be non-empty strings
2. **Permissions** must be a non-empty array of strings
3. Each **permission string** must be non-empty
4. Duplicate role names will result in the last definition being used

Invalid auth files will be rejected during loading with descriptive error messages.

---

## Testing

To test that an auth file is valid:

```python
from karapace.core.auth import HTTPAuthorizer

authorizer = HTTPAuthorizer(auth_file="path/to/auth/file.json")
authorizer._load_authfile()

# Check loaded role mappings
print(authorizer.oidc_role_mappings)
```

---

## Backward Compatibility

Auth files **without** the `oidc_role_mappings` section continue to work normally:

```json
{
  "users": [...],
  "permissions": [...]
}
```

This ensures existing deployments are not affected by the OIDC integration.

