## Unit Test Rules

- **Avoid local imports**: Do not use local/inline imports inside tests. Keep imports at the top of the file. Exception: a single, well-justified test may use a local import when necessary to avoid circular dependencies in a very narrow scope.

- **Do not mock internal functions/methods starting with `_`**: Absolutely avoid mocking private/internal functions or methods (names starting with `_`). Prefer exercising public APIs, using test doubles only at external boundaries. If mocking is unavoidable for stability, mock at the module boundary or public interface, not the private member.

- **Avoid patching objects when real objects can be used**: Prefer creating and using real objects over mocking/patching whenever possible. Real objects make tests more realistic, catch more bugs, and are less fragile to implementation changes. Only use mocking for external dependencies (network calls, databases, file system) or when real objects are impractical.

**Example:**
```python
# BAD: Patching JWT validation
with patch("karapace.core.auth.PyJWKSet") as mock_jwks, \
     patch("karapace.core.auth.jwt_decode") as mock_decode:
    mock_decode.return_value = {"sub": "user"}
    authorizer.authenticate(username="", password="fake-token")

# GOOD: Using real JWT tokens and keys
token = create_valid_token(
    rsa_keys,
    username="test-user",
    issuer="https://issuer.example.com"
)
authorizer._jwks_cache = jwks_with_real_key
user = authorizer.authenticate(username="", password=token)
```

- **Use parameterized tests with dataclasses for similar test cases**: When testing multiple scenarios with the same test logic but different inputs/outputs, use `@pytest.mark.parametrize` with dataclass parameters instead of tuples. Dataclasses provide better readability, maintainability, and type safety. Use descriptive test IDs via the `ids` parameter.

**How to identify tests that should be parameterized:**
1. Multiple test functions with nearly identical structure
2. Tests that differ only in input data and expected output
3. Multiple assertions in a single test checking variants of the same behavior
4. Repeated test setup/teardown with only data variations
5. Test names following a pattern (e.g., `test_with_X`, `test_with_Y`, `test_with_Z`)

**How to group tests for parameterization:**
1. **Group by core functionality**: Tests testing the same API/method with different scenarios
2. **Separate by test structure**: Don't force tests with different logic into one parameterized test
3. **Consider complexity**: If a parameterized test needs >15 cases, consider splitting into multiple logical groups
4. **Group by similarity**: Tests that can share the same dataclass structure belong together

**Example workflow:**
```python
# BEFORE: Separate tests with duplication
def test_admin_can_read():
    authorizer = setup_authorizer(admin_permissions)
    assert authorizer.check(admin_user, READ, resource) is True

def test_admin_can_write():
    authorizer = setup_authorizer(admin_permissions)
    assert authorizer.check(admin_user, WRITE, resource) is True

def test_viewer_cannot_write():
    authorizer = setup_authorizer(viewer_permissions)
    assert authorizer.check(viewer_user, WRITE, resource) is False
```

```python
# AFTER: Parameterized test with dataclass
from dataclasses import dataclass

@dataclass
class AuthorizationTestCase:
    """Test case for authorization checks."""
    test_id: str
    permissions: dict
    user_role: str
    operation: Operation
    expected: bool
    description: str = ""  # Makes test failures self-documenting

@pytest.mark.parametrize(
    "test_case",
    [
        AuthorizationTestCase(
            test_id="admin_can_read",
            permissions={"admin": ["read:*"]},
            user_role="admin",
            operation=Operation.Read,
            expected=True,
            description="Admin with read permissions can read"
        ),
        AuthorizationTestCase(
            test_id="admin_can_write",
            permissions={"admin": ["write:*"]},
            user_role="admin",
            operation=Operation.Write,
            expected=True,
            description="Admin with write permissions can write"
        ),
        AuthorizationTestCase(
            test_id="viewer_cannot_write",
            permissions={"viewer": ["read:*"]},
            user_role="viewer",
            operation=Operation.Write,
            expected=False,
            description="Viewer without write permissions cannot write"
        ),
    ],
    ids=lambda tc: tc.test_id,
)
def test_authorization_checks(test_case: AuthorizationTestCase):
    """Test authorization with various permissions and operations."""
    authorizer = setup_authorizer(test_case.permissions)
    user = create_user(test_case.user_role)
    result = authorizer.check(user, test_case.operation, resource)
    assert result is test_case.expected, test_case.description
```

**Best practices for parameterized tests:**
- Use `test_id` field for clear test identification in reports
- Add optional `description` field for self-documenting test failures
- Use `ids=lambda tc: tc.test_id` to generate readable test names
- Keep dataclass fields ordered logically (setup data → action → expected result)
- Use type hints in dataclass for better IDE support and validation

- **Extract repeated setup into fixtures and helper functions**: When the same setup code (mocking, object creation, configuration) is repeated across multiple tests, extract it into pytest fixtures or helper functions. This reduces duplication, makes tests more maintainable, and ensures consistency. Place shared fixtures in `conftest.py` for reuse across test files.

**Example:**
```python
# conftest.py
@pytest.fixture
def mock_metrics_setup():
    """Create mock meter with counter and histogram for metrics testing."""
    mock_meter = MagicMock()
    mock_counter = MagicMock()
    mock_histogram = MagicMock()
    mock_meter.create_counter = MagicMock(return_value=mock_counter)
    mock_meter.create_histogram = MagicMock(return_value=mock_histogram)
    return mock_meter, mock_counter, mock_histogram

# test file
def test_metrics_recording(mock_metrics_setup):
    """Test that metrics are recorded correctly."""
    mock_meter, mock_counter, mock_histogram = mock_metrics_setup
    metrics = OIDCAuthMetrics(meter=mock_meter)
    # ... test implementation
```


