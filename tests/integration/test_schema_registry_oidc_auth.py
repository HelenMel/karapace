"""
karapace - schema registry OIDC authentication and authorization tests

Copyright (c) 2025 Aiven Ltd
See LICENSE for details
"""

import asyncio
import time
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import quote

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import encode as jwt_encode

from karapace.core.client import Client
from karapace.core.config import Config
from tests.integration.utils.cluster import start_schema_registry_cluster
from tests.integration.utils.kafka_server import KafkaServers
from tests.integration.utils.rest_client import RetryRestClient
from tests.utils import (
    new_random_name,
    schema_avro_json,
)


# Generate RSA key pair for testing
def generate_rsa_keys() -> tuple[Any, Any]:
    """Generate RSA key pair for testing."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key


def create_jwks(public_key: Any, kid: str = "test-key-1") -> dict[str, Any]:
    """Create JWKS from public key."""
    from jwt.algorithms import RSAAlgorithm
    
    jwk = RSAAlgorithm.to_jwk(public_key, as_dict=True)
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    
    return {"keys": [jwk]}


def create_oidc_token(
    private_key: Any,
    issuer: str = "https://issuer.example.com",
    audience: str = "karapace",
    subject: str = "test-user",
    roles: list[str] | None = None,
    expiry_delta: int = 3600,
    kid: str = "test-key-1",
) -> str:
    """Create a valid OIDC JWT token for testing."""
    payload = {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "exp": int(time.time()) + expiry_delta,
        "iat": int(time.time()),
    }
    
    if roles:
        payload["roles"] = roles
    
    return jwt_encode(
        payload,
        private_key,
        algorithm="RS256",
        headers={"kid": kid}
    )


@pytest.fixture(scope="function")
def oidc_keys() -> tuple[Any, Any]:
    """Generate RSA key pair for OIDC testing."""
    return generate_rsa_keys()


@pytest.fixture(scope="function")
def jwks_endpoint_url() -> str:
    """Mock JWKS endpoint URL."""
    return "https://mock-oidc-provider.example.com/jwks"


@pytest.fixture(scope="function")
async def registry_oidc_endpoint(
    request: Any,
    session_logdir: Path,
    kafka_servers: KafkaServers,
    jwks_endpoint_url: str,
    oidc_keys: tuple[Any, Any],
) -> Any:
    """Start a schema registry with OIDC authentication enabled."""
    private_key, public_key = oidc_keys
    jwks = create_jwks(public_key)
    
    config = Config()
    config.bootstrap_uri = kafka_servers.bootstrap_servers[0]
    config.waiting_time_before_acting_as_master_ms = 500
    config.sasl_oauthbearer_jwks_endpoint_url = jwks_endpoint_url
    config.sasl_oauthbearer_expected_issuer = "https://issuer.example.com"
    config.sasl_oauthbearer_expected_audience = "karapace"
    config.sasl_oauthbearer_roles_claim_path = "roles"
    config.registry_authfile = "tests/integration/config/karapace.auth.json"
    
    # Mock the JWKS fetch
    with patch("karapace.core.auth.ClientSession") as mock_session_class:
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.json = AsyncMock(return_value=jwks)
        mock_response.headers.get.return_value = "max-age=3600"
        
        mock_session = AsyncMock()
        mock_session.get.return_value.__aenter__.return_value = mock_response
        mock_session_class.return_value = mock_session
        
        async with start_schema_registry_cluster(
            config_templates=[config],
            data_dir=session_logdir / f"oidc_test_{request.node.name}",
        ) as servers:
            yield servers[0].endpoint.to_url()


@pytest.fixture(scope="function")
async def registry_oidc_client(
    registry_oidc_endpoint: str,
) -> Client:
    """Create a client for the OIDC-enabled registry."""
    client = Client(server_uri=registry_oidc_endpoint)
    
    try:
        # Wait for server to be ready
        await asyncio.sleep(1)
        yield client
    finally:
        await client.close()


@pytest.fixture(scope="function")
def registry_oidc_retry_client(registry_oidc_client: Client) -> RetryRestClient:
    """Create a retry client for the OIDC-enabled registry."""
    return RetryRestClient(registry_oidc_client)


async def test_oidc_auth_valid_token(
    registry_oidc_retry_client: RetryRestClient,
    oidc_keys: tuple[Any, Any],
) -> None:
    """Test OIDC authentication with a valid token."""
    private_key, _ = oidc_keys
    subject = new_random_name("test-subject-")
    
    # Create a valid token with admin role
    token = create_oidc_token(
        private_key,
        subject="admin-user",
        roles=["karapace-admin"],
    )
    
    # Create Bearer auth header
    headers = {"Authorization": f"Bearer {token}"}
    
    # Should succeed with valid token and admin role
    res = await registry_oidc_retry_client.post(
        f"subjects/{quote(subject)}/versions",
        json={"schema": schema_avro_json},
        headers=headers,
    )
    assert res.status_code == 200
    sc_id = res.json()["id"]
    assert sc_id >= 0
    
    # Should also succeed for read operations
    res = await registry_oidc_retry_client.get(
        f"subjects/{quote(subject)}/versions/latest",
        headers=headers,
    )
    assert res.status_code == 200
    assert sc_id == res.json()["id"]


async def test_oidc_auth_invalid_token(
    registry_oidc_retry_client: RetryRestClient,
) -> None:
    """Test OIDC authentication with an invalid token."""
    subject = new_random_name("test-subject-")
    
    # Create an invalid token (not signed with correct key)
    invalid_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    
    # Create Bearer auth header
    headers = {"Authorization": f"Bearer {invalid_token}"}
    
    # Should fail with 401
    res = await registry_oidc_retry_client.post(
        f"subjects/{quote(subject)}/versions",
        json={"schema": schema_avro_json},
        headers=headers,
        expected_response_code=401,
    )
    assert res.status_code == 401


async def test_oidc_auth_no_token(
    registry_oidc_retry_client: RetryRestClient,
) -> None:
    """Test OIDC authentication without a token."""
    subject = new_random_name("test-subject-")
    
    # Should fail with 401 when no auth header is provided
    res = await registry_oidc_retry_client.post(
        f"subjects/{quote(subject)}/versions",
        json={"schema": schema_avro_json},
        expected_response_code=401,
    )
    assert res.status_code == 401


async def test_oidc_auth_expired_token(
    registry_oidc_retry_client: RetryRestClient,
    oidc_keys: tuple[Any, Any],
) -> None:
    """Test OIDC authentication with an expired token."""
    private_key, _ = oidc_keys
    subject = new_random_name("test-subject-")
    
    # Create an expired token
    token = create_oidc_token(
        private_key,
        subject="test-user",
        roles=["karapace-admin"],
        expiry_delta=-3600,  # Expired 1 hour ago
    )
    
    # Create Bearer auth header
    headers = {"Authorization": f"Bearer {token}"}
    
    # Should fail with 401
    res = await registry_oidc_retry_client.post(
        f"subjects/{quote(subject)}/versions",
        json={"schema": schema_avro_json},
        headers=headers,
        expected_response_code=401,
    )
    assert res.status_code == 401


async def test_oidc_auth_insufficient_permissions(
    registry_oidc_retry_client: RetryRestClient,
    oidc_keys: tuple[Any, Any],
) -> None:
    """Test OIDC authorization with insufficient permissions."""
    private_key, _ = oidc_keys
    subject = new_random_name("test-subject-")
    
    # Create a token with reader role (read-only)
    token = create_oidc_token(
        private_key,
        subject="reader-user",
        roles=["karapace-reader"],
    )
    
    # Create Bearer auth header
    headers = {"Authorization": f"Bearer {token}"}
    
    # Should fail with 403 for write operation
    res = await registry_oidc_retry_client.post(
        f"subjects/{quote(subject)}/versions",
        json={"schema": schema_avro_json},
        headers=headers,
        expected_response_code=403,
    )
    assert res.status_code == 403


async def test_oidc_auth_with_write_role(
    registry_oidc_retry_client: RetryRestClient,
    oidc_keys: tuple[Any, Any],
) -> None:
    """Test OIDC authorization with write permissions."""
    private_key, _ = oidc_keys
    subject = new_random_name("test-subject-")
    
    # Create a token with writer role
    token = create_oidc_token(
        private_key,
        subject="writer-user",
        roles=["karapace-writer"],
    )
    
    # Create Bearer auth header
    headers = {"Authorization": f"Bearer {token}"}
    
    # Should succeed for write operation
    res = await registry_oidc_retry_client.post(
        f"subjects/{quote(subject)}/versions",
        json={"schema": schema_avro_json},
        headers=headers,
    )
    assert res.status_code == 200
    
    # Should also succeed for read operation
    res = await registry_oidc_retry_client.get(
        f"subjects/{quote(subject)}/versions/latest",
        headers=headers,
    )
    assert res.status_code == 200
