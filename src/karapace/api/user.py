"""
Copyright (c) 2024 Aiven Ltd
See LICENSE for details
"""

from dependency_injector.wiring import inject, Provide
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from karapace.core.auth import AuthenticationError, AuthenticatorAndAuthorizer, User
from typing import Annotated

from karapace.core.auth_container import AuthContainer

import logging

log = logging.getLogger(__name__)


@inject
async def get_current_user(
    request: Request,
    basic_credentials: Annotated[HTTPBasicCredentials | None, Depends(HTTPBasic(auto_error=False))] = None,
    bearer_credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))] = None,
    authorizer: AuthenticatorAndAuthorizer = Depends(Provide[AuthContainer.authorizer]),
) -> User | None:
    # Check if authentication is required
    if authorizer.MUST_AUTHENTICATE and not basic_credentials and not bearer_credentials:
        log.error("Authentication required but no credentials provided")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"message": "Unauthorized"},
            headers={"WWW-Authenticate": 'Basic realm="Karapace Schema Registry", Bearer realm="Karapace Schema Registry"'},
        )
    
    # Try Bearer authentication first (for OIDC)
    if bearer_credentials:
        try:
            # For OIDC, we use the token as the password parameter
            user = authorizer.authenticate(username="", password=bearer_credentials.credentials)
            log.info("Successfully authenticated user via Bearer token")
            return user
        except AuthenticationError as exc:
            log.error("Bearer token authentication failed: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"message": "Unauthorized"},
                headers={"WWW-Authenticate": 'Bearer realm="Karapace Schema Registry"'},
            ) from exc
    
    # Fall back to Basic authentication
    if basic_credentials:
        username: str = basic_credentials.username
        password: str = basic_credentials.password
        try:
            user = authorizer.authenticate(username=username, password=password)
            log.info("Successfully authenticated user via Basic auth: %s", username)
            return user
        except AuthenticationError as exc:
            log.error("Basic authentication failed for user '%s': %s", username, exc)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"message": "Unauthorized"},
                headers={"WWW-Authenticate": 'Basic realm="Karapace Schema Registry"'},
            ) from exc
    
    # No credentials provided, return None (will be handled by authorization check)
    return None
