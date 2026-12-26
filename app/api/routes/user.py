from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials
import requests
import secrets
from urllib.parse import urlencode
from jose import jwt,jwk
from app.config import get_settings

# models
from app.models.user import (
    userLogoutResponse,
    tokenResponse,
    userInfo,
    SSOCodeRequest,
)

# analyzers
from app.analyzers.user_analyzer import (
    UserAnalyzer,
    get_current_user,
    get_user_analyzer,
    bearer_scheme,
)

# logger
import logging
logger = logging.getLogger(__name__)

router = APIRouter(tags=["User"])

# Binds the OAuth callback to the browser that started the login (CSRF protection).
OAUTH_STATE_COOKIE = "ct_oauth_state"
OAUTH_STATE_TTL_SECONDS = 600


@router.get(
    "/oauth/login",
    summary="Login with Comcast Azure AD SSO",
    description="Redirect the user to Comcast Azure AD for OpenID Connect authentication.",
)
async def azure_ad_login():
    settings = get_settings()

    state = secrets.token_urlsafe(32)

    params = {
        "client_id": settings.azure_ad_client_id,
        "response_type": "code",
        "redirect_uri": settings.azure_ad_redirect_uri,
        "scope": settings.azure_ad_scope,
        "state": state,
    }

    authorization_url = (
        f"{settings.azure_ad_authorize_url}?{urlencode(params)}"
    )

    logger.info("Redirecting user to Comcast Azure AD for SSO login.")

    response = RedirectResponse(
        url=authorization_url,
        status_code=status.HTTP_302_FOUND,
    )
    response.set_cookie(
        key=OAUTH_STATE_COOKIE,
        value=state,
        max_age=OAUTH_STATE_TTL_SECONDS,
        httponly=True,
        secure=settings.azure_ad_redirect_uri.startswith("https://"),
        # "lax" still allows the cookie on Azure's top-level redirect back to the callback.
        samesite="lax",
        path="/",
    )
    return response

@router.post(
    "/logout",
    response_model=userLogoutResponse,
    summary="Log out the current user",
    description="Invalidate the current bearer token by adding it to the logout blacklist.",
)
async def api_user_logout(
    current_user: userInfo = Depends(get_current_user),
    analyzer: UserAnalyzer = Depends(get_user_analyzer),
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> userLogoutResponse:
    analyzer.logout(credentials.credentials)
    logger.info("User '%s' has been logged out successfully.", current_user.identifier)
    return userLogoutResponse(
        message=f"User '{current_user.identifier}' has been logged out successfully."
    )


@router.get(
    "/me",
    response_model=userInfo,
    summary="Get the current user",
    description="Return the authenticated user's profile information from the access token.",
)
async def api_user_me(
    current_user: userInfo = Depends(get_current_user),
) -> userInfo:
    logger.info(f"Retrieving info for user: {current_user.identifier}")
    return current_user


@router.get(
    "/settings",
    summary="Get user settings",
    description="Retrieve the persisted settings for the authenticated user.",
)
async def api_get_user_settings(
    current_user: userInfo = Depends(get_current_user),
    analyzer: UserAnalyzer = Depends(get_user_analyzer),
) -> dict[str, str] | None:
    logger.info(f"Retrieving settings for user: {current_user.identifier}")
    settings = analyzer.get_user_settings(current_user.identifier)
    logger.info(f"Settings retrieved for user: {current_user.identifier}: {settings}")
    return settings

@router.post(
    "/settings",
    summary="Update user settings",
    description="Replace or merge the authenticated user's stored settings with the provided key-value pairs.",
)
async def api_update_user_settings(
    settings: dict[str, str],
    current_user: userInfo = Depends(get_current_user),
    analyzer: UserAnalyzer = Depends(get_user_analyzer),
) -> dict[str, str] | None:
    logger.info(f"Updating settings for user: {current_user.identifier}")
    updated_settings = analyzer.update_user_settings(current_user.identifier, settings)
    logger.info(f"Settings updated for user: {current_user.identifier}: {updated_settings}")
    return updated_settings