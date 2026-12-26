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
# SSO utilities
from app.utils.sso import store_sso_code, consume_sso_code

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

@router.get(
    "/oauth/callback",
    summary="Comcast Azure AD OAuth callback",
    description="Handle the authorization code returned by Comcast Azure AD.",
)
async def azure_ad_callback(
    request: Request,
    response: Response,
    code: str,
    state: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
):
    settings = get_settings()

    logger.info("Received Comcast Azure AD OAuth callback. Error: %s, Description: %s", error, error_description)

    if error and error == "access_denied":
        streamlit_url = (f"https://clearticket.rdkops.comcast.com/User?error_code={error}")
        return RedirectResponse(url=streamlit_url, status_code=status.HTTP_302_FOUND)

    expected_state = request.cookies.get(OAUTH_STATE_COOKIE)

    if not state or not expected_state or not secrets.compare_digest(state, expected_state):
        logger.error("Azure AD OAuth callback rejected due to state mismatch.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing OAuth state.",
        )

    response.delete_cookie(key=OAUTH_STATE_COOKIE, path="/")

    # Exchange authorization code for Azure tokens
    token_response = requests.post(
        settings.azure_ad_token_url,
        data={
            "client_id": settings.azure_ad_client_id,
            "client_secret": settings.azure_ad_client_secret,
            "grant_type": "authorization_code",
            "redirect_uri": settings.azure_ad_redirect_uri,
            "scope": settings.azure_ad_scope,
            "code": code,
        },
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        timeout=30,
    )

    if not token_response.ok:
        logger.error(
            "Azure token exchange failed with status %s.",
            token_response.status_code,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Failed to exchange authorization code with Azure AD.",
        )

    token_data = token_response.json()

    logger.info("Successfully exchanged authorization code with Azure AD.")

    id_token = token_data.get("id_token")

    if not id_token:
        logger.error("Azure token response does not contain an ID token.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Azure AD ID token is missing."
        )

    access_token = token_data.get("access_token")
    expires_in = token_data.get("expires_in")
    if not isinstance(access_token, str) or not access_token:
        logger.error("Azure token response does not contain an access token.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Azure AD access token is missing. Request the ClearTicket API scope.",
        )
    if not isinstance(expires_in, int) or expires_in <= 0:
        logger.error("Azure token response contains an invalid access token lifetime.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Azure AD access token lifetime is invalid.",
        )

    # Fetch Azure AD signing keys.
    jwks_response = requests.get(
        settings.azure_ad_jwks_url,
        timeout=30,
    )

    if not jwks_response.ok:
        logger.error(
            "Failed to retrieve Azure AD JWKS. Status: %s",
            jwks_response.status_code,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Failed to retrieve Azure AD signing keys."
        )

    jwks = jwks_response.json()

    # Find the signing key used by this ID token.
    header = jwt.get_unverified_header(id_token)
    kid = header.get("kid")

    signing_key = None

    for key_data in jwks.get("keys", []):
        if key_data.get("kid") == kid:
            signing_key = jwk.construct(key_data,algorithm=key_data.get("alg", "RS256"),)
            break

    if signing_key is None:
        logger.error("Unable to find Azure AD signing key for kid: %s", kid)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unable to validate Azure AD ID token."
        )

    try:
        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=["RS256"],
            audience=settings.azure_ad_client_id,
            issuer=settings.azure_ad_issuer,
        )
    except Exception as exc:
        logger.error("Azure AD ID token validation failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Azure AD ID token."
        )

    logger.info("Successfully validated Azure AD ID token.")

    # Verify that the token belongs to the expected Comcast Azure AD tenant.
    if claims.get("tid") != settings.azure_ad_tenant_id:
        logger.error(
            "Unexpected Azure AD tenant: %s",
            claims.get("tid"),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Azure AD tenant."
        )

    logger.info("Successfully validated Azure AD ID token.")

    identifier = claims.get("email")
    roles = [role.lower() for role in claims.get("roles", [])]
    role = "admin" if any("admin" in r for r in roles) else "user"
    onpremisessamaccountname = claims.get("onpremisessamaccountname")

    if not identifier:
        logger.error("Azure AD ID token does not contain an email claim.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Azure AD user email is missing.",
        )

    logger.info(
        "Azure AD authentication successful for identifier: %s",
        identifier,
    )

    analyzer = get_user_analyzer()

    user = analyzer.authenticate_sso_user(identifier,role,onpremisessamaccountname)

    if user is None:
        logger.error(
            "Failed to create or retrieve ClearTicket user: %s",
            identifier,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create ClearTicket user.",
        )

    sso_code = store_sso_code(
        {
            "identifier": user["identifier"],
            "access_token": id_token,
            "expires_in": expires_in,
        }
    )

    streamlit_url = f"https://clearticket.rdkops.comcast.com/User?sso_code={sso_code}"

    return RedirectResponse(
        url=streamlit_url,
        status_code=status.HTTP_302_FOUND,
    )

@router.post("/oauth/exchange", response_model=tokenResponse)
async def azure_ad_exchange_sso_code(request: SSOCodeRequest):
    """
    Exchange a short-lived, one-time SSO code for the Azure AD access token issued to ClearTicket.
    """
    handoff = consume_sso_code(request.code)

    if handoff is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or already used SSO code.",
        )

    analyzer = get_user_analyzer()

    identifier = handoff["identifier"]
    user = analyzer.get_user(identifier)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SSO user was not found.",
        )

    return tokenResponse(
        identifier=user["identifier"],
        role=user["role"],
        access_token=handoff["access_token"],
        token_type="bearer",
        expires_in=handoff["expires_in"],
    )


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