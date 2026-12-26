
from __future__ import annotations

import base64
import hashlib
import threading
from typing import Any, Dict, Optional
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from passlib.context import CryptContext
from jose import jwt
from jose.exceptions import JWTError

import secrets

from app.config import get_settings
from app.utils.azure_token import AzureTokenError, AzureTokenValidator
from app.models.user import userInfo, userSettings

from app.datastore.users.database_proxy import (
    database_get_user_instance,
    database_get_user,
    database_get_target_user,
    database_add_user,
    database_get_user_settings,
    database_get_user_setting,
    database_add_user_setting,
    database_update_user_settings,
    database_update_user_role,
    database_update_user_onpremisessamaccountname,
)

import logging
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

bearer_scheme = HTTPBearer()

# Thread-safe token blacklist (stores hashes of bearer tokens invalidated via /logout).
_blacklist: set[str] = set()
_blacklist_lock = threading.Lock()


# ---------------------------------------------------------------------------
# UserAnalyzer
# ---------------------------------------------------------------------------

class UserAnalyzer:

    _FERNET_PREFIX: str = "fernet:"

    def __init__(self) -> None:
        settings = get_settings()
        self.encryption_secret_key: str = settings.app_jwt_secret_key
        self.users_db_name = settings.app_users_db_name
        self.users_db_path = Path(settings.app_users_db_path)

        self.users_db = database_get_user_instance(
                            source_type='json', 
                            users_db_name=self.users_db_name, 
                            users_db_path=self.users_db_path
                            )

    def get_user(self, identifier: str) -> Optional[Dict[str, Any]]:
        logger.info(f"Fetching user: {identifier}")
        user = database_get_user(self.users_db, identifier)
        if not user:
            logger.info(f"No user record found for: {identifier}")
            return None 

        if not isinstance(user.get("role"), str) or not user["role"].strip():
            database_update_user_role(self.users_db, user["identifier"],"user",)
            user["role"] = "user"
            logger.info("Assigned default role 'user' to %s", user["identifier"])

        logger.info(f"User found: {user['identifier']}")
        return {
            "identifier": user["identifier"],
            "role": user.get("role") or "user",
            "onpremisessamaccountname": user.get("onpremisessamaccountname") or "",
            "hashed_password": user["hashed_password"],
            "settings": user["settings"],
        }

    def get_target_user(self, identifier: str) -> Optional[Dict[str, Any]]:
        logger.info(f"Fetching target user: {identifier}")
        user = database_get_target_user(self.users_db, identifier)
        if not user:
            logger.info(f"No target user record found for: {identifier}")
            return None

        if not isinstance(user.get("role"), str) or not user["role"].strip():
            database_update_user_role(self.users_db, user["identifier"], "user")
            user["role"] = "user"
            logger.info("Assigned default role 'user' to %s", user["identifier"])
        logger.info(f"Target user found: {user['identifier']}")
        return {
            "identifier": user["identifier"],
            "role": user.get("role") or "user",
            "onpremisessamaccountname": user.get("onpremisessamaccountname") or "",
            "hashed_password": user["hashed_password"],
            "settings": user["settings"],
        }
    
    def authenticate_sso_user(self, identifier: str,role: str,onpremisessamaccountname: str = None) -> Optional[Dict[str, Any]]:
        user = self.get_user(identifier)

        if user is not None and user["role"] != role:
            database_update_user_role(self.users_db, identifier, role)
            user["role"] = role

        if user is not None and user.get("onpremisessamaccountname") == "":
            database_update_user_onpremisessamaccountname(self.users_db, identifier, onpremisessamaccountname)
            user["onpremisessamaccountname"] = onpremisessamaccountname

        if user is not None:
            return user

        sso_password = secrets.token_urlsafe(32)
        hashed_password = pwd_context.hash(sso_password)

        database_add_user(self.users_db,identifier,hashed_password,role,onpremisessamaccountname)

        return self.get_user(identifier)

    def _get_fernet(self) -> Fernet:
        """Derive a Fernet key from app_jwt_secret_key via SHA-256.

        SHA-256 produces exactly 32 bytes; Fernet requires a 32-byte
        URL-safe base64-encoded key.  No additional config is needed.
        """
        raw_key = hashlib.sha256(self.encryption_secret_key.encode()).digest()
        return Fernet(base64.urlsafe_b64encode(raw_key))

    def settings_encrypt(self, settings: Dict[str, str]) -> Dict[str, str]:
        """Encrypt the *value* of ``rdkjira_api_token`` before writing to DB.

        All other fields are stored as-is.  Empty values and values that
        are already encrypted (``fernet:`` prefix) are skipped.
        """
        result = dict(settings)
        token_value = result.get("rdkjira_api_token", "")
        if token_value and not token_value.startswith(self._FERNET_PREFIX):
            encrypted = self._get_fernet().encrypt(token_value.encode()).decode()
            result["rdkjira_api_token"] = f"{self._FERNET_PREFIX}{encrypted}"
        return result

    def settings_decrypt(self, settings: Dict[str, str]) -> Dict[str, str]:
        """Decrypt the *value* of ``rdkjira_api_token`` after reading from DB.

        Values without the ``fernet:`` prefix are returned unchanged so
        plain-text values stored before encryption was enabled still work.
        """
        result = dict(settings)
        token_value = result.get("rdkjira_api_token", "")
        if token_value.startswith(self._FERNET_PREFIX):
            payload = token_value[len(self._FERNET_PREFIX):]
            try:
                result["rdkjira_api_token"] = self._get_fernet().decrypt(payload.encode()).decode()
            except (InvalidToken, Exception) as exc:
                logger.error("Failed to decrypt rdkjira_api_token: %s", exc)
                result["rdkjira_api_token"] = ""
        return result


    def get_user_settings(self, identifier: str) -> Dict[str, str]| None:
        user_settings = database_get_user_settings(self.users_db, identifier)
        if user_settings is None:
            logger.warning(f"User settings for {identifier} are not a dict: {user_settings}")
            return None
        user_settings = self.settings_decrypt(user_settings)
        return {
            "status": "success",
            "message": "User settings fetched successfully",
            "rdkjira_api_token": user_settings.get("rdkjira_api_token", ""),
            "rdkportal_rdkv_api_token": user_settings.get("rdkportal_rdkv_api_token", ""),
            "rdkportal_rdke_api_token": user_settings.get("rdkportal_rdke_api_token", ""),
            "rdkjenkins_username": user_settings.get("rdkjenkins_username", ""),
            "rdkjenkins_rdke_api_token": user_settings.get("rdkjenkins_rdke_api_token", ""),
            "rdkjenkins_rdkv_api_token": user_settings.get("rdkjenkins_rdkv_api_token", "")
        }

    def update_user_settings(self, identifier: str, settings: Dict[str, str]) -> Dict[str, str]| None:
        settings_encrypted = self.settings_encrypt(settings)
        user_settings = database_update_user_settings(self.users_db, identifier, settings_encrypted)
        if user_settings is None:
            logger.warning(f"User settings for {identifier} are not a dict: {user_settings}")
            return None
        user_settings = self.settings_decrypt(user_settings)
        return {
            "status": "success",
            "message": "User settings updated successfully",
            "rdkjira_api_token": user_settings.get("rdkjira_api_token", ""),
            "rdkportal_rdkv_api_token": user_settings.get("rdkportal_rdkv_api_token", ""),
            "rdkportal_rdke_api_token": user_settings.get("rdkportal_rdke_api_token", ""),
            "rdkjenkins_username": user_settings.get("rdkjenkins_username", ""),
            "rdkjenkins_rdke_api_token": user_settings.get("rdkjenkins_rdke_api_token", ""),
            "rdkjenkins_rdkv_api_token": user_settings.get("rdkjenkins_rdkv_api_token", "")
        }
    # ------------------------------------------------------------------
    # RDK LLM Gateway API key storage (encrypted key + expiry)
    # ------------------------------------------------------------------

    RDK_GW_KEY = "rdk_llm_gateway_api_key"
    RDK_GW_VALID_UNTIL = "rdk_llm_gateway_valid_until"

    def get_rdk_llm_gateway_token(self, identifier: str) -> Optional[Dict[str, str]]:
        encrypted = database_get_user_setting(self.users_db, identifier, self.RDK_GW_KEY)
        valid_until = database_get_user_setting(self.users_db, identifier, self.RDK_GW_VALID_UNTIL)
        if not encrypted or not valid_until or not encrypted.startswith(self._FERNET_PREFIX):
            return None
        try:
            api_key = self._get_fernet().decrypt(encrypted[len(self._FERNET_PREFIX):].encode()).decode()
        except InvalidToken:
            logger.error("Failed to decrypt stored RDK LLM Gateway API key for %s", identifier)
            return None
        return {"api_key": api_key, "valid_until": valid_until}

    def set_rdk_llm_gateway_token(self, identifier: str, api_key: str, valid_until: str) -> None:
        encrypted = self._get_fernet().encrypt(api_key.encode()).decode()
        database_add_user_setting(self.users_db, identifier, self.RDK_GW_KEY, f"{self._FERNET_PREFIX}{encrypted}")
        database_add_user_setting(self.users_db, identifier, self.RDK_GW_VALID_UNTIL, valid_until)

    # ------------------------------------------------------------------
    # Token verification
    # ------------------------------------------------------------------

    def verify_token(self, token: str) -> str:
        credentials_exc = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

        # Reject blacklisted tokens immediately
        if self.is_token_blacklisted(token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked (logged out)",
                headers={"WWW-Authenticate": "Bearer"},
            )

        settings = get_settings()
        try:
            token_validator = AzureTokenValidator()
            unverified = jwt.get_unverified_claims(token)
            iss, aud = unverified.get("iss"), unverified.get("aud")
            mcp_client_id = settings.azure_ad_mcp_client_id
            if aud and aud == settings.azure_ad_client_id:
                auth_type = "sso"
            elif aud and mcp_client_id and aud in (mcp_client_id, f"api://{mcp_client_id}"):
                auth_type = "flow"
            else:
                logger.warning("Rejecting token: audience %s not recognised", aud)
                raise credentials_exc
            claims = token_validator.validate_azure_token(
                token,
                audience=aud,
                auth_type=auth_type,
            )
        except (AzureTokenError, JWTError) as exc:
            logger.info("Bearer token validation failed: %s", exc)
            raise credentials_exc from exc
        identifier = (
            claims.get("email")
            or claims.get("mail")
            or claims.get("preferred_username")
            or claims.get("upn")
            or claims.get("userprincipalname")
        )
        if not isinstance(identifier, str) or not identifier:
            logger.warning("Token has no usable user identifier claim")
            raise credentials_exc

        # Confirm the user still exists
        if self.get_user(identifier) is None:
            raise credentials_exc

        return identifier

    # ------------------------------------------------------------------
    # Logout / token blacklist
    # ------------------------------------------------------------------

    def logout(self, token: str) -> None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with _blacklist_lock:
            _blacklist.add(token_hash)

    def is_token_blacklisted(self, token: str) -> bool:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with _blacklist_lock:
            return token_hash in _blacklist


# ---------------------------------------------------------------------------
# Application-level singleton
# ---------------------------------------------------------------------------

_user_analyzer: Optional[UserAnalyzer] = None
_init_lock = threading.Lock()


def get_user_analyzer() -> UserAnalyzer:
    logger.info("Retrieving UserAnalyzer instance")
    global _user_analyzer
    if _user_analyzer is None:
        with _init_lock:
            if _user_analyzer is None:  # double-checked locking
                _user_analyzer = UserAnalyzer()
    return _user_analyzer

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    analyzer: UserAnalyzer = Depends(get_user_analyzer),
) -> userInfo:
    logger.info("Verifying token for current user")
    identifier = analyzer.verify_token(credentials.credentials)
    user = analyzer.get_user(identifier)
    role = (user.get("role") or "user") if user else "user"
    onpremisessamaccountname = (user.get("onpremisessamaccountname") or "") if user else ""
    settings = analyzer.get_user_settings(identifier)
    if settings is None:
        logger.warning(f"No settings found for user {identifier}, returning empty settings")
        settings = {}
    return userInfo(
        identifier=identifier, 
        role=role,
        onpremisessamaccountname=onpremisessamaccountname,
        settings=userSettings(
            rdkjira_api_token=settings.get("rdkjira_api_token", ""),
            rdkportal_rdkv_api_token=settings.get("rdkportal_rdkv_api_token", ""),
            rdkportal_rdke_api_token=settings.get("rdkportal_rdke_api_token", ""),
            rdkjenkins_username=settings.get("rdkjenkins_username", ""),
            rdkjenkins_rdke_api_token=settings.get("rdkjenkins_rdke_api_token", ""),
            rdkjenkins_rdkv_api_token=settings.get("rdkjenkins_rdkv_api_token", "")
        )
    )

def require_admin(
    current_user: userInfo = Depends(get_current_user),
) -> userInfo:
    if current_user.role.lower() != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required",
        )

    return current_user 

def get_target_user_admin(
        username: str,
        current_user: userInfo = Depends(require_admin),
        analyzer: UserAnalyzer = Depends(get_user_analyzer),
) -> userInfo:
    logger.info(f"Fetching target user for admin: {username}")
    user = analyzer.get_target_user(username)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Target user {username} not found",
        )
    role = (user.get("role") or "user") if user else "user"
    onpremisessamaccountname = (user.get("onpremisessamaccountname") or "") if user else ""
    settings = user.get("settings", {})
    return userInfo(
        identifier=user["identifier"],
        role=role,
        onpremisessamaccountname=onpremisessamaccountname,
        settings=userSettings(
            rdkjira_api_token=settings.get("rdkjira_api_token", ""),
            rdkportal_rdkv_api_token=settings.get("rdkportal_rdkv_api_token", ""),
            rdkportal_rdke_api_token=settings.get("rdkportal_rdke_api_token", ""),
            rdkjenkins_username=settings.get("rdkjenkins_username", ""),
            rdkjenkins_rdke_api_token=settings.get("rdkjenkins_rdke_api_token", ""),
            rdkjenkins_rdkv_api_token=settings.get("rdkjenkins_rdkv_api_token", "")
        )
    )
