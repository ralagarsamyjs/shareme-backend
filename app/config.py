from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, EmailStr, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Required values (no defaults)

    # App configuration
    # This legacy-named key is retained for encrypting stored user settings.
    app_jwt_secret_key: str = Field(default="change-me-in-production-32-chars!!", description="Secret material used to derive the Fernet key for stored user settings")

     # Azure AD / SSO configuration
    azure_ad_client_id: str = Field(default="", description="Azure AD application client ID")
    azure_ad_client_secret: str = Field(default="", description="Azure AD application client secret")
    azure_ad_tenant_id: str = Field(default="", description="Azure AD tenant ID")
    azure_ad_authorize_url: str = Field(default="", description="Azure AD authorization endpoint")
    azure_ad_token_url: str = Field(default="", description="Azure AD token endpoint")
    azure_ad_issuer: str = Field(default="", description="Azure AD token issuer")
    azure_ad_jwks_url: str = Field(default="", description="Azure AD JSON Web Key Set endpoint")
    azure_ad_redirect_uri: str = Field(default="", description="Azure AD OAuth callback URI")
    azure_ad_scope: str = Field(default="", description="Azure AD OpenID Connect scopes")
    azure_ad_post_logout_redirect_uri: str = Field(default="", description="Azure AD post logout redirect URI")

    app_users_db_name: str = Field(default="users.json", description="Filename for users database (JSON format)")
    app_users_db_path: str = Field(default="./data/datastore/", description="Directory path for users database")
    app_cors_origin: str = Field(default="*", description="Allowed CORS origin (e.g., 'http://localhost:3000')")

    # Logging configuration
    app_logging_path: str = Field(default="./logs", description="Directory to save application logs")
    app_logging_level: str = Field(default="INFO", description="Logging level for the app (DEBUG, INFO, WARNING, ERROR)")
    app_logging_filename: str = Field(default="app.log", description="Filename for application logs")
    app_logging_max_bytes: int = Field(default=10485760, description="Max bytes per log file before rotation (default 10 MB)")
    app_logging_backup_count: int = Field(default=5, description="Number of rotated log files to keep")

    # Celery configuration
    celery_broker_url: str = Field(default="", description="Celery broker URL")
    celery_backend_url: str = Field(default="", description="Celery backend URL")
    celery_logging_path: str = Field(default="./logs", description="Directory to save Celery logs")
    celery_logging_level: str = Field(default="INFO", description="Logging level for Celery (e.g., DEBUG, INFO, WARNING, ERROR)")
    celery_logging_filename: str = Field(default="celery.log", description="Filename for Celery logs")
    celery_task_soft_time_limit: int = Field(default=5400, description="Soft time limit for Celery tasks in seconds (default 1.5 hours)")
    celery_task_time_limit: int = Field(default=6000, description="Hard time limit for Celery tasks in seconds (default 1.67 hours)")
    
    # Pydantic v2 settings config
    # env_file supports a list; later files override earlier ones.
    # Order: .env (defaults) → .env-backend (deployment config) → .env-backend.secret (secrets)
    #      → .env-backend-mcp (MCP overrides) → .env-backend-mcp.secret (MCP secrets)
    # In Docker Compose both backend files are injected as real env vars (via compose env_file:),
    # which already take precedence over any env_file here.
    model_config = SettingsConfigDict(
        env_file=[
            ".env",
            ".env-backend",
            ".env-backend.secret",
        ],
        env_prefix="",    # no prefix, or set e.g., "APP_"
        extra="ignore",   # ignore unknown env vars
    )

@lru_cache()
def get_settings() -> Settings:
    s = Settings()

    # User DB path
    if s.app_users_db_path:
        Path(s.app_users_db_path).mkdir(parents=True, exist_ok=True)

    return s
