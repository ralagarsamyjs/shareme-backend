from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, EmailStr, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Required values (no defaults)

    # RDKStack configuration
    rdkstack_na_endpoint: str = Field(default="", description="RDKStack NA portal base URL")
    rdkstack_na_base_url: str = Field(default="", description="RDKStack NA artifact base URL")
    rdkstack_eu_endpoint: str = Field(default="", description="RDKStack EU portal base URL")
    rdkstack_eu_base_url: str = Field(default="", description="RDKStack EU artifact base URL")
    rdkstack_basic_auth: str = Field(default="", description="RDKStack basic auth")
    rdkstack_bearer_token: str = Field(default="", description="RDKStack bearer token")
    rdkstack_insecure_tls: bool = Field(default=False, description="RDKStack insecure TLS flag")
    rdkstack_http_timeout: int = Field(default=60, description="RDKStack HTTP timeout in seconds")
    rdkstack_http_retries: int = Field(default=3, description="RDKStack HTTP retries")

    rdkstack_metadata_path: str = Field(default="", description="Directory to save RDKStack metadata")
    rdkstack_modules_path: str = Field(default="", description="Directory to emit downloaded modules")
    rdkstack_dumps_path: str = Field(default="", description="Directory to save RDKStack dumps")
    rdkstack_tools_path: str = Field(default="", description="Path to RDKStack tools (breakpad etc.)")
    rdkstack_callstacks_path: str = Field(default="", description="Directory to save extracted callstacks")
    rdkstack_rootfs_path: str = Field(default="", description="Directory to save rootfs images")
    rdkstack_rootfs_temp_path: str = Field(default="/data/tmp/rdkstackportal_rootfs", description="Directory for temporary RDKStack extraction workspace")

    rdkstack_debug_level: str = Field(default="WARNING", description="RDKStack debug level")
    rdkstack_identifier_dumps_path: str = Field(default="", description="Directory to save dumps for analysis (optional, can be same as rdkstack_dumps_path)")
    rdkstack_upload_minidump_path: str = Field(default="", description="Directory to save uploaded minidumps")
    rdkstack_upload_logs_path: str = Field(default="", description="Directory to save uploaded logs")

    # RDKJenkins configuration
    # RDK-E configuration
    rdkjenkins_rdke_endpoint: str = Field(default="", description="RDKJenkins RDKE endpoint URL")
    rdkjenkins_rdke_base_url: str = Field(default="", description="RDKJenkins RDKE base URL")
    rdkjenkins_rdke_api_token: str = Field(default="", description="RDKJenkins RDKE API token")
    rdkjenkins_rdke_rootfs_endpoint: str = Field(default="", description="RDKJenkins RDKE rootfs download endpoint")
    rdkjenkins_rdke_rootfs_base_url: str = Field(default="", description="RDKJenkins RDKE rootfs base URL")
    rdkjenkins_rdke_rootfs_jobname: str = Field(default="", description="RDKJenkins RDKE rootfs job name")
    rdkjenkins_rdke_rootfs_api_token: str = Field(default="", description="RDKJenkins RDKE rootfs API token")

    # RDK-V configuration
    rdkjenkins_rdkv_endpoint: str = Field(default="", description="RDKJenkins RDKV endpoint URL")
    rdkjenkins_rdkv_base_url: str = Field(default="", description="RDKJenkins RDKV base URL")
    rdkjenkins_rdkv_api_token: str = Field(default="", description="RDKJenkins RDKV API token")

    # Jenkins common configuration
    rdkjenkins_http_retries: int = Field(default=3, description="RDKJenkins HTTP retries")
    rdkjenkins_http_timeout: int = Field(default=60, description="RDKJenkins HTTP timeout in seconds")
    rdkjenkins_insecure_tls: bool = Field(default=False, description="RDKJenkins insecure TLS flag")
    rdkjenkins_username: str = Field(default="", description="RDKJenkins username")
    rdkjenkins_output_path: str = Field(default="", description="RDKJenkins output path")



    #RDKPortal configuration
    # RDK-E configuration
    rdkportal_rdke_endpoint: str = Field(default="", description="RDKPortal RDKE endpoint URL")
    rdkportal_rdke_base_url: str = Field(default="", description="RDKPortal RDKE base URL")
    rdkportal_rdke_api_token: str = Field(default="", description="RDKPortal RDKE API token")
    # RDK-V configuration   
    rdkportal_rdkv_endpoint: str = Field(default="", description="RDKPortal RDKV endpoint URL")
    rdkportal_rdkv_base_url: str = Field(default="", description="RDKPortal RDKV base URL")
    rdkportal_rdkv_api_token: str = Field(default="", description="RDKPortal RDKV API token")

    # RDKPortal common configuration
    rdkportal_username: str = Field(default="", description="RDKPortal username")   
    rdkportal_insecure_tls: bool = Field(default=False, description="RDKPortal insecure TLS flag")
    rdkportal_http_timeout: int = Field(default=60, description="RDKPortal HTTP timeout in seconds")
    rdkportal_http_retries: int = Field(default=3, description="RDKPortal HTTP retries")
    rdkportal_output_path: str = Field(default="", description="RDKPortal output path")

    # RDKJIRA configuration
    rdkjira_endpoint: str = Field(default="", description="RDKJIRA endpoint URL")
    rdkjira_base_url: str = Field(default="", description="RDKJIRA base URL")
    rdkjira_username: str = Field(default="", description="RDKJIRA username")
    rdkjira_api_token: str = Field(default="", description="RDKJIRA API token")
    rdkjira_http_timeout: int = Field(default=60, description="RDKJIRA HTTP timeout in seconds")
    rdkjira_http_retries: int = Field(default=3, description="RDKJIRA HTTP retries")
    rdkjira_insecure_tls: bool = Field(default=False, description="RDKJIRA insecure TLS flag")
    rdkjira_download_logs_dir: str = Field(default="./incidents", description="Directory to save downloaded logs from JIRA")
    rdkjira_download_minidumps_dir: str = Field(default="./incidents", description="Directory to save downloaded minidumps from JIRA")
    rdkjira_download_jira_dir: str = Field(default="./incidents", description="Directory to save downloaded JIRA ticket information")
    rdkjira_summary_filename: str = Field(default="summary.json", description="Filename for downloaded JIRA summary")
    rdkjira_comments_filename: str = Field(default="comments.json", description="Filename for downloaded JIRA comments")

    # RDKAnalyticsPortal configuration
    rdkanalyticsportal_endpoint: str = Field(default="", description="RDKAnalyticsPortal endpoint URL")
    rdkanalyticsportal_base_url: str = Field(default="", description="RDKAnalyticsPortal base URL")
    rdkanalyticsportal_api_token: str = Field(default="", description="RDKAnalyticsPortal API token")
    rdkanalyticsportal_http_timeout: int = Field(default=60, description="RDKAnalyticsPortal HTTP timeout in seconds")
    rdkanalyticsportal_http_retries: int = Field(default=3, description="RDKAnalyticsPortal HTTP retries")
    rdkanalyticsportal_insecure_tls: bool = Field(default=False, description="RDKAnalyticsPortal insecure TLS flag")
    rdkanalyticsportal_download_endpoint: str = Field(default="", description="RDKAnalyticsPortal download endpoint URL")
    rdkanalyticsportal_logs_sessionid_path: str = Field(default="", description="Path to save sessionid for logs download")
    rdkanalyticsportal_temp_path: str = Field(default="/data/tmp/rdkanalyticsportal", description="Directory for temporary RDKAnalyticsPortal extraction workspace")

    # CodeBig configuration
    #production endpoint and creds
    codebig_endpoint: str = Field(default="", description="CodeBig base URL")
    codebig_client_secret: str = Field(default="", description="CodeBig client secret")
    codebig_eu_endpoint: str = Field(default="", description="CodeBig EU base URL")
    codebig_eu_client_secret: str = Field(default="", description="CodeBig EU OAuth client secret")

    # development endpoint and creds
    codebig_dev_endpoint: str = Field(default="", description="CodeBig development base URL")
    codebig_dev_client_secret: str = Field(default="", description="CodeBig development client secret")

    # Common CodeBig configuration
    codebig_client_id: str = Field(default="", description="CodeBig client ID")
    codebig_eu_client_id: str = Field(default="", description="CodeBig EU client ID")
    codebig_client_useragent: str = Field(default="", description="Client User-Agent string for CodeBig")
    codebig_client_accept_language: str = Field(default="", description="Client Accept-Language header for CodeBig")
    codebig_client_timeout: int = Field(default=60, description="Timeout in seconds for CodeBig requests")
    codebig_client_retries: int = Field(default=3, description="Number of retries for CodeBig requests")
    codebig_client_backoff: float = Field(default=0.5, description="Base backoff in seconds for CodeBig retries")
    codebig_client_skew_seconds: int = Field(default=300, description="Skew seconds for CodeBig token expiry")

    # plasolog2timeline configuration
    plasolog2timeline_output_dir: str = Field(default="./incidents/", description="Directory to save PLASOLOG2TIMELINE outputs")
    plasolog2timeline_debuglog_dir: str = Field(default="./incidents/", description="Directory to save PLASOLOG2TIMELINE logs")
    plasolog2timeline_events_filename: str = Field(default="events.json", description="Filename for consolidated PLASOLOG2TIMELINE events output")

    # timesketch configuration
    timesketch_output_dir: str = Field(default="./incidents/", description="Directory to save Timesketch outputs")

    # App configuration
    # This legacy-named key is retained for encrypting stored user settings.
    app_jwt_secret_key: str = Field(default="change-me-in-production-32-chars!!", description="Secret material used to derive the Fernet key for stored user settings")

     # Azure AD / Comcast SSO configuration
    azure_ad_client_id: str = Field(default="", description="Azure AD application client ID")
    azure_ad_client_secret: str = Field(default="", description="Azure AD application client secret")
    azure_ad_tenant_id: str = Field(default="", description="Comcast Azure AD tenant ID")
    azure_ad_authorize_url: str = Field(default="", description="Azure AD authorization endpoint")
    azure_ad_token_url: str = Field(default="", description="Azure AD token endpoint")
    azure_ad_issuer: str = Field(default="", description="Azure AD token issuer")
    azure_ad_jwks_url: str = Field(default="", description="Azure AD JSON Web Key Set endpoint")
    azure_ad_redirect_uri: str = Field(default="", description="Azure AD OAuth callback URI")
    azure_ad_scope: str = Field(default="", description="Azure AD OpenID Connect scopes")
    azure_ad_post_logout_redirect_uri: str = Field(default="", description="Azure AD post logout redirect URI")

    app_users_db_name: str = Field(default="users.json", description="Filename for users database (JSON format)")
    app_users_db_path: str = Field(default="./data/datastore/", description="Directory path for users database")
    app_analysis_db_name: str = Field(default="analysis.json", description="Filename for analysis tasks database (JSON format)")
    app_analysis_db_path: str = Field(default="./data/datastore/", description="Directory path for analysis tasks database")
    app_feedback_db_name: str = Field(default="feedback.json", description="Filename for feedback database (JSON format)")
    app_feedback_db_path: str = Field(default="./data/datastore/", description="Directory path for feedback database")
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
    
    # github configuration
    github_identifier_path: str = Field(default="", description="Path to save identifier-related files for GitHub analyzers")
    github_token_rdkcentral: str = Field(default="", description="GitHub token for accessing RDKCentral repositories (if public access is not sufficient)")
    github_token_rdke: str = Field(default="", description="GitHub token for accessing RDKE repositories (if public access is not sufficient)")
    github_download_path: str = Field(default="", description="Path to save downloaded GitHub repositories")
    rdkcentral_repos_access_token: str = Field(default="", description="GitHub token for accessing RDKCentral repositories (if public access is not sufficient)")
    rdke_repos_access_token: str = Field(default="", description="GitHub token for accessing RDK-E repositories (if public access is not sufficient)")
    rdkcentral_repos_access_username: str = Field(default="", description="Optional GitHub username for RDKCentral HTTPS authentication with PAT")
    rdke_repos_access_username: str = Field(default="", description="Optional GitHub username for RDK-E HTTPS authentication with PAT")

    # github indexing configuration
    github_embeddings_provider: str = Field(default="ollama", description="LLM provider for GitHub code embedding (e.g., 'ollama', 'azure-deployment')")
    github_embeddings_preflight_timeout_seconds: float = Field(
        default=2.0,
        description="Timeout in seconds for GitHub embedding backend preflight checks before indexing starts",
    )
    github_embeddings_preflight_timeout_seconds: float = Field(
        default=2.0,
        description="Timeout in seconds for GitHub embedding backend preflight checks before indexing starts",
    )

    # open embedded model configuration for github indexing
    github_open_embeddings_url: str = Field(default="", description="API URL for open LLM model embeddings (e.g., Ollama API URL)")
    github_open_embeddings_model: str = Field(default="", description="Model name for open LLM model embedding (e.g., 'llama3.1:8b' for Ollama)")

    # azure embedded model
    github_azure_embeddings_url: str = Field(default="", description="API URL for azure LLM model embeddings (e.g., Azure API URL)")
    github_azure_embeddings_model: str = Field(default="", description="Azure embedding model name for GitHub code embedding (only needed if github_embeddings_provider is set to 'azure-deployment')")
    azure_embeddings_api_key: str = Field(default="", description="API key for the embedding provider used in GitHub code indexing (only needed for providers like Azure that require an API key)")
    github_azure_embeddings_deployment_id: str = Field(default="", description="Azure deployment ID for GitHub code embedding model (only needed if github_embeddings_provider is set to 'azure-deployment')")   
    github_azure_embeddings_model_api_version: str = Field(default="", description="API version for Azure embedding model (only needed if github_embeddings_provider is set to 'azure-deployment')")

    # flowcontext configuration
    flowcontext_modelgw_endpoint: str = Field(default="", description="FlowContext Model Gateway endpoint URL")
    flowcontext_modelgw_base_url: str = Field(default="", description="FlowContext Model Gateway base URL")
    flowcontext_client_id: str = Field(default="", description="FlowContext client ID")
    flowcontext_client_secret: str = Field(default="", description="FlowContext client secret")
    flowcontext_identifier_path: str = Field(default="", description="Path to save identifier-related files for FlowContext analyzers")
    flowcontext_download_path: str = Field(default="", description="Path to save downloaded files for FlowContext analyzers")

    # flowis configuration
    flowis_mcp_base_url: str = Field(default="", description="FlowIS API base URL")
    flowis_org_name: str = Field(default="", description="FlowIS organization name")
    flowis_org_pool_name: str = Field(default="", description="FlowIS organization pool name")

    # Azure AD MCP configuration
    azure_ad_mcp_client_id: str = Field(default="", description="Azure MCP client ID")

    # openai configuration
    openai_api_url: str = Field(default="", description="OpenAI API base URL (e.g., https://api.openai.com/v1)")

    # rdkv-coverity configuration
    rdkv_coverity_api_url: str = Field(default="", description="RDKV-Coverity API base URL")
    rdkv_coverity_client_secret: str = Field(default="", description="Client secret for RDKV-Coverity integration")
    rdkv_coverity_context_window_size: int = Field(default=32000, description="Context window size for RDKV-Coverity OpenAI integration, used to determine if a prompt is too long before sending the request")
    rdkv_coverity_default_model: str = Field(default="gpt-4-0613", description="Default OpenAI model for RDKV-Coverity integration")

    # open LLM model configuration
    ollama_api_url: str = Field(default="", description="open LLM Model base URL")
    ollama_default_model: str = Field(default="llama3.1:8b", description="Default model name for Ollama if not specified in analysis request")
    ollama_context_window_size: int = Field(default=32000, description="Context window size for Ollama models, used to determine if a prompt is too long before sending the request")

    # open LLM model - gemma configuration
    gemma_api_url: str = Field(default="", description="Gemma API base URL")
    gemma_default_model: str = Field(default="gemma3:27b", description="Default model name for Gemma if not specified in analysis request")
    gemma_context_window_size: int = Field(default=128000, description="Context window size for Gemma models, used to determine if a prompt is too long before sending the request")

    # llm model for jira
    jira_llm_account: str = Field(default="rdkv-coverity", description="LLM provider account name for JIRA analysis")
    logs_llm_account: str = Field(default="rdkv-coverity", description="LLM provider account name for logs analysis")
    incidents_llm_account: str = Field(default="rdkv-coverity", description="LLM provider account name for incidents analysis") 

    # aiassistant configuration
    aiassistant_identifier_path: str = Field(default="", description="Path to save identifier-related files for AI assistant analyzers")
    # Dashboard configuration
    dashboard_incidents_path: str = Field(default="./incidents", description="Directory to save incident folders for the dashboard")

    # RDK LLM Gateway configuration
    rdk_llm_gateway_base_url: str = Field(default="", description="RDK LLM Gateway base URL")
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

    if s.rdkstack_metadata_path:
        Path(s.rdkstack_metadata_path).mkdir(parents=True, exist_ok=True)
    if s.rdkstack_modules_path:
        Path(s.rdkstack_modules_path).mkdir(parents=True, exist_ok=True)
    if s.rdkstack_dumps_path:
        Path(s.rdkstack_dumps_path).mkdir(parents=True, exist_ok=True)
    if s.rdkstack_callstacks_path:
        Path(s.rdkstack_callstacks_path).mkdir(parents=True, exist_ok=True)
    if s.rdkstack_rootfs_path:
        Path(s.rdkstack_rootfs_path).mkdir(parents=True, exist_ok=True)
    if s.rdkstack_rootfs_temp_path:
        Path(s.rdkstack_rootfs_temp_path).mkdir(parents=True, exist_ok=True)
    if s.rdkstack_identifier_dumps_path:
        Path(s.rdkstack_identifier_dumps_path).mkdir(parents=True, exist_ok=True)
    if s.rdkstack_upload_minidump_path:
        Path(s.rdkstack_upload_minidump_path).mkdir(parents=True, exist_ok=True)
    if s.rdkstack_upload_logs_path:
        Path(s.rdkstack_upload_logs_path).mkdir(parents=True, exist_ok=True)
    if s.rdkstack_tools_path:
        Path(s.rdkstack_tools_path).mkdir(parents=True, exist_ok=True)

    # RDKAnalyticsPortal paths
    if s.rdkanalyticsportal_temp_path:
        Path(s.rdkanalyticsportal_temp_path).mkdir(parents=True, exist_ok=True)

    # RDKJenkins paths
    if s.rdkjenkins_output_path:
        Path(s.rdkjenkins_output_path).mkdir(parents=True, exist_ok=True)
    
    # RDKPortal paths
    if s.rdkportal_output_path:
        Path(s.rdkportal_output_path).mkdir(parents=True, exist_ok=True)

    # User DB path
    if s.app_users_db_path:
        Path(s.app_users_db_path).mkdir(parents=True, exist_ok=True)

    # Analysis DB path
    if s.app_analysis_db_path:
        Path(s.app_analysis_db_path).mkdir(parents=True, exist_ok=True)

    if s.app_feedback_db_path:
        Path(s.app_feedback_db_path).mkdir(parents=True, exist_ok=True)

    return s
