import os
from typing import List, Optional

from pydantic.dataclasses import dataclass
from app.config import get_settings

from app.core.aiassistant.azure_run import run_azure, run_azure_with_tools
from app.core.aiassistant.gateway import gateway_credentials
from app.core.aiassistant.openai_run import run_openai, run_openai_with_tools
from app.core.aiassistant.ollama_run import run_ollama, run_ollama_with_tools
from app.utils.apitoken import TokenClient, TokenConfig


_TOKEN_CLIENT: Optional[TokenClient] = None

import logging
logger = logging.getLogger(__name__)


def openai_auth_available() -> bool:
    cfg = aiassistant_build_token_config()
    return bool(cfg.client_id and cfg.client_secret)


def aiassistant_build_token_config() -> TokenConfig:
    base_cfg = TokenConfig.from_settings()
    config = get_settings()
    openai_client_id = config.flowcontext_client_id
    openai_client_secret = config.flowcontext_client_secret

    return TokenConfig(
        endpoint=base_cfg.endpoint,
        dev_endpoint=base_cfg.dev_endpoint,
        client_id=openai_client_id,
        client_secret=openai_client_secret,
        client_timeout=base_cfg.client_timeout,
        client_retries=base_cfg.client_retries,
        client_backoff=base_cfg.client_backoff,
        token_client_skew_seconds=base_cfg.token_client_skew_seconds,
        token_client_useragent=base_cfg.token_client_useragent or "SAT",
        token_client_accept_language=(
            base_cfg.token_client_accept_language
            or "en-US,en;q=0.5"
        ),
    )


def aiassistant_get_token_client() -> TokenClient:
    global _TOKEN_CLIENT
    if _TOKEN_CLIENT is None:
        _TOKEN_CLIENT = TokenClient(cfg=aiassistant_build_token_config())
    return _TOKEN_CLIENT


async def aiassistant_get_openai_api_token(
        force_refresh: bool = False,
) -> Optional[str]:
    try:
        token_client = aiassistant_get_token_client()
        if force_refresh:
            await token_client.invalidate_token()
        return await token_client.get_token(envtype="production")
    except Exception as err:
        logger.error("CodeBig token request failed: %s", err)
        return None


async def run_ai(
        account_name:str,
        provider_name: str,
        model_name: str,
        system_prompt: str,
        user_prompt:str,
        owner_identifier: Optional[str],
) -> Optional[str]:
    """
    Run prompt using configured AI provider.

    provider options:
    - "copilot": use GitHub Copilot CLI
    - "openai": use OpenAI model gateway

    If provider is None, reads AIASSISTANT_PROVIDER env var
    and defaults to "copilot".
    """

    logger.info("Selected AI provider: %s", provider_name)
    logger.info("Selected AI model: %s", model_name)

    config = PortalConfig.from_settings()
    context_window_size = config.ollama_context_window_size

    if account_name == "rdkv-coverity":
        # For rdkv-coverity, we use the client secret directly as the API token since it's a single-tenant setup
        # hardcoding this for now, but we can make it more flexible if needed in the future
        if not config.rdkv_coverity_client_secret:
            logger.error("RDKV Coverity client secret is not configured, cannot run AI")
            return None
        else:
            logger.info("Using RDKV Coverity client secret from config for API token")
            openai_api_token=config.rdkv_coverity_client_secret
        api_url = config.rdkv_coverity_api_url
        context_window_size = config.rdkv_coverity_context_window_size
        model_name = config.rdkv_coverity_default_model
        return await run_azure(
            model_name=model_name,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            api_url=api_url, 
            api_key=openai_api_token
        )
    elif account_name == "devxllm":
        openai_api_token = await aiassistant_get_openai_api_token()
        if not openai_api_token:
            logger.error("No valid OpenAI API token available")
            return None
        api_url = config.openai_api_url
        return await run_openai(
            model_name=model_name,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            api_url=api_url, 
            api_key=openai_api_token
        )
    elif account_name == "rdk-llm-gateway":
        api_url,api_key = await gateway_credentials(owner_identifier)
        return await run_openai(
            model_name=model_name,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            api_url=api_url, 
            api_key=api_key
        )


async def run_ai_with_tools(
    account_name: str,
    provider_name: str,
    model_name: str,
    user_prompt: str,
    system_prompt: str,
    tools: List,
    owner_identifier: Optional[str],
) -> Optional[str]:
    """Run prompt with tools using the configured AI provider."""
    logger.info("Selected AI provider (with tools): %s", provider_name)
    logger.info("Selected AI model (with tools): %s", model_name)

    config = PortalConfig.from_settings()

    if account_name == "rdkv-coverity":
        openai_api_token=config.rdkv_coverity_client_secret
        api_url = config.rdkv_coverity_api_url
        context_window_size = config.rdkv_coverity_context_window_size
        return await run_azure_with_tools(
            model_name=model_name,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            tools=tools, 
            api_url=api_url, 
            api_key=openai_api_token
        )
    elif account_name == "devxllm":
        openai_api_token = await aiassistant_get_openai_api_token()
        if not openai_api_token:
            logger.error("No valid OpenAI API token available")
            return None
        api_url = config.openai_api_url
        return await run_openai_with_tools(
            model_name=model_name,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            tools=tools,
            api_url=api_url,
            api_key=openai_api_token
        )
    elif account_name == "rdk-llm-gateway":
        api_url, api_key = await gateway_credentials(owner_identifier)
        return await run_openai_with_tools(
            model_name=model_name,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            tools=tools,
            api_url=api_url,
            api_key=api_key
        )



@dataclass
class PortalConfig:

    # openAPI Model specific config
    openai_api_url: str
    flowcontext_client_id: str
    flowcontext_client_secret: str

    # open LLM Model specific config
    ollama_api_url: str
    ollama_default_model: str
    ollama_context_window_size: int

    # open gemma Model specific config
    gemma_api_url: str
    gemma_default_model: str
    gemma_context_window_size: int

    # rdkv-coverity specific config
    rdkv_coverity_api_url: str
    rdkv_coverity_client_secret: str
    rdkv_coverity_default_model: str
    rdkv_coverity_context_window_size: int

    # llm model for jira
    jira_llm_account: str
    logs_llm_account: str
    incidents_llm_account: str

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            openai_api_url=settings.openai_api_url,
            flowcontext_client_id=settings.flowcontext_client_id,
            flowcontext_client_secret=settings.flowcontext_client_secret,
            
            ollama_api_url=settings.ollama_api_url,
            ollama_default_model=settings.ollama_default_model,
            ollama_context_window_size=settings.ollama_context_window_size,
            
            gemma_api_url=settings.gemma_api_url,
            gemma_default_model=settings.gemma_default_model,
            gemma_context_window_size=settings.gemma_context_window_size,

            rdkv_coverity_api_url=settings.rdkv_coverity_api_url,
            rdkv_coverity_client_secret=settings.rdkv_coverity_client_secret,
            rdkv_coverity_context_window_size=settings.rdkv_coverity_context_window_size,
            rdkv_coverity_default_model=settings.rdkv_coverity_default_model,

            jira_llm_account=settings.jira_llm_account,
            logs_llm_account=settings.logs_llm_account,
            incidents_llm_account=settings.incidents_llm_account
        )

    def validate(self) -> None:
        if not self.ollama_api_url:
            raise ValueError("ollama_api_url is required")
        if not self.openai_api_url:
            raise ValueError("openai_api_url is required")
        if not self.gemma_api_url:
            raise ValueError("gemma_api_url is required")
        if not self.flowcontext_client_id:
            raise ValueError("flowcontext_client_id is required")
        if not self.flowcontext_client_secret:
            raise ValueError("flowcontext_client_secret is required")
