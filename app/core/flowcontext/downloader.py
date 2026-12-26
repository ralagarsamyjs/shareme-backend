import asyncio
from dataclasses import dataclass
import json
import threading
from pathlib import Path
from langchain_mcp_adapters.client import MultiServerMCPClient
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from typing import Any, Dict, List, Optional, Tuple, Union
from app.core.flowcontext.mcpclient_handler import MCPClientHandler
from app.utils.apitoken import TokenClient, TokenConfig

from app.config import get_settings
from app.utils.incident_paths import get_user_scoped_identifier_path
import logging
logger = logging.getLogger(__name__)


LLM_CATALOG_PATH = Path(__file__).parents[2] / "datastore" / "llmmodels" / "llm_catalog.json"
llm_catalog_cache: dict[str, dict[str, dict]] | None = None
llm_catalog_mtime: float | None = None


# ----------------------------
# HTTP session with retries
# ----------------------------
def build_session(
    retries: int = 3,
    backoff: float = 0.5,
    status_forcelist: Tuple[int, ...] = (429, 500, 502, 503, 504),
) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=retries,
        read=retries,
        connect=retries,
        status=retries,
        backoff_factor=backoff,
        status_forcelist=status_forcelist,
        allowed_methods=frozenset(["HEAD", "GET", "OPTIONS"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=10)  # type: ignore[arg-type]  # stubs narrow max_retries to int but HTTPAdapter accepts Retry at runtime
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def parse_basic_auth(basic: Optional[str]) -> Optional[Tuple[str, str]]:
    if not basic:
        return None
    if ":" not in basic:
        return None
    user, pwd = basic.split(":", 1)
    return (user, pwd)


def headers_with_auth(bearer: Optional[str]) -> Dict[str, str]:
    headers = {"User-Agent": "log-fetcher/3.1"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    return headers


def downloader_load_llm_catalog() -> dict[str, dict[str, dict]]|None:
    global llm_catalog_cache, llm_catalog_mtime
    try:
        current_mtime = LLM_CATALOG_PATH.stat().st_mtime
    except OSError:
        logger.error("LLM catalog file not found: %s", LLM_CATALOG_PATH)
        return llm_catalog_cache
    if llm_catalog_cache is None or current_mtime != llm_catalog_mtime:
        with LLM_CATALOG_PATH.open(encoding="utf-8") as fh:
            llm_catalog_cache = json.load(fh)
        llm_catalog_mtime = current_mtime
        logger.info("LLM catalog (re)loaded from disk")

    return llm_catalog_cache


def downloader_is_model_supports_streaming(model: str) -> bool:
    catalog = downloader_load_llm_catalog()
    if not catalog:
        return False
    for provider, models in catalog.items():
        if model in models:
            return models[model].get("streaming", False)
    return False


def downloader_is_model_supports_chat(model: str) -> bool:
    catalog = downloader_load_llm_catalog()
    if not catalog:
        return False
    for provider, models in catalog.items():
        if model in models:
            return models[model].get("chat", False)
    return False


def downloader_is_model_supports_tools(model: str) -> bool:
    catalog = downloader_load_llm_catalog()
    if not catalog:
        return False
    for provider, models in catalog.items():
        if model in models:
            return models[model].get("tools", False)
    return False


def downloader_get_model_context_window(model: str) -> Optional[int]:
    catalog = downloader_load_llm_catalog()
    if not catalog:
        return None
    for provider, models in catalog.items():
        if model in models:
            return models[model].get("context_window", None)
    return None


async def portal_downloader_get_api_token(auth_type: str) -> Optional[str]:
    config = PortalConfig.from_settings()
    if not config.modelgw_client_id or not config.modelgw_client_secret:
        logger.error("ERROR: modelgw_client_id and modelgw_client_secret must be configured to get Model Gateway token.")
        return None
    if auth_type == "oauth":
        try:
            session = build_session()
            response = session.post(
                config.modelgw_endpoint,
                data={
                    "grant_type": "client_credentials",
                    "client_id": config.modelgw_client_id,
                    "client_secret": config.modelgw_client_secret,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=10
            )
            response.raise_for_status()
            token_data = response.json()
            return token_data.get("access_token")
        except Exception as e:
            logger.error(f"Error fetching Model Gateway token: {e}")
            return None
    elif auth_type == "sat":
            token_cfg = TokenConfig(
                endpoint=config.codebig_endpoint,
                dev_endpoint=config.dev_endpoint,
                client_id=config.modelgw_client_id,
                client_secret=config.modelgw_client_secret,
                client_timeout=config.client_timeout,
                client_retries=config.client_retries,
                client_backoff=config.client_backoff,
                token_client_skew_seconds=config.token_client_skew_seconds,
                token_client_useragent=config.token_client_useragent or "SAT",
                token_client_accept_language=(
                    config.token_client_accept_language
                    or "en-US,en;q=0.5"
                ),
            )
            token_client = TokenClient(token_cfg)
            flowcontext_token = await token_client.get_token(envtype="production")
            return flowcontext_token


def portal_downloader_get_modelgw_models(access_token: str | None) -> dict | None:
    return downloader_load_llm_catalog()


async def portal_downloader_get_flowis_prompt(prompt_name: str, owner_identifier: Optional[str] = None) -> Optional[dict[str, Any]]:

    config = PortalConfig.from_settings()
    if not config.flowis_mcp_base_url or not config.flowis_org_name or not config.flowis_org_pool_name:
        logger.error("ERROR: flowis_mcp_base_url, flowis_org_name, and flowis_org_pool_name must be configured to get Model Gateway token.")
        return None
    
    flowis_token = await portal_downloader_get_api_token(auth_type="sat")
    if not flowis_token:
        logger.error("Failed to obtain API token for FlowIS MCP client")
        return None
    
    handler = MCPClientHandler(
        mcp_base_url=config.flowis_mcp_base_url,
        org_name=config.flowis_org_name,
        org_pool_name=config.flowis_org_pool_name,
        flowis_token=flowis_token,
    )
    prompts = await handler.handler_get_flowis_prompt(prompt_name)
    if prompts is None:
        logger.error("Failed to retrieve FlowIS prompt")
        return None
    return prompts


async def portal_downloader_get_flowis_prompt_list(owner_identifier: Optional[str] = None) -> Optional[dict[str, Any]]:
    config = PortalConfig.from_settings()
    if not config.flowis_mcp_base_url or not config.flowis_org_name or not config.flowis_org_pool_name:
        logger.error("ERROR: flowis_mcp_base_url, flowis_org_name, and flowis_org_pool_name must be configured to get Model Gateway token.")
        return None
    
    flowis_token = await portal_downloader_get_api_token(auth_type="sat")
    if not flowis_token:
        logger.error("Failed to obtain API token for FlowIS MCP client")
        return None
    
    handler = MCPClientHandler(
        mcp_base_url=config.flowis_mcp_base_url,
        org_name=config.flowis_org_name,
        org_pool_name=config.flowis_org_pool_name,
        flowis_token=flowis_token,
    )
    prompt_names = await handler.handler_get_flowis_prompt_list()
    if prompt_names is None:
        logger.error("Failed to retrieve FlowIS prompt list")
        return None    
    return prompt_names

async def portal_downloader_get_flowis_tools(tools_name: str, owner_identifier: Optional[str] = None) -> Optional[dict[str, Any]]:
    config = PortalConfig.from_settings()
    if not config.flowis_mcp_base_url or not config.flowis_org_name or not config.flowis_org_pool_name:
        logger.error("ERROR: flowis_mcp_base_url, flowis_org_name, and flowis_org_pool_name must be configured to get Model Gateway token.")
        return None
    
    flowis_token = await portal_downloader_get_api_token(auth_type="sat")
    if not flowis_token:
        logger.error("Failed to obtain API token for FlowIS MCP client")
        return None
    
    handler = MCPClientHandler(
        mcp_base_url=config.flowis_mcp_base_url,
        org_name=config.flowis_org_name,
        org_pool_name=config.flowis_org_pool_name,
        flowis_token=flowis_token,
    )
    tools = await handler.handler_get_flowis_tools(tools_name)
    if tools is None:
        logger.error("Failed to retrieve FlowIS tools")
        return None
    return tools


async def portal_downloader_get_flowis_tools_list(owner_identifier: Optional[str] = None) -> Optional[dict[str, Any]]:
    config = PortalConfig.from_settings()
    if not config.flowis_mcp_base_url or not config.flowis_org_name or not config.flowis_org_pool_name:
        logger.error("ERROR: flowis_mcp_base_url, flowis_org_name, and flowis_org_pool_name must be configured to get Model Gateway token.")
        return None
    
    flowis_token = await portal_downloader_get_api_token(auth_type="sat")
    if not flowis_token:
        logger.error("Failed to obtain API token for FlowIS MCP client")
        return None
    
    handler = MCPClientHandler(
        mcp_base_url=config.flowis_mcp_base_url,
        org_name=config.flowis_org_name,
        org_pool_name=config.flowis_org_pool_name,
        flowis_token=flowis_token,
    )
    tools = await handler.handler_get_flowis_tools_list()
    if tools is None:
        logger.error("Failed to retrieve FlowIS tools")
        return None
    return tools


async def portal_downloader_get_flowis_resources(identifier: str, owner_identifier: Optional[str] = None) -> Optional[dict]:
    source_path = portal_downloader_get_modelgw_path(identifier, owner_identifier)
    if not source_path:
        return None
    conversations_file = source_path / "conversations.json"
    if not conversations_file.is_file():
        logger.error(f"Conversations file not found for identifier {identifier}: {conversations_file}")
        return None
    try:
        with conversations_file.open(encoding="utf-8") as fh:
            conversations_data = json.load(fh)
        return conversations_data
    except Exception as e:
        logger.error(f"Error loading conversations for identifier {identifier} from {conversations_file}: {e}")
        return None


def portal_downloader_get_modelgw_path(identifier: str, owner_identifier: Optional[str] = None) -> Optional[Path]:
    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("ERROR: identifier_path must be configured to get identifier path.")
        return None
    source_path = get_user_scoped_identifier_path(
        config.identifier_path,
        identifier,
        owner_identifier,
    )
    if not source_path.is_dir():
        logger.error(f"Source path for identifier {identifier} does not exist: {source_path}")
        return None
    return source_path

# RDK LLM Gateway Downloader Functions
async def portal_downloader_get_rdk_llm_gateway_api_key(owner_identifier: str, ntid: str) -> Optional[dict]:
    config = PortalConfig.from_settings()
    if not config.rdk_llm_gateway_base_url:
        logger.error("rdk_llm_gateway_base_url must be configured to get RDK LLM Gateway API key")
        return None
    if not ntid:
        logger.error("ntid is required to get RDK LLM Gateway API key")
        return None
    url = f"{config.rdk_llm_gateway_base_url.rstrip('/')}/get-api-key"

    try:
        return await asyncio.to_thread(
            post_rdk_llm_gateway_api_key, url, ntid, config.client_timeout or 10
        )
    except Exception as e:
        logger.error(f"Error fetching RDK LLM Gateway API key for ntid {ntid}: {e}")
        return None
async def portal_downloader_get_rdk_llm_gateway_models(owner_identifier: str, api_key: str) -> Optional[dict]:
    config = PortalConfig.from_settings()
    if not config.rdk_llm_gateway_base_url:
        logger.error("rdk_llm_gateway_base_url must be configured to get RDK LLM Gateway models")
        return None
    if not api_key:
        logger.error("api_key is required to get RDK LLM Gateway models")
        return None
    url = f"{config.rdk_llm_gateway_base_url.rstrip('/')}/models"

    try:
        return await asyncio.to_thread(
            post_rdk_llm_gateway_models, url, api_key, config.client_timeout or 10
        )
    except Exception as e:
        logger.error(f"Error fetching RDK LLM Gateway models: {e}")
        return None
async def portal_downloader_rdk_llm_gateway_copilot_auth(owner_identifier: str, api_key: str) -> Optional[dict]:
    config = PortalConfig.from_settings()
    if not config.rdk_llm_gateway_base_url:
        logger.error("rdk_llm_gateway_base_url must be configured to authenticate with RDK LLM Gateway Copilot")
        return None
    if not api_key:
        logger.error("api_key is required to authenticate with RDK LLM Gateway Copilot")
        return None
    url = f"{config.rdk_llm_gateway_base_url.rstrip('/')}/copilot/auth"

    try:
        return await asyncio.to_thread(
            post_rdk_llm_gateway_copilot_auth, url, api_key, config.client_timeout or 10
        )
    except Exception as e:
        logger.error(f"Error authenticating with RDK LLM Gateway Copilot: {e}")
        return None

def _parse_sse_data(line: Optional[str]) -> Optional[dict]:
    if not line or not line.startswith("data:"):
        return None
    try:
        return json.loads(line[len("data:"):].strip())
    except json.JSONDecodeError:
        return None


def _drain_copilot_auth_stream(response: requests.Response, lines) -> None:
    # The gateway keeps the stream open until the user authorises on GitHub, so keep reading in the background.
    try:
        for line in lines:
            event = _parse_sse_data(line)
            if event:
                logger.info(f"RDK LLM Gateway Copilot auth: {event.get('message')}")
    except Exception as e:
        logger.warning(f"RDK LLM Gateway Copilot auth stream ended: {e}")
    finally:
        response.close()


def post_rdk_llm_gateway_copilot_auth(url: str, api_key: str, timeout: float) -> dict:
    session = build_session()
    # Read timeout is long because the stream stays open while the user completes the GitHub device flow.
    response = session.post(
        url,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        timeout=(timeout, 600),
        stream=True,
    )
    try:
        response.raise_for_status()
    except Exception:
        response.close()
        raise
    lines = response.iter_lines(decode_unicode=True)
    for line in lines:
        event = _parse_sse_data(line)
        if event and event.get("user_code"):
            threading.Thread(
                target=_drain_copilot_auth_stream, args=(response, lines), daemon=True
            ).start()
            return event
    response.close()
    raise RuntimeError("RDK LLM Gateway Copilot auth stream ended without a user code")

def post_rdk_llm_gateway_api_key(url: str, ntid: str, timeout: float) -> dict:
    session = build_session()
    response = session.post(
        url,
        json={"ntid": ntid},
        headers={"Content-Type": "application/json"},
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()

def post_rdk_llm_gateway_models(url: str, api_key: str, timeout: float) -> dict:
    session = build_session()
    response = session.get(
        url,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        timeout=timeout,
    )
    response.raise_for_status()
    logger.info(f"Fetched RDK LLM Gateway models from {url}")
    return response.json()

@dataclass
class PortalConfig:
    # Configuration for Portal API access
    # codebig config
    codebig_endpoint: str
    dev_endpoint: str
    client_timeout: int
    client_retries: int
    client_backoff: float
    token_client_skew_seconds: int
    token_client_useragent: Optional[str]
    token_client_accept_language: Optional[str]

    # flowis specific config
    flowis_mcp_base_url: str
    flowis_org_name: str
    flowis_org_pool_name: str

    # flowcontext specific config
    modelgw_endpoint: str
    modelgw_base_url: str
    modelgw_client_id: str
    modelgw_client_secret: str

    # rdk llm gateway specific config
    rdk_llm_gateway_base_url: str

    identifier_path: Optional[str] = None
    download_path: Optional[str] = None

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            codebig_endpoint=settings.codebig_endpoint,
            dev_endpoint=settings.codebig_dev_endpoint,
            client_timeout=settings.codebig_client_timeout,
            client_retries=settings.codebig_client_retries,
            client_backoff=settings.codebig_client_backoff,
            token_client_skew_seconds=settings.codebig_client_skew_seconds,
            token_client_useragent=settings.codebig_client_useragent,
            token_client_accept_language=settings.codebig_client_accept_language,
            modelgw_endpoint=settings.flowcontext_modelgw_endpoint, 
            modelgw_base_url=settings.flowcontext_modelgw_base_url,
            modelgw_client_id=settings.flowcontext_client_id,
            modelgw_client_secret=settings.flowcontext_client_secret,
            identifier_path=str(settings.flowcontext_identifier_path).rstrip("/"),
            download_path=str(settings.flowcontext_download_path).rstrip("/"),
            flowis_mcp_base_url=settings.flowis_mcp_base_url,
            flowis_org_name=settings.flowis_org_name,
            flowis_org_pool_name=settings.flowis_org_pool_name,
            rdk_llm_gateway_base_url=settings.rdk_llm_gateway_base_url,
        )

    def validate(self) -> None:
        if not self.identifier_path:
            raise ValueError("FLOWCONTEXT_IDENTIFIER_PATH is required")
        if not self.download_path:
            raise ValueError("FLOWCONTEXT_DOWNLOAD_PATH is required")
