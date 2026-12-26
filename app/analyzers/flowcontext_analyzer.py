
# business logic
from app.core.flowcontext.downloader import (
    portal_downloader_get_api_token,
    portal_downloader_get_flowis_prompt,
    portal_downloader_get_flowis_prompt_list,
    portal_downloader_get_flowis_tools,
    portal_downloader_get_flowis_tools_list,
    portal_downloader_get_modelgw_models,
    portal_downloader_get_rdk_llm_gateway_api_key,
    portal_downloader_get_rdk_llm_gateway_models,
    portal_downloader_rdk_llm_gateway_copilot_auth,
)

# logger
import asyncio
import logging
from datetime import datetime, timedelta, timezone

from app.analyzers.user_analyzer import get_user_analyzer
from app.models.user import userInfo
from app.utils.user_helpers import owner_identifier_from_user
logger = logging.getLogger(__name__)


async def flowcontext_analyzer_get_modelgw_models() -> dict:
    logger.info("Flowcontext analyzer: Getting models from Model Gateway")

    flowcontext_token = None

    result = portal_downloader_get_modelgw_models(access_token=flowcontext_token)
    if not result:
        logger.error("Flowcontext analyzer failed to get models from Model Gateway")
        return {
            "status": "error",
            "message": "Failed to get models from Model Gateway",
            "data": {}
        }
    logger.info("Flowcontext analyzer successfully got models from Model Gateway")
    return {
            "status": "success",
            "message": "Models downloaded successfully",
            "data": result
        }


async def flowcontext_analyzer_get_flowis_prompt(prompt_name: str, current_user: userInfo) -> dict:
    logger.info("Flowcontext analyzer: Getting FlowIS prompt")
    if current_user is None:
        raise PermissionError("Authenticated user is required to get FlowIS prompt.")
    
    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to get FlowIS prompt.")
        
    result = await portal_downloader_get_flowis_prompt(prompt_name=prompt_name, owner_identifier=owner_identifier)
    if not result:
        logger.error("Flowcontext analyzer failed to get FlowIS prompt")
        return {
            "status": "error",
            "message": "Failed to get FlowIS prompt",
            "message_texts": None,
        }
    logger.info("Flowcontext analyzer successfully got FlowIS prompt")
    return {
            "status": "success",
            "message": "FlowIS prompt downloaded successfully",
            "message_texts": result.get("message_texts"),
        }


async def flowcontext_analyzer_get_flowis_prompt_list(current_user: userInfo) -> dict:
    logger.info("Flowcontext analyzer: Getting list of FlowIS prompts")
    if current_user is None:
        raise PermissionError("Authenticated user is required to get list of FlowIS prompts.")
    
    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to get list of FlowIS prompts.")

    result = await portal_downloader_get_flowis_prompt_list(owner_identifier=owner_identifier)
    if not result:
        logger.error("Flowcontext analyzer failed to get list of FlowIS prompts")
        return {
            "status": "error",
            "message": "Failed to get list of FlowIS prompts",
            "prompt_names": None,
        }
    logger.info("Flowcontext analyzer successfully got list of FlowIS prompts")

    prompts = result.get("prompt_names", [])

    return {
            "status": "success",
            "message": "List of FlowIS prompts downloaded successfully",
            "prompt_names": prompts,
        }

async def flowcontext_analyzer_get_flowis_tools(tools_name: str, current_user: userInfo) -> dict:
    logger.info("Flowcontext analyzer: Getting FlowIS tools")
    if current_user is None:
        raise PermissionError("Authenticated user is required to get FlowIS tools.")
    
    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to get FlowIS tools.")
        
    result = await portal_downloader_get_flowis_tools(tools_name=tools_name, owner_identifier=owner_identifier)
    if not result:
        logger.error("Flowcontext analyzer failed to get FlowIS tools")
        return {
            "status": "error",
            "message": "Failed to get FlowIS tools",
            "message_texts": None,
        }
    logger.info("Flowcontext analyzer successfully got FlowIS tools")
    return {
            "status": "success",
            "message": "FlowIS tools downloaded successfully",
            "message_texts": result.get("message_texts"),
        }


async def flowcontext_analyzer_get_flowis_tools_list(current_user: userInfo) -> dict:
    logger.info("Flowcontext analyzer: Getting list of FlowIS tools")
    if current_user is None:
        raise PermissionError("Authenticated user is required to get list of FlowIS tools.")
    
    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to get list of FlowIS tools.")
        
    result = await portal_downloader_get_flowis_tools_list(owner_identifier=owner_identifier)
    if not result:
        logger.error("Flowcontext analyzer failed to get list of FlowIS tools")
        return {
            "status": "error",
            "message": "Failed to get list of FlowIS tools",
            "tool_names": None,
        }
    logger.info("Flowcontext analyzer successfully got list of FlowIS tools")
    return {
            "status": "success",
            "message": "List of FlowIS tools downloaded successfully",
            "tool_names": result.get("tool_names"),
        }


_RDK_GW_REFRESH_MARGIN = timedelta(days=1)
_rdk_gw_key_locks: dict[str, asyncio.Lock] = {}


def _rdk_gw_key_is_fresh(valid_until: str) -> bool:
    try:
        expiry = datetime.fromisoformat(valid_until)
    except (TypeError, ValueError):
        return False
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return expiry - datetime.now(timezone.utc) > _RDK_GW_REFRESH_MARGIN


# RDK LLM Gateway Analyzer Functions
async def flowcontext_analyzer_get_rdk_llm_gateway_api_key(current_user: userInfo, ntid: str) -> dict:
    logger.info("Flowcontext analyzer: Getting RDK LLM Gateway API key")
    if current_user is None:
        raise PermissionError("Authenticated user is required to get RDK LLM Gateway API key.")
    
    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to get RDK LLM Gateway API key.")

    user_analyzer = get_user_analyzer()
    # Regenerating a key replaces the old one, so serialise per user to avoid racing refreshes.
    lock = _rdk_gw_key_locks.setdefault(owner_identifier, asyncio.Lock())
    async with lock:
        stored = user_analyzer.get_rdk_llm_gateway_token(owner_identifier)
        if stored and _rdk_gw_key_is_fresh(stored["valid_until"]):
            logger.info("Using stored RDK LLM Gateway API key")
            return {"ntid": ntid, "api_key": stored["api_key"]}

        result = await portal_downloader_get_rdk_llm_gateway_api_key(owner_identifier=owner_identifier, ntid=ntid)
        if not result or not result.get("api_key"):
            logger.error("Flowcontext analyzer failed to get RDK LLM Gateway API key")
            return {
                "ntid": ntid,
                "api_key": None,
            }
        if result.get("valid_until"):
            user_analyzer.set_rdk_llm_gateway_token(owner_identifier, result["api_key"], result["valid_until"])
        logger.info("Flowcontext analyzer successfully got RDK LLM Gateway API key")
        return {
            "ntid": ntid,
            "api_key": result.get("api_key"),
        }

async def flowcontext_analyzer_get_rdk_llm_gateway_models(current_user: userInfo, api_key: str) -> dict:
    logger.info("Flowcontext analyzer: Getting RDK LLM Gateway models")
    if current_user is None:
        raise PermissionError("Authenticated user is required to get RDK LLM Gateway models.")

    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to get RDK LLM Gateway models.")

    result = await portal_downloader_get_rdk_llm_gateway_models(owner_identifier=owner_identifier, api_key=api_key)
    if not result:
        logger.error("Flowcontext analyzer failed to get RDK LLM Gateway models")
        return {
            "ntid": current_user.onpremisessamaccountname,
            "models": [],
            "local_models": [],
            "copilot_models": [],
        }
    logger.info("Flowcontext analyzer successfully got RDK LLM Gateway models")
    return {
            "ntid": current_user.onpremisessamaccountname,
            **categorize_rdk_llm_gateway_models(result.get("data") or []),
        }


def categorize_rdk_llm_gateway_models(raw_models: list) -> dict:
    # Split the gateway list into hosted, locally hosted (zero cost) and GitHub Copilot ("copilot-" prefix)
    # models. Embedding models (entries with "dimensions") are skipped.
    models, local_models, copilot_models = [], [], []
    for item in raw_models:
        if not isinstance(item, dict) or not item.get("id") or "dimensions" in item:
            continue
        caps = item.get("capabilities") or {}
        copilot = item.get("copilot")
        model_id = item["id"]
        info = {
            "id": model_id,
            "name": item.get("name") or model_id,
            "tool_support": bool(caps.get("tools")),
            "streaming": bool(caps.get("streaming")),
            "vision": bool(caps.get("vision")),
            "reasoning": bool(caps.get("reasoning")),
            "context_window": item.get("context_window"),
            "max_output_tokens": item.get("max_output_tokens"),
            "input_cost_per_1m_tokens": item.get("input_cost_per_1m_tokens_dollars"),
            "output_cost_per_1m_tokens": item.get("output_cost_per_1m_tokens_dollars"),
            "supported_reasoning_efforts": (copilot or {}).get("supported_reasoning_efforts"),
        }
        if model_id.startswith("copilot-"):
            copilot_models.append(info)
        elif (info["input_cost_per_1m_tokens"] == 0 and info["output_cost_per_1m_tokens"] == 0):
            local_models.append(info)
        else:
            models.append(info)
    return {"models": models, "local_models": local_models, "copilot_models": copilot_models}

async def flowcontext_analyzer_rdk_llm_gateway_copilot_auth(current_user: userInfo, api_key: str) -> dict:
    if not current_user:
        raise PermissionError("Authenticated user is required to authenticate with Copilot.")

    owner_identifier = owner_identifier_from_user(current_user)
    if owner_identifier is None:
        raise PermissionError("Authenticated user must have a valid identifier to authenticate with Copilot.")

    result = await portal_downloader_rdk_llm_gateway_copilot_auth(owner_identifier=owner_identifier, api_key=api_key)
    if not result:
        logger.error("Flowcontext analyzer failed to authenticate with RDK LLM Gateway Copilot")
        return {
            "ntid": current_user.onpremisessamaccountname,
            "user_code": None,
            "login_url": None,
        }
    logger.info("Flowcontext analyzer successfully authenticated with RDK LLM Gateway Copilot")
    return {
        "ntid": current_user.onpremisessamaccountname,
        "user_code": result.get("user_code"),
        "login_url": result.get("verification_uri"),
    }