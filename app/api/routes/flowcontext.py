from fastapi import APIRouter, Body, Depends, HTTPException

# models
from app.models.user import userInfo
from app.models.flowcontext import (
    FlowcontextGetModelGwModelsResponse,
    LlmCatalog,
    flowcontextGetPromptListResponse,
    flowcontextGetPromptQuery,
    flowcontextGetPromptResponse,
    flowcontextGetToolsQuery,
    flowcontextGetToolsResponse,
    flowcontextGetToolsListResponse,
    rdkLLMGatewayGetApiKeyResponse,
    rdkLLMGatewayGetModelsParams,
    rdkLLMGatewayGetModelsResponse,
    rdkLLMGatewayCopilotAuthResponse,
)

# analyzers
from app.analyzers.user_analyzer import get_current_user
from app.analyzers.flowcontext_analyzer import (
    flowcontext_analyzer_get_flowis_prompt,
    flowcontext_analyzer_get_flowis_prompt_list, 
    flowcontext_analyzer_get_modelgw_models, 
    flowcontext_analyzer_get_flowis_tools,
    flowcontext_analyzer_get_flowis_tools_list,
    flowcontext_analyzer_get_rdk_llm_gateway_api_key,
    flowcontext_analyzer_get_rdk_llm_gateway_models,
    flowcontext_analyzer_rdk_llm_gateway_copilot_auth,
)

# logger
import logging
logger = logging.getLogger(__name__)

router = APIRouter(tags=["Flow Context"])

@router.get(
    "/modelgw/models",
    summary="List Model Gateway models",
    description="Fetch the models currently exposed by the upstream Model Gateway service.",
)
async def api_flowcontext_get_models(current_user: userInfo = Depends(get_current_user)) -> FlowcontextGetModelGwModelsResponse:
    logger.info("api_flowcontext_get_models called")

    result = await flowcontext_analyzer_get_modelgw_models()
    raw_data = result.get("data")
    model_map = LlmCatalog(**raw_data) if isinstance(raw_data, dict) else None
    return FlowcontextGetModelGwModelsResponse(
            status=result.get("status", "failed"),
            message=result.get("message", "Failed to start resolve symbols task"),
            data=model_map
    )

@router.get(
    "/modelgw/prompt",
    summary="Get the prompt from FlowIS if exists",
    description="Fetch the prompts currently defined in FlowIS.",
)
async def api_flowcontext_get_flowis_prompt(
    query: flowcontextGetPromptQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> flowcontextGetPromptResponse:
    logger.info("api_flowcontext_get_flowis_prompt called")

    result = await flowcontext_analyzer_get_flowis_prompt(
        prompt_name=query.prompt_name,
        current_user=current_user
    )

    return flowcontextGetPromptResponse(
        status=result.get("status", "failed"),
        message=result.get("message", "Failed to fetch FlowIS prompts"),
        message_texts=result.get("message_texts")
    )


@router.get(
    "/modelgw/prompt/list",
    summary="List FlowIS prompts",
    description="Fetch the prompt list currently defined in FlowIS.",
)
async def api_flowcontext_get_flowis_prompt_list(
    current_user: userInfo = Depends(get_current_user)) -> flowcontextGetPromptListResponse:
    logger.info("api_flowcontext_get_flowis_prompt_list called")

    result = await flowcontext_analyzer_get_flowis_prompt_list(
        current_user=current_user
    )
    logger.info("FlowIS prompt list result: %s", result)
    return flowcontextGetPromptListResponse(
        status=result.get("status", "failed"),
        message=result.get("message", "Failed to fetch FlowIS prompts"),
        prompt_names=result.get("prompt_names")
    )


@router.get(
    "/modelgw/tools",
    summary="Get tool from FlowIS if exists",
    description="Fetch the tools currently defined in FlowIS.",
)
async def api_flowcontext_get_flowis_tools(
    query: flowcontextGetToolsQuery = Depends(),
    current_user: userInfo = Depends(get_current_user)) -> flowcontextGetToolsResponse:
    logger.info("api_flowcontext_get_flowis_tools called")

    result = await flowcontext_analyzer_get_flowis_tools(
        tools_name=query.tools_name,
        current_user=current_user
    )
    return flowcontextGetToolsResponse(
        status=result.get("status", "failed"),
        message=result.get("message", "Failed to fetch FlowIS tools"),
        message_texts=result.get("message_texts")
    )

@router.get(
    "/modelgw/tools/list",
    summary="List tools from FlowIS",
    description="Fetch the tools currently defined in FlowIS.",
)
async def api_flowcontext_get_flowis_tools_list(
    current_user: userInfo = Depends(get_current_user)) -> flowcontextGetToolsListResponse:
    logger.info("api_flowcontext_get_flowis_tools_list called")

    result = await flowcontext_analyzer_get_flowis_tools_list(
        current_user=current_user
    )
    return flowcontextGetToolsListResponse(
        status=result.get("status", "failed"),
        message=result.get("message", "Failed to fetch FlowIS tools"),
        tool_names=result.get("tool_names")
    )

# RDK LLM Gateway Endpoints
@router.get(
    "/rdk-llm-gateway/get-api-key",
    summary="Get API key for RDK LLM Gateway",
    description="Fetch the API key for the RDK LLM Gateway if available."
)
async def get_rdk_llm_gateway_api_key(
    current_user: userInfo = Depends(get_current_user)) -> rdkLLMGatewayGetApiKeyResponse:
    logger.info("api_flowcontext_get_rdk_llm_gateway_api_key called")
    ntid = current_user.onpremisessamaccountname

    result = await flowcontext_analyzer_get_rdk_llm_gateway_api_key(
        current_user=current_user,
        ntid=ntid
    )
    return rdkLLMGatewayGetApiKeyResponse(
        ntid=ntid,
        api_key=result.get("api_key")
    )

@router.post(
    "/rdk-llm-gateway/models",
    summary="Get models from RDK LLM Gateway",
    description="Fetch the models currently available in the RDK LLM Gateway."
)
async def api_flowcontext_get_rdk_llm_gateway_models(
    params: rdkLLMGatewayGetModelsParams = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> rdkLLMGatewayGetModelsResponse:
    logger.info("api_flowcontext_get_rdk_llm_gateway_models called")

    result = await flowcontext_analyzer_get_rdk_llm_gateway_models(
        current_user=current_user,
        api_key=params.api_key
    )
    return rdkLLMGatewayGetModelsResponse(
        ntid=result.get("ntid"),
        models=result.get("models", []),
        local_models=result.get("local_models", []),
        copilot_models=result.get("copilot_models", []),
    )

@router.post(
    "/rdk-llm-gateway/copilot-auth",
    summary="Authenticate with Github Copilot for RDK LLM Gateway Copilot Models",
    description="Authenticate with Github Copilot to access the RDK LLM Gateway Copilot Models"
)
async def api_flowcontext_rdk_llm_gateway_copilot_auth(
    params: rdkLLMGatewayGetModelsParams = Body(...),
    current_user: userInfo = Depends(get_current_user)) -> rdkLLMGatewayCopilotAuthResponse:
    logger.info("api_flowcontext_rdk_llm_gateway_copilot_auth called")

    result = await flowcontext_analyzer_rdk_llm_gateway_copilot_auth(
        current_user=current_user,
        api_key=params.api_key
    )
    if not result or not result.get("user_code") or not result.get("login_url"):
        raise HTTPException(status_code=502, detail="Failed to start GitHub Copilot authentication with RDK LLM Gateway")
    return rdkLLMGatewayCopilotAuthResponse(
        ntid=result.get("ntid"),
        user_code=result.get("user_code"),
        login_url=result.get("login_url")
    )