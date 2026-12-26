from typing import List, Optional

from langchain_core.messages import ToolMessage
from langchain_openai import AzureChatOpenAI
from pydantic import SecretStr


import logging
logger = logging.getLogger(__name__)

api_version = "2024-12-01-preview"

def azure_is_auth_error(err: Exception) -> bool:
    message = str(err).lower()
    auth_markers = [
        "401",
        "unauthorized",
        "signature",
        "invalid api key",
        "authentication",
        "token",
        "expired",
    ]
    return any(marker in message for marker in auth_markers)


def azure_is_context_length_error(err: Exception) -> bool:
    message = str(err).lower()
    return any(
        marker in message
        for marker in ("context_length_exceeded", "input tokens exceed", "reduce the length")
    )


async def run_azure(
    model_name: str,
    system_prompt: str, 
    user_prompt:str, 
    api_url: str, 
    api_key: str
) -> Optional[str]:
    """
    Asynchronous implementation that calls Azure API.

    This is designed to be called directly in an async context, allowing for
    non-blocking behavior while waiting for the API response.

    Args:
        system_prompt: The system prompt to send to Azure API
        user_prompt: The user prompt to send to Azure API
        model_name: Optional model name to use for the API call

    Returns:
        The response from Azure API, or None if failed
    """
    if not system_prompt or not system_prompt.strip():
        logger.error("System prompt is required for Azure API call")
        return None

    if not user_prompt or not user_prompt.strip():
        logger.error("User prompt is required for Azure API call")
        return None

    if not api_key or not api_key.strip():
        logger.error("Azure API key is not configured (rdkv_coverity_client_secret is empty)")
        return None

    if not api_url or not api_url.strip():
        logger.error("Azure endpoint URL is not configured (rdkv_coverity_api_url is empty)")
        return None

    logger.info("Attempting Azure API call with model: %s", model_name)

    try:

        llm = AzureChatOpenAI(
            azure_deployment=model_name,
            azure_endpoint=api_url,
            api_version=api_version,
            api_key=SecretStr(api_key),
            streaming=False,
        )

        response = await llm.ainvoke(
            [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}]
        )

        return getattr(response, "content", None)
    except Exception as err:
        logger.error("Azure invocation failed: %s", err)
        return None


MAX_TOOL_ITERATIONS = 10  # Guardrail against infinite routing loops
async def run_azure_with_tools(
    model_name: str,
    system_prompt: str,
    user_prompt: str,
    tools: List,
    api_url: str,
    api_key: str,

) -> Optional[str]:
    """
    Run a prompt with an agentic tool-call loop.
    The LLM is given the bound tools; whenever it emits a tool_call the 
    corresponding tool is invoked locally and its result is appended as 
    a ToolMessage before the next LLM turn.
    """
    if not system_prompt or not system_prompt.strip():
        logger.error("System prompt is required for Azure API call with tools")
        return None
    
    if not user_prompt or not user_prompt.strip():
        logger.error("User prompt is required for Azure API call with tools")
        return None

    if not tools:
        logger.error("Tools are required for Azure API call with tools")
        return None

    if not api_key or not api_key.strip():
        logger.error("Azure API key is not configured (rdkv_coverity_client_secret is empty)")
        return None

    if not api_url or not api_url.strip():
        logger.error("Azure endpoint URL is not configured (rdkv_coverity_api_url is empty)")
        return None

    try:

        llm = AzureChatOpenAI(
            azure_deployment=model_name,
            azure_endpoint=api_url,
            api_version=api_version,
            api_key=SecretStr(api_key),
            streaming=False,
            temperature=0.0, # Recommended for reliable tool routing
        )
        llm_with_tools = llm.bind_tools(tools)
        tool_map = {t.name: t for t in tools}

        messages: List = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ]
        logger.info("Starting tool-call loop with Azure model %s", model_name)

        # --- FIX: True Multi-Turn Agentic Loop ---
        iterations = 0
        while iterations < MAX_TOOL_ITERATIONS:
            iterations += 1
            
            response = await llm_with_tools.ainvoke(messages)
            messages.append(response)
            
            tool_calls = getattr(response, "tool_calls", None)
            
            # Condition A: No tool calls mean the model has generated its final content answer
            if not tool_calls:
                return getattr(response, "content", None)

            # Condition B: Model requested tools. Execute all of them sequentially or concurrently
            logger.info("Turn %d: LLM requested %d tool(s)", iterations, len(tool_calls))
            for tool_call in tool_calls:
                tool_name = tool_call["name"]
                tool = tool_map.get(tool_name)
                
                if tool is None:
                    logger.warning("LLM requested unknown tool: %s", tool_name)
                    tool_result = f"Tool '{tool_name}' not found."
                else:
                    try:
                        tool_result = await tool.ainvoke(tool_call["args"])
                    except Exception as exc:
                        logger.error("Tool '%s' raised: %s", tool_name, exc)
                        tool_result = f"Tool error: {exc}"

                messages.append(
                    ToolMessage(
                        content=str(tool_result),
                        tool_call_id=tool_call["id"],
                    )
                )
        logger.warning("Reached maximum tool iterations (%d)", MAX_TOOL_ITERATIONS)
        return "Analysis could not be completed: Maximum agent steps reached."

    except Exception as err:
        if azure_is_context_length_error(err):
            logger.error("Azure tool-loop context limit exceeded for model %s: %s", model_name, err)
            return "Analysis could not be completed: context limit exceeded."
        logger.error("Azure tool-loop invocation failed: %s", err)
        return None
            

