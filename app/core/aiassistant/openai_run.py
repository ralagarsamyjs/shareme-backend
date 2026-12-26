from typing import List, Optional
import json

from langchain_core.messages import AIMessage, ToolMessage
from langchain_openai import ChatOpenAI
from pydantic import SecretStr


import logging
logger = logging.getLogger(__name__)


def gateway_content(response: AIMessage) -> str:
    if response.response_metadata.get("finish_reason") in {"length", "content_filter"}:
        raise RuntimeError("RDK Gateway analysis was truncated or filtered; no complete report was produced.")
    content = response.content
    if isinstance(content, list):
        content = "".join(
            block if isinstance(block, str) else block.get("text", "")
            for block in content
            if isinstance(block, (str, dict))
        )
    if not content or not content.strip():
        raise RuntimeError("RDK Gateway returned an empty analysis.")
    return content



def openai_is_auth_error(err: Exception) -> bool:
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


def openai_is_context_length_error(err: Exception) -> bool:
    message = str(err).lower()
    return any(
        marker in message
        for marker in ("context_length_exceeded", "input tokens exceed", "reduce the length")
    )


async def run_openai(
    model_name: str,
    system_prompt: str, 
    user_prompt:str, 
    api_url: str, 
    api_key: str,
    gateway: bool = False,
) -> Optional[str]:
    """
    Asynchronous implementation that calls OpenAI API.

    This is designed to be called directly in an async context, allowing for
    non-blocking behavior while waiting for the API response.

    Args:
        system_prompt: The system prompt to send to OpenAI API
        user_prompt: The user prompt to send to OpenAI API
        model_name: Optional model name to use for the API call

    Returns:
        The response from OpenAI API, or None if failed
    """
    if not system_prompt or not system_prompt.strip():
        logger.error("System prompt is required for OpenAI API call")
        return None

    if not user_prompt or not user_prompt.strip():
        logger.error("User prompt is required for OpenAI API call")
        return None

    logger.info("Attempting OpenAI API call with model: %s", model_name)

    try:

        llm = ChatOpenAI(
            model=model_name,
            base_url=api_url,
            api_key=SecretStr(api_key),
            streaming=False,
        )

        response = await llm.ainvoke(
            [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}]
        )

        return getattr(response, "content", None)
    except Exception as err:
        logger.error("OpenAI invocation failed: %s", err)
        if gateway:
            raise
        return None


MAX_TOOL_ITERATIONS = 10  # Guardrail against infinite routing loops
async def run_openai_with_tools(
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
        logger.error("System prompt is required for OpenAI API call with tools")
        return None
    
    if not user_prompt or not user_prompt.strip():
        logger.error("User prompt is required for OpenAI API call with tools")
        return None

    if not tools:
        return await run_openai(
            model_name, system_prompt, user_prompt, api_url, api_key
        )
    
    try:

        llm = ChatOpenAI(
            model=model_name,
            base_url=api_url,
            api_key=SecretStr(api_key),
            streaming=False,
        )
        llm_with_tools = llm.bind_tools(tools)
        tool_map = {t.name: t for t in tools}

        messages: List = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ]
        logger.info("Starting tool-call loop with OpenAI model %s", model_name)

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
                        content=(
                            json.dumps(tool_result, ensure_ascii=True, default=str)
                            if not isinstance(tool_result, str)
                            else str(tool_result)
                        ),
                        tool_call_id=tool_call["id"],
                    )
                )
        logger.warning("Reached maximum tool iterations (%d)", MAX_TOOL_ITERATIONS)
        raise RuntimeError("Analysis exceeded the maximum tool iterations.")
        return "Analysis could not be completed: Maximum agent steps reached."

    except Exception as err:
        logger.error("Tool-loop invocation failed: %s", err)
        raise
        if openai_is_context_length_error(err):
            logger.error("OpenAI tool-loop context limit exceeded for model %s: %s", model_name, err)
            return "Analysis could not be completed: context limit exceeded."
        logger.error("OpenAI tool-loop invocation failed: %s", err)
        return None
            

