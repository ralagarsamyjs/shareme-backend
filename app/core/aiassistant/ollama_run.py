import asyncio
import json as _json
import random, re
from typing import Any, Dict, List, Optional

from langchain_ollama import ChatOllama
from langchain_core.messages import ToolMessage, trim_messages

import logging
logger = logging.getLogger(__name__)

_MAX_TOOL_ITERATIONS = 10

# Number of leading iterations where tool use is forced (tool_choice="required").
# This prevents small models from skipping straight to a fabricated JSON answer
# before they have read any of the actual incident artifacts.
_FORCED_TOOL_ITERATIONS = 1


def aiassistant_ollama_tool_result_has_more(tool_result) -> bool:
    """Return True when a tool result signals that more pages are available."""
    if isinstance(tool_result, dict):
        return bool(tool_result.get("has_more"))
    if isinstance(tool_result, str):
        return '"has_more": true' in tool_result or "'has_more': True" in tool_result
    return False


def aiassistant_ollama_tool_result_next_page(tool_result) -> Optional[int]:
    """Return the next page index from a paged tool result, or None."""
    if isinstance(tool_result, dict):
        return tool_result.get("next_page")
    return None


# Maximum characters accumulated from a single tool call across all pages.
# 918 callstack lines can be ~90k chars; we cap at ~20k (~6.7k tokens) so the
# ToolMessage fits comfortably alongside conversation history in the context window.
_MAX_TOOL_RESULT_CHARS = 20_000


async def aiassistant_ollama_invoke_tool_all_pages(tool, initial_args: dict, tool_name: str) -> str:
    """Invoke a tool and automatically fetch all subsequent pages.

    When the tool result contains ``has_more=True`` we keep calling the same
    tool with the incremented ``page`` argument and concatenate every batch
    into a single string.  This removes the responsibility for pagination
    from the LLM entirely.

    Accumulation stops once the total output reaches ``_MAX_TOOL_RESULT_CHARS``
    to prevent a single tool call from filling the entire context window.
    """
    args = dict(initial_args)
    accumulated: list = []
    accumulated_chars = 0
    page = int(args.get("page", 0))

    while True:
        args["page"] = page
        try:
            result = await tool.ainvoke(args)
        except Exception as exc:
            logger.error("Tool '%s' page=%d raised: %s", tool_name, page, exc)
            accumulated.append(f"[Tool error on page {page}: {exc}]")
            break

        # Append this page's data
        if isinstance(result, dict):
            # Extract the lines/content from known payload keys
            batch = result.get("thread_callstacks") or result.get("events") or []
            if batch:
                for item in (batch if isinstance(batch, list) else [str(batch)]):
                    item_str = str(item)
                    accumulated.append(item_str)
                    accumulated_chars += len(item_str)
            # On first page include metadata if present
            if page == (initial_args.get("page", 0)):
                for meta_key in ("metadata", "metadata_raw"):
                    if meta_key in result:
                        meta_str = f"[metadata]: {_json.dumps(result[meta_key])}"
                        accumulated.insert(0, meta_str)
                        accumulated_chars += len(meta_str)
                        break
            has_more = bool(result.get("has_more"))
            next_page = result.get("next_page")
            logger.info(
                "Auto-paginate tool '%s': page=%d returned=%d has_more=%s accumulated_chars=%d",
                tool_name, page, len(batch) if isinstance(batch, list) else 1, has_more,
                accumulated_chars,
            )
        else:
            item_str = str(result)
            accumulated.append(item_str)
            accumulated_chars += len(item_str)
            has_more = aiassistant_ollama_tool_result_has_more(result)
            next_page = None
            logger.info(
                "Auto-paginate tool '%s': page=%d has_more=%s accumulated_chars=%d",
                tool_name, page, has_more, accumulated_chars,
            )

        if not has_more:
            break
        if accumulated_chars >= _MAX_TOOL_RESULT_CHARS:
            logger.warning(
                "Auto-paginate tool '%s': stopping early at page=%d — accumulated %d chars "
                "exceeds limit %d (has_more=True but remaining pages suppressed)",
                tool_name, page, accumulated_chars, _MAX_TOOL_RESULT_CHARS,
            )
            accumulated.append(
                f"[Output truncated after {accumulated_chars} chars — "
                f"remaining pages suppressed to fit context window.]"
            )
            break
        page = next_page if next_page is not None else page + 1

    return "\n".join(str(line) for line in accumulated)


def aiassistant_ollama_is_rate_limit_error(err: Exception) -> bool:
    message = str(err).lower()
    return "429" in message or "rate limit" in message or "too many requests" in message


def aiassistant_ollama_is_context_length_error(err: Exception) -> bool:
    message = str(err).lower()
    return any(
        marker in message
        for marker in ("context_length_exceeded", "input tokens exceed", "reduce the length")
    )


def aiassistant_ollama_is_tools_unsupported_error(err: Exception) -> bool:
    message = str(err).lower()
    return "does not support tools" in message or "tool_use" in message


def aiassistant_ollama_extract_text_tool_calls(content: str, tool_map: Dict[str, Any]) -> List[Dict]:
    """Parse tool calls embedded as JSON text in the model's content.

    Some small Ollama models ignore tool_choice="required" and instead write
    the tool call as plain JSON in the content field, e.g. inside a fenced
    block or bare:

        ```json
        {"name": "minidump_callstack", "parameters": {"page": 0}}
        ```

    Strategy:
      1. Extract candidate JSON strings from ```json...``` / ```...``` fenced blocks.
      2. Also scan the full content for top-level balanced JSON objects.
      3. Parse each candidate and match against registered tool names.
    """
    if not content:
        return []

    def aiassistant_ollama_balanced_json_objects(text: str) -> List[str]:
        """Yield all top-level balanced {...} substrings from text."""
        objects = []
        depth = 0
        start = None
        in_string = False
        escaped = False
        for i, ch in enumerate(text):
            if in_string:
                if escaped:
                    escaped = False
                elif ch == '\\':
                    escaped = True
                elif ch == '"':
                    in_string = False
                continue
            if ch == '"':
                in_string = True
                continue
            if ch == '{':
                if depth == 0:
                    start = i
                depth += 1
            elif ch == '}':
                if depth > 0:
                    depth -= 1
                    if depth == 0 and start is not None:
                        objects.append(text[start:i + 1])
                        start = None
        return objects

    # Collect candidate JSON strings: fenced blocks first, then bare objects
    candidates: List[str] = []
    for m in re.finditer(r'```(?:json)?\s*([\s\S]*?)```', content):
        candidates.append(m.group(1).strip())
    candidates.extend(aiassistant_ollama_balanced_json_objects(content))

    seen_raw: set = set()
    seen_names: set = set()  # deduplicate: one call per tool name
    extracted = []
    for raw in candidates:
        if raw in seen_raw:
            continue
        seen_raw.add(raw)
        try:
            obj = _json.loads(raw)
        except _json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        name = obj.get("name") or obj.get("function") or obj.get("tool")
        if not name or name not in tool_map:
            continue
        # Only keep the first call per tool name — the model often writes a
        # multi-page "plan" in text (page=0, page=1, page=2, ...) but
        # auto-pagination in _invoke_tool_all_pages handles subsequent pages.
        if name in seen_names:
            logger.debug(
                "Skipping duplicate text-embedded tool call: name=%s (already queued)", name
            )
            continue
        seen_names.add(name)
        # Accept "parameters", "arguments", "args" as the args key
        args = obj.get("parameters") or obj.get("arguments") or obj.get("args") or {}
        if not isinstance(args, dict):
            try:
                args = _json.loads(args)
            except Exception:
                args = {}
        # Skip calls with obviously empty/invalid required args
        if not any(v for v in args.values() if v not in ("", None, 0)):
            # page=0 with no other args is valid for tools like minidump_callstack
            # but empty component_name/file_path for github_source_fetch is not
            tool_schema = getattr(tool_map.get(name), "args_schema", None)
            required_fields = []
            if tool_schema and hasattr(tool_schema, "model_fields"):
                required_fields = [
                    k for k, v in tool_schema.model_fields.items()
                    if v.is_required() and k != "page"
                ]
            missing = [f for f in required_fields if not args.get(f)]
            if missing:
                logger.info(
                    "Skipping text-embedded tool call '%s': missing required args %s",
                    name, missing,
                )
                seen_names.discard(name)  # allow a later valid call to take its place
                continue
        extracted.append({
            "name": name,
            "args": args,
            "id": f"text_tool_call_{len(extracted)}",
            "type": "tool_call",
        })
        logger.info("Parsed text-embedded tool call: name=%s args=%s", name, args)
    return extracted


_MAX_RATE_LIMIT_RETRIES = 4
_RATE_LIMIT_BASE_DELAY = 2.0  # seconds; doubles on each subsequent attempt

# Reserve this many tokens for the model's output.  The remainder of
# num_ctx is available for the conversation history.
_OUTPUT_TOKEN_RESERVE = 2048

# Characters-per-token approximation used for fast local token counting.
# Llama models average ~3.5 chars/token; we use 3 to be conservative
# (i.e. over-estimate token usage so we trim more aggressively).
_CHARS_PER_TOKEN = 3


def aiassistant_ollama_count_tokens(messages) -> int:
    """Fast local token count — avoids downloading a HuggingFace tokenizer.

    ``trim_messages`` accepts a callable that receives a list of messages and
    returns an integer token count.  We approximate by summing the character
    lengths of all message content strings and dividing by _CHARS_PER_TOKEN.
    """
    total_chars = 0
    for msg in messages:
        if hasattr(msg, "content"):
            content = msg.content
        elif isinstance(msg, dict):
            content = msg.get("content") or ""
        else:
            content = str(msg)
        if isinstance(content, str):
            total_chars += len(content)
        elif isinstance(content, list):  # multimodal messages
            for part in content:
                if isinstance(part, dict):
                    total_chars += len(part.get("text", ""))
    return max(1, total_chars // _CHARS_PER_TOKEN)


def aiassistant_ollama_trim(messages: List, num_ctx: int, llm=None) -> List:
    """Trim conversation history to fit within the model context window.

    ``trim_messages`` always keeps the first message (seed / system prompt)
    and the most-recent messages, dropping older middle messages when the
    token budget is exceeded.  Tool messages that would be orphaned after
    their paired AI message is dropped are also removed.

    The token budget is ``num_ctx - _OUTPUT_TOKEN_RESERVE`` so that there
    is always headroom for the model's reply.
    """
    max_tokens = max(num_ctx - _OUTPUT_TOKEN_RESERVE, _OUTPUT_TOKEN_RESERVE)
    trimmed = trim_messages(
        messages,
        max_tokens=max_tokens,
        strategy="last",
        token_counter=aiassistant_ollama_count_tokens,
        include_system=True,
        allow_partial=False,
        start_on="human",
    )
    if len(trimmed) < len(messages):
        logger.warning(
            "trim_messages: dropped %d message(s) to fit within %d tokens",
            len(messages) - len(trimmed),
            max_tokens,
        )
    # Safety: never pass an empty list to the LLM — Ollama returns done_reason='load'
    # with no content when given empty messages, causing a stream error.
    if not trimmed and messages:
        # Find the most recent human/user message to keep as minimum context.
        for msg in reversed(messages):
            role = msg.get("role") if isinstance(msg, dict) else getattr(msg, "type", "")
            if role in ("human", "user"):
                logger.warning(
                    "trim_messages returned empty list; keeping last human message as fallback"
                )
                return [msg]
        logger.warning(
            "trim_messages returned empty list and no human message found; keeping last message"
        )
        return [messages[-1]]
    return trimmed


async def aiassistant_ollama_invoke_with_rate_limit_retry(llm, messages: List) -> object:
    """Invoke *llm* with exponential-backoff retry on 429 rate-limit errors."""
    for rate_attempt in range(_MAX_RATE_LIMIT_RETRIES + 1):
        try:
            return await llm.ainvoke(messages)
        except Exception as err:
            if aiassistant_ollama_is_rate_limit_error(err) and rate_attempt < _MAX_RATE_LIMIT_RETRIES:
                delay = _RATE_LIMIT_BASE_DELAY * (2 ** rate_attempt) + random.uniform(0, 1)
                logger.warning(
                    "Rate limited (429); retrying in %.1fs (attempt %d/%d)",
                    delay, rate_attempt + 1, _MAX_RATE_LIMIT_RETRIES,
                )
                await asyncio.sleep(delay)
                continue
            raise


async def run_ollama(
    model: str,
    system_prompt: str,
    user_prompt: str,
    api_url: str,
    context_window_size: int,
) -> Optional[str]:
    """Plain Ollama invocation without tools."""

    if not system_prompt or not system_prompt.strip():
        logger.error("System prompt is required for ollama_run")
        return None
    
    if not user_prompt or not user_prompt.strip() or not api_url:
        logger.error("User prompt and API URL are required for ollama_run")
        return None

    logger.info("Attempting Ollama API call with model: %s", model)

    try:
        llm = ChatOllama(
            model=model,
            base_url=api_url,
            num_ctx=context_window_size,
        )
        messages: List = []
        messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": user_prompt})
        response = await aiassistant_ollama_invoke_with_rate_limit_retry(llm, messages)
        return getattr(response, "content", None)
    except Exception as err:
        logger.error("Ollama invocation failed: %s", err)
        return None


async def run_ollama_with_tools(
    model: str,
    system_prompt: str,
    user_prompt: str,
    tools: List,
    api_url: str,    
    context_window_size: int,
    output_schema: Optional[Dict] = None,
) -> Optional[str]:
    """
    Run a prompt with a two-phase agentic tool-call loop.

    Phase 1 — Data gathering:
        A short seed message names each tool and asks the model to call them.
        tool_choice="required" is used for the first iteration so the model
        cannot skip straight to a text answer.  The loop continues (with
        tool_choice="auto") until the model stops emitting tool calls.

    Phase 2 — Analysis:
        The full analysis prompt is appended to the conversation (which now
        contains all real tool results) and the model produces its final answer.

    Separating these phases prevents small models from being overwhelmed by
    the complex JSON schema in the analysis prompt and skipping tool calls.
    """
    if not user_prompt or not user_prompt.strip():
        logger.error("User prompt is required for ollama_run_with_tools")
        return None

    if not tools:
        logger.error("At least one tool is required for ollama_run_with_tools")
        return None
    
    try:
        num_ctx = context_window_size
        logger.info("Ollama context window: num_ctx=%d model=%s", num_ctx, model)
        llm = ChatOllama(
            model=model,
            base_url=api_url,
            num_ctx=num_ctx,
        )

        # Bind tools first (ChatOllama has bind_tools)
        llm_with_tools_required = llm.bind_tools(tools, tool_choice="required")
        llm_with_tools_auto     = llm.bind_tools(tools)

        # Then bind structured output schema (only when provided)
        if output_schema:
            llm_with_tools_required = llm_with_tools_required.bind(format=output_schema, options={"temperature": 0})
            llm_with_tools_auto     = llm_with_tools_auto.bind(format=output_schema, options={"temperature": 0})

        tool_map = {t.name: t for t in tools}

        # ── Phase 1: data gathering ──────────────────────────────────────
        # The system message (persona + output schema) is prepended once and
        # protected by trim_messages include_system=True.  The seed prompt is
        # a short human message that only names the tools and asks the model
        # to call them, keeping the gather phase lean.
        tool_list = "\n".join(
            f"- `{t.name}`: {(t.description or '').splitlines()[0]}"
            for t in tools
        )
        seed_prompt = (
            f"You have the following tools available to gather incident data:\n"
            f"{tool_list}\n\n"
            "You MUST call each tool to collect the actual data before producing "
            "any analysis. Start immediately — call the first tool now."
        )
        messages: List = []
        if system_prompt and system_prompt.strip():
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": seed_prompt})
        response = None
        any_tool_called = False

        for iteration in range(_MAX_TOOL_ITERATIONS - 1):  # reserve last slot for analysis
            force = iteration < _FORCED_TOOL_ITERATIONS
            bound_llm = llm_with_tools_required if force else llm_with_tools_auto
            trimmed_messages = aiassistant_ollama_trim(messages, num_ctx)
            response = await aiassistant_ollama_invoke_with_rate_limit_retry(bound_llm, trimmed_messages)
            messages.append(response)

            tool_calls = getattr(response, "tool_calls", None) or []

            # Some small models emit the tool call as JSON text in content
            # instead of using the structured tool_calls field.  Parse and
            # merge them so execution is uniform regardless of format.
            if not tool_calls:
                invalid = getattr(response, "invalid_tool_calls", None) or []
                content_text = getattr(response, "content", "") or ""
                text_calls = aiassistant_ollama_extract_text_tool_calls(content_text, tool_map)
                if invalid:
                    logger.warning(
                        "Model produced %d invalid_tool_calls (ignored structured): %s",
                        len(invalid), [c.get("name") for c in invalid],
                    )
                if text_calls:
                    logger.info(
                        "Recovered %d tool call(s) from model text content.", len(text_calls)
                    )
                    tool_calls = text_calls

            logger.info(
                "Tool loop [gather] iteration %d/%d: tool_calls=%s content_length=%d forced=%s",
                iteration + 1, _MAX_TOOL_ITERATIONS,
                [tc["name"] for tc in tool_calls] if tool_calls else [],
                len(getattr(response, "content", "") or ""),
                force,
            )

            if not tool_calls:
                # Model stopped calling tools — move to analysis phase.
                break

            any_tool_called = True
            for tool_call in tool_calls:
                tool_name = tool_call["name"]
                tool = tool_map.get(tool_name)
                if tool is None:
                    logger.warning("LLM requested unknown tool: %s", tool_name)
                    tool_result = f"Tool '{tool_name}' not found."
                else:
                    try:
                        # Auto-fetch all pages so the LLM receives complete data
                        # in a single ToolMessage and never needs to handle pagination.
                        tool_result = await aiassistant_ollama_invoke_tool_all_pages(
                            tool, tool_call["args"], tool_name
                        )
                    except Exception as exc:
                        logger.error("Tool '%s' raised: %s", tool_name, exc)
                        tool_result = f"Tool error: {exc}"
                # Truncate oversized tool results so a single ToolMessage cannot
                # consume the entire context window and starve trim_messages.
                tool_result_str = str(tool_result)
                if len(tool_result_str) > _MAX_TOOL_RESULT_CHARS:
                    logger.warning(
                        "Tool '%s' result truncated: %d → %d chars",
                        tool_name, len(tool_result_str), _MAX_TOOL_RESULT_CHARS,
                    )
                    tool_result_str = (
                        tool_result_str[:_MAX_TOOL_RESULT_CHARS]
                        + f"\n[... {len(tool_result_str) - _MAX_TOOL_RESULT_CHARS} chars truncated]"
                    )
                messages.append(
                    ToolMessage(
                        content=tool_result_str,
                        tool_call_id=tool_call["id"],
                    )
                )

        if not any_tool_called:
            logger.warning(
                "No tools were called during gather phase for model %s; "
                "proceeding to analysis with prompt only.",
                model,
            )

        # ── Check if gather-phase already produced the analysis ───────────
        # Small models often stop calling tools and write the full JSON answer
        # as text content in their last gather-phase response (iteration 2+).
        # If that content already contains a JSON object, use it directly and
        # skip the Phase 2 LLM call — making a second call on top of a 6k+
        # char response typically yields an empty or confused reply.
        early_content = getattr(response, "content", None) or "" if response is not None else ""
        if len(early_content) > 200:
            # Try to extract a JSON block from the content
            json_match = re.search(r'```json\s*([\s\S]+?)```', early_content)
            if not json_match:
                # Look for a bare JSON object
                json_match = re.search(r'\{[\s\S]+\}', early_content)
            if json_match:
                candidate = json_match.group(1) if json_match.lastindex else json_match.group(0)
                try:
                    _json.loads(candidate)  # validate it parses
                    logger.info(
                        "Gather phase produced valid JSON in content (%d chars); "
                        "skipping Phase 2 LLM call.",
                        len(early_content),
                    )
                    return early_content
                except _json.JSONDecodeError:
                    pass  # not valid JSON — proceed to Phase 2
            logger.info(
                "Gather phase produced %d chars of non-JSON content; proceeding to Phase 2.",
                len(early_content),
            )

        # ── Phase 2: analysis ────────────────────────────────────────────
        # Append the full analysis prompt.  The conversation now contains
        # all real tool results, so the model has actual data to work with.
        # Use the plain LLM (no tools bound) so the model CANNOT emit another
        # tool call and is forced to produce the final JSON text answer.
        messages.append({"role": "user", "content": user_prompt})
        logger.info("Tool loop [analysis] invoking final response with model %s", model)
        trimmed_messages = aiassistant_ollama_trim(messages, num_ctx)
        response = await aiassistant_ollama_invoke_with_rate_limit_retry(llm, trimmed_messages)
        result_content = getattr(response, "content", None)
        logger.info(
            "AI response received from model %s: content_length=%d",
            model,
            len(result_content) if result_content else 0,
        )
        # If Phase 2 returned nothing but Phase 1 had substantial content,
        # fall back to the gather-phase content rather than returning None.
        if not result_content and len(early_content) > 200:
            logger.warning(
                "Phase 2 returned empty response; using gather-phase content (%d chars) as fallback.",
                len(early_content),
            )
            return early_content
        return result_content

    except Exception as err:
        if aiassistant_ollama_is_context_length_error(err):
            logger.error(
                "Ollama tool-loop context limit exceeded for model %s: %s",
                model, err,
            )
            return (
                "Analysis could not be completed: the accumulated log events exceeded "
                "the model context limit. Please retry with a narrower time window "
                "(e.g. a single hour bucket from events_per_hour) so fewer events "
                "are loaded in one call."
            )
        logger.error("Ollama tool-loop invocation failed: %s", err)
        return None
