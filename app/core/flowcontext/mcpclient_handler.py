from typing import Any, Optional, cast


from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_mcp_adapters.sessions import Connection


import logging
logger = logging.getLogger(__name__)


class MCPClientHandler:
    """
    Handler class for managing interactions with the MultiServerMCPClient.
    This class is responsible for initializing the MCP client, handling authentication,
    and providing methods to interact with the MCP API.
    """

    def __init__(self, 
                mcp_base_url: str,
                org_name: str,
                org_pool_name: str,
                flowis_token: str):
        """
        Initializes the MultiServerMCPClient with the appropriate configuration and authentication.
        """
        self.client: Optional[MultiServerMCPClient] = None

        if not mcp_base_url or not org_name or not org_pool_name or not flowis_token:
            logger.error("ERROR: mcp_base_url, org_name, org_pool_name, and flowis_token must be configured to initialize MCP client.")
            return

        normalized_base_url = mcp_base_url.rstrip("/")
        mcp_url = f"{normalized_base_url}/{org_name}/pools/{org_pool_name}/mcp"
        self.client = MultiServerMCPClient(
            {
                "observability": cast(
                    Connection,
                    {
                        "transport": "http",
                        "url": mcp_url,
                        "headers": {
                            "Authorization": f"Bearer {flowis_token}",
                        },
                    },
                ),
            }
        )
        self.api_token = flowis_token
        logger.info("FlowIS MCP URL initialized: %s", mcp_url)
        logger.info("MCP client initialized successfully with provided configuration.")

    @staticmethod
    def extract_message_texts(items: Any) -> list[str]:
        if not isinstance(items, list):
            return []

        message_texts: list[str] = []

        for item in items:
            if isinstance(item, str):
                message_texts.append(item)
                continue

            if isinstance(item, dict):
                content = item.get("content")
                if isinstance(content, str):
                    message_texts.append(content)
                elif isinstance(content, dict):
                    text_value = content.get("text")
                    if isinstance(text_value, str):
                        message_texts.append(text_value)
                continue

            content = getattr(item, "content", None)
            if isinstance(content, str):
                message_texts.append(content)
                continue

            text_value = getattr(content, "text", None)
            if isinstance(text_value, str):
                message_texts.append(text_value)

        return message_texts
    

    async def handler_get_flowis_prompt(self, prompt_name: str) -> Optional[dict[str, Any]]:
        """
        Retrieves FlowIS prompts using the initialized MCP client.
        """
        if not self.client:
            logger.error("MCP client is not initialized. Call handler_init_client first.")
            return None
        
        try:
            found = False
            async with self.client.session("observability") as session:
                prompts_result = await session.list_prompts()
                prompt_items = prompts_result.prompts

                print(f"Loaded {len(prompt_items)} MCP prompts")
                for prompt in prompt_items:
                    print(f"- {prompt.name}")
                    if prompt.name == prompt_name:
                        found = True
                        logger.info(f"Found matching prompt for prompt_name '{prompt_name}': {prompt.name}")
                        break

                if not found:
                    logger.warning(f"No prompt found matching prompt_name '{prompt_name}'")
                    return {
                        "message_texts": None,
                    }
                
                message_texts: list[str] = []
                prompt_messages = await self.client.get_prompt("observability", prompt_name)
                print(f"Fetched prompt '{prompt_name}' with {len(prompt_messages)} messages")
                print(f"First message content: {prompt_messages[0].content}")
                message_texts = self.extract_message_texts(prompt_messages)

                return {
                    "message_texts": message_texts if message_texts else None,
                }

        except Exception as e:
            logger.error(f"Error retrieving FlowIS prompt: {e}")
            return None


    async def handler_get_flowis_prompt_list(self) -> Optional[dict[str, Any]]:
        """
        Retrieves a list of FlowIS prompts using the initialized MCP client.
        """
        if not self.client:
            logger.error("MCP client is not initialized. Call handler_init_client first.")
            return None
        
        try:
            async with self.client.session("observability") as session:
                prompts_result = await session.list_prompts()
                prompt_items = prompts_result.prompts

                print(f"Loaded {len(prompt_items)} MCP prompts")
                for prompt in prompt_items:
                    print(f"- {prompt.name}")

                prompt_names = [prompt.name for prompt in prompt_items if hasattr(prompt, "name")]
                logger.info("Found %d prompts in MCP client for prompt list", len(prompt_names))
                logger.info(f"Prompt names: {prompt_names}")

                return {
                    "prompt_names": prompt_names if prompt_names else None,
                }

        except Exception as e:
            logger.error(f"Error retrieving FlowIS prompt list: {e}")
            return None


    async def handler_get_flowis_tools(self, tools_name: str) -> Optional[dict[str, Any]]:
        """
        Retrieves FlowIS tools using the initialized MCP client.
        """
        if not self.client:
            logger.error("MCP client is not initialized. Call handler_init_client first.")
            return None
        
        try:
            tool_items = await self.client.get_tools()
            print(f"Loaded {len(tool_items)} MCP tools")

            matching_tools: list[Any] = []
            for tool in tool_items:
                tool_name = getattr(tool, "name", None)
                if not isinstance(tool_name, str):
                    continue

                print(f"- {tool_name}")
                if tool_name == tools_name:
                    matching_tools.append(tool)

            if not matching_tools:
                logger.warning(f"No tool found matching tools_name '{tools_name}'")
                return {
                    "message_texts": None,
                }

            logger.info("Found %d matching tools for tools_name '%s'", len(matching_tools), tools_name)

            # Preserve existing API contract by returning extracted textual content.
            message_texts = self.extract_message_texts(matching_tools)
            if not message_texts:
                for tool in matching_tools:
                    description = getattr(tool, "description", None)
                    if isinstance(description, str) and description.strip():
                        message_texts.append(description)

            return {
                "message_texts": message_texts if message_texts else None,
            }

        except Exception as e:
            logger.error(f"Error retrieving FlowIS tools: {e}")
            return None


    async def handler_get_flowis_tools_list(self) -> Optional[dict[str, Any]]:
        """
        Retrieves a list of FlowIS tools using the initialized MCP client.
        """
        if not self.client:
            logger.error("MCP client is not initialized. Call handler_init_client first.")
            return None
        
        try:
            tool_items = await self.client.get_tools()
            print(f"Loaded {len(tool_items)} MCP tools")
            tool_names: list[str] = []
            for tool in tool_items:
                tool_name = getattr(tool, "name", None)
                if not isinstance(tool_name, str):
                    continue

                print(f"- {tool_name}")
                tool_names.append(tool_name)

            return {
                "tool_names": tool_names if tool_names else None,
            }

        except Exception as e:
            logger.error(f"Error retrieving FlowIS tools: {e}")
            return None