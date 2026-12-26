from typing import Any, Dict, Optional
from pydantic import BaseModel, Field

class ModelPricing(BaseModel):
    input_per_1m: Optional[float] = Field(None, description="Cost per 1 million input tokens")
    cached_per_1m: Optional[float] = Field(None, description="Cost per 1 million cached tokens")
    output_per_1m: Optional[float] = Field(None, description="Cost per 1 million output tokens")
    cache_write_per_1m: Optional[float] = Field(None, description="Cost per 1 million tokens written to cache")

class ModelInfo(BaseModel):
    pricing: Optional[ModelPricing] = Field(None, description="Pricing information, null for open/free models")
    streaming: bool = Field(False, description="Whether the model supports streaming responses")
    chat: bool = Field(False, description="Whether the model supports chat interactions")
    completion: bool = Field(False, description="Whether the model supports completions API")
    embedding: bool = Field(False, description="Whether the model supports embeddings API")
    supports_tools: bool = Field(False, description="Whether the model supports tool use")
    context_window: int = Field(..., description="Context window size for the model")

# Maps cloud providers (e.g., 'aws', 'azure', 'google') to their specific models
ProviderCatalog = Dict[str, Dict[str, ModelInfo]]

class LlmCatalog(BaseModel):
    # Maps dynamic team names (e.g., 'devxllmTeam', 'ciecTeam') to their cloud providers
    paid: Dict[str, ProviderCatalog] = Field(default_factory=dict, description="Paid models grouped by Team")
    open: Dict[str, ProviderCatalog] = Field(default_factory=dict, description="Open models grouped by Team")

class FlowcontextGetModelGwModelsResponse(BaseModel):
    status: str = Field(..., description="Status of the operation")
    message: Optional[str] = Field(None, description="Additional message")
    data: Optional[LlmCatalog] = Field(None, description="LLM catalog grouped by cost type")


class flowcontextGetPromptQuery(BaseModel):
    prompt_name: str = Field(..., description="Name of the prompt to fetch", examples=["minidump_prompt", "logs_prompt", "full_analysis_prompt"])

class flowcontextGetPromptResponse(BaseModel):
    status: str = Field(..., description="Status of the indexing operation")
    message: str = Field(..., description="Additional message about the indexing result")
    message_texts: Optional[list[str]] = Field(None, description="Flattened text content extracted from message-like items")

class flowcontextGetPromptListResponse(BaseModel):
    status: str = Field(..., description="Status of the operation")
    message: str = Field(..., description="Additional message about the result")
    prompt_names: Optional[list[str]] = Field(None, description="List of prompt names available in FlowIS")


class flowcontextGetToolsQuery(BaseModel):
    tools_name: str = Field(..., description="Name of the tool to fetch", examples=["minidump_tool", "logs_tool", "full_analysis_tool"])

class flowcontextGetToolsResponse(BaseModel):
    status: str = Field(..., description="Status of the operation")
    message: str = Field(..., description="Additional message about the result")
    message_texts: Optional[list[str]] = Field(None, description="Flattened text content extracted from tool-like items")

class flowcontextGetToolsListResponse(BaseModel):
    status: str = Field(..., description="Status of the operation")
    message: str = Field(..., description="Additional message about the result")
    tool_names: Optional[list[str]] = Field(None, description="List of tool names available in FlowIS")


# RDK LLM Gateway Models
class rdkLLMGatewayGetApiKeyResponse(BaseModel):
    ntid: str = Field(..., description="NTID of the current user")
    api_key: str = Field(None, description="API key for the RDK LLM Gateway")

class rdkLLMGatewayGetModelsParams(BaseModel):
    api_key: str = Field(..., description="API key for the RDK LLM Gateway")

class rdkLLMGatewayModelInfo(BaseModel):
    id: str = Field(..., description="Model identifier")
    name: str = Field(..., description="Display name of the model")
    tool_support: bool = Field(False, description="Whether the model supports tool calling")
    streaming: bool = Field(False, description="Whether the model supports streaming")
    vision: bool = Field(False, description="Whether the model supports vision")
    reasoning: bool = Field(False, description="Whether the model supports reasoning")
    context_window: Optional[int] = Field(None, description="Context window size in tokens")
    max_output_tokens: Optional[int] = Field(None, description="Maximum output tokens")
    input_cost_per_1m_tokens: Optional[float] = Field(None, description="Input cost per 1M tokens in dollars")
    output_cost_per_1m_tokens: Optional[float] = Field(None, description="Output cost per 1M tokens in dollars")
    supported_reasoning_efforts: Optional[list[str]] = Field(None, description="Reasoning efforts supported (GitHub Copilot models)")

class rdkLLMGatewayGetModelsResponse(BaseModel):
    ntid: str = Field(..., description="NTID of the current user")
    models: list[rdkLLMGatewayModelInfo] = Field(default_factory=list, description="Hosted gateway models")
    local_models: list[rdkLLMGatewayModelInfo] = Field(default_factory=list, description="Locally hosted models")
    copilot_models: list[rdkLLMGatewayModelInfo] = Field(default_factory=list, description="User's GitHub Copilot models")

class rdkLLMGatewayCopilotAuthResponse(BaseModel):
    ntid: str = Field(..., description="NTID of the current user")
    user_code: str = Field(..., description="User code for Github Copilot authentication")
    login_url: str = Field(..., description="Login URL for Github Copilot authentication")
