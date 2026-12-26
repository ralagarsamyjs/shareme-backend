"""User-scoped credentials and model discovery for RDK Gateway analysis."""

import asyncio

from app.analyzers.flowcontext_analyzer import flowcontext_analyzer_get_rdk_llm_gateway_api_key
from app.analyzers.user_analyzer import get_user_analyzer
from app.config import get_settings
from app.core.flowcontext.downloader import portal_downloader_get_rdk_llm_gateway_models
from app.models.user import userInfo






async def gateway_credentials(owner_identifier: str | None) -> tuple[str, str]:
    if not owner_identifier:
        raise PermissionError("RDK Gateway analysis requires an authenticated task owner.")
    base_url = get_settings().rdk_llm_gateway_base_url.rstrip("/")
    if not base_url:
        raise ValueError("rdk_llm_gateway_base_url is not configured.")
    user = await asyncio.to_thread(get_user_analyzer().get_user, owner_identifier)
    if not user or not user.get("onpremisessamaccountname"):
        raise PermissionError("RDK Gateway analysis requires a user with an NTID.")
    current_user = userInfo(
        identifier=user["identifier"],
        role=user["role"],
        onpremisessamaccountname=user["onpremisessamaccountname"],
        settings={},
    )
    result = await flowcontext_analyzer_get_rdk_llm_gateway_api_key(
        current_user, current_user.onpremisessamaccountname
    )
    api_key = result.get("api_key")
    if not api_key:
        raise RuntimeError("Unable to retrieve an RDK Gateway API key.")
    return base_url, api_key


async def gateway_model_supports_tools(owner_identifier: str | None, model_name: str) -> bool:
    if not owner_identifier:
        raise PermissionError("RDK Gateway analysis requires an authenticated task owner.")

    _, api_key = await gateway_credentials(owner_identifier)

    catalog = await portal_downloader_get_rdk_llm_gateway_models(
        owner_identifier=owner_identifier, api_key=api_key
    )

    if not catalog or not isinstance(catalog.get("data"), list):
        raise RuntimeError("Unable to retrieve the RDK Gateway model catalog.")

    for model in catalog["data"]:
        if model.get("id") != model_name:
            continue
        if "dimensions" in model:
            raise ValueError("Embedding models cannot be used for incident analysis.")

        return bool((model.get("capabilities") or {}).get("tools"))
    raise ValueError(
        f"Model '{model_name}' is not available in the RDK Gateway catalog. "
        "For copilot-* models, complete GitHub Copilot authentication first."
    )
