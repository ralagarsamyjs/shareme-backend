from fastapi import APIRouter, Body, Depends, HTTPException

# models
from app.models.user import userInfo
from app.models.jira import (
    jiraTicketDetailsQuery,
    jiraTicketDetailsResponse,
    jiraTicketUpdateCommentsQuery,
    jiraTicketUpdateCommentsResponse
)

# analyzers
from app.analyzers.user_analyzer import get_current_user
from app.analyzers.jira_analyzer import (
    jira_analyzer_get_ticket_details, 
    jira_analyzer_ticket_update_comments
)

# logger
import logging
logger = logging.getLogger(__name__)

router = APIRouter(tags=["Jira"])

@router.get(
    "/ticket/details",
    response_model=jiraTicketDetailsResponse,
    summary="Get Jira ticket details",
    description="Fetch issue details for a Jira ticket using the supplied query parameters.",
)
async def api_jira_get_ticket_details(params: jiraTicketDetailsQuery = Depends(), 
                         current_user: userInfo = Depends(get_current_user))->jiraTicketDetailsResponse:
    """Query jira based on provided parameters."""
    jira_id = params.jira_id
    logger.info("api_jira_get_ticket_details called with jira_id: %s", jira_id)
    response = await jira_analyzer_get_ticket_details(jira_id, current_user)

    return jiraTicketDetailsResponse.model_validate(response)


@router.post(
    "/ticket/comments",
    summary="Update Jira comments",
    description="Create or replace the analysis comments stored on a Jira ticket.",
)
async def api_jira_ticket_update_comments(
    payload: jiraTicketUpdateCommentsQuery = Body(...),
    current_user: userInfo = Depends(get_current_user)):
    """Add or update comments on a JIRA ticket."""
    logger.info("api_jira_ticket_update_comments called with payload: %s", payload)
    jira_id = payload.jira_id
    comments = payload.comments

    if not jira_id:
        raise HTTPException(status_code=400, detail="JIRA ID is required")
    if not comments:
        raise HTTPException(status_code=400, detail="Comments are required")

    is_updated = await jira_analyzer_ticket_update_comments(jira_id, comments, current_user)
    if not is_updated:
        raise HTTPException(status_code=500, detail=f"Failed to update comments for JIRA {jira_id}")

    return jiraTicketUpdateCommentsResponse.model_validate(
        {
            "status": "200",
            "message": f"Comments updated successfully for JIRA {jira_id}",
        }
    )
