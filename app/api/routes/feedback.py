import logging
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Body, Depends, HTTPException, status

from app.analyzers.feedback_analyzer import (
    FeedbackAnalyzer,
    get_feedback_analyzer,
)
from app.analyzers.user_analyzer import get_current_user
from app.models.feedback import (
    FeedbackCreateQuery,
    FeedbackCreateResponse,
)
from app.models.user import userInfo

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Feedback"])


@router.post(
    "/create_feedback",
    summary="Create user feedback",
    description="Save feedback submitted by the authenticated user.",
    response_model=FeedbackCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def api_feedback_create(
    payload: FeedbackCreateQuery = Body(...),
    analyzer: FeedbackAnalyzer = Depends(get_feedback_analyzer),
    current_user: userInfo = Depends(get_current_user),
) -> FeedbackCreateResponse:
    logger.info("Creating feedback for user: %s", current_user.identifier)
    feedback_data = {
        "feedback_id": str(uuid.uuid4()),
        "owner_identifier": str(current_user.identifier),
        "message": payload.message.strip(),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    analyzer.add_feedback(feedback_data)

    return FeedbackCreateResponse(**feedback_data) 