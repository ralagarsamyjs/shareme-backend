
from datetime import datetime
from pydantic import BaseModel, Field, field_validator


class FeedbackCreateQuery(BaseModel):
    message: str = Field(
        ...,
        min_length=1,
        max_length=5000,
        description="Feedback message submitted by the user",
    )

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Feedback message cannot be empty.")

        return value


class FeedbackCreateResponse(BaseModel):
    feedback_id: str
    owner_identifier: str
    message: str
    created_at: datetime
