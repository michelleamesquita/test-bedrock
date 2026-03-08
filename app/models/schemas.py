from pydantic import BaseModel, Field
from typing import Optional
from enum import Enum


class BlockedReason(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    SENSITIVE_INFO = "sensitive_info"
    HARMFUL_CONTENT = "harmful_content"
    TOPIC_POLICY = "topic_policy"
    UNKNOWN = "unknown"


class GuardrailAssessment(BaseModel):
    action: str
    blocked_reason: Optional[BlockedReason] = None
    topic_policy_action: Optional[str] = None
    content_policy_action: Optional[str] = None
    sensitive_info_action: Optional[str] = None
    word_policy_action: Optional[str] = None


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=10000)
    user_id: Optional[str] = "anonymous"
    session_id: Optional[str] = None


class ChatResponse(BaseModel):
    response: Optional[str] = None
    blocked: bool = False
    blocked_message: Optional[str] = None
    blocked_reason: Optional[BlockedReason] = None
    session_id: Optional[str] = None
    guardrail_triggered: bool = False


class GuardrailTestRequest(BaseModel):
    text: str = Field(..., min_length=1)
    source: str = Field(default="INPUT", pattern="^(INPUT|OUTPUT)$")


class GuardrailTestResponse(BaseModel):
    blocked: bool
    action: str
    assessment: Optional[GuardrailAssessment] = None
    safe_output: Optional[str] = None
