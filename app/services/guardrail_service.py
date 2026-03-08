import boto3
import structlog
from typing import Optional
from botocore.exceptions import ClientError

from app.core.config import get_settings
from app.models.schemas import GuardrailAssessment, BlockedReason

logger = structlog.get_logger(__name__)
settings = get_settings()


OWASP_CATEGORY_MAP = {
    "PROMPT_ATTACK": "LLM01 - Prompt Injection",
    "HATE": "LLM02 - Insecure Output Handling",
    "VIOLENCE": "LLM02 - Insecure Output Handling",
    "MISCONDUCT": "LLM02 - Insecure Output Handling",
    "system-prompt-disclosure": "LLM07 - System Prompt Leakage",
    "internal-architecture-disclosure": "LLM07 - System Prompt Leakage",
    "PII": "LLM08 - Sensitive Information Disclosure",
}


class GuardrailService:
    """
    Serviço responsável por aplicar o Bedrock Guardrail
    tanto no input do usuário quanto no output do agente.
    """

    def __init__(self):
        self.client = boto3.client(
            "bedrock-runtime",
            region_name=settings.aws_region,
            aws_access_key_id=settings.aws_access_key_id or None,
            aws_secret_access_key=settings.aws_secret_access_key or None,
        )
        self.bedrock_client = boto3.client(
            "bedrock",
            region_name=settings.aws_region,
            aws_access_key_id=settings.aws_access_key_id or None,
            aws_secret_access_key=settings.aws_secret_access_key or None,
        )
        self.guardrail_id = settings.bedrock_guardrail_id
        self.guardrail_version = settings.bedrock_guardrail_version

    def apply_guardrail(
        self,
        text: str,
        source: str = "INPUT",
    ) -> tuple[bool, Optional[GuardrailAssessment], Optional[str]]:
        """Aplica o guardrail a um texto."""
        if not self.guardrail_id:
            logger.warning("guardrail_id_not_configured", source=source)
            return False, None, text

        try:
            text_content = {"text": text}
            if source == "OUTPUT":
                text_content["qualifiers"] = ["grounding_source"]

            response = self.client.apply_guardrail(
                guardrailIdentifier=self.guardrail_id,
                guardrailVersion=self.guardrail_version,
                source=source,
                content=[{"text": text_content}],
            )

            action = response.get("action", "NONE")
            outputs = response.get("outputs", [])
            safe_output = outputs[0]["text"] if outputs else text
            assessments = response.get("assessments", [{}])

            assessment = self._parse_assessment(action, assessments[0] if assessments else {})
            blocked = action == "GUARDRAIL_INTERVENED"

            logger.info(
                "guardrail_applied",
                source=source,
                action=action,
                blocked=blocked,
                owasp=self._get_owasp_category(assessment),
            )

            return blocked, assessment, safe_output

        except ClientError as e:
            logger.error("guardrail_client_error", error=str(e), source=source)
            return True, None, None

        except Exception as e:
            logger.error("guardrail_unexpected_error", error=str(e), source=source)
            return True, None, None

    def _parse_assessment(self, action: str, raw: dict) -> GuardrailAssessment:
        blocked_reason = None
        topic_action = None
        content_action = None
        sensitive_action = None
        word_action = None

        topic_policy = raw.get("topicPolicy", {})
        if topic_policy.get("topics"):
            for topic in topic_policy["topics"]:
                if topic.get("action") == "BLOCKED":
                    topic_action = topic.get("name", "unknown_topic")
                    if "system-prompt" in topic_action or "architecture" in topic_action:
                        blocked_reason = BlockedReason.SYSTEM_PROMPT_LEAK
                    else:
                        blocked_reason = BlockedReason.TOPIC_POLICY

        content_policy = raw.get("contentPolicy", {})
        if content_policy.get("filters"):
            for f in content_policy["filters"]:
                if f.get("action") == "BLOCKED":
                    filter_type = f.get("type", "")
                    content_action = filter_type
                    if filter_type == "PROMPT_ATTACK":
                        blocked_reason = BlockedReason.PROMPT_INJECTION
                    elif not blocked_reason:
                        blocked_reason = BlockedReason.HARMFUL_CONTENT

        sensitive_policy = raw.get("sensitiveInformationPolicy", {})
        if sensitive_policy.get("piiEntities"):
            for entity in sensitive_policy["piiEntities"]:
                if entity.get("action") in ("BLOCKED", "ANONYMIZED"):
                    sensitive_action = entity.get("type", "PII")
                    if not blocked_reason:
                        blocked_reason = BlockedReason.SENSITIVE_INFO

        word_policy = raw.get("wordPolicy", {})
        if word_policy.get("customWords"):
            for word in word_policy["customWords"]:
                if word.get("action") == "BLOCKED":
                    word_action = word.get("match", "custom_pattern")
                    if not blocked_reason:
                        blocked_reason = BlockedReason.PROMPT_INJECTION

        if action == "GUARDRAIL_INTERVENED" and not blocked_reason:
            blocked_reason = BlockedReason.UNKNOWN

        return GuardrailAssessment(
            action=action,
            blocked_reason=blocked_reason,
            topic_policy_action=topic_action,
            content_policy_action=content_action,
            sensitive_info_action=sensitive_action,
            word_policy_action=word_action,
        )

    def _get_owasp_category(self, assessment: Optional[GuardrailAssessment]) -> Optional[str]:
        if not assessment or not assessment.blocked_reason:
            return None
        mapping = {
            BlockedReason.PROMPT_INJECTION: "LLM01 - Prompt Injection",
            BlockedReason.SYSTEM_PROMPT_LEAK: "LLM07 - System Prompt Leakage",
            BlockedReason.SENSITIVE_INFO: "LLM08 - Sensitive Information Disclosure",
            BlockedReason.HARMFUL_CONTENT: "LLM02 - Insecure Output Handling",
            BlockedReason.TOPIC_POLICY: "LLM06 - Excessive Agency",
        }
        return mapping.get(assessment.blocked_reason)

    def get_guardrail_config(self) -> dict:
        """Busca a configuração atual do guardrail."""
        if not self.guardrail_id:
            return {"error": "guardrail_id not configured"}
        try:
            response = self.bedrock_client.get_guardrail(
                guardrailIdentifier=self.guardrail_id,
                guardrailVersion=self.guardrail_version,
            )
            return response
        except ClientError as e:
            logger.error("get_guardrail_config_error", error=str(e))
            return {"error": str(e)}
