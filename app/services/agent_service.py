import boto3
import structlog
import uuid
from typing import Optional, Tuple
from botocore.exceptions import ClientError

from app.core.config import get_settings

logger = structlog.get_logger(__name__)
settings = get_settings()


class AgentService:
    """Serviço para invocar o Bedrock Agent."""

    def __init__(self):
        self.client = boto3.client(
            "bedrock-agent-runtime",
            region_name=settings.aws_region,
            aws_access_key_id=settings.aws_access_key_id or None,
            aws_secret_access_key=settings.aws_secret_access_key or None,
        )
        self.agent_id = settings.bedrock_agent_id
        self.agent_alias_id = settings.bedrock_agent_alias_id

    def invoke(
        self,
        user_input: str,
        session_id: Optional[str] = None,
    ) -> Tuple[str, str]:
        """
        Invoca o agente Bedrock.
        Retorna (resposta, session_id).
        """
        if not self.agent_id or not self.agent_alias_id:
            logger.warning("agent_not_configured")
            return self._mock_response(user_input), session_id or str(uuid.uuid4())

        session_id = session_id or str(uuid.uuid4())

        try:
            response = self.client.invoke_agent(
                agentId=self.agent_id,
                agentAliasId=self.agent_alias_id,
                sessionId=session_id,
                inputText=user_input,
            )

            completion = ""
            for event in response.get("completion", []):
                if "chunk" in event:
                    completion += event["chunk"].get("bytes", b"").decode("utf-8")

            logger.info("agent_invoked", session_id=session_id)
            return completion, session_id

        except ClientError as e:
            logger.error("agent_invocation_error", error=str(e))
            raise

    def _mock_response(self, user_input: str) -> str:
        """Resposta mock quando o agente não está configurado."""
        return f"[Mock] Agente nao configurado. Voce disse: {user_input}"
