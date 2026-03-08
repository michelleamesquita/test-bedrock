import structlog
import json
from datetime import datetime
from typing import Optional, List
from pathlib import Path

from app.models.schemas import GuardrailAssessment

logger = structlog.get_logger(__name__)


class AuditService:
    """Serviço de auditoria de eventos de segurança."""

    def __init__(self, log_file: str = "security_audit.jsonl"):
        self.log_file = Path(log_file)

    def log_event(
        self,
        user_id: Optional[str],
        session_id: Optional[str],
        user_input: str,
        input_blocked: bool,
        output_blocked: bool,
        input_assessment: Optional[GuardrailAssessment] = None,
        output_assessment: Optional[GuardrailAssessment] = None,
        client_ip: Optional[str] = None,
    ):
        """Registra evento de segurança."""
        event = {
            "timestamp": datetime.utcnow().isoformat(),
            "user_id": user_id,
            "session_id": session_id,
            "client_ip": client_ip,
            "input_blocked": input_blocked,
            "output_blocked": output_blocked,
            "input_assessment": input_assessment.model_dump() if input_assessment else None,
            "output_assessment": output_assessment.model_dump() if output_assessment else None,
        }

        # Não loga o input se foi bloqueado (evita persistir conteúdo malicioso)
        if not input_blocked:
            event["user_input_preview"] = user_input[:100] + "..." if len(user_input) > 100 else user_input

        logger.info("security_event", **event)

        # Persiste em arquivo local
        with self.log_file.open("a") as f:
            f.write(json.dumps(event) + "\n")

    def get_recent_events(self, limit: int = 50) -> List[dict]:
        """Retorna os últimos eventos de segurança."""
        if not self.log_file.exists():
            return []

        events = []
        with self.log_file.open("r") as f:
            for line in f:
                if line.strip():
                    events.append(json.loads(line))

        return events[-limit:]
