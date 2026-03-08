import structlog
from fastapi import APIRouter, Request, HTTPException, Depends

from app.models.schemas import ChatRequest, ChatResponse, BlockedReason
from app.services.guardrail_service import GuardrailService
from app.services.agent_service import AgentService
from app.services.audit_service import AuditService

logger = structlog.get_logger(__name__)
router = APIRouter()


def get_guardrail_service() -> GuardrailService:
    return GuardrailService()


def get_agent_service() -> AgentService:
    return AgentService()


def get_audit_service() -> AuditService:
    return AuditService()


@router.post("/chat", response_model=ChatResponse, tags=["Chat"])
async def chat(
    request: Request,
    body: ChatRequest,
    guardrail_svc: GuardrailService = Depends(get_guardrail_service),
    agent_svc: AgentService = Depends(get_agent_service),
    audit_svc: AuditService = Depends(get_audit_service),
) -> ChatResponse:
    """
    Endpoint principal de chat com proteção via Bedrock Guardrail.

    Pipeline:
    1. Guardrail no INPUT (bloqueia prompt injection, etc.)
    2. Invoca o agente Bedrock
    3. Guardrail no OUTPUT (bloqueia vazamentos, conteúdo nocivo)
    4. Loga o evento de segurança
    """
    client_ip = request.client.host if request.client else "unknown"

    # STEP 1: Guardrail no INPUT
    input_blocked, input_assessment, _ = guardrail_svc.apply_guardrail(
        text=body.message,
        source="INPUT",
    )

    if input_blocked:
        audit_svc.log_event(
            user_id=body.user_id,
            session_id=body.session_id,
            user_input=body.message,
            input_blocked=True,
            output_blocked=False,
            input_assessment=input_assessment,
            client_ip=client_ip,
        )
        return ChatResponse(
            blocked=True,
            blocked_message="Sua solicitacao nao pode ser processada por motivos de seguranca.",
            blocked_reason=input_assessment.blocked_reason if input_assessment else BlockedReason.UNKNOWN,
            guardrail_triggered=True,
        )

    # STEP 2: Invoca o agente
    try:
        agent_response, session_id = agent_svc.invoke(
            user_input=body.message,
            session_id=body.session_id,
        )
    except Exception as e:
        logger.error("agent_invocation_failed", error=str(e))
        raise HTTPException(status_code=502, detail="Erro ao comunicar com o agente.")

    # STEP 3: Guardrail no OUTPUT
    output_blocked, output_assessment, safe_output = guardrail_svc.apply_guardrail(
        text=agent_response,
        source="OUTPUT",
    )

    audit_svc.log_event(
        user_id=body.user_id,
        session_id=session_id,
        user_input=body.message,
        input_blocked=False,
        output_blocked=output_blocked,
        output_assessment=output_assessment,
        client_ip=client_ip,
    )

    if output_blocked:
        return ChatResponse(
            blocked=True,
            blocked_message="A resposta foi bloqueada por politicas de seguranca.",
            blocked_reason=output_assessment.blocked_reason if output_assessment else BlockedReason.UNKNOWN,
            session_id=session_id,
            guardrail_triggered=True,
        )

    return ChatResponse(
        response=safe_output or agent_response,
        blocked=False,
        session_id=session_id,
        guardrail_triggered=False,
    )
