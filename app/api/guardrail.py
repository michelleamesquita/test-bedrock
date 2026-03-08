from fastapi import APIRouter, Depends

from app.models.schemas import GuardrailTestRequest, GuardrailTestResponse
from app.services.guardrail_service import GuardrailService
from app.core.config import get_settings

router = APIRouter(prefix="/guardrail", tags=["Guardrail"])
settings = get_settings()


def get_guardrail_service() -> GuardrailService:
    return GuardrailService()


@router.post("/test", response_model=GuardrailTestResponse)
async def test_guardrail(
    body: GuardrailTestRequest,
    guardrail_svc: GuardrailService = Depends(get_guardrail_service),
) -> GuardrailTestResponse:
    """
    Testa uma string diretamente contra o guardrail.
    Útil para validar configurações e testar padrões de ataque.
    """
    blocked, assessment, safe_output = guardrail_svc.apply_guardrail(
        text=body.text,
        source=body.source,
    )

    return GuardrailTestResponse(
        blocked=blocked,
        action=assessment.action if assessment else "NONE",
        assessment=assessment,
        safe_output=safe_output,
    )


@router.get("/status")
async def guardrail_status(
    guardrail_svc: GuardrailService = Depends(get_guardrail_service),
):
    """Retorna o status e configuração atual do guardrail."""
    config = guardrail_svc.get_guardrail_config()

    return {
        "configured": bool(settings.bedrock_guardrail_id),
        "guardrail_id": settings.bedrock_guardrail_id,
        "guardrail_version": settings.bedrock_guardrail_version,
        "region": settings.aws_region,
        "config": config if "error" not in config else None,
        "error": config.get("error") if "error" in config else None,
    }
