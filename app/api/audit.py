from fastapi import APIRouter, Query
from typing import List

from app.services.audit_service import AuditService

router = APIRouter(prefix="/audit", tags=["Audit"])


def get_audit_service() -> AuditService:
    return AuditService()


@router.get("/logs")
async def get_audit_logs(
    limit: int = Query(default=50, le=500),
) -> List[dict]:
    """Retorna os últimos eventos de segurança registrados."""
    audit_svc = get_audit_service()
    return audit_svc.get_recent_events(limit=limit)
