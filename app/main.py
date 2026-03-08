import structlog
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager

from app.core.config import get_settings
from app.core.security_middleware import SecurityHeadersMiddleware, RateLimitMiddleware
from app.api import chat, guardrail, audit

structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.add_log_level,
        structlog.processors.JSONRenderer(),
    ]
)

settings = get_settings()
logger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "app_starting",
        env=settings.app_env,
        guardrail_configured=bool(settings.bedrock_guardrail_id),
        agent_configured=bool(settings.bedrock_agent_id),
    )
    yield
    logger.info("app_shutting_down")


app = FastAPI(
    title="Bedrock Guardrail Middleware",
    description=(
        "Middleware de seguranca para agentes LLM com Amazon Bedrock Guardrails. "
        "Protecao contra OWASP LLM Top 10."
    ),
    version="1.0.0",
    docs_url="/docs" if settings.app_env == "development" else None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RateLimitMiddleware)

app.include_router(chat.router)
app.include_router(guardrail.router)
app.include_router(audit.router)


@app.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "ok",
        "guardrail_configured": bool(settings.bedrock_guardrail_id),
        "agent_configured": bool(settings.bedrock_agent_id),
    }


@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    logger.error("unhandled_exception", error=str(exc), path=str(request.url.path))
    return JSONResponse(
        status_code=500,
        content={"detail": "Erro interno do servidor."},
    )
