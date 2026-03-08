# 🛡️ Bedrock Guardrail Middleware

FastAPI middleware de segurança para agentes LLM usando Amazon Bedrock Guardrails.
Proteção contra vulnerabilidades OWASP LLM Top 10.

## Arquitetura

```
User Request
     │
     ▼
[FastAPI - /chat endpoint]
     │
     ▼
[GuardrailMiddleware]
     ├── INPUT scan  ──► bloqueia: LLM01 (Prompt Injection), LLM07 (System Prompt Leak attempt)
     │
     ▼
[BedrockAgentService]
     │   invoca agente com guardrail attached
     ▼
[Bedrock Agent Runtime]
     │
     ▼
[GuardrailMiddleware]
     └── OUTPUT scan ──► bloqueia: LLM02 (Insecure Output), LLM06 (Excessive Agency)
     │
     ▼
[SecurityAuditLogger] ──► CloudWatch / arquivo local
     │
     ▼
User Response
```

## OWASP LLM Top 10 cobertos

| ID | Vulnerabilidade | Proteção |
|---|---|---|
| LLM01 | Prompt Injection | PROMPT_ATTACK filter + regex patterns |
| LLM02 | Insecure Output Handling | Content filters no output |
| LLM06 | Excessive Agency | Topic deny policies |
| LLM07 | System Prompt Leakage | Topic policy + word filters |
| LLM08 | Sensitive Info Disclosure | PII entity detection |

## Setup

```bash
# 1. Instalar dependências
pip install -r requirements.txt

# 2. Configurar variáveis de ambiente
cp .env.example .env
# editar .env com suas credenciais AWS

# 3. Provisionar o Guardrail na AWS
python scripts/provision_guardrail.py

# 4. Rodar a API
uvicorn app.main:app --reload
```

## Endpoints

- `POST /chat` — Envia mensagem para o agente (protegida pelo guardrail)
- `POST /guardrail/test` — Testa uma string diretamente contra o guardrail
- `GET /guardrail/status` — Status e configuração atual do guardrail
- `GET /audit/logs` — Últimos eventos de segurança registrados

## Estrutura

```
app/
├── main.py                  # FastAPI app + routers
├── api/
│   ├── chat.py              # endpoint principal
│   ├── guardrail.py         # endpoints de admin/teste
│   └── audit.py             # endpoints de auditoria
├── core/
│   ├── config.py            # settings via pydantic
│   └── security_middleware.py  # middleware FastAPI
├── services/
│   ├── guardrail_service.py # lógica do Bedrock Guardrail
│   ├── agent_service.py     # invocação do Bedrock Agent
│   └── audit_service.py     # logging de segurança
└── models/
    ├── request.py
    └── response.py
```
