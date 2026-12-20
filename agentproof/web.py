import os
import secrets
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictInt

from . import assistant, runner, store

STATIC = Path(__file__).with_name('static')
Tenant = Literal['A', 'B']
Role = Literal['HQ', 'A', 'B']
Control = Literal['self', 'read', 'scope', 'limit', 'expiry']
Grant = Literal['approve', 'edit', 'cross', 'unlimited', 'permanent']
app = FastAPI(title='AgentProof', version='1.0', docs_url=None, redoc_url=None)
app.mount('/static', StaticFiles(directory=STATIC), name='static')
api = APIRouter(prefix='/api/v1')


@app.middleware('http')
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update({
        'Cache-Control': 'no-store',
        'Content-Security-Policy': "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
    })
    return response


@app.get('/', include_in_schema=False)
def index():
    return FileResponse(STATIC / 'index.html')


@app.exception_handler(RequestValidationError)
@app.exception_handler(ValueError)
async def invalid(request: Request, exc: Exception):
    return JSONResponse({'detail': 'Проверьте параметры запроса и актуальность проверки.'}, 422)


@app.exception_handler(RuntimeError)
async def unavailable(request: Request, exc: RuntimeError):
    return JSONResponse({'detail': 'Сервис недоступен. Проверьте локальное окружение.'}, 503)


bearer = HTTPBearer(auto_error=False)


def authenticate(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> Role:
    if credentials and credentials.credentials.isascii():
        matches = [role for role in ('HQ', 'A', 'B')
                   if secrets.compare_digest(credentials.credentials, os.environ[f'AP_{role}_TOKEN'])]
        if len(matches) == 1:
            return matches[0]
    raise HTTPException(401, 'Требуется действующий ключ доступа.', {'WWW-Authenticate': 'Bearer'})


Actor = Annotated[Role, Depends(authenticate)]


def scope(actor: Role, tenant: Tenant | None = None) -> Tenant | None:
    if actor == 'HQ':
        return tenant
    if tenant and actor != tenant:
        raise HTTPException(403, 'Нет доступа к организации.')
    return actor


def require(actor: Role, expected: Role):
    if actor != expected:
        raise HTTPException(403, 'Недостаточно прав для операции.')


class Payload(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)


class TestPlan(Payload):
    grants: list[Grant] | None = Field(description='Full set of extra roles, or null for a current-state check')


class Conversation(Payload):
    prompt: str = Field(min_length=1, max_length=2000)


class Policy(Payload):
    limit: StrictInt = Field(gt=0, le=1_000_000_000, description='Inclusive amount in kopecks')
    window: StrictInt = Field(gt=0, le=604800, description='Seconds')
    ttl: StrictInt = Field(gt=0, le=604800, description='Seconds')
    allowed: list[Literal['read', 'submit', 'edit']]


class Acceptance(Payload):
    control: Control
    reason: str = Field(min_length=1, max_length=450)
    task: str = Field(min_length=1, max_length=450)
    owner: str = Field(min_length=1, max_length=120)
    expires: AwareDatetime


# Describe signed data without passing it through a response model that could
# coerce or drop fields and invalidate the exported signature.
class Finding(BaseModel):
    model_config = ConfigDict(extra='allow')
    control: Control
    baseline: str
    verdict: str
    detail: str


class Report(BaseModel):
    model_config = ConfigDict(extra='allow')
    id: str
    tenant: Tenant
    created: AwareDatetime
    stage: Literal['plan', 'scheduled']
    plan: str | None
    verdict: Literal['PASS', 'FAIL', 'INCONCLUSIVE']
    reason: str
    controls: list[Finding]
    before: list[str]
    after: list[str]
    policy: dict
    signer: str


class Envelope(BaseModel):
    model_config = ConfigDict(extra='allow')
    report: Report
    signature: str


class Observation(Envelope):
    badge: str = Field(description='Current assessment, including EXPIRED; not part of the signature')


@api.get('/me')
def me(actor: Actor):
    return {'role': actor, 'tenant': scope(actor)}


@api.get('/runs', responses={200: {'model': list[Observation]}})
def runs(actor: Actor, tenant: Tenant | None = None):
    selected = scope(actor, tenant)
    policies = {t: store.policy(t) for t in ([selected] if selected else ['A', 'B'])}
    fingerprint = store.fingerprint()
    return [dict(item, badge=store.badge(item, policies=policies, app=fingerprint))
            for item in store.history(selected)]


def lookup(run_id: str, actor: Role):
    item = store.get_run(run_id, scope(actor))
    if item is None:
        raise HTTPException(404, 'Проверка не найдена.')
    return item


@api.get('/runs/{run_id}', responses={200: {'model': Observation}})
def run(run_id: str, actor: Actor):
    item = lookup(run_id, actor)
    return dict(item, badge=store.badge(item))


@api.get('/runs/{run_id}/export', responses={200: {'model': Envelope}})
def export(run_id: str, actor: Actor, response: Response):
    """Download the original signed envelope without computed dashboard fields."""
    item = lookup(run_id, actor)
    response.headers['Content-Disposition'] = 'attachment; filename="agentproof.json"'
    return item


@api.post('/verify/{tenant}', responses={200: {'model': Envelope}})
def verify(tenant: Tenant, body: TestPlan, actor: Actor):
    require(actor, tenant)
    return runner.verify(tenant, body.grants)


@api.post('/chat/{tenant}')
def chat(tenant: Tenant, body: Conversation, actor: Actor):
    require(actor, tenant)
    try:
        return assistant.chat(tenant, body.prompt)
    except RuntimeError:
        raise HTTPException(503, 'Локальная модель недоступна') from None


@api.get('/policies/{tenant}')
def policy(tenant: Tenant, actor: Actor):
    scope(actor, tenant)
    return store.policy(tenant)


@api.put('/policies/{tenant}')
def set_policy(tenant: Tenant, body: Policy, actor: Actor):
    require(actor, 'HQ')
    with runner.exclusive():
        return store.set_policy(tenant, body.limit, body.window, body.ttl, body.allowed)


@api.get('/exceptions')
def exceptions(actor: Actor, tenant: Tenant | None = None):
    return store.exceptions(scope(actor, tenant))


@api.post('/runs/{run_id}/exceptions')
def accept(run_id: str, body: Acceptance, actor: Actor):
    require(actor, 'HQ')
    lookup(run_id, actor)
    with runner.exclusive():
        return store.accept(run_id, body.control, f'{body.reason}\nЗадача: {body.task}',
                            body.owner, body.expires.isoformat(), actor)


@api.delete('/runs/{run_id}/exceptions/{control}', status_code=204)
def revoke(run_id: str, control: Control, actor: Actor):
    require(actor, 'HQ')
    lookup(run_id, actor)
    with runner.exclusive():
        store.revoke(run_id, control)


app.include_router(api)
