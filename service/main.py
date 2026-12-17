"""A loopback-only integration sample with isolated state for each single-worker run."""
import asyncio
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile
from typing import Literal
from uuid import UUID, uuid4

import asyncpg
import jwt
from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException

from .keys import FileKeys, decode
from .ledger import dispatch, error, expire

ROOT = Path(__file__).resolve().parent
BASE = '/api/v1'
AUTH = HTTPBearer(auto_error=False)


@asynccontextmanager
async def connection(state):
    async with state.pool.acquire() as db, db.transaction():
        # A serial writer makes the event order and the one-use approval atomic.
        await db.execute('SELECT pg_advisory_xact_lock(hashtext(current_schema())::bigint)')
        yield db


async def retention(state):
    while True:
        await asyncio.sleep(30)
        try:
            async with connection(state) as db:
                await expire(db, state.keys, state.clock())
            state.retention_ready = True
        except (asyncpg.PostgresError, OSError, TimeoutError):
            state.retention_ready = False


@asynccontextmanager
async def lifespan(app):
    if os.getenv('VAULT_DEMO') != '1' or os.getenv('PGHOST') not in {'db','127.0.0.1','localhost'}:
        raise RuntimeError('Use a disposable, isolated demo database')
    state = app.state
    state.scope = 'demo_' + uuid4().hex
    state.clock = lambda: datetime.now(timezone.utc)
    state.retention_ready = True
    with tempfile.TemporaryDirectory(prefix='field-vault-') as work:
        state.keys = FileKeys(Path(work) / 'keys')
        control = await asyncpg.connect()
        try:
            await control.execute('CREATE SCHEMA ' + state.scope)
            await control.execute('SET search_path TO ' + state.scope)
            await control.execute((ROOT / 'schema.sql').read_text(encoding='utf8'))
            state.pool = await asyncpg.create_pool(min_size=1,max_size=6,command_timeout=10,
                                                  server_settings={'search_path':state.scope})
            job = asyncio.create_task(retention(state))
            try:
                yield
            finally:
                job.cancel()
                with suppress(asyncio.CancelledError):
                    await job
                await state.pool.close()
        finally:
            try:
                await control.execute('DROP SCHEMA IF EXISTS ' + state.scope + ' CASCADE')
            finally:
                await control.close()


app = FastAPI(title='Field Vault | synthetic demo',version='1.0.0',lifespan=lifespan,
              docs_url=None, redoc_url=None,openapi_url=BASE+'/openapi.json')


def reply(status, data):
    return JSONResponse(data,status_code=status,headers={'Cache-Control':'no-store'})


@app.exception_handler(RequestValidationError)
async def rejects(request, exc):
    if request.url.path.startswith(BASE + '/vault/'):
        async with connection(request.app.state) as db:
            from .ledger import write_event
            await write_event(db,request.app.state.keys,request.app.state.clock(),{},'validation','denied')
    return reply(*error('invalid_request',422))


@app.exception_handler(HTTPException)
async def http_error(request, exc):
    return reply(*error('http_error',exc.status_code))


@app.exception_handler(Exception)
async def internal(request, exc):
    return reply(*error('unavailable',503))


async def staff(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(AUTH)):
    if not credentials:
        return None
    try:
        actor = decode(request.app.state.keys,credentials.credentials)
        UUID(actor['candidate'])
        if not all(isinstance(actor[k],str) and actor[k] for k in ['role','site','city','sub']):
            return None
        return actor
    except (jwt.InvalidTokenError, ValueError, TypeError, AttributeError):
        return None


async def action(request, user, verb, payload=None):
    state = request.app.state
    async with connection(state) as db:
        status, data = await dispatch(db,state.keys,user,state.clock(),verb,
                                      payload.model_dump() if payload else {})
    return reply(status,data)


class Input(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Consent(Input):
    channel: Literal['h5','kiosk']
    version: str = Field(pattern=r'^v[0-9]{1,5}$')
    minor: bool


class Sensitive(Input):
    type: Literal['name','phone','dialogue']
    value: str = Field(min_length=1,max_length=16000)


class Target(Input):
    token: UUID


class Access(Target):
    # Absent reasons reach the policy layer so the rejection is audited.
    reason: str | None = Field(None, max_length=200)


class Approval(Access):
    grantee: str = Field(pattern=r'^[A-Za-z0-9_-]{1,64}$')
    purpose: Literal['read','export']


class Reference(BaseModel):
    token: UUID


class Unsealed(BaseModel):
    value: str


class Failure(BaseModel):
    code: str
    message: str


DECLINES = {i: {'model': Failure} for i in (400,401,403,422,503)}


@app.get(BASE + '/health')
async def health():
    async with app.state.pool.acquire() as db:
        await db.fetchval('SELECT 1')
    return reply(200 if app.state.retention_ready else 503,{'ready':app.state.retention_ready})


@app.post(BASE + '/consent',responses=DECLINES)
async def consent(data: Consent, request: Request, user=Depends(staff)):
    return await action(request,user,'consent',data)


@app.post(BASE + '/consent/withdraw',responses=DECLINES)
async def withdraw(request: Request, user=Depends(staff)):
    return await action(request,user,'withdraw')


@app.post(BASE + '/vault/tokenize',responses=DECLINES,response_model=Reference)
async def tokenize(data: Sensitive, request: Request, user=Depends(staff)):
    return await action(request,user,'write',data)


@app.post(BASE + '/vault/approve',responses=DECLINES)
async def approve(data: Approval, request: Request, user=Depends(staff)):
    return await action(request,user,'approve',data)


@app.post(BASE + '/vault/masked',responses=DECLINES,response_model=Unsealed)
async def masked(data: Target, request: Request, user=Depends(staff)):
    return await action(request,user,'masked',data)


@app.post(BASE + '/vault/detokenize',responses=DECLINES,response_model=Unsealed)
async def detokenize(data: Access, request: Request, user=Depends(staff)):
    return await action(request,user,'read',data)


@app.post(BASE + '/vault/export',responses=DECLINES,response_model=Unsealed)
async def export(data: Access, request: Request, user=Depends(staff)):
    return await action(request,user,'export',data)


@app.post(BASE + '/admin/rotate',responses=DECLINES)
async def rotate(request: Request, user=Depends(staff)):
    return await action(request,user,'rotate')


@app.post(BASE + '/admin/purge',responses=DECLINES)
async def purge(request: Request, user=Depends(staff)):
    return await action(request,user,'purge')


@app.post(BASE + '/audit/verify',responses=DECLINES)
async def verify(request: Request, user=Depends(staff)):
    return await action(request,user,'verify')
