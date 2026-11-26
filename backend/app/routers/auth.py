"""Server-side sessions for the local workspace."""

import json
import secrets
import time
from collections import deque

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field
from starlette.requests import HTTPConnection
from starlette.concurrency import run_in_threadpool

from ..local_account import ACCOUNT_PATH, password_digest

router = APIRouter(prefix='/auth', tags=['authentication'])
COOKIE = 'nexora_session'
sessions: dict[str, float] = {}
attempts: deque[float] = deque()


def trusted_origin(connection: HTTPConnection) -> bool:
    origin = connection.headers.get('origin')
    scheme = {'ws': 'http', 'wss': 'https'}.get(connection.url.scheme, connection.url.scheme)
    return origin is None or origin == f'{scheme}://{connection.url.netloc}'


def authenticated(connection: HTTPConnection) -> bool:
    token = connection.cookies.get(COOKIE, '')
    expires = sessions.get(token, 0)
    if expires > time.monotonic():
        return True
    sessions.pop(token, None)
    return False


class Credentials(BaseModel):
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=128)
    remember: bool = False


@router.get('/session')
def session(request: Request):
    return {'authenticated': authenticated(request)}


@router.post('/login')
async def login(credentials: Credentials, request: Request, response: Response):
    try:
        account = json.loads(ACCOUNT_PATH.read_text(encoding='utf-8'))
        salt = bytes.fromhex(account['salt'])
        saved_digest = account['digest']
        email = account['email']
        if len(salt) != 16 or not isinstance(email, str) or not isinstance(saved_digest, str) or len(saved_digest) != 128:
            raise ValueError('Invalid local account')
    except FileNotFoundError:
        raise HTTPException(503, 'Create a local account from the Nexora launcher first.')
    except (OSError, ValueError, KeyError, TypeError):
        raise HTTPException(503, 'The local account file could not be read. Reset it with run.bat --reset-account.')

    now = time.monotonic()
    while attempts and now - attempts[0] >= 60:
        attempts.popleft()
    if len(attempts) >= 8:
        raise HTTPException(429, 'Too many sign-in attempts. Try again in a minute.')
    attempts.append(now)
    digest = await run_in_threadpool(password_digest, credentials.password, salt)
    if not secrets.compare_digest(digest, saved_digest) or credentials.email.strip().lower() != email:
        raise HTTPException(401, 'Email or password is incorrect.')

    for token, expires in list(sessions.items()):
        if expires <= now:
            sessions.pop(token, None)
    sessions.pop(request.cookies.get(COOKIE, ''), None)
    token = secrets.token_urlsafe(32)
    duration = 7 * 86400 if credentials.remember else 8 * 3600
    sessions[token] = time.monotonic() + duration
    response.set_cookie(COOKIE, token, httponly=True, samesite='strict', secure=request.url.scheme == 'https',
                        max_age=duration if credentials.remember else None)
    return {'authenticated': True}


@router.post('/logout', status_code=204)
async def logout(request: Request):
    sessions.pop(request.cookies.get(COOKIE, ''), None)
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, httponly=True, samesite='strict', secure=request.url.scheme == 'https')
    return response
