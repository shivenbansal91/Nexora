"""Accounts and server-side sessions for the shared workspace."""

import json
import secrets
import time
from collections import deque
from ipaddress import ip_address

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from starlette.requests import HTTPConnection
from starlette.concurrency import run_in_threadpool

from ..config import settings
from ..db import SessionLocal
from ..local_account import ACCOUNT_PATH, normalize_email, password_digest
from ..models import AccountRow

router = APIRouter(prefix='/auth', tags=['authentication'])
COOKIE = 'nexora_session'
sessions: dict[str, float] = {}
attempts: dict[str, deque[float]] = {}
signup_attempts: dict[str, deque[float]] = {}
UNKNOWN_ACCOUNT = (secrets.token_bytes(16), '0' * 128)


def trusted_origin(connection: HTTPConnection) -> bool:
    origin = connection.headers.get('origin')
    scheme = {'ws': 'http', 'wss': 'https'}.get(connection.url.scheme, connection.url.scheme)
    expected_origin = settings.public_origin or f'{scheme}://{connection.url.netloc}'
    return origin is None or origin == expected_origin


def _secure_cookie(request: Request) -> bool:
    return bool(settings.public_origin) or request.url.scheme == 'https'


def _is_loopback(host: str | None) -> bool:
    if host == 'localhost':
        return True
    try:
        return host is not None and ip_address(host).is_loopback
    except ValueError:
        return False


def _registration_mode(request: Request) -> str:
    if settings.signup_invite_code.get_secret_value():
        return 'invite'
    if not settings.public_origin and request.client and _is_loopback(request.client.host) and _is_loopback(request.url.hostname):
        return 'local'
    return 'closed'


def _limit_attempts(request: Request, buckets: dict[str, deque[float]], limit: int):
    now = time.monotonic()
    key = request.client.host if request.client else ''
    if len(buckets) >= 2048:
        for host, times in list(buckets.items()):
            if now - times[-1] >= 60:
                buckets.pop(host)
        if key not in buckets and len(buckets) >= 2048:
            raise HTTPException(429, 'Too many requests. Try again in a minute.', headers={'Retry-After': '60'})
    times = buckets.setdefault(key, deque())
    while times and now - times[0] >= 60:
        times.popleft()
    if len(times) >= limit:
        raise HTTPException(429, 'Too many requests. Try again in a minute.', headers={'Retry-After': '60'})
    times.append(now)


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


class Registration(BaseModel):
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=12, max_length=128)
    invite_code: str = Field(default='', max_length=128)


@router.get('/session')
def session(request: Request):
    return {'authenticated': authenticated(request)}


def _legacy_credentials(email: str) -> tuple[bytes, str] | None:
    try:
        account = json.loads(ACCOUNT_PATH.read_text(encoding='utf-8'))
        salt = bytes.fromhex(account['salt'])
        digest = account['digest']
        if account['email'] == email and len(salt) == 16 and isinstance(digest, str) and len(bytes.fromhex(digest)) == 64:
            return salt, digest
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _verify_password(email: str, password: str) -> bool:
    with SessionLocal() as db:
        row = db.get(AccountRow, email)
        saved = (bytes.fromhex(row.salt), row.digest) if row else _legacy_credentials(email)
    salt, expected = saved or UNKNOWN_ACCOUNT
    return secrets.compare_digest(password_digest(password, salt), expected) and saved is not None


def _create_account(email: str, password: str):
    if _legacy_credentials(email):
        raise HTTPException(409, 'That email already has an account. Sign in instead.')
    salt = secrets.token_bytes(16)
    digest = password_digest(password, salt)
    with SessionLocal() as db:
        db.add(AccountRow(email=email, salt=salt.hex(), digest=digest))
        try:
            db.commit()
        except IntegrityError as error:
            raise HTTPException(409, 'That email already has an account. Sign in instead.') from error


def _start_session(request: Request, response: Response, remember: bool) -> dict[str, bool]:
    now = time.monotonic()
    for token, expires in list(sessions.items()):
        if expires <= now:
            sessions.pop(token, None)
    sessions.pop(request.cookies.get(COOKIE, ''), None)
    token = secrets.token_urlsafe(32)
    duration = 7 * 86400 if remember else 8 * 3600
    sessions[token] = now + duration
    response.set_cookie(COOKIE, token, httponly=True, samesite='strict', secure=_secure_cookie(request),
                        max_age=duration if remember else None)
    return {'authenticated': True}


@router.get('/registration')
def registration(request: Request):
    return {'mode': _registration_mode(request)}


@router.post('/register', status_code=201)
async def register(details: Registration, request: Request, response: Response):
    mode = _registration_mode(request)
    if mode == 'closed':
        raise HTTPException(403, 'Account registration is closed. Contact the workspace owner.')
    _limit_attempts(request, signup_attempts, 5)
    if mode == 'invite' and not secrets.compare_digest(
        details.invite_code.encode(), settings.signup_invite_code.get_secret_value().encode()
    ):
        raise HTTPException(403, 'The signup invite code is incorrect.')
    try:
        email = normalize_email(details.email)
    except ValueError as error:
        raise HTTPException(422, str(error)) from error
    await run_in_threadpool(_create_account, email, details.password)
    return _start_session(request, response, False)


@router.post('/login')
async def login(credentials: Credentials, request: Request, response: Response):
    _limit_attempts(request, attempts, 8)
    if not await run_in_threadpool(_verify_password, credentials.email.strip().lower(), credentials.password):
        raise HTTPException(401, 'Email or password is incorrect.')
    return _start_session(request, response, credentials.remember)


@router.post('/logout', status_code=204)
async def logout(request: Request):
    sessions.pop(request.cookies.get(COOKIE, ''), None)
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, httponly=True, samesite='strict', secure=_secure_cookie(request))
    return response
