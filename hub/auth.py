"""Local browser sessions and short-lived user delegation to external agents."""

import argparse
import hashlib
import hmac
import os
import re
import secrets
import sys
import time
from getpass import getpass

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import case, delete, select
from sqlalchemy.dialects.postgresql import insert

from hub.db import (
    access_groups, accounts, chat_agent_groups, engine, group_members, login_limits, new_user_principal_id,
    principal_username, principals, sessions,
)

router = APIRouter(prefix="/v1/auth", tags=["Authentication"])
COOKIE = "rag_session"
SESSION_SECONDS = 8 * 60 * 60
DELEGATION_SECONDS = 60 * 60
OPERATOR_ROLES = {"platform_admin", "security", "knowledge_owner"}
DEMO_AGENT_KEY = "demo-agent-local"
INTERNAL_AGENT = "agent"
hasher = PasswordHasher()
DUMMY_HASH = "$argon2id$v=19$m=65536,t=3,p=4$Gq16E9B/+7X/94HzW/rlRg$FjwzC2CSLnGD52SoM1QP0F4nyPGTSN1HTRTJOu96Yug"


def digest(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def demo_enabled():
    return os.getenv("RAG_DEMO_AUTH", "0") == "1"


def secure_cookie():
    return os.getenv("RAG_COOKIE_SECURE", "1") != "0"


def csrf_token(token):
    return digest("rag-csrf:" + token)


def signing_key():
    key = os.getenv("RAG_DELEGATION_SECRET", "")
    if len(key) < 32:
        raise HTTPException(503, "delegation_not_configured")
    return key


def lookup_token(conn, token, kind):
    if not token or len(token) > 1024:
        return None
    return conn.scalar(select(principals.c.id).where(
        principals.c.kind == kind, principals.c.token_hash == digest(token),
    ))


def session_by_hash(conn, token_hash):
    return conn.execute(select(
        sessions.c.principal_id, sessions.c.expires_at, accounts.c.operator_role,
        principal_username.label("username"), access_groups.c.name.label("group_name"),
    ).join(accounts, accounts.c.principal_id == sessions.c.principal_id).join(
        principals, principals.c.id == sessions.c.principal_id,
    ).outerjoin(
        group_members, group_members.c.user_id == accounts.c.principal_id,
    ).outerjoin(access_groups, access_groups.c.id == group_members.c.group_id).where(
        sessions.c.token_hash == token_hash, sessions.c.expires_at > int(time.time()),
    )).mappings().one_or_none()


def browser_session(conn, request, *, required=True):
    token = request.cookies.get(COOKIE, "")
    row = session_by_hash(conn, digest(token)) if 32 <= len(token) <= 128 else None
    if row is None:
        if required:
            raise HTTPException(401, "login_required")
        return None
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        supplied = request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(supplied.encode(), csrf_token(token).encode()):
            raise HTTPException(403, "invalid_csrf_token")
    return row


def external_user(conn, bearer, agent, agent_key):
    if not bearer or not agent or len(bearer) > 4096:
        return None
    if demo_enabled():
        legacy = lookup_token(conn, bearer, "user")
        if legacy:
            return legacy
    if bearer.count(".") != 2:
        return None
    try:
        claims = jwt.decode(
            bearer, signing_key(), algorithms=["HS256"], audience="rag-hub-agent", issuer="rag-hub",
            options={"require": ["sub", "exp", "iat", "sid", "agent", "key_binding"]},
        )
    except jwt.InvalidTokenError:
        return None
    if claims["agent"] != agent or not isinstance(claims["sid"], str):
        return None
    if claims["key_binding"] != digest(digest(agent_key)):
        return None
    row = session_by_hash(conn, claims["sid"])
    if row and row["principal_id"] == claims["sub"]:
        return row["principal_id"]
    return None


def assigned_chat_agents(user):
    return select(principals.c.id).join(
        chat_agent_groups, chat_agent_groups.c.agent_id == principals.c.id,
    ).join(group_members, group_members.c.group_id == chat_agent_groups.c.group_id).where(
        group_members.c.user_id == user, principals.c.kind == "agent",
        principals.c.id != INTERNAL_AGENT, principals.c.token_hash.is_not(None),
    )


def require_chat_agent(conn, user, agent):
    if len(agent) > 128 or conn.scalar(assigned_chat_agents(user).where(principals.c.id == agent)) is None:
        raise HTTPException(403, "chat_agent_unavailable")


def reading_identities(conn, request, agent_key, bearer):
    if agent_key is not None or bearer is not None or request.headers.get("Authorization"):
        if not demo_enabled() and agent_key == DEMO_AGENT_KEY:
            return None, None
        agent = lookup_token(conn, agent_key, "agent")
        return agent, external_user(conn, bearer.credentials if bearer else None, agent, agent_key)
    row = browser_session(conn, request)
    agent = request.headers.get("X-Chat-Agent", INTERNAL_AGENT)
    if agent != INTERNAL_AGENT:
        require_chat_agent(conn, row["principal_id"], agent)
    return agent, row["principal_id"]


def consume_attempt(conn, key, window):
    statement = insert(login_limits).values(key=digest(key), window=window, attempts=1)
    return conn.scalar(statement.on_conflict_do_update(
        index_elements=[login_limits.c.key],
        set_={"window": window, "attempts": case(
            (login_limits.c.window == window, login_limits.c.attempts + 1), else_=1,
        )},
    ).returning(login_limits.c.attempts))


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class DelegationRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)


def identity_response(row, token):
    return {
        "demo": demo_enabled(),
        "user": row["principal_id"] if row else None,
        "username": row["username"] if row else None,
        "operator_role": row["operator_role"] if row else None,
        "group_name": row["group_name"] if row else None,
        "csrf_token": csrf_token(token) if row else None,
    }


@router.get("/me")
def me(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    with engine.connect() as conn:
        return identity_response(browser_session(conn, request, required=False), request.cookies.get(COOKIE, ""))


@router.post("/login")
def login(body: Credentials, request: Request, response: Response):
    if request.headers.get("Sec-Fetch-Site") not in {None, "same-origin", "none"}:
        raise HTTPException(403, "cross_origin_login")
    username = body.username.strip()
    now = int(time.time())
    window = now // 300
    with engine.begin() as conn:
        conn.execute(delete(login_limits).where(login_limits.c.window < window))
        attempts = consume_attempt(conn, "ip:" + (request.client.host if request.client else "unknown"), window)
        throttled = attempts > 60 or consume_attempt(conn, "account:" + username, window) > 8
    if throttled:
        raise HTTPException(429, "login_rate_limited", headers={"Retry-After": str(300 - now % 300)})
    with engine.connect() as conn:
        row = conn.execute(select(
            accounts, principal_username.label("username"), access_groups.c.name.label("group_name"),
        ).join(principals, principals.c.id == accounts.c.principal_id).outerjoin(
            group_members, group_members.c.user_id == accounts.c.principal_id,
        ).outerjoin(access_groups, access_groups.c.id == group_members.c.group_id).where(
            principals.c.kind == "user", principal_username == username,
        )).mappings().one_or_none()
    try:
        password_ok = hasher.verify(row["password_hash"] if row else DUMMY_HASH, body.password)
    except VerificationError:
        password_ok = False
    if not row or not password_ok:
        raise HTTPException(401, "invalid_credentials")
    token = secrets.token_urlsafe(32)
    previous = request.cookies.get(COOKIE, "")
    with engine.begin() as conn:
        principal_id = row["principal_id"]
        current_login = conn.scalar(select(principal_username).where(
            principals.c.id == principal_id,
        ).with_for_update())
        registered_hash = conn.scalar(select(accounts.c.password_hash).where(
            accounts.c.principal_id == principal_id,
        ).with_for_update())
        if current_login != username:
            raise HTTPException(401, "invalid_credentials")
        if registered_hash != row["password_hash"]:
            raise HTTPException(401, "invalid_credentials")
        conn.execute(delete(sessions).where(sessions.c.expires_at <= now))
        if previous:
            conn.execute(delete(sessions).where(sessions.c.token_hash == digest(previous)))
        conn.execute(sessions.insert().values(
            token_hash=digest(token), principal_id=principal_id, expires_at=now + SESSION_SECONDS,
        ))
    response.headers["Cache-Control"] = "no-store"
    response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, httponly=True,
                        secure=secure_cookie(), samesite="lax")
    return identity_response(row, token)


@router.post("/logout", status_code=204)
def logout(request: Request):
    with engine.begin() as conn:
        row = browser_session(conn, request, required=False)
        if row:
            conn.execute(delete(sessions).where(sessions.c.token_hash == digest(request.cookies[COOKIE])))
    response = Response(status_code=204, headers={"Cache-Control": "no-store"})
    response.delete_cookie(COOKIE, httponly=True, secure=secure_cookie(), samesite="lax")
    return response


@router.get("/chat-agents")
def list_chat_agents(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    with engine.connect() as conn:
        row = browser_session(conn, request)
        return list(conn.scalars(assigned_chat_agents(row["principal_id"]).order_by(principals.c.id)))


@router.post("/delegation")
def delegate(body: DelegationRequest, request: Request, response: Response):
    with engine.connect() as conn:
        row = browser_session(conn, request)
        agent_hash = conn.scalar(select(principals.c.token_hash).where(
            principals.c.id == body.agent_id, principals.c.kind == "agent",
        ))
    if not agent_hash or (not demo_enabled() and agent_hash == digest(DEMO_AGENT_KEY)):
        raise HTTPException(404, "external_agent_unavailable")
    now = int(time.time())
    expires = min(now + DELEGATION_SECONDS, row["expires_at"])
    token = jwt.encode({
        "iss": "rag-hub", "aud": "rag-hub-agent", "sub": row["principal_id"], "agent": body.agent_id,
        "sid": digest(request.cookies[COOKIE]), "iat": now, "exp": expires,
        "key_binding": digest(agent_hash),
    }, signing_key(), algorithm="HS256")
    response.headers["Cache-Control"] = "no-store"
    return {"access_token": token, "token_type": "Bearer", "expires_in": expires - now}


USERNAME_PATTERN = r"[a-zA-Z0-9_.-]{1,128}"


def hash_password(password):
    if not 12 <= len(password) <= 256:
        raise ValueError("Password must contain 12–256 characters.")
    return hasher.hash(password)


def set_password(username, password, role=None):
    if not re.fullmatch(USERNAME_PATTERN, username):
        raise ValueError("Invalid account ID.")
    password_hash = hash_password(password)
    with engine.begin() as conn:
        principal_id = conn.scalar(select(principals.c.id).where(
            principals.c.kind == "user", principal_username == username,
        ).with_for_update())
        if principal_id is None:
            principal_id = new_user_principal_id(conn, username)
            conn.execute(principals.insert().values(id=principal_id, kind="user", username=username))
        statement = insert(accounts).values(principal_id=principal_id, password_hash=password_hash, operator_role=role)
        conn.execute(statement.on_conflict_do_update(index_elements=[accounts.c.principal_id], set_={
            "password_hash": password_hash, "operator_role": role,
        }))
        conn.execute(delete(sessions).where(sessions.c.principal_id == principal_id))


def main():
    parser = argparse.ArgumentParser(description="Provision or update a browser account.")
    parser.add_argument("username")
    parser.add_argument("--role", choices=sorted(OPERATOR_ROLES))
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass("Password: ")
        if password != getpass("Repeat password: "):
            parser.error("Passwords differ.")
    try:
        set_password(args.username, password, args.role)
    except ValueError as error:
        parser.error(str(error))
    print("Account saved.")


if __name__ == "__main__":
    main()
