"""Administrative operations use separate principals from document readers."""

import regex
from datetime import date
from pathlib import PurePath
from typing import Literal
from urllib.parse import unquote
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update
from starlette.concurrency import run_in_threadpool
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from hub.auth import browser_session, demo_enabled, digest, password_hash_for
from hub.db import (
    UPLOAD_SOURCE_ID, access_groups, accounts, audit, document_grants, documents, engine, file_uploads,
    grants, group_members, jobs, mask_config,
    principals, sources, upload_document_id, uploads, versions,
)
from hub.imports import FILE_EXTENSIONS
from hub.monitoring import audit_entries, dashboard, period
from hub.masking import MaskRule, index_version, mask, read_config, rules_from, use_rules, validate_rule

router = APIRouter(prefix="/v1/admin", tags=["Administration"])
operator_key = APIKeyHeader(name="X-Operator-Key", auto_error=False)


def authenticate(roles):
    def require_role(request: Request, key: str | None = Depends(operator_key)):
        try:
            with engine.connect() as conn:
                if key is not None:
                    if not demo_enabled():
                        raise HTTPException(401, "operator_login_required")
                    operator = conn.scalar(select(principals.c.id).where(
                        principals.c.token_hash == digest(key), principals.c.kind.in_(roles),
                    ))
                    if operator is None:
                        raise HTTPException(403, "operator_access_denied")
                    return operator
                session = browser_session(conn, request)
                if session["operator_role"] not in roles:
                    raise HTTPException(403, "operator_access_denied")
                return session["principal_id"]
        except SQLAlchemyError:
            raise HTTPException(503, "policy_unavailable") from None

    return require_role


can_review = authenticate({"platform_admin", "security"})
can_manage = authenticate({"platform_admin", "knowledge_owner"})
can_change_policy = authenticate({"platform_admin", "security"})
can_administer = authenticate({"platform_admin"})


class MaskSample(BaseModel):
    text: str = Field(max_length=10000)
    rule: MaskRule | None = None
    scope: Literal["delivery", "index"] = "delivery"


class GrantChange(BaseModel):
    subject: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=128)
    allowed: bool


@router.get("/sources")
def sync_status(_operator: str = Depends(can_manage)):
    with engine.connect() as conn:
        return [dict(row) for row in conn.execute(
            select(sources.c.id, sources.c.name, sources.c.kind, jobs.c.status, jobs.c.attempts)
            .outerjoin(jobs, jobs.c.id == sources.c.id).order_by(sources.c.id)
        ).mappings()]


UPLOAD_LIMIT = 10 * 1024 * 1024


def enqueue_upload(title, extension, content, operator):
    job_id = f"upload-{uuid4().hex}"
    document_id = upload_document_id(job_id)
    request_id = str(uuid4())
    with engine.begin() as conn:
        conn.execute(jobs.insert().values(id=job_id, status="pending", attempts=0))
        conn.execute(file_uploads.insert().values(job_id=job_id, document_id=document_id, name=title))
        conn.execute(uploads.insert().values(job_id=job_id, extension=extension, content=bytes(content)))
        conn.execute(audit.insert().values(
            request_id=request_id, user_id=operator, operation="upload", status="queued",
            details={"source_id": UPLOAD_SOURCE_ID, "document_id": document_id, "job_id": job_id},
        ))
    return {
        "source_id": UPLOAD_SOURCE_ID, "document_id": document_id, "job_id": job_id,
        "status": "pending", "request_id": request_id,
    }


@router.get("/uploads")
def upload_status(_operator: str = Depends(can_manage)):
    with engine.connect() as conn:
        _, overrides = read_config(conn)
        rows = conn.execute(select(
            file_uploads.c.job_id, file_uploads.c.document_id, file_uploads.c.name, jobs.c.status, jobs.c.attempts,
        ).join(jobs, jobs.c.id == file_uploads.c.job_id).order_by(file_uploads.c.name)).mappings().all()
    try:
        with use_rules(rules_from(overrides), "delivery"):
            return [dict(row, name=mask(row["name"])) for row in rows]
    except TimeoutError:
        raise HTTPException(503, "mask_timeout") from None


@router.post("/uploads", status_code=202, openapi_extra={
    "requestBody": {"required": True, "content": {
        "application/octet-stream": {"schema": {"type": "string", "format": "binary"}},
    }},
})
async def upload_file(request: Request, operator: str = Depends(can_manage)):
    try:
        filename = unquote(request.headers.get("X-Upload-Filename", ""), errors="strict").strip()
    except UnicodeError:
        raise HTTPException(422, "invalid_filename") from None
    if not filename or len(filename) > 200 or any(c in "/\\" or not c.isprintable() for c in filename):
        raise HTTPException(422, "invalid_filename")
    extension = PurePath(filename).suffix.lower()
    if extension not in FILE_EXTENSIONS:
        raise HTTPException(415, "unsupported_file_type")
    try:
        with engine.connect() as conn:
            _, overrides = read_config(conn)
        with use_rules(rules_from(overrides), "index"):
            title = mask(filename)
    except TimeoutError:
        raise HTTPException(422, "mask_timeout") from None
    content = bytearray()
    async for part in request.stream():
        if len(content) + len(part) > UPLOAD_LIMIT:
            raise HTTPException(413, "file_too_large")
        content.extend(part)
    if not content:
        raise HTTPException(422, "empty_file")
    try:
        return await run_in_threadpool(enqueue_upload, title, extension, content, operator)
    except SQLAlchemyError:
        raise HTTPException(503, "upload_unavailable") from None


@router.get("/audit")
def audit_log(limit: int = Query(50, ge=1, le=500), _operator: str = Depends(can_review)):
    with engine.connect() as conn:
        _, overrides = read_config(conn)
        rows = conn.execute(select(audit).order_by(audit.c.id.desc()).limit(limit)).mappings().all()
    with use_rules(rules_from(overrides), "delivery"):
        events = []
        for row in rows:
            details = dict(row["details"] or {})
            if details.get("query"):
                details["query"] = mask(details["query"])
            events.append(dict(row, details=details))
    return events


@router.get("/monitoring/dashboard")
def monitoring_dashboard(
    start: date | None = None, end: date | None = None, _operator: str = Depends(can_review),
):
    start, end = period(start, end)
    with engine.connect() as conn:
        return dashboard(conn, start, end)


@router.get("/monitoring/events")
def monitoring_events(
    start: date | None = None, end: date | None = None,
    operation: str | None = Query(None, max_length=64), status: str | None = Query(None, max_length=64),
    agent: str | None = Query(None, max_length=128), user: str | None = Query(None, max_length=128),
    offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100),
    _operator: str = Depends(can_review),
):
    start, end = period(start, end)
    with engine.connect() as conn:
        return audit_entries(conn, start, end, operation, status, agent, user, offset, limit)


@router.get("/rules", response_model=list[MaskRule])
def rule_list(_operator: str = Depends(can_review)):
    with engine.connect() as conn:
        _, overrides = read_config(conn)
        return rules_from(overrides)


def check_rule(rule):
    try:
        validate_rule(rule)
    except regex.error:
        raise HTTPException(422, "invalid_regex") from None
    except TimeoutError:
        raise HTTPException(422, "mask_timeout") from None
    except ValueError as error:
        raise HTTPException(422, str(error)) from None


@router.put("/rules")
def save_rule(rule: MaskRule, operator: str = Depends(can_change_policy)):
    check_rule(rule)
    with engine.begin() as conn:
        conn.execute(insert(mask_config).values(id=1, revision=0, overrides={}).on_conflict_do_nothing())
        revision, overrides = read_config(conn, lock=True)
        previous = rules_from(overrides)
        changed = overrides | {rule.id: rule.model_dump()}
        if len(changed) > 64:
            raise HTTPException(409, "rule_limit")
        updated = rules_from(changed)
        if previous == updated:
            return {"revision": revision, "requeued": 0, "missing_originals": []}
        conn.execute(update(mask_config).where(mask_config.c.id == 1).values(
            revision=revision + 1, overrides=changed,
        ))
        requeued = 0
        missing = []
        if index_version(previous) != index_version(updated):
            archived = select(uploads.c.job_id)
            uploaded = jobs.c.id.startswith("upload-")
            missing = list(conn.scalars(select(jobs.c.id).where(
                uploaded, jobs.c.status == "published", jobs.c.id.not_in(archived),
                jobs.c.id.in_(select(file_uploads.c.job_id).join(
                    documents, documents.c.id == file_uploads.c.document_id,
                ).where(documents.c.published_version.is_not(None))),
            )))
            result = conn.execute(update(jobs).where(
                ~uploaded | jobs.c.id.in_(archived),
            ).values(status="pending", attempts=0))
            requeued = result.rowcount
        conn.execute(audit.insert().values(
            request_id=str(uuid4()), user_id=operator, operation="save_mask_rule", status="allow",
            details={"rule_id": rule.id, "revision": revision + 1, "requeued": requeued,
                     "missing_originals": len(missing)},
        ))
    return {"revision": revision + 1, "requeued": requeued, "missing_originals": missing}


@router.post("/rules/test")
def test_mask(sample: MaskSample, _operator: str = Depends(can_review)):
    if sample.rule is not None:
        check_rule(sample.rule)
    with engine.connect() as conn:
        _, overrides = read_config(conn)
    if sample.rule is not None:
        overrides = overrides | {sample.rule.id: sample.rule.model_dump()}
    events = []
    try:
        with use_rules(rules_from(overrides), sample.scope):
            cleaned = mask(sample.text, events, "sample")
    except TimeoutError:
        raise HTTPException(422, "mask_timeout") from None
    return {"text": cleaned, "matches": events}


@router.get("/grants")
def access_matrix(_operator: str = Depends(can_review)):
    with engine.connect() as conn:
        subjects = conn.execute(select(
            principals.c.id, principals.c.kind, func.coalesce(access_groups.c.name, principals.c.id).label("name"),
        ).outerjoin(access_groups, access_groups.c.id == principals.c.id).where(
            principals.c.kind.in_(("agent", "group")),
        ).order_by(principals.c.id)).mappings()
        return {
            "subjects": [dict(row) for row in subjects],
            "sources": list(conn.scalars(select(sources.c.id).order_by(sources.c.id))),
            "grants": [dict(row) for row in conn.execute(grants.select()).mappings()],
        }


@router.put("/grants")
def update_grant(body: GrantChange, operator: str = Depends(can_change_policy)):
    with engine.begin() as conn:
        subject = conn.scalar(select(principals.c.id).where(
            principals.c.id == body.subject, principals.c.kind.in_(("agent", "group")),
        ))
        source = conn.scalar(select(sources.c.id).where(sources.c.id == body.source))
        if not subject or not source:
            raise HTTPException(404, "unknown_subject_or_source")
        if body.allowed:
            conn.execute(insert(grants).values(principal_id=subject, source_id=source).on_conflict_do_nothing())
        else:
            conn.execute(delete(grants).where(grants.c.principal_id == subject, grants.c.source_id == source))
        request_id = str(uuid4())
        conn.execute(audit.insert().values(
            request_id=request_id, user_id=operator, operation="change_grant", status="allow",
            details={"subject": subject, "source_id": source, "granted": body.allowed},
        ))
    return {"request_id": request_id}


class DocumentPolicy(BaseModel):
    restricted: bool
    principals: list[str] = Field(default_factory=list, max_length=1000)


@router.get("/documents")
def document_catalog(source_id: str = Query(max_length=128), _operator: str = Depends(can_review)):
    with engine.connect() as conn:
        _, overrides = read_config(conn)
        rows = conn.execute(select(
            documents.c.id, documents.c.restricted, versions.c.title,
        ).join(versions, versions.c.id == documents.c.published_version).where(
            documents.c.source_id == source_id, documents.c.withdrawn.is_(False),
        ).order_by(versions.c.title, documents.c.id)).mappings().all()
        allowed = {}
        for document_id, principal_id in conn.execute(select(
            document_grants.c.document_id, document_grants.c.principal_id,
        ).join(documents, documents.c.id == document_grants.c.document_id).where(
            documents.c.source_id == source_id,
        )):
            allowed.setdefault(document_id, []).append(principal_id)
    try:
        with use_rules(rules_from(overrides), "delivery"):
            return [
                {"id": row["id"], "title": mask(row["title"]), "restricted": row["restricted"],
                 "principals": sorted(allowed.get(row["id"], []))}
                for row in rows
            ]
    except TimeoutError:
        raise HTTPException(503, "mask_timeout") from None


@router.put("/documents/{document_id}/access")
def update_document_policy(
    document_id: UUID, body: DocumentPolicy, operator: str = Depends(can_change_policy),
):
    document_key = str(document_id)
    requested = sorted(set(body.principals)) if body.restricted else []
    request_id = str(uuid4())
    try:
        with engine.begin() as conn:
            found = conn.scalar(select(documents.c.id).where(
                documents.c.id == document_key,
                documents.c.published_version.is_not(None),
                documents.c.withdrawn.is_(False),
            ).with_for_update())
            if found is None:
                raise HTTPException(404, "document_unavailable")
            valid = set(conn.scalars(select(principals.c.id).where(
                principals.c.id.in_(requested), principals.c.kind.in_(("agent", "group")),
            )))
            if valid != set(requested):
                raise HTTPException(422, "unknown_reader")
            conn.execute(update(documents).where(documents.c.id == document_key).values(
                restricted=body.restricted,
            ))
            conn.execute(delete(document_grants).where(document_grants.c.document_id == document_key))
            if requested:
                conn.execute(document_grants.insert(), [
                    {"document_id": document_key, "principal_id": principal} for principal in requested
                ])
            conn.execute(audit.insert().values(
                request_id=request_id, user_id=operator, operation="change_document_policy", status="allow",
                details={"document_id": document_key, "restricted": body.restricted, "principals": requested},
            ))
    except SQLAlchemyError:
        raise HTTPException(503, "policy_unavailable") from None
    return {"request_id": request_id}


class GroupCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)


class GroupAssignment(BaseModel):
    group_id: str = Field(min_length=1, max_length=128)


class UserCreate(GroupAssignment):
    username: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,128}$")
    password: str = Field(min_length=12, max_length=256)
    role: Literal["user", "platform_admin", "knowledge_owner", "security"] = "user"


def audit_admin_change(conn, operator, operation, details):
    conn.execute(audit.insert().values(
        request_id=str(uuid4()), user_id=operator, operation=operation, status="allow", details=details,
    ))


def lock_group(conn, group_id):
    existing = conn.scalar(select(access_groups.c.id).where(
        access_groups.c.id == group_id,
    ).with_for_update())
    if existing is None:
        raise HTTPException(404, "group_not_found")


@router.get("/groups")
def list_groups(_operator: str = Depends(can_administer)):
    with engine.connect() as conn:
        return [dict(row) for row in conn.execute(select(
            access_groups.c.id, access_groups.c.name, func.count(group_members.c.user_id).label("member_count"),
        ).outerjoin(group_members, group_members.c.group_id == access_groups.c.id).group_by(
            access_groups.c.id, access_groups.c.name,
        ).order_by(access_groups.c.name)).mappings()]


@router.post("/groups", status_code=201)
def create_group(body: GroupCreate, operator: str = Depends(can_administer)):
    name = body.name.strip()
    if not name or not name.isprintable():
        raise HTTPException(422, "invalid_group_name")
    group_id = "group-" + uuid4().hex
    try:
        with engine.begin() as conn:
            conn.execute(principals.insert().values(id=group_id, kind="group"))
            conn.execute(access_groups.insert().values(id=group_id, name=name))
            audit_admin_change(conn, operator, "create_group", {"group_id": group_id})
    except IntegrityError:
        raise HTTPException(409, "group_already_exists") from None
    return {"id": group_id, "name": name, "member_count": 0}


@router.delete("/groups/{group_id}")
def delete_group(group_id: str, operator: str = Depends(can_administer)):
    with engine.begin() as conn:
        lock_group(conn, group_id)
        if conn.scalar(select(group_members.c.user_id).where(group_members.c.group_id == group_id).limit(1)):
            raise HTTPException(409, "group_has_members")
        conn.execute(delete(document_grants).where(document_grants.c.principal_id == group_id))
        conn.execute(delete(grants).where(grants.c.principal_id == group_id))
        conn.execute(delete(access_groups).where(access_groups.c.id == group_id))
        conn.execute(delete(principals).where(principals.c.id == group_id))
        audit_admin_change(conn, operator, "delete_group", {"group_id": group_id})
    return {"id": group_id}


@router.get("/users")
def list_users(_operator: str = Depends(can_administer)):
    with engine.connect() as conn:
        return [dict(row) for row in conn.execute(select(
            principals.c.id, func.coalesce(accounts.c.operator_role, "user").label("role"),
            group_members.c.group_id, accounts.c.principal_id.is_not(None).label("has_login"),
        ).outerjoin(accounts, accounts.c.principal_id == principals.c.id).outerjoin(
            group_members, group_members.c.user_id == principals.c.id,
        ).where(principals.c.kind == "user").order_by(principals.c.id)).mappings()]


@router.post("/users", status_code=201)
def create_user(body: UserCreate, operator: str = Depends(can_administer)):
    password_hash = password_hash_for(body.username, body.password)
    try:
        with engine.begin() as conn:
            lock_group(conn, body.group_id)
            conn.execute(principals.insert().values(id=body.username, kind="user"))
            conn.execute(accounts.insert().values(
                principal_id=body.username, password_hash=password_hash,
                operator_role=None if body.role == "user" else body.role,
            ))
            conn.execute(group_members.insert().values(user_id=body.username, group_id=body.group_id))
            audit_admin_change(conn, operator, "create_user", {
                "user_id": body.username, "group_id": body.group_id, "role": body.role,
            })
    except IntegrityError:
        raise HTTPException(409, "user_already_exists") from None
    return {"id": body.username, "role": body.role, "group_id": body.group_id, "has_login": True}


@router.put("/users/{user_id}/group")
def assign_group(user_id: str, body: GroupAssignment, operator: str = Depends(can_administer)):
    with engine.begin() as conn:
        lock_group(conn, body.group_id)
        account = conn.scalar(select(principals.c.id).where(
            principals.c.id == user_id, principals.c.kind == "user",
        ))
        if account is None:
            raise HTTPException(404, "user_not_found")
        conn.execute(insert(group_members).values(user_id=user_id, group_id=body.group_id).on_conflict_do_update(
            index_elements=[group_members.c.user_id], set_={"group_id": body.group_id},
        ))
        audit_admin_change(conn, operator, "change_user_group", {"user_id": user_id, "group_id": body.group_id})
    return {"id": user_id, "group_id": body.group_id}
