"""Administrative operations use separate principals from document readers."""

import hashlib

import regex
from pathlib import PurePath
from typing import Literal
from urllib.parse import unquote
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from starlette.concurrency import run_in_threadpool
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from hub.db import audit, documents, engine, grants, jobs, mask_config, principals, sources, uploads
from hub.imports import FILE_EXTENSIONS
from hub.masking import MaskRule, index_version, mask, read_config, rules_from, use_rules, validate_rule

router = APIRouter(prefix="/v1/admin", tags=["Administration"])
operator_key = APIKeyHeader(name="X-Operator-Key", auto_error=False)


def authenticate(roles):
    def require_role(key: str | None = Depends(operator_key)):
        if not key:
            raise HTTPException(401, "operator_credentials_required")
        key_hash = hashlib.sha256(key.encode()).hexdigest()
        try:
            with engine.connect() as conn:
                operator = conn.execute(select(principals).where(
                    principals.c.token_hash == key_hash, principals.c.kind.in_(roles),
                )).mappings().one_or_none()
        except SQLAlchemyError:
            raise HTTPException(503, "policy_unavailable") from None
        if operator is None:
            raise HTTPException(403, "operator_access_denied")
        return operator["id"]

    return require_role


can_review = authenticate({"platform_admin", "security"})
can_manage = authenticate({"platform_admin", "knowledge_owner"})
can_change_policy = authenticate({"platform_admin", "security"})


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
    source_id = f"upload-{uuid4().hex}"
    request_id = str(uuid4())
    with engine.begin() as conn:
        conn.execute(sources.insert().values(id=source_id, name=title, kind="file"))
        conn.execute(jobs.insert().values(id=source_id, status="pending", attempts=0))
        conn.execute(uploads.insert().values(job_id=source_id, extension=extension, content=bytes(content)))
        conn.execute(audit.insert().values(
            request_id=request_id, user_id=operator, operation="upload", status="queued",
            details={"source_id": source_id},
        ))
    return {"source_id": source_id, "status": "pending", "request_id": request_id}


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
        rows = conn.execute(select(audit).order_by(audit.c.id.desc()).limit(limit)).mappings().all()
    return [dict(row) for row in rows]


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
                jobs.c.id.in_(select(documents.c.source_id).where(documents.c.published_version.is_not(None))),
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
        subjects = conn.execute(select(principals.c.id, principals.c.kind).where(
            principals.c.kind.in_(("agent", "user")),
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
            principals.c.id == body.subject, principals.c.kind.in_(("agent", "user")),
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
