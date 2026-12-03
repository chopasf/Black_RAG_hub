"""Administrative operations use separate principals from document readers."""

import hashlib
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from hub.db import audit, engine, grants, jobs, principals, sources
from hub.masking import RULES, mask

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


@router.get("/audit")
def audit_log(limit: int = Query(50, ge=1, le=500), _operator: str = Depends(can_review)):
    with engine.connect() as conn:
        rows = conn.execute(select(audit).order_by(audit.c.id.desc()).limit(limit)).mappings().all()
    return [dict(row) for row in rows]


@router.get("/rules")
def rule_list(_operator: str = Depends(can_review)):
    return [{"id": name, "pattern": expression, "action": "replace"} for name, expression in RULES.items()]


@router.post("/rules/test")
def test_mask(sample: MaskSample, _operator: str = Depends(can_review)):
    events = []
    try:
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
