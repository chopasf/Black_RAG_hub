"""Administrative operations use separate principals from document readers."""

import json
import re
import secrets

import regex
from datetime import date
from pathlib import PurePath
from typing import Literal
from urllib.parse import unquote
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update
from starlette.concurrency import run_in_threadpool
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from hub.auth import (
    INTERNAL_AGENT, USERNAME_PATTERN, browser_session, demo_enabled, digest, hash_password,
)
from hub.credentials import CredentialsUnavailable, decrypt, encrypt
from hub.db import (
    UPLOAD_SOURCE_ID, UPLOAD_SOURCE_NAME, access_groups, accounts, audit, chat_agent_groups, chunks, document_grants, documents,
    engine, file_uploads,
    grants, group_members, jobs, mask_config, new_user_principal_id, principal_username,
    principals, retired_index_versions, sessions, source_connections, sources, upload_document_id, upload_replacements,
    uploads, versions,
    visible_documents,
)
from hub.imports import FILE_EXTENSIONS, GITHUB_REPOSITORY_PATTERN, preview_connection, test_connection
from hub.index import index
from hub.monitoring import audit_entries, dashboard, period
from hub.masking import MaskPreview, MaskRule, index_version, mask, read_config, rules_from, use_rules, validate_rule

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


class SourceConfig(BaseModel):
    connector: Literal["github", "google_docs"]
    name: str = Field(min_length=1, max_length=200)
    repository: str | None = Field(default=None, max_length=200)
    ref: str | None = Field(default=None, max_length=120)
    paths: list[str] = Field(default_factory=list, max_length=20)
    folder_id: str | None = Field(default=None, max_length=200)
    doc_ids: list[str] = Field(default_factory=list, max_length=100)
    credential: str = Field(default="", max_length=200000)
    schedule: Literal["manual", "15m", "60m", "24h"] = "manual"


def connector_config(body: SourceConfig):
    """Validate and normalize the stored (non-secret) connector configuration."""
    if body.connector == "github":
        repository = (body.repository or "").strip()
        if not re.fullmatch(GITHUB_REPOSITORY_PATTERN, repository):
            raise HTTPException(422, "invalid_github_repository")
        config = {"repository": repository}
        ref = (body.ref or "").strip()
        if ref:
            config["ref"] = ref
        paths = [item.strip() for item in body.paths if item.strip()][:20]
        if paths:
            config["paths"] = paths
        return config
    folder_id = (body.folder_id or "").strip()
    doc_ids = [item.strip() for item in body.doc_ids if item.strip()][:100]
    if not folder_id and not doc_ids:
        raise HTTPException(422, "no_selected_google_docs")
    if folder_id and doc_ids:
        raise HTTPException(422, "choose_folder_or_documents")
    if any(not re.fullmatch(r"[A-Za-z0-9_-]+", value) for value in [folder_id, *doc_ids] if value):
        raise HTTPException(422, "invalid_drive_id")
    try:
        info = json.loads(body.credential)
        if not isinstance(info, dict) or any(
            not isinstance(info.get(field), str) or not info[field].strip()
            for field in ("client_id", "client_secret", "refresh_token")
        ):
            raise ValueError
    except ValueError:
        raise HTTPException(422, "invalid_google_credentials") from None
    config = {}
    if folder_id:
        config["folder_id"] = folder_id
    if doc_ids:
        config["doc_ids"] = doc_ids
    return config


def encrypted_credential(body: SourceConfig):
    if not body.credential.strip():
        return None
    try:
        return encrypt(body.credential.strip())
    except CredentialsUnavailable as error:
        raise HTTPException(503, str(error)) from None


def masked_name(name):
    try:
        with engine.connect() as conn:
            _, overrides = read_config(conn)
        with use_rules(rules_from(overrides), "index"):
            return mask(name)
    except TimeoutError:
        raise HTTPException(422, "mask_timeout") from None


@router.get("/sources")
def sync_status(_operator: str = Depends(can_manage)):
    with engine.connect() as conn:
        return [dict(row) for row in conn.execute(
            select(
                sources.c.id, sources.c.name, sources.c.kind,
                jobs.c.status, jobs.c.attempts, source_connections.c.processed_documents,
                source_connections.c.last_error, source_connections.c.connector,
                source_connections.c.schedule, source_connections.c.last_sync_at, source_connections.c.enabled,
            )
            .outerjoin(jobs, jobs.c.id == sources.c.id)
            .outerjoin(source_connections, source_connections.c.source_id == sources.c.id)
            .order_by(sources.c.id)
        ).mappings()]


@router.post("/sources/preview")
def preview_source(body: SourceConfig, _operator: str = Depends(can_manage)):
    config = connector_config(body)
    encrypted_credential(body)
    try:
        return preview_connection(body.connector, config, body.credential.strip())
    except Exception:
        raise HTTPException(502, "connection_failed") from None


@router.post("/sources", status_code=201)
def connect_source(body: SourceConfig, operator: str = Depends(can_manage)):
    config = connector_config(body)
    secret = encrypted_credential(body)
    name = masked_name(body.name)
    source_id = f"{body.connector}-{uuid4().hex[:12]}"
    request_id = str(uuid4())
    try:
        with engine.begin() as conn:
            conn.execute(sources.insert().values(id=source_id, name=name, kind=body.connector))
            conn.execute(jobs.insert().values(id=source_id, status="pending", attempts=0))
            conn.execute(source_connections.insert().values(
                source_id=source_id, connector=body.connector, config=config, secret=secret,
                schedule=body.schedule,
            ))
            conn.execute(audit.insert().values(
                request_id=request_id, user_id=operator, operation="connect_source", status="queued",
                details={"source_id": source_id, "connector": body.connector, "schedule": body.schedule},
            ))
    except SQLAlchemyError:
        raise HTTPException(503, "connect_unavailable") from None
    return {"source_id": source_id, "status": "pending", "request_id": request_id}


def managed_connection(conn, source_id):
    row = conn.execute(select(source_connections).where(
        source_connections.c.source_id == source_id, source_connections.c.enabled.is_(True),
    )).mappings().one_or_none()
    if row is None:
        raise HTTPException(404, "managed_source_unavailable")
    return row


@router.post("/sources/{source_id}/test")
def test_source(source_id: str, operator: str = Depends(can_manage)):
    with engine.connect() as conn:
        row = managed_connection(conn, source_id)
    try:
        result = test_connection(row["connector"], row["config"], decrypt(row["secret"]))
    except CredentialsUnavailable:
        raise HTTPException(503, "connector_credentials_unavailable") from None
    except Exception:
        raise HTTPException(502, "connection_failed") from None
    with engine.begin() as conn:
        audit_admin_change(conn, operator, "test_source", {"source_id": source_id, **result})
    return result


@router.post("/sources/{source_id}/sync", status_code=202)
def sync_source(source_id: str, operator: str = Depends(can_manage)):
    with engine.begin() as conn:
        job = conn.execute(
            select(jobs.c.status).where(jobs.c.id == source_id).with_for_update(skip_locked=True)
        ).scalar_one_or_none()
        managed_connection(conn, source_id)
        if job is None or job == "pending":
            return {"status": "pending"}
        conn.execute(update(jobs).where(jobs.c.id == source_id).values(status="pending", attempts=0))
        audit_admin_change(conn, operator, "sync_source", {"source_id": source_id})
    return {"status": "pending"}


@router.delete("/sources/{source_id}")
def disconnect_source(source_id: str, operator: str = Depends(can_manage)):
    with engine.begin() as conn:
        conn.scalar(select(jobs.c.id).where(jobs.c.id == source_id).with_for_update())
        managed_connection(conn, source_id)
        conn.execute(update(source_connections).where(source_connections.c.source_id == source_id).values(
            enabled=False, secret=None, config={},
        ))
        conn.execute(update(jobs).where(jobs.c.id == source_id).values(status="disabled"))
        conn.execute(update(documents).where(documents.c.source_id == source_id).values(published_version=None))
        obsolete = select(versions.c.id).join(documents, documents.c.id == versions.c.document_id).where(
            documents.c.source_id == source_id,
        )
        conn.execute(insert(retired_index_versions).from_select(["version_id"], obsolete).on_conflict_do_nothing())
        audit_admin_change(conn, operator, "disconnect_source", {"source_id": source_id})
    return {"source_id": source_id, "status": "disabled"}


def purge_documents(conn, document_ids):
    # Index cleanup also locks the document before acting on queued versions.
    conn.execute(document_ids.order_by(documents.c.id).with_for_update()).all()
    version_ids = select(versions.c.id).where(versions.c.document_id.in_(document_ids))
    conn.execute(insert(retired_index_versions).from_select(["version_id"], version_ids).on_conflict_do_nothing())
    conn.execute(delete(chunks).where(chunks.c.version_id.in_(version_ids)))
    conn.execute(delete(versions).where(versions.c.document_id.in_(document_ids)))
    conn.execute(delete(document_grants).where(document_grants.c.document_id.in_(document_ids)))
    conn.execute(delete(documents).where(documents.c.id.in_(document_ids)))


@router.delete("/sources/{source_id}/connection")
def delete_source(source_id: str, operator: str = Depends(can_manage)):
    with engine.begin() as conn:
        job = conn.scalar(select(jobs.c.id).where(jobs.c.id == source_id).with_for_update(skip_locked=True))
        managed = conn.scalar(select(source_connections.c.source_id).where(
            source_connections.c.source_id == source_id,
        ))
        if managed is None:
            raise HTTPException(404, "managed_source_unavailable")
        if job is None:
            raise HTTPException(409, "source_sync_in_progress")
        conn.scalar(select(sources.c.id).where(sources.c.id == source_id).with_for_update())
        purge_documents(conn, select(documents.c.id).where(documents.c.source_id == source_id))
        conn.execute(delete(grants).where(grants.c.source_id == source_id))
        conn.execute(delete(source_connections).where(source_connections.c.source_id == source_id))
        conn.execute(delete(jobs).where(jobs.c.id == source_id))
        conn.execute(delete(sources).where(sources.c.id == source_id))
        audit_admin_change(conn, operator, "delete_source", {"source_id": source_id})
    return {"source_id": source_id, "status": "deleted"}


UPLOAD_LIMIT = 10 * 1024 * 1024


def lock_upload_source(conn):
    # Serialize enqueue and deletion without blocking document foreign-key checks.
    conn.scalar(select(sources.c.id).where(sources.c.id == UPLOAD_SOURCE_ID).with_for_update(key_share=True))


def enqueue_upload(title, extension, content, operator):
    job_id = f"upload-{uuid4().hex}"
    document_id = upload_document_id(job_id)
    request_id = str(uuid4())
    with engine.begin() as conn:
        conn.execute(insert(sources).values(
            id=UPLOAD_SOURCE_ID, name=UPLOAD_SOURCE_NAME, kind="file",
        ).on_conflict_do_nothing())
        lock_upload_source(conn)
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


def enqueue_upload_version(job_id, title, extension, content, operator):
    with engine.begin() as conn:
        lock_upload_source(conn)
        document_id = conn.scalar(select(file_uploads.c.document_id).where(file_uploads.c.job_id == job_id))
        if document_id is None:
            raise HTTPException(404, "upload_not_found")
        status = conn.scalar(select(jobs.c.status).where(jobs.c.id == job_id).with_for_update(skip_locked=True))
        if status is None or status == "pending":
            raise HTTPException(409, "upload_in_progress")
        withdrawn = conn.scalar(select(documents.c.withdrawn).where(documents.c.id == document_id).with_for_update())
        if withdrawn:
            raise HTTPException(409, "upload_target_withdrawn")
        conn.execute(insert(upload_replacements).values(
            job_id=job_id, extension=extension, content=bytes(content), name=title,
        ))
        conn.execute(update(jobs).where(jobs.c.id == job_id).values(status="pending", attempts=0))
        audit_admin_change(conn, operator, "upload_version", {
            "source_id": UPLOAD_SOURCE_ID, "document_id": document_id, "job_id": job_id,
        })
    return {"source_id": UPLOAD_SOURCE_ID, "document_id": document_id, "job_id": job_id, "status": "pending"}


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


UPLOAD_OPENAPI = {"requestBody": {"required": True, "content": {
    "application/octet-stream": {"schema": {"type": "string", "format": "binary"}},
}}}


@router.post("/uploads", status_code=202, openapi_extra=UPLOAD_OPENAPI)
async def upload_file(request: Request, operator: str = Depends(can_manage)):
    return await receive_upload(request, operator)


@router.put("/uploads/{job_id}", status_code=202, openapi_extra=UPLOAD_OPENAPI)
async def replace_upload(job_id: str, request: Request, operator: str = Depends(can_manage)):
    return await receive_upload(request, operator, job_id)


async def receive_upload(request, operator, job_id=None):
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
        if job_id is not None:
            return await run_in_threadpool(enqueue_upload_version, job_id, title, extension, content, operator)
        return await run_in_threadpool(enqueue_upload, title, extension, content, operator)
    except SQLAlchemyError:
        raise HTTPException(503, "upload_unavailable") from None


def remove_uploads(operator, job_id=None):
    with engine.begin() as conn:
        lock_upload_source(conn)
        target = select(file_uploads.c.job_id, file_uploads.c.document_id)
        if job_id is not None:
            target = target.where(file_uploads.c.job_id == job_id)
        files = conn.execute(target).all()
        if not files and job_id is not None:
            raise HTTPException(404, "upload_not_found")
        selected = [row.job_id for row in files]
        locked = conn.scalars(select(jobs.c.id).where(
            jobs.c.id.in_(selected),
        ).order_by(jobs.c.id).with_for_update(skip_locked=True)).all()
        if len(locked) != len(selected):
            raise HTTPException(409, "upload_in_progress")

        document_ids = select(documents.c.id).where(documents.c.source_id == UPLOAD_SOURCE_ID)
        if job_id is not None:
            document_ids = document_ids.where(documents.c.id == files[0].document_id)
        purge_documents(conn, document_ids)
        conn.execute(delete(upload_replacements).where(upload_replacements.c.job_id.in_(selected)))
        conn.execute(delete(uploads).where(uploads.c.job_id.in_(selected)))
        conn.execute(delete(file_uploads).where(file_uploads.c.job_id.in_(selected)))
        conn.execute(delete(jobs).where(jobs.c.id.in_(selected)))
        details = {"source_id": UPLOAD_SOURCE_ID, "deleted": len(files)}
        if job_id is not None:
            details["document_id"] = files[0].document_id
        audit_admin_change(conn, operator, "delete_upload" if job_id is not None else "delete_all_uploads", details)
    return {"deleted": len(files)}


@router.delete("/uploads/{job_id}")
def delete_upload(job_id: str, operator: str = Depends(can_manage)):
    return remove_uploads(operator, job_id)


@router.delete("/uploads")
def delete_all_uploads(operator: str = Depends(can_manage)):
    return remove_uploads(operator)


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
            archived = select(uploads.c.job_id).union(select(upload_replacements.c.job_id))
            uploaded = jobs.c.id.startswith("upload-")
            missing = list(conn.scalars(select(jobs.c.id).where(
                uploaded, jobs.c.status == "published", jobs.c.id.not_in(archived),
                jobs.c.id.in_(select(file_uploads.c.job_id).join(
                    documents, documents.c.id == file_uploads.c.document_id,
                ).where(documents.c.published_version.is_not(None))),
            )))
            result = conn.execute(update(jobs).where(
                jobs.c.status != "disabled", ~uploaded | jobs.c.id.in_(archived),
            ).values(status="pending", attempts=0))
            requeued = result.rowcount
        conn.execute(audit.insert().values(
            request_id=str(uuid4()), user_id=operator, operation="save_mask_rule", status="allow",
            details={"rule_id": rule.id, "revision": revision + 1, "requeued": requeued,
                     "missing_originals": len(missing)},
        ))
    return {"revision": revision + 1, "requeued": requeued, "missing_originals": missing}


@router.post("/rules/test")
def test_mask(sample: MaskSample, response: Response, _operator: str = Depends(can_review)):
    if sample.rule is not None:
        check_rule(sample.rule)
    with engine.connect() as conn:
        _, overrides = read_config(conn)
    if sample.rule is not None:
        overrides = overrides | {sample.rule.id: sample.rule.model_dump()}
    events = []
    preview = MaskPreview(sample.text)
    try:
        with use_rules(rules_from(overrides), sample.scope):
            cleaned = mask(sample.text, events, "sample", preview=preview)
    except TimeoutError:
        raise HTTPException(422, "mask_timeout") from None
    response.headers["Cache-Control"] = "no-store"
    return {"text": cleaned, "matches": events, **preview.result()}


@router.get("/grants")
def access_matrix(_operator: str = Depends(can_review)):
    with engine.connect() as conn:
        subjects = conn.execute(select(
            principals.c.id, principals.c.kind, func.coalesce(access_groups.c.name, principals.c.id).label("name"),
        ).outerjoin(access_groups, access_groups.c.id == principals.c.id).where(
            principals.c.kind.in_(("agent", "group")),
        ).order_by(principals.c.id)).mappings()
        source_details = conn.execute(
            select(sources.c.id, sources.c.name, sources.c.kind).order_by(sources.c.id)
        ).mappings().all()
        return {
            "subjects": [dict(row) for row in subjects],
            "sources": [row["id"] for row in source_details],
            "source_details": [dict(row) for row in source_details],
            "grants": [dict(row) for row in conn.execute(grants.select()).mappings()],
        }


@router.put("/grants")
def update_grant(body: GrantChange, operator: str = Depends(can_change_policy)):
    with engine.begin() as conn:
        subject = conn.scalar(select(principals.c.id).where(
            principals.c.id == body.subject, principals.c.kind.in_(("agent", "group")),
        ).with_for_update(read=True))
        source = conn.scalar(select(sources.c.id).where(sources.c.id == body.source).with_for_update(read=True))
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



def last_version_publication(column):
    return select(func.max(column)).where(
        audit.c.request_id == versions.c.id, audit.c.operation.in_(("import", "restore_version")),
        audit.c.status == "published",
    ).correlate(versions).scalar_subquery()


@router.get("/catalog")
def knowledge_catalog(source_id: str = Query(max_length=128), _operator: str = Depends(can_manage)):
    current_version = versions.alias("current_version")
    latest_title = select(versions.c.title).where(versions.c.document_id == documents.c.id).order_by(
        last_version_publication(audit.c.id).desc().nulls_last(), versions.c.id,
    ).correlate(documents).limit(1).scalar_subquery()
    with engine.connect() as conn:
        _, overrides = read_config(conn)
        rows = conn.execute(select(
            documents.c.id, documents.c.published_version, documents.c.withdrawn,
            func.coalesce(current_version.c.title, latest_title).label("title"),
        ).select_from(documents.outerjoin(
            current_version, current_version.c.id == documents.c.published_version,
        )).where(documents.c.source_id == source_id)).mappings().all()
    try:
        with use_rules(rules_from(overrides), "delivery"):
            result = [
                {"id": row["id"], "title": mask(row["title"] or "Документ без сохранённой версии"),
                 "published": bool(row["published_version"]) and not row["withdrawn"]}
                for row in rows
            ]
    except TimeoutError:
        raise HTTPException(503, "mask_timeout") from None
    return sorted(result, key=lambda row: (row["title"].casefold(), row["id"]))


@router.get("/catalog/{document_id}")
def knowledge_document(document_id: UUID, operator: str = Depends(can_manage)):
    published_at = last_version_publication(audit.c.time).label("published_at")
    fragment_count = select(func.count()).select_from(chunks).where(
        chunks.c.version_id == versions.c.id,
    ).correlate(versions).scalar_subquery()
    with engine.connect() as conn:
        _, overrides = read_config(conn)
        doc = conn.execute(select(
            documents.c.id, documents.c.published_version, documents.c.withdrawn, documents.c.restricted,
            source_connections.c.enabled.label("source_enabled"),
        ).outerjoin(source_connections, source_connections.c.source_id == documents.c.source_id).where(
            documents.c.id == str(document_id),
        )).mappings().one_or_none()
        if doc is None:
            raise HTTPException(404, "document_unavailable")
        history = conn.execute(select(
            versions.c.id, versions.c.title, versions.c.source_url, versions.c.rules_version,
            published_at, fragment_count.label("fragment_count"),
        ).where(versions.c.document_id == doc["id"]).order_by(
            last_version_publication(audit.c.id).desc().nulls_last(), versions.c.id,
        )).mappings().all()
        current = next((row for row in history if row["id"] == doc["published_version"]), None)
        published = current is not None and not doc["withdrawn"]
        allowed = published and current["source_url"] and any(
            row["id"] == doc["id"] for row in visible_documents(conn, (INTERNAL_AGENT, operator))
        )
    rules = rules_from(overrides)
    current_rules = index_version(rules)
    try:
        with use_rules(rules, "delivery"):
            title = (current or history[0])["title"] if history else "Документ без сохранённой версии"
            source_url = mask(current["source_url"], location="citation_url") if allowed else None
            return {
                "id": doc["id"], "title": mask(title), "published": published, "restricted": doc["restricted"],
                "source_url": source_url if source_url and source_url.startswith("https://") and "[" not in source_url else None,
                "current_version_id": current["id"] if published else None,
                "versions": [
                    {"id": row["id"], "published_at": row["published_at"], "rules_version": row["rules_version"],
                     "fragment_count": row["fragment_count"],
                     "restorable": doc["source_enabled"] is not False and row["rules_version"] == current_rules
                     and row["fragment_count"] > 0}
                    for row in history
                ],
            }
    except TimeoutError:
        raise HTTPException(503, "mask_timeout") from None


class PublicationChange(BaseModel):
    version_id: UUID | None
    expected_version_id: UUID | None


@router.put("/catalog/{document_id}/publication")
def change_publication(document_id: UUID, body: PublicationChange, operator: str = Depends(can_manage)):
    key = str(document_id)
    version_id = str(body.version_id) if body.version_id else None
    expected = str(body.expected_version_id) if body.expected_version_id else None
    with engine.begin() as conn:
        _, overrides = read_config(conn, lock=True)
        doc = conn.execute(select(documents).where(documents.c.id == key).with_for_update()).mappings().one_or_none()
        if doc is None:
            raise HTTPException(404, "document_unavailable")
        if doc["published_version"] != expected:
            raise HTTPException(409, "publication_changed")
        if version_id is None:
            conn.execute(update(documents).where(documents.c.id == key).values(published_version=None, withdrawn=True))
            retired = select(versions.c.id).where(versions.c.document_id == key)
            conn.execute(insert(retired_index_versions).from_select(["version_id"], retired).on_conflict_do_nothing())
            audit_admin_change(conn, operator, "withdraw_document", {"document_id": key, "version_id": expected})
            return {"current_version_id": None}
        if version_id == expected and not doc["withdrawn"]:
            return {"current_version_id": version_id}
        enabled = conn.scalar(select(source_connections.c.enabled).where(
            source_connections.c.source_id == doc["source_id"],
        ))
        if enabled is False:
            raise HTTPException(409, "source_disabled")
        rules = conn.scalar(select(versions.c.rules_version).where(
            versions.c.id == version_id, versions.c.document_id == key,
        ))
        if rules is None:
            raise HTTPException(404, "version_unavailable")
        if rules != index_version(rules_from(overrides)):
            raise HTTPException(409, "version_rules_outdated")
        rows = [dict(row) for row in conn.execute(
            select(chunks).where(chunks.c.version_id == version_id),
        ).mappings()]
        if not rows:
            raise HTTPException(409, "version_empty")
        try:
            index().restore(rows)
        except Exception:
            raise HTTPException(503, "version_index_unavailable") from None
        conn.execute(update(documents).where(documents.c.id == key).values(
            published_version=version_id, withdrawn=False,
        ))
        conn.execute(audit.insert().values(
            request_id=version_id, user_id=operator, operation="restore_version", status="published",
            details={"source_id": doc["source_id"], "document_id": key, "previous_version_id": expected},
        ))
    return {"current_version_id": version_id}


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
            ).order_by(principals.c.id).with_for_update(read=True)))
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
    username: str = Field(pattern=f"^{USERNAME_PATTERN}$")
    password: str = Field(min_length=12, max_length=256)
    role: Literal["user", "platform_admin", "knowledge_owner", "security"] = "user"


class UserUpdate(BaseModel):
    username: str | None = Field(default=None, pattern=f"^{USERNAME_PATTERN}$")
    password: str | None = Field(default=None, min_length=12, max_length=256)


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


class AgentCreate(BaseModel):
    id: str = Field(pattern=f"^{USERNAME_PATTERN}$")


@router.get("/agents")
def list_agents(_operator: str = Depends(can_administer)):
    with engine.connect() as conn:
        agents = conn.execute(select(
            principals.c.id, principals.c.token_hash.is_not(None).label("has_key"),
        ).where(principals.c.kind == "agent").order_by(principals.c.id)).mappings()
        groups_by_agent: dict[str, list[str]] = {}
        for agent_id, group_id in conn.execute(select(chat_agent_groups).order_by(chat_agent_groups.c.group_id)):
            groups_by_agent.setdefault(agent_id, []).append(group_id)
        return [dict(agent, chat_groups=groups_by_agent.get(agent["id"], [])) for agent in agents]


@router.post("/agents", status_code=201)
def create_agent(body: AgentCreate, response: Response, operator: str = Depends(can_administer)):
    if body.id == INTERNAL_AGENT:
        raise HTTPException(409, "agent_id_reserved")
    key = secrets.token_urlsafe(32)
    with engine.begin() as conn:
        created = conn.scalar(insert(principals).values(
            id=body.id, kind="agent", token_hash=digest(key),
        ).on_conflict_do_nothing(index_elements=[principals.c.id]).returning(principals.c.id))
        if created is None:
            raise HTTPException(409, "agent_id_taken")
        audit_admin_change(conn, operator, "create_agent", {"agent_id": created})
    response.headers["Cache-Control"] = "no-store"
    return {"id": created, "api_key": key}


def change_agent_key(agent_id, operator, key, operation):
    if agent_id == INTERNAL_AGENT:
        raise HTTPException(409, "agent_id_reserved")
    with engine.begin() as conn:
        changed = conn.scalar(update(principals).where(
            principals.c.id == agent_id, principals.c.kind == "agent",
        ).values(token_hash=digest(key) if key else None).returning(principals.c.id))
        if changed is None:
            raise HTTPException(404, "agent_not_found")
        audit_admin_change(conn, operator, operation, {"agent_id": agent_id})


@router.post("/agents/{agent_id}/key")
def rotate_agent_key(agent_id: str, response: Response, operator: str = Depends(can_administer)):
    key = secrets.token_urlsafe(32)
    change_agent_key(agent_id, operator, key, "rotate_agent_key")
    response.headers["Cache-Control"] = "no-store"
    return {"id": agent_id, "api_key": key}


@router.delete("/agents/{agent_id}/key", status_code=204)
def revoke_agent_key(agent_id: str, operator: str = Depends(can_administer)):
    change_agent_key(agent_id, operator, None, "revoke_agent_key")


class AgentChatGrant(BaseModel):
    allowed: bool


@router.put("/agents/{agent_id}/chat-groups/{group_id}", status_code=204)
def set_agent_chat_grant(
    agent_id: str, group_id: str, body: AgentChatGrant, operator: str = Depends(can_administer),
):
    if agent_id == INTERNAL_AGENT:
        raise HTTPException(409, "agent_id_reserved")
    with engine.begin() as conn:
        agent = conn.scalar(select(principals.c.id).where(
            principals.c.id == agent_id, principals.c.kind == "agent",
        ).with_for_update())
        if agent is None:
            raise HTTPException(404, "agent_not_found")
        lock_group(conn, group_id)
        if body.allowed:
            conn.execute(insert(chat_agent_groups).values(
                agent_id=agent_id, group_id=group_id,
            ).on_conflict_do_nothing())
        else:
            conn.execute(delete(chat_agent_groups).where(
                chat_agent_groups.c.agent_id == agent_id, chat_agent_groups.c.group_id == group_id,
            ))
        audit_admin_change(conn, operator, "change_agent_chat_grant", {
            "agent_id": agent_id, "group_id": group_id, "allowed": body.allowed,
        })


@router.delete("/agents/{agent_id}", status_code=204)
def delete_agent(agent_id: str, operator: str = Depends(can_administer)):
    if agent_id == INTERNAL_AGENT:
        raise HTTPException(409, "agent_id_reserved")
    with engine.begin() as conn:
        agent = conn.scalar(select(principals.c.id).where(
            principals.c.id == agent_id, principals.c.kind == "agent",
        ).with_for_update())
        if agent is None:
            raise HTTPException(404, "agent_not_found")
        conn.execute(delete(chat_agent_groups).where(chat_agent_groups.c.agent_id == agent))
        conn.execute(delete(grants).where(grants.c.principal_id == agent))
        conn.execute(delete(document_grants).where(document_grants.c.principal_id == agent))
        conn.execute(delete(principals).where(principals.c.id == agent))
        audit_admin_change(conn, operator, "delete_agent", {"agent_id": agent})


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
    name = group_name(body)
    group_id = "group-" + uuid4().hex
    try:
        with engine.begin() as conn:
            conn.execute(principals.insert().values(id=group_id, kind="group"))
            conn.execute(access_groups.insert().values(id=group_id, name=name))
            audit_admin_change(conn, operator, "create_group", {"group_id": group_id})
    except IntegrityError:
        raise HTTPException(409, "group_already_exists") from None
    return {"id": group_id, "name": name, "member_count": 0}


def group_name(body):
    name = body.name.strip()
    if not name or not name.isprintable():
        raise HTTPException(422, "invalid_group_name")
    return name


@router.put("/groups/{group_id}")
def rename_group(group_id: str, body: GroupCreate, operator: str = Depends(can_administer)):
    name = group_name(body)
    try:
        with engine.begin() as conn:
            lock_group(conn, group_id)
            conn.execute(update(access_groups).where(access_groups.c.id == group_id).values(name=name))
            audit_admin_change(conn, operator, "rename_group", {"group_id": group_id})
    except IntegrityError:
        raise HTTPException(409, "group_already_exists") from None
    return {"id": group_id, "name": name}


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
            principals.c.id, principal_username.label("username"),
            func.coalesce(accounts.c.operator_role, "user").label("role"),
            group_members.c.group_id, accounts.c.principal_id.is_not(None).label("has_login"),
        ).outerjoin(accounts, accounts.c.principal_id == principals.c.id).outerjoin(
            group_members, group_members.c.user_id == principals.c.id,
        ).where(principals.c.kind == "user").order_by(principal_username)).mappings()]


@router.post("/users", status_code=201)
def create_user(body: UserCreate, operator: str = Depends(can_administer)):
    password_hash = hash_password(body.password)
    try:
        with engine.begin() as conn:
            lock_group(conn, body.group_id)
            check_username_available(conn, body.username)
            user_id = new_user_principal_id(conn, body.username)
            conn.execute(principals.insert().values(id=user_id, kind="user", username=body.username))
            conn.execute(accounts.insert().values(
                principal_id=user_id, password_hash=password_hash,
                operator_role=None if body.role == "user" else body.role,
            ))
            conn.execute(group_members.insert().values(user_id=user_id, group_id=body.group_id))
            audit_admin_change(conn, operator, "create_user", {
                "user_id": user_id, "group_id": body.group_id, "role": body.role,
            })
    except (IntegrityError, ValueError):
        raise HTTPException(409, "user_already_exists") from None
    return {"id": user_id, "username": body.username, "role": body.role, "group_id": body.group_id, "has_login": True}


def check_username_available(conn, username):
    if conn.scalar(select(principals.c.id).where(
        ((principals.c.kind == "user") & (principal_username == username))
        | ((principals.c.kind != "user") & (principals.c.id == username)),
    ).limit(1)) is not None:
        raise HTTPException(409, "user_already_exists")


@router.put("/users/{user_id}")
def update_user(user_id: str, body: UserUpdate, operator: str = Depends(can_administer)):
    password_hash = hash_password(body.password) if body.password is not None else None
    try:
        with engine.begin() as conn:
            previous = conn.scalar(select(principal_username).where(
                principals.c.id == user_id, principals.c.kind == "user",
            ).with_for_update())
            if previous is None:
                raise HTTPException(404, "user_not_found")
            username = body.username or previous
            renamed = username != previous
            if renamed:
                check_username_available(conn, username)
                conn.execute(update(principals).where(principals.c.id == user_id).values(username=username))
            if password_hash is not None:
                statement = insert(accounts).values(principal_id=user_id, password_hash=password_hash)
                conn.execute(statement.on_conflict_do_update(
                    index_elements=[accounts.c.principal_id], set_={"password_hash": password_hash},
                ))
                conn.execute(delete(sessions).where(sessions.c.principal_id == user_id))
            if renamed or password_hash is not None:
                audit_admin_change(conn, operator, "update_user", {
                    "user_id": user_id, "username_changed": renamed, "password_changed": password_hash is not None,
                })
    except IntegrityError:
        raise HTTPException(409, "user_already_exists") from None
    return {"id": user_id, "username": username, "reload_session": operator == user_id and (renamed or password_hash is not None)}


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
