"""Administrative operations use separate principals from document readers."""

import hashlib
import os
import re
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from hub.db import audit, engine, grants, jobs, principals, source_configs, sources
from hub.masking import RULES, mask

router = APIRouter(prefix="/v1/admin", tags=["Administration"])
operator_key = APIKeyHeader(name="X-Operator-Key", auto_error=False)
SUPPORTED_UPLOADS = {".txt", ".md", ".pdf", ".docx", ".html"}
MAX_UPLOAD_FILES = 10
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_TOTAL_UPLOAD_BYTES = 50 * 1024 * 1024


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


class GoogleFolderRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


def google_folder_id(value):
    value = value.strip()
    if re.fullmatch(r"[A-Za-z0-9_-]+", value):
        return value
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or parsed.hostname != "drive.google.com"
        or parsed.username or parsed.password
    ):
        raise HTTPException(422, "invalid_google_folder_url")
    match = re.fullmatch(r"/drive/(?:u/\d+/)?folders/([A-Za-z0-9_-]+)/?", parsed.path)
    if not match:
        raise HTTPException(422, "invalid_google_folder_url")
    return match.group(1)


def create_source(conn, source_id, name, kind, config):
    conn.execute(sources.insert().values(id=source_id, name=name, kind=kind))
    conn.execute(source_configs.insert().values(source_id=source_id, config=config))
    conn.execute(jobs.insert().values(id=source_id, status="pending", attempts=0))


@router.get("/sources")
def sync_status(_operator: str = Depends(can_manage)):
    with engine.connect() as conn:
        return [dict(row) for row in conn.execute(
            select(sources.c.id, sources.c.name, sources.c.kind, jobs.c.status, jobs.c.attempts)
            .outerjoin(jobs, jobs.c.id == sources.c.id).order_by(sources.c.id)
        ).mappings()]


@router.post("/files", status_code=202)
async def upload_files(
    files: list[UploadFile] = File(...), _operator: str = Depends(can_manage),
):
    if not files or len(files) > MAX_UPLOAD_FILES:
        raise HTTPException(413, "invalid_upload_count")

    prepared = []
    for upload in files:
        original_name = (upload.filename or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
        suffix = Path(original_name).suffix.lower()
        if not original_name or len(original_name) > 255 or suffix not in SUPPORTED_UPLOADS:
            raise HTTPException(415, "unsupported_file")
        if any(ord(char) < 32 for char in original_name):
            raise HTTPException(422, "invalid_filename")
        masking_events = []
        try:
            safe_stem = mask(Path(original_name).stem, masking_events, "upload_filename")
        except TimeoutError:
            raise HTTPException(422, "mask_timeout") from None
        title = f"{safe_stem}{suffix}"
        prepared.append((upload, title, suffix, masking_events))

    upload_dir = Path(os.getenv("RAG_UPLOAD_DIR", "/data/uploads"))
    try:
        upload_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise HTTPException(503, "upload_storage_unavailable") from None
    stored = []
    written_paths = []
    total_bytes = 0
    try:
        for upload, title, suffix, masking_events in prepared:
            stored_name = f"{uuid4().hex}{suffix}"
            path = upload_dir / stored_name
            written_paths.append(path)
            file_bytes = 0
            with path.open("xb") as target:
                while block := await upload.read(1024 * 1024):
                    file_bytes += len(block)
                    total_bytes += len(block)
                    if file_bytes > MAX_UPLOAD_BYTES or total_bytes > MAX_TOTAL_UPLOAD_BYTES:
                        raise HTTPException(413, "upload_too_large")
                    target.write(block)
            stored.append((path, stored_name, title, masking_events))
    except Exception:
        for path in written_paths:
            path.unlink(missing_ok=True)
        raise

    sources_created = []
    try:
        with engine.begin() as conn:
            for _path, stored_name, title, masking_events in stored:
                source_id = str(uuid4())
                create_source(
                    conn, source_id, title, "file",
                    {"type": "uploaded_file", "stored_name": stored_name, "title": title},
                )
                conn.execute(audit.insert().values(
                    request_id=str(uuid4()), user_id=_operator, operation="source_upload",
                    status="queued",
                    details={"source_id": source_id, "masking": masking_events},
                ))
                sources_created.append({"id": source_id, "name": title, "status": "pending"})
    except SQLAlchemyError:
        for path, _stored_name, _title, _masking_events in stored:
            path.unlink(missing_ok=True)
        raise HTTPException(503, "catalog_unavailable") from None
    return {"sources": sources_created}


@router.post("/google-folders", status_code=202)
def add_google_folder(body: GoogleFolderRequest, operator: str = Depends(can_manage)):
    folder_id = google_folder_id(body.url)
    source_id = str(uuid4())
    with engine.begin() as conn:
        create_source(
            conn, source_id, f"Google Drive folder {folder_id}", "google_docs",
            {"type": "google_folder", "folder_id": folder_id},
        )
        conn.execute(audit.insert().values(
            request_id=str(uuid4()), user_id=operator, operation="source_connect",
            status="queued", details={"source_id": source_id, "kind": "google_docs"},
        ))
    return {"id": source_id, "status": "pending"}


@router.post("/sources/{source_id}/sync", status_code=202)
def requeue_source(source_id: str, operator: str = Depends(can_manage)):
    with engine.begin() as conn:
        exists = conn.scalar(select(sources.c.id).where(sources.c.id == source_id))
        if exists is None:
            raise HTTPException(404, "unknown_source")
        conn.execute(update(jobs).where(jobs.c.id == source_id).values(status="pending", attempts=0))
        conn.execute(audit.insert().values(
            request_id=str(uuid4()), user_id=operator, operation="source_sync",
            status="queued", details={"source_id": source_id},
        ))
    return {"id": source_id, "status": "pending"}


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
