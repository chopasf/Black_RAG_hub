"""REST entry points for the shared catalog and retrieval policy."""

import math
import os
import re
import time
from contextlib import contextmanager
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from hub.admin import router as admin_router
from hub.auth import reading_identities, router as auth_router
from hub.db import audit, chunks, engine, sources, versions, visible_documents
from hub.generation import ProviderFailure, generate
from hub.index import index
from hub.masking import mask, read_config, rules_from, use_rules

app = FastAPI(title="RAG Hub", version="0.1.0")
app.include_router(admin_router)
app.include_router(auth_router)
agent_key = APIKeyHeader(name="X-Agent-Key", auto_error=False)
user_token = HTTPBearer(auto_error=False)


class Query(BaseModel):
    query: str = Field(min_length=1, max_length=4000)
    limit: int = Field(default=5, ge=1, le=10)


class Hit(BaseModel):
    document_id: str
    version_id: str
    chunk_id: str
    text: str
    locator: str
    url: str
    score: float
    source_id: str
    source_url: str | None = None
    score_type: str = "cross_encoder"


class SearchResult(BaseModel):
    request_id: str
    hits: list[Hit]


class AnswerResult(BaseModel):
    request_id: str
    status: str
    answer: str
    citations: list[Hit]
    provider: str | None = None


class SourceResult(BaseModel):
    id: str
    name: str
    kind: str


class DocumentResult(BaseModel):
    document_id: str
    version_id: str
    title: str
    fragments: list[dict]


@app.middleware("http")
async def prevent_authenticated_response_caching(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/v1/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
def invalid_request(_request: Request, _error: RequestValidationError):
    return JSONResponse(status_code=422, content={"detail": "invalid_request"})


@app.get("/health")
def health():
    return {"status": "up"}


@contextmanager
def audited(operation, request, key, bearer):
    request_id = str(uuid4())
    start = time.monotonic()
    status = "allow"
    agent = user = None
    details = {"masking": []}
    try:
        with engine.connect() as conn:
            agent, user = reading_identities(conn, request, key, bearer)
        if not agent or not user:
            raise HTTPException(401, "invalid_credentials")
        with engine.connect() as conn:
            revision, overrides = read_config(conn)
        details["mask_rules_revision"] = revision
        with use_rules(rules_from(overrides), "delivery"):
            yield request_id, (agent, user), details
    except HTTPException as error:
        status = error.detail
        raise HTTPException(error.status_code, {"status": status, "request_id": request_id}) from None
    except (TimeoutError, SQLAlchemyError):
        status = "policy_or_masking_unavailable"
        raise HTTPException(503, {"status": status, "request_id": request_id}) from None
    except Exception:
        status = "retrieval_unavailable"
        raise HTTPException(503, {"status": status, "request_id": request_id}) from None
    finally:
        try:
            with engine.begin() as conn:
                conn.execute(audit.insert().values(
                    request_id=request_id, agent=agent, user_id=user, operation=operation,
                    status=details.get("outcome", status) if status == "allow" else status,
                    duration_ms=(time.monotonic() - start) * 1000, details=details,
                ))
        except SQLAlchemyError:
            raise HTTPException(503, {"status": "audit_unavailable", "request_id": request_id}) from None


def require_current_mask_rules(details):
    with engine.connect() as conn:
        revision, _ = read_config(conn)
    if revision != details["mask_rules_revision"]:
        raise HTTPException(503, "mask_rules_changed_retry")


def current(identities):
    with engine.connect() as conn:
        return {doc["published_version"]: doc for doc in visible_documents(conn, identities)}


def safe_rows(allowed, ids, events):
    if not allowed or not ids:
        return []
    with engine.connect() as conn:
        rows = conn.execute(select(chunks).where(
            chunks.c.id.in_(ids), chunks.c.version_id.in_(allowed),
        )).mappings().all()
    return [dict(row, text=mask(row["text"], events, "context")) for row in rows]


def active_hits(hits, identities):
    allowed = current(identities)
    return [hit for hit in hits if hit.version_id in allowed]


def retrieve(body, identities, details):
    events = details["masking"]
    query = mask(body.query, events, "query").strip()
    details["query"] = query
    allowed = current(identities)
    candidates = dict(index().candidates(query, allowed)) if query and allowed else {}
    allowed = current(identities)
    rows = safe_rows(allowed, candidates, events)
    source_urls = {}
    if rows:
        with engine.connect() as conn:
            source_urls = dict(conn.execute(select(versions.c.id, versions.c.source_url).where(
                versions.c.id.in_({row["version_id"] for row in rows}),
            )).tuples().all())
    task_ids = set(re.findall(r"\b[A-Z][A-Z0-9]+-\d+\b", query.upper()))
    if task_ids:
        rows = [
            row for row in rows
            if task_ids.intersection(re.findall(r"\b[A-Z][A-Z0-9]+-\d+\b", row["text"].upper()))
        ]
    score_type = "cross_encoder"
    if os.getenv("RERANKER", "bge") == "rrf":
        score_type = "rrf"
        ranked = sorted(((candidates[row["id"]], row) for row in rows), key=lambda hit: hit[0], reverse=True)
        minimum_score = 0.0
    else:
        ranked = index().rank(query, rows) if rows else []
        minimum_score = float(os.getenv("MIN_RERANK_SCORE", "0"))
    ranked = [(score, row) for score, row in ranked if math.isfinite(score) and score >= minimum_score]
    hits = []
    for score, row in ranked[:body.limit]:
        doc = allowed[row["version_id"]]
        raw_url = source_urls.get(row["version_id"])
        source_url = mask(raw_url, events, "citation_url") if raw_url else None
        hits.append(Hit(
            document_id=doc["id"], version_id=row["version_id"], chunk_id=row["id"],
            text=row["text"], locator=f"Строка {row['line']}",
            url=f"/v1/documents/{doc['id']}?version_id={row['version_id']}&chunk_id={row['id']}",
            score=score, score_type=score_type, source_id=doc["source_id"], source_url=source_url if source_url and "[" not in source_url else None,
        ))
    return query, active_hits(hits, identities)


def record_hits(details, hits):
    details["hits"] = [
        {"source_id": hit.source_id, "version_id": hit.version_id, "chunk_id": hit.chunk_id, "score": hit.score}
        for hit in hits
    ]


@app.post("/v1/search", response_model=SearchResult)
def search(body: Query, request: Request, key: str = Depends(agent_key), bearer: HTTPAuthorizationCredentials = Depends(user_token)):
    with audited("search", request, key, bearer) as (request_id, identities, details):
        _, hits = retrieve(body, identities, details)
        record_hits(details, hits)
        require_current_mask_rules(details)
        return SearchResult(request_id=request_id, hits=hits)


@app.post("/v1/answer", response_model=AnswerResult)
def answer(body: Query, request: Request, key: str = Depends(agent_key), bearer: HTTPAuthorizationCredentials = Depends(user_token)):
    with audited("answer", request, key, bearer) as (request_id, identities, details):
        query, hits = retrieve(body, identities, details)
        hits = active_hits(hits, identities)
        record_hits(details, hits)
        if hits:
            require_current_mask_rules(details)
            try:
                completion, usage = generate(query, hits)
            except ProviderFailure as error:
                details["provider_error"] = error.reason
                if error.upstream_status is not None:
                    details["upstream_status"] = error.upstream_status
                raise HTTPException(502, "provider_error") from None
            except Exception:
                raise HTTPException(502, "provider_error") from None
            require_current_mask_rules(details)
            details.update(usage)
            by_id = {hit.chunk_id: hit for hit in hits}
            cited = list(dict.fromkeys(completion.chunk_ids))
            if cited and all(item in by_id for item in cited) and completion.answer.strip():
                cleaned = mask(completion.answer, details["masking"], "answer").strip()
                still_allowed = active_hits(hits, identities)
                if cleaned and len(still_allowed) == len(hits):
                    details["citations"] = cited
                    return AnswerResult(
                        request_id=request_id, status="ok", answer=cleaned,
                        citations=[by_id[item] for item in cited], provider=usage["model"],
                    )
        details["outcome"] = "insufficient_evidence"
        return AnswerResult(
            request_id=request_id, status="insufficient_evidence",
            answer="Недостаточно подтверждений в доступных документах.", citations=[],
            provider=details.get("model"),
        )


@app.get("/v1/sources", response_model=list[SourceResult])
def source_list(request: Request, key: str = Depends(agent_key), bearer: HTTPAuthorizationCredentials = Depends(user_token)):
    with audited("sources", request, key, bearer) as (_, identities, details):
        source_ids = {doc["source_id"] for doc in current(identities).values()}
        with engine.connect() as conn:
            rows = conn.execute(select(sources).where(sources.c.id.in_(source_ids))).mappings().all()
        current_ids = {doc["source_id"] for doc in current(identities).values()}
        require_current_mask_rules(details)
        return [SourceResult(
            id=row["id"], name=mask(row["name"], details["masking"], "source"), kind=row["kind"],
        ) for row in rows if row["id"] in current_ids]


@app.get("/v1/documents/{document_id}", response_model=DocumentResult)
def document(
    request: Request,
    document_id: UUID, version_id: UUID | None = None, chunk_id: UUID | None = None,
    key: str = Depends(agent_key), bearer: HTTPAuthorizationCredentials = Depends(user_token),
):
    with audited("document", request, key, bearer) as (_, identities, details):
        allowed = current(identities)
        version = next((v for v, doc in allowed.items() if doc["id"] == str(document_id)), None)
        if version is None or (version_id is not None and version != str(version_id)):
            raise HTTPException(404, "document_unavailable")
        with engine.connect() as conn:
            title = conn.execute(select(versions.c.title).where(versions.c.id == version)).scalar_one()
            statement = select(chunks).where(chunks.c.version_id == version)
            if chunk_id is not None:
                statement = statement.where(chunks.c.id == str(chunk_id))
            rows = conn.execute(statement.order_by(chunks.c.line, chunks.c.id)).mappings().all()
        if chunk_id is not None and not rows:
            raise HTTPException(404, "document_unavailable")
        events = details["masking"]
        result = DocumentResult(
            document_id=str(document_id), version_id=version, title=mask(title, events, "title"),
            fragments=[
                {"chunk_id": row["id"], "text": mask(row["text"], events, "document"), "line": row["line"]}
                for row in rows
            ],
        )
        if version not in current(identities):
            raise HTTPException(404, "document_unavailable")
        require_current_mask_rules(details)
        details["version_id"] = version
        details["chunk_ids"] = [row["id"] for row in rows]
        return result
