"""REST entry points for the shared catalog and retrieval policy."""

import math
import os
import re
import time
from contextlib import contextmanager
from typing import Literal
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from hub.admin import router as admin_router
from hub.auth import INTERNAL_AGENT, reading_identities, require_chat_agent, router as auth_router
from hub.db import accounts, answer_feedback, audit, chunks, documents, engine, sources, versions, visible_documents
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
    details = {"masking": [], "client": "agent_api" if key or bearer else "web"}
    try:
        with engine.connect() as conn:
            agent, user = reading_identities(conn, request, key, bearer)
            if agent:
                details["client_id"] = agent if details["client"] == "agent_api" else "built_in_chat"
            if user:
                details["role"] = conn.scalar(select(accounts.c.operator_role).where(
                    accounts.c.principal_id == user,
                )) or "user"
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
            if status == "chat_agent_unavailable":
                details["policy"] = {
                    "decision": "deny", "reason": status, "rule": "chat_agent_group_assignment",
                }
            elif "policy" not in details:
                denied = status in {"invalid_credentials", "login_required", "invalid_csrf_token"}
                details["policy"] = {
                    "decision": "deny" if denied else ("allow" if agent and user else "undetermined"),
                    "reason": status if denied else "authenticated_request",
                    "rule": "agent_and_user_credentials",
                }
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


def recheck_chat_access(conn, identities, details):
    agent, user = identities
    if details["client"] == "web" and agent != INTERNAL_AGENT:
        require_chat_agent(conn, user, agent)


def current(identities, details):
    with engine.connect() as conn:
        recheck_chat_access(conn, identities, details)
        return {doc["published_version"]: doc for doc in visible_documents(conn, identities)}


def safe_rows(allowed, ids, events):
    if not allowed or not ids:
        return []
    with engine.connect() as conn:
        rows = conn.execute(select(chunks).where(
            chunks.c.id.in_(ids), chunks.c.version_id.in_(allowed),
        )).mappings().all()
    return [dict(row, text=mask(row["text"], events, "context")) for row in rows]


def active_hits(hits, identities, details):
    allowed = current(identities, details)
    return [hit for hit in hits if hit.version_id in allowed]


def retrieve(body, identities, details):
    events = details["masking"]
    query = mask(body.query, events, "query").strip()
    details["query"] = query
    allowed = current(identities, details)
    candidates = dict(index().candidates(query, allowed)) if query and allowed else {}
    details["policy"] = {
        "decision": "allow" if allowed else "deny",
        "reason": "visible_documents" if allowed else "no_visible_documents",
        "rule": "agent_and_group_source_and_document_acl",
        "allowed_versions": len(allowed),
    }
    allowed = current(identities, details)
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
    details["retrieval"] = {
        "strategy": "bm25+dense+rrf", "rerank": "bge" if score_type == "cross_encoder" else None,
        "candidates": len(candidates), "after_acl_and_task_filter": len(rows),
        "after_threshold": len(ranked), "score_type": score_type,
    }
    details["rrf_scores"] = {row["id"]: candidates[row["id"]] for _, row in ranked[:body.limit]}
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
    return query, active_hits(hits, identities, details)


def record_hits(details, hits):
    rrf_scores = details.pop("rrf_scores", {})
    details["hits"] = [
        {"source_id": hit.source_id, "document_id": hit.document_id, "version_id": hit.version_id,
         "chunk_id": hit.chunk_id, "score": hit.score, "score_type": hit.score_type,
         "rrf_score": rrf_scores.get(hit.chunk_id)}
        for hit in hits
    ]


@app.post("/v1/search", response_model=SearchResult)
def search(body: Query, request: Request, key: str = Depends(agent_key), bearer: HTTPAuthorizationCredentials = Depends(user_token)):
    with audited("search", request, key, bearer) as (request_id, identities, details):
        _, hits = retrieve(body, identities, details)
        record_hits(details, hits)
        require_current_mask_rules(details)
        return SearchResult(request_id=request_id, hits=hits)


def revoked_previous_citations(query, identities, details):
    agent, user = identities
    with engine.connect() as conn:
        recheck_chat_access(conn, identities, details)
        previous = conn.scalar(select(audit.c.details).where(
            audit.c.operation == "answer", audit.c.status == "allow",
            audit.c.agent == agent, audit.c.user_id == user,
            audit.c.details["query"].as_string() == query,
        ).order_by(audit.c.id.desc()).limit(1))
        if not previous:
            return False

        cited = set(previous.get("citations", []))
        cited_versions = {
            hit["version_id"] for hit in previous.get("hits", [])
            if hit.get("chunk_id") in cited and hit.get("version_id")
        }
        if not cited_versions:
            return False
        # Diagnose revocation only for versions already cited to this reader.
        published = set(conn.scalars(select(documents.c.published_version).where(
            documents.c.published_version.in_(cited_versions), documents.c.withdrawn.is_(False),
        )))
        if not published:
            return False
        visible = {doc["published_version"] for doc in visible_documents(conn, identities)}
        return bool(published - visible)


@app.post("/v1/answer", response_model=AnswerResult)
def answer(body: Query, request: Request, key: str = Depends(agent_key), bearer: HTTPAuthorizationCredentials = Depends(user_token)):
    with audited("answer", request, key, bearer) as (request_id, identities, details):
        query, hits = retrieve(body, identities, details)
        hits = active_hits(hits, identities, details)
        record_hits(details, hits)
        if not query:
            reason = "empty_query_after_masking"
            message = "После обработки в вопросе не осталось текста для поиска. Переформулируйте вопрос."
        elif not details["policy"]["allowed_versions"]:
            reason = "no_visible_documents"
            message = (
                "Для выбранного агента и вашей группы нет доступных опубликованных документов. "
                "Выберите другого агента или уточните права у администратора."
            )
        elif not hits:
            reason = "no_matching_fragments"
            message = (
                "В доступных документах не найдено подходящих фрагментов. "
                "Попробуйте указать название документа, сервиса или точный номер задачи."
            )
        else:
            reason = "unconfirmed_answer"
            message = (
                "В доступных документах не удалось подтвердить ответ цитатами. "
                "Попробуйте уточнить вопрос."
            )
            require_current_mask_rules(details)
            started = time.monotonic()
            try:
                completion, usage = generate(query, hits)
            except ProviderFailure as error:
                details["provider_error"] = error.reason
                if error.upstream_status is not None:
                    details["upstream_status"] = error.upstream_status
                raise HTTPException(502, "provider_error") from None
            except Exception:
                raise HTTPException(502, "provider_error") from None
            finally:
                details["generation_ms"] = round((time.monotonic() - started) * 1000, 2)
            require_current_mask_rules(details)
            details.update(usage)
            by_id = {hit.chunk_id: hit for hit in hits}
            cited = list(dict.fromkeys(completion.chunk_ids))
            if cited and all(item in by_id for item in cited) and completion.answer.strip():
                cleaned = mask(completion.answer, details["masking"], "answer").strip()
                still_allowed = active_hits(hits, identities, details)
                if len(still_allowed) != len(hits):
                    reason = "context_changed"
                    message = "Доступность документов изменилась во время запроса. Повторите вопрос."
                elif cleaned:
                    details["citations"] = cited
                    return AnswerResult(
                        request_id=request_id, status="ok", answer=cleaned,
                        citations=[by_id[item] for item in cited], provider=usage["model"],
                    )
        if query and reason != "context_changed" and revoked_previous_citations(query, identities, details):
            reason = "previous_citation_access_revoked"
            message = (
                "Недостаточно прав на материалы, использованные в предыдущем ответе на этот вопрос. "
                "Выберите другого агента или уточните права у администратора."
            )
        details["outcome"] = "insufficient_evidence"
        details["outcome_reason"] = reason
        return AnswerResult(
            request_id=request_id, status="insufficient_evidence",
            answer=message, citations=[],
            provider=details.get("model"),
        )


@app.get("/v1/sources", response_model=list[SourceResult])
def source_list(request: Request, key: str = Depends(agent_key), bearer: HTTPAuthorizationCredentials = Depends(user_token)):
    with audited("sources", request, key, bearer) as (_, identities, details):
        source_ids = {doc["source_id"] for doc in current(identities, details).values()}
        with engine.connect() as conn:
            rows = conn.execute(select(sources).where(sources.c.id.in_(source_ids))).mappings().all()
        current_ids = {doc["source_id"] for doc in current(identities, details).values()}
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
        details["document_id"] = str(document_id)
        allowed = current(identities, details)
        version = next((v for v, doc in allowed.items() if doc["id"] == str(document_id)), None)
        if version is None:
            with engine.connect() as conn:
                published = conn.scalar(select(documents.c.published_version).where(documents.c.id == str(document_id)))
            details["policy"] = {
                "decision": "deny" if published else "allow",
                "reason": "document_forbidden" if published else "document_not_published",
                "rule": "agent_and_group_source_and_document_acl",
            }
            raise HTTPException(404, "document_unavailable")
        if version_id is not None and version != str(version_id):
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
        if version not in current(identities, details):
            details["policy"] = {"decision": "deny", "reason": "access_changed",
                                 "rule": "agent_and_group_source_and_document_acl"}
            raise HTTPException(404, "document_unavailable")
        require_current_mask_rules(details)
        details["policy"] = {"decision": "allow", "reason": "document_visible",
                             "rule": "agent_and_group_source_and_document_acl"}
        details["source_id"] = allowed[version]["source_id"]
        details["version_id"] = version
        details["chunk_ids"] = [row["id"] for row in rows]
        return result


class FeedbackInput(BaseModel):
    helpful: bool
    comment: str = Field(default="", max_length=1000)


@app.put("/v1/answers/{answer_id}/feedback")
def rate_answer(
    answer_id: UUID, body: FeedbackInput, request: Request,
    key: str = Depends(agent_key), bearer: HTTPAuthorizationCredentials = Depends(user_token),
):
    with audited("feedback", request, key, bearer) as (_, identities, details):
        comment = mask(body.comment.strip(), details["masking"], "feedback")
        require_current_mask_rules(details)
        with engine.begin() as conn:
            recheck_chat_access(conn, identities, details)
            event_id = conn.scalar(select(audit.c.id).where(
                audit.c.request_id == str(answer_id), audit.c.operation == "answer",
                audit.c.user_id == identities[1], audit.c.agent == identities[0],
                audit.c.status.in_(("allow", "insufficient_evidence")),
            ))
            if event_id is None:
                raise HTTPException(404, "answer_unavailable")
            statement = insert(answer_feedback).values(audit_id=event_id, helpful=body.helpful, comment=comment)
            conn.execute(statement.on_conflict_do_update(
                index_elements=[answer_feedback.c.audit_id],
                set_={"helpful": body.helpful, "comment": comment, "updated_at": func.now()},
            ))
        details.update({"answer_id": str(answer_id), "helpful": body.helpful})
        return {"helpful": body.helpful}
