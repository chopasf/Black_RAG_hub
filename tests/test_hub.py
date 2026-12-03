import asyncio
import json
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from qdrant_client import QdrantClient, models
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from hub import admin, api, worker
from hub.connectors import github_documents
from hub.db import audit, grants, metadata
from hub.generation import Completion
from hub.index import COLLECTION, SearchIndex
from hub import masking
from hub.masking import mask


def test_masking_and_timeout(monkeypatch):
    events = []
    cleaned = mask("atlas@example.invalid https://example.invalid/?token=synthetic_secret", events)
    assert cleaned == "[EMAIL] [TOKEN_URL]"
    assert {event["rule_id"] for event in events} == {"EMAIL", "TOKEN_URL"}

    class BrokenPattern:
        def sub(self, *args, **kwargs):
            raise TimeoutError

    monkeypatch.setattr(masking, "compile_pattern", lambda *_: BrokenPattern())
    with pytest.raises(TimeoutError):
        mask("sensitive")


def test_github_transport_and_incomplete_tree():
    fixture = json.loads(Path("fixtures/github.json").read_text())

    def transport(request):
        if "/commits/" in request.url.path:
            return httpx.Response(200, json={"sha": fixture["commit"]})
        if "/git/trees/" in request.url.path:
            return httpx.Response(200, json=fixture["tree"])
        path = request.url.path.split("/contents/")[1]
        assert request.url.params["ref"] == fixture["commit"]
        return httpx.Response(200, text=fixture["files"][path])

    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        records = github_documents(client, "synthetic/atlas", "main", "")
        assert [doc.title for doc in records] == ["README.md", "docs/adr/001.md"]
        fixture["tree"]["truncated"] = True
        with pytest.raises(ValueError, match="incomplete_github_tree"):
            github_documents(client, "synthetic/atlas", "main", "")


def test_hybrid_filters():
    class Encoder:
        def encode(self, *_args, **_kwargs):
            import numpy as np
            return np.array([1.0] + [0.0] * 383)

    store = SearchIndex()
    store.client = QdrantClient(":memory:")
    store.encoder = Encoder()
    store.initialize()
    ids = {version: str(uuid4()) for version in ("open", "closed")}
    store.client.upsert(COLLECTION, [
        models.PointStruct(id=point, vector={"dense": [1.0] + [0.0] * 383},
                           payload={"text": "Atlas OPS-104", "version_id": version})
        for version, point in ids.items()
    ])
    assert list(dict(store.candidates("Atlas OPS-104", {"open"}))) == [ids["open"]]
    assert store.candidates("Atlas OPS-104", set()) == []


@pytest.fixture
def scenario(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    metadata.create_all(engine)
    monkeypatch.setattr(api, "engine", engine)
    monkeypatch.setattr(admin, "engine", engine)
    monkeypatch.setattr(worker, "engine", engine)

    class Index(SearchIndex):
        def __init__(self):
            self.client = QdrantClient(":memory:")
            self.initialize()

        @property
        def encoder(self):
            import numpy as np

            class Encoder:
                def encode(self, texts, **_kwargs):
                    vector = [1.0] + [0.0] * 383
                    return np.array(vector if isinstance(texts, str) else [vector for _ in texts])

            return Encoder()

        @property
        def indexed(self):
            return [
                point.payload
                for point in self.client.scroll(COLLECTION, limit=100, with_payload=True)[0]
            ]

        def rank(self, query, rows):
            return [(1.0, row) for row in rows if query.split()[0].lower() in row["text"].lower()]

    index = Index()
    monkeypatch.setattr(api, "index", lambda: index)
    monkeypatch.setattr(worker, "index", lambda: index)
    worker.seed()
    assert worker.run_job({"operations", "internal"})
    assert worker.run_job({"operations", "internal"})
    class Client:
        def request(self, method, url, **kwargs):
            async def send():
                transport = httpx.ASGITransport(app=api.app)
                async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                    return await client.request(method, url, **kwargs)

            return asyncio.run(send())

        def get(self, url, **kwargs):
            return self.request("GET", url, **kwargs)

        def post(self, url, **kwargs):
            return self.request("POST", url, **kwargs)

    yield Client(), engine, index
    engine.dispose()
    index.client.close()


def auth(user):
    return {"X-Agent-Key": "demo-agent-local", "Authorization": f"Bearer demo-{user}-local"}


def test_file_answer_citation_and_live_revocation(scenario):
    client, engine, index = scenario
    assert "atlas.operator@example.invalid" not in repr(index.indexed)
    assert "synthetic_key_demo_only_2026" not in repr(index.indexed)

    response = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-208"})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok" and data["provider"] == "mock"
    assert "[API_KEY]" in data["answer"]
    url = data["citations"][0]["url"]
    assert client.get(url, headers=auth("alice")).status_code == 200
    assert client.get(url, headers=auth("bob")).status_code == 404
    assert client.get(url, headers=auth("fake")).status_code == 401
    assert [item["id"] for item in client.get("/v1/sources", headers=auth("bob")).json()] == ["operations"]
    assert client.post("/v1/answer", headers=auth("bob"), json={"query": "OPS-208"}).json()["status"] == "insufficient_evidence"

    with engine.begin() as conn:
        conn.execute(grants.delete().where(grants.c.principal_id == "agent", grants.c.source_id == "internal"))
        assert "synthetic_key_demo_only_2026" not in repr(conn.execute(audit.select()).all())
    assert client.get(url, headers=auth("alice")).status_code == 404


def test_invalid_citation_and_provider_error(scenario, monkeypatch):
    client, _, _ = scenario
    monkeypatch.setattr(api, "generate", lambda *_: (
        Completion(answer="forged", chunk_ids=["outside-context"]), {"model": "mock"},
    ))
    response = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-104"})
    assert response.json()["status"] == "insufficient_evidence"

    def failure(*_):
        raise RuntimeError("sensitive provider response")

    monkeypatch.setattr(api, "generate", failure)
    response = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-104"})
    assert response.status_code == 502
    assert response.json()["detail"]["status"] == "provider_error"


def test_google_export_transport(monkeypatch):
    from hub import imports

    monkeypatch.setattr(imports, "normalize", lambda body, kind: body)
    records = imports.google_snapshot()
    assert len(records) == 1
    assert "<table>" in records[0].body
    assert records[0].external_id == "synthetic-atlas"


def test_reimport_is_idempotent_and_retries_after_failed_write(scenario, monkeypatch):
    from sqlalchemy import select, update

    from hub.connectors import ImportedDocument
    from hub.db import documents, jobs

    client, engine, store = scenario
    with engine.begin() as conn:
        conn.execute(update(jobs).where(jobs.c.id == "operations").values(status="pending"))
    count = len(store.indexed)
    assert worker.run_job({"operations"})
    assert len(store.indexed) == count

    revised = ImportedDocument("operations.txt", "operations.txt", "revision-2", "OPS-104: резерв Atlas-3")
    monkeypatch.setattr(worker, "snapshot", lambda _: [revised])
    put = store.put

    def partially_failed(rows):
        put(rows)
        raise RuntimeError("index write failed")

    with engine.begin() as conn:
        conn.execute(update(jobs).where(jobs.c.id == "operations").values(status="pending", attempts=0))
        old_version = conn.scalar(select(documents.c.published_version).where(documents.c.source_id == "operations"))
    monkeypatch.setattr(store, "put", partially_failed)
    assert worker.run_job({"operations"})
    with engine.begin() as conn:
        assert conn.scalar(select(documents.c.published_version).where(documents.c.source_id == "operations")) == old_version

    monkeypatch.setattr(store, "put", put)
    assert worker.run_job({"operations"})
    result = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-104"}).json()
    assert "Atlas-3" in result["answer"]
    assert result["citations"][0]["version_id"] != old_version


def test_gigachat_sdk_contract(monkeypatch):
    from types import SimpleNamespace

    import gigachat

    from hub.generation import generate

    monkeypatch.setenv("GENERATOR", "gigachat")
    monkeypatch.setenv("GIGACHAT_CREDENTIALS", "c3ludGhldGlj")
    monkeypatch.setenv("GIGACHAT_SCOPE", "GIGACHAT_API_PERS")

    class Client:
        def __init__(self, **options):
            assert options["credentials"] == "c3ludGhldGlj"
            assert options["scope"] == "GIGACHAT_API_PERS"
            assert options["verify_ssl_certs"] is True

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def chat(self, request):
            body = json.loads(request.messages[-1].content)
            assert body["excerpts"] == [{"id": "chunk", "text": "Atlas: [EMAIL]"}]
            completion = SimpleNamespace(content='{"answer":"Atlas","chunk_ids":["chunk"]}')
            return SimpleNamespace(model="GigaChat", usage=None, choices=[SimpleNamespace(message=completion)])

    monkeypatch.setattr(gigachat, "GigaChat", Client)
    result, metadata = generate("Atlas", [SimpleNamespace(chunk_id="chunk", text="Atlas: [EMAIL]")])
    assert result.chunk_ids == ["chunk"]
    assert metadata["model"] == "GigaChat"


def test_unpublish_closes_access_before_index_cleanup(scenario, monkeypatch):
    client, _, index = scenario
    citation = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-208"}).json()["citations"][0]
    remove = index.remove_versions

    def fail(_):
        raise RuntimeError("index cleanup failed")

    monkeypatch.setattr(index, "remove_versions", fail)
    with pytest.raises(RuntimeError, match="index cleanup failed"):
        worker.unpublish(citation["document_id"])
    assert client.get(citation["url"], headers=auth("alice")).status_code == 404
    monkeypatch.setattr(index, "remove_versions", remove)
    worker.unpublish(citation["document_id"])
    assert all(row["version_id"] != citation["version_id"] for row in index.indexed)

def test_operator_masking_and_grant_management(scenario, monkeypatch):
    client, engine, _ = scenario
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-operator-test-key")
    worker.seed()
    headers = {"X-Operator-Key": "synthetic-operator-test-key"}
    sample = "secret.sample@example.invalid"
    assert client.post("/v1/admin/rules/test", headers=auth("alice"), json={"text": sample}).status_code == 401
    result = client.post("/v1/admin/rules/test", headers=headers, json={"text": sample})
    assert result.json()["text"] == "[EMAIL]"
    assert sample not in repr(client.get("/v1/admin/audit", headers=headers).json())
    assert client.request("PUT", "/v1/admin/grants", headers=headers, json={
        "subject": "alice", "source": "internal", "allowed": False,
    }).status_code == 200
    worker.seed()
    assert client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-208"}).json()["status"] == "insufficient_evidence"
    assert client.get("/v1/sources", headers={
        "X-Agent-Key": headers["X-Operator-Key"], "Authorization": "Bearer demo-alice-local",
    }).status_code == 401
    with engine.begin() as conn:
        assert sample not in repr(conn.execute(audit.select()).all())


def test_clean_provider_context_and_output(scenario, monkeypatch):
    client, _, _ = scenario

    def fake_provider(question, hits):
        assert "requester@example.invalid" not in question
        assert "[EMAIL]" in question
        assert all("synthetic_key_demo_only_2026" not in hit.text for hit in hits)
        return Completion(answer="Ответ output@example.invalid", chunk_ids=[hits[0].chunk_id]), {"model": "mock"}

    monkeypatch.setattr(api, "generate", fake_provider)
    reply = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-208 requester@example.invalid"})
    assert reply.json()["status"] == "ok"
    assert reply.json()["answer"] == "Ответ [EMAIL]"


def test_mcp_stdio_exposes_the_rest_operations():
    import sys

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def verify():
        command = StdioServerParameters(command=sys.executable, args=["-m", "hub.mcp_server"])
        async with stdio_client(command) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.list_tools()
                assert {tool.name for tool in result.tools} == {
                    "search", "answer", "get_document", "list_sources",
                }

    asyncio.run(asyncio.wait_for(verify(), timeout=12))


def test_rrf_mode_uses_qdrant_scores_without_bge(scenario, monkeypatch):
    client, _, store = scenario
    monkeypatch.setenv("RERANKER", "rrf")

    def unexpected_rank(*_):
        pytest.fail("RRF mode must not load the cross-encoder")

    monkeypatch.setattr(store, "rank", unexpected_rank)
    query = {"query": "OPS-208"}
    result = client.post("/v1/search", headers=auth("alice"), json=query)
    assert result.status_code == 200
    hits = result.json()["hits"]
    assert hits and hits[0]["score_type"] == "rrf" and hits[0]["score"] > 0
    denied = client.post("/v1/search", headers=auth("bob"), json=query)
    assert denied.json()["hits"] == []


def test_upload_runs_through_queue_masking_and_acl(scenario, monkeypatch):
    from hub.db import uploads

    client, engine, store = scenario
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-operator-test-key")
    monkeypatch.setenv("RERANKER", "rrf")
    worker.seed()
    headers = {"X-Operator-Key": "synthetic-operator-test-key", "X-Upload-Filename": "upload.txt"}
    content = b"UPL-764 test guide. Contact synthetic.upload@example.invalid."
    assert client.post("/v1/admin/uploads", content=content).status_code == 401
    assert client.post("/v1/admin/uploads", headers={**headers, "X-Upload-Filename": "bad.exe"},
                       content=content).status_code == 415
    queued = client.post("/v1/admin/uploads", headers=headers, content=content)
    assert queued.status_code == 202
    source = queued.json()["source_id"]
    assert worker.run_job({source})
    with engine.begin() as conn:
        assert conn.execute(uploads.select()).first() is not None
    assert "synthetic.upload@example.invalid" not in repr(store.indexed)
    query = {"query": "UPL-764"}
    assert client.post("/v1/answer", headers=auth("alice"), json=query).json()["status"] == "insufficient_evidence"
    for subject in ("agent", "alice"):
        assert client.request("PUT", "/v1/admin/grants", headers=headers, json={
            "subject": subject, "source": source, "allowed": True,
        }).status_code == 200
    reply = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert reply["status"] == "ok" and "[EMAIL]" in reply["answer"]
    url = reply["citations"][0]["url"]
    assert client.get(url, headers=auth("alice")).status_code == 200
    assert client.get(url, headers=auth("bob")).status_code == 404
    saved = client.request("PUT", "/v1/admin/rules", headers=headers, json={
        "id": "GUIDE", "pattern": "test guide", "scope": "index",
    })
    assert saved.status_code == 200 and saved.json()["missing_originals"] == []
    assert worker.run_job({source})
    assert worker.cleanup_retired_index()
    updated = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert "[GUIDE]" in updated["answer"]
    assert updated["citations"][0]["version_id"] != reply["citations"][0]["version_id"]


def test_saved_mask_rule_changes_delivery_and_reindexes(scenario, monkeypatch):
    from hub.db import documents, jobs, versions

    client, engine, store = scenario
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-operator-test-key")
    monkeypatch.setenv("RERANKER", "rrf")
    worker.seed()
    headers = {"X-Operator-Key": "synthetic-operator-test-key"}
    query = {"query": "OPS-208"}

    def get_answer():
        return client.post("/v1/answer", headers=auth("alice"), json=query).json()

    old = get_answer()["citations"][0]
    assert "Orion" in old["text"]
    draft = {"id": "NODE", "pattern": "orion", "flags": "i", "scope": "delivery"}
    preview = client.post("/v1/admin/rules/test", headers=headers, json={"text": "Orion", "rule": draft})
    assert preview.json()["text"] == "[NODE]"
    assert "Orion" in get_answer()["answer"]

    response = client.request("PUT", "/v1/admin/rules", headers=headers, json=draft)
    assert response.status_code == 200 and response.json()["requeued"] == 0
    assert "[NODE]" in get_answer()["answer"]
    body = client.get(old["url"], headers=auth("alice")).json()
    assert "[NODE]" in body["fragments"][0]["text"]
    bad = client.request("PUT", "/v1/admin/rules", headers=headers, json={**draft, "pattern": "("})
    assert bad.status_code == 422

    response = client.request("PUT", "/v1/admin/rules", headers=headers, json={**draft, "scope": "both"})
    assert response.status_code == 200 and response.json()["requeued"] >= 2
    assert worker.run_job({"internal"})
    assert worker.cleanup_retired_index()
    new = get_answer()["citations"][0]
    assert new["version_id"] != old["version_id"]
    assert all(point["version_id"] != old["version_id"] for point in store.indexed)
    assert next(point for point in store.indexed if point["version_id"] == new["version_id"])["text"].count("Orion") == 0
    with engine.connect() as conn:
        assert conn.scalar(jobs.select().with_only_columns(jobs.c.status).where(jobs.c.id == "internal")) == "published"
        assert conn.scalar(versions.select().with_only_columns(versions.c.rules_version).where(
            versions.c.id == new["version_id"],
        )) != "1"
        assert conn.scalar(documents.select().with_only_columns(documents.c.published_version).where(
            documents.c.id == new["document_id"],
        )) == new["version_id"]


def test_openrouter_request_sends_only_masked_context(scenario, monkeypatch):
    from hub import generation

    client, _, _ = scenario
    monkeypatch.setenv("GENERATOR", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-openrouter-key")
    monkeypatch.setenv("RERANKER", "rrf")

    def transport(url, *, headers, **options):
        payload = options["json"]
        assert url == generation.OPENROUTER_URL
        assert headers["Authorization"] == "Bearer synthetic-openrouter-key"
        assert options["follow_redirects"] is False
        assert payload["model"] == "deepseek/deepseek-v4.1-flash"
        assert payload["max_tokens"] == 1024
        assert payload["reasoning"]["effort"] == "low"
        assert payload["provider"] == {"require_parameters": True, "max_price": {"prompt": 0.25, "completion": 0.75}}
        assert payload["response_format"]["json_schema"]["strict"]
        body = json.loads(payload["messages"][1]["content"])
        assert "test.user@example.invalid" not in repr(body)
        assert "synthetic_key_demo_only_2026" not in repr(body)
        assert "[EMAIL]" in body["question"]
        assert "[API_KEY]" in body["excerpts"][0]["text"]
        completion = Completion(answer="Резервный узел Orion", chunk_ids=[body["excerpts"][0]["id"]])
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"finish_reason": "stop", "message": {"content": completion.model_dump_json()}}],
            "usage": {"prompt_tokens": 40, "completion_tokens": 12, "total_tokens": 52, "cost": 0.00001},
        })

    monkeypatch.setattr(generation.httpx, "post", transport)
    response = client.post("/v1/answer", headers=auth("alice"), json={
        "query": "OPS-208 test.user@example.invalid",
    })
    data = response.json()
    assert data["status"] == "ok" and data["provider"] == "deepseek/deepseek-v4.1-flash"
    assert data["citations"][0]["source_id"] == "internal"


@pytest.mark.parametrize(("status", "reason"), [(401, "upstream_http_error"), (402, "upstream_http_error"),
                                                 (200, "incomplete_output")])
def test_openrouter_errors_are_sanitized(scenario, monkeypatch, status, reason):
    from hub import generation

    client, engine, _ = scenario
    monkeypatch.setenv("GENERATOR", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-openrouter-key")
    monkeypatch.setenv("RERANKER", "rrf")
    monkeypatch.setattr(generation.httpx, "post", lambda url, **_: httpx.Response(
        status, request=httpx.Request("POST", url), json={
            "choices": [{"finish_reason": "length", "message": {"content": "synthetic-upstream-body"}}],
        },
    ))
    response = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-208"})
    assert response.status_code == 502
    with engine.connect() as conn:
        event = conn.execute(audit.select().where(
            audit.c.request_id == response.json()["detail"]["request_id"],
        )).mappings().one()
    assert event["details"]["provider_error"] == reason
    assert event["details"].get("upstream_status") == (status if status != 200 else None)
    assert "synthetic-upstream-body" not in repr(event)
    assert "synthetic-openrouter-key" not in repr(event)
