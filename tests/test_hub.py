import asyncio
import json
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from qdrant_client import QdrantClient, models
from sqlalchemy import create_engine, select
from sqlalchemy.pool import StaticPool

from hub import admin, api, worker
from hub.connectors import github_documents
from hub.db import audit, default_group_id, grants, metadata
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
    from hub import auth as auth_module

    monkeypatch.setenv("RAG_DEMO_AUTH", "1")
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    metadata.create_all(engine)
    monkeypatch.setattr(api, "engine", engine)
    monkeypatch.setattr(auth_module, "engine", engine)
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
    hidden = client.post("/v1/answer", headers=auth("bob"), json={"query": "OPS-208"}).json()
    absent = client.post("/v1/answer", headers=auth("bob"), json={"query": "OPS-999999"}).json()
    assert hidden["status"] == absent["status"] == "insufficient_evidence"
    assert hidden["answer"] == absent["answer"] and "не найдено подходящих фрагментов" in hidden["answer"]
    assert hidden["citations"] == absent["citations"] == []

    with engine.begin() as conn:
        conn.execute(grants.delete().where(grants.c.principal_id == default_group_id("bob")))
    no_access = client.post("/v1/answer", headers=auth("bob"), json={"query": "OPS-208"}).json()
    assert no_access["status"] == "insufficient_evidence"
    assert "нет доступных опубликованных документов" in no_access["answer"]

    with engine.begin() as conn:
        conn.execute(grants.delete().where(grants.c.principal_id == "agent", grants.c.source_id == "internal"))
        assert "synthetic_key_demo_only_2026" not in repr(conn.execute(audit.select()).all())
    assert client.get(url, headers=auth("alice")).status_code == 404
    revoked = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-208"}).json()
    assert revoked["status"] == "insufficient_evidence"
    assert "Недостаточно прав" in revoked["answer"] and revoked["citations"] == []
    unrelated = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-999999"}).json()
    assert "не найдено подходящих фрагментов" in unrelated["answer"]


def test_invalid_citation_and_provider_error(scenario, monkeypatch):
    client, _, _ = scenario
    monkeypatch.setattr(api, "generate", lambda *_: (
        Completion(answer="forged", chunk_ids=["outside-context"]), {"model": "mock"},
    ))
    response = client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-104"})
    assert response.json()["status"] == "insufficient_evidence"
    assert "не удалось подтвердить ответ цитатами" in response.json()["answer"]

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
        "subject": default_group_id("alice"), "source": "internal", "allowed": False,
    }).status_code == 200
    worker.seed()
    assert client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-208"}).json()["status"] == "insufficient_evidence"
    assert client.get("/v1/sources", headers={
        "X-Agent-Key": headers["X-Operator-Key"], "Authorization": "Bearer demo-alice-local",
    }).status_code == 401
    with engine.begin() as conn:
        assert sample not in repr(conn.execute(audit.select()).all())


def test_mask_preview_tracks_removal_and_warns_about_task_ids(scenario, monkeypatch):
    client, _, _ = scenario
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-operator-test-key")
    worker.seed()
    headers = {"X-Operator-Key": "synthetic-operator-test-key"}
    sample = "🙂 OPS-314, OPS-208; atlas@example.invalid"
    draft = {"id": "TICKET", "pattern": r"OPS-\d+", "action": "remove", "exclusions": ["OPS-208"]}
    response = client.post("/v1/admin/rules/test", headers=headers, json={"text": sample, "rule": draft})
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    result = response.json()
    assert result["text"] == "🙂 , OPS-208; [EMAIL]"
    assert [sample[a:b] for a, b in result["before_ranges"]] == ["OPS-314", "atlas@example.invalid"]
    assert [result["text"][a:b] for a, b in result["after_ranges"]] == ["[EMAIL]"]
    assert {"rule_id": "TICKET", "code": "task_id_match"} in result["warnings"]

    broad = client.post("/v1/admin/rules/test", headers=headers, json={
        "text": "Начало OPS-314 и конец",
        "rule": {"id": "WIDE", "pattern": r"Начало.+конец"},
    }).json()
    assert {item["code"] for item in broad["warnings"] if item["rule_id"] == "WIDE"} == {
        "greedy_wildcard", "task_id_match", "wide_match",
    }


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
    job_id = queued.json()["job_id"]
    document_id = queued.json()["document_id"]
    assert source == "uploads"
    assert worker.run_job({job_id})
    with engine.begin() as conn:
        assert conn.execute(uploads.select()).first() is not None
    assert "synthetic.upload@example.invalid" not in repr(store.indexed)
    query = {"query": "UPL-764"}
    assert client.post("/v1/answer", headers=auth("alice"), json=query).json()["status"] == "insufficient_evidence"
    for subject in ("agent", default_group_id("alice")):
        assert client.request("PUT", "/v1/admin/grants", headers=headers, json={
            "subject": subject, "source": source, "allowed": True,
        }).status_code == 200
    assert client.post("/v1/answer", headers=auth("alice"), json=query).json()["status"] == "insufficient_evidence"
    assert client.request("PUT", f"/v1/admin/documents/{document_id}/access", headers=headers, json={
        "restricted": True, "principals": ["agent", default_group_id("alice")],
    }).status_code == 200
    second = client.post("/v1/admin/uploads", headers={**headers, "X-Upload-Filename": "second.txt"},
                         content=b"UPL-765 other guide.").json()
    assert second["source_id"] == source and second["document_id"] != document_id
    assert worker.run_job({second["job_id"]})
    statuses = client.get("/v1/admin/uploads", headers=headers).json()
    assert all(row["status"] == "published" for row in statuses)
    assert client.post("/v1/answer", headers=auth("alice"), json={
        "query": "UPL-765",
    }).json()["status"] == "insufficient_evidence"
    reply = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert reply["status"] == "ok" and "[EMAIL]" in reply["answer"]
    url = reply["citations"][0]["url"]
    assert client.get(url, headers=auth("alice")).status_code == 200
    assert client.get(url, headers=auth("bob")).status_code == 404
    saved = client.request("PUT", "/v1/admin/rules", headers=headers, json={
        "id": "GUIDE", "pattern": "test guide", "scope": "index",
    })
    assert saved.status_code == 200 and saved.json()["missing_originals"] == []
    assert worker.run_job({job_id})
    assert worker.cleanup_retired_index()
    updated = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert "[GUIDE]" in updated["answer"]
    assert updated["citations"][0]["version_id"] != reply["citations"][0]["version_id"]
    assert client.request("DELETE", "/v1/admin/uploads", headers=auth("alice")).status_code == 401
    assert client.request("DELETE", f"/v1/admin/uploads/{job_id}", headers=headers).json() == {"deleted": 1}
    assert client.get(updated["citations"][0]["url"], headers=auth("alice")).status_code == 404
    assert not client.post("/v1/search", headers=auth("alice"), json=query).json()["hits"]
    assert [row["job_id"] for row in client.get("/v1/admin/uploads", headers=headers).json()] == [second["job_id"]]

    assert client.request("PUT", f"/v1/admin/documents/{second['document_id']}/access", headers=headers, json={
        "restricted": True, "principals": ["agent", default_group_id("alice")],
    }).status_code == 200
    second_query = {"query": "UPL-765"}
    second_hit = client.post("/v1/search", headers=auth("alice"), json=second_query).json()["hits"][0]
    pending = client.post("/v1/admin/uploads", headers=headers, content=b"UPL-766 pending.").json()
    assert client.request("DELETE", "/v1/admin/uploads", headers=headers).json() == {"deleted": 2}
    assert client.request("DELETE", "/v1/admin/uploads", headers=headers).json() == {"deleted": 0}
    assert client.get("/v1/admin/uploads", headers=headers).json() == []
    assert client.get("/v1/admin/catalog?source_id=uploads", headers=headers).json() == []
    assert client.get(second_hit["url"], headers=auth("alice")).status_code == 404
    assert client.post("/v1/answer", headers=auth("alice"), json=second_query).json()["status"] == "insufficient_evidence"
    assert not worker.run_job({job_id, second["job_id"], pending["job_id"]})
    while worker.cleanup_retired_index():
        pass
    assert all(point["version_id"] not in (updated["citations"][0]["version_id"], second_hit["version_id"])
               for point in store.indexed)
    with engine.connect() as conn:
        assert conn.execute(uploads.select()).first() is None
    assert client.post("/v1/answer", headers=auth("alice"), json={"query": "OPS-104"}).json()["status"] == "ok"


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


def test_document_acl_restricts_one_document_without_reindexing(scenario, monkeypatch):
    from hub.connectors import ImportedDocument

    client, engine, _ = scenario
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-operator-test-key")
    monkeypatch.setenv("RERANKER", "rrf")
    worker.seed()
    operator = {"X-Operator-Key": "synthetic-operator-test-key"}
    with engine.begin() as conn:
        worker.publish(conn, "operations", ImportedDocument(
            "second.txt", "Second guide", "first", "OPS-998. Another test document.",
        ), "1")

    def get_hits(query, user="alice"):
        result = client.post("/v1/search", headers=auth(user), json={"query": query})
        assert result.status_code == 200
        return result.json()["hits"]

    target = get_hits("OPS-104")[0]
    sibling = get_hits("OPS-998")[0]
    catalog = client.get("/v1/admin/documents?source_id=operations", headers=operator)
    assert {row["id"] for row in catalog.json()} == {target["document_id"], sibling["document_id"]}
    assert client.get("/v1/admin/documents?source_id=operations", headers=auth("alice")).status_code == 401
    path = "/v1/admin/documents/" + target["document_id"] + "/access"

    def restrict(*principals):
        return client.request("PUT", path, headers=operator, json={"restricted": True, "principals": principals})

    assert restrict("agent", default_group_id("alice")).status_code == 200
    assert get_hits("OPS-104")[0]["version_id"] == target["version_id"]
    assert get_hits("OPS-104", "bob") == []
    answer = client.post("/v1/answer", headers=auth("bob"), json={"query": "OPS-104"}).json()
    assert answer["status"] == "insufficient_evidence" and not answer["citations"]
    assert client.get(target["url"], headers=auth("alice")).status_code == 200
    assert client.get(target["url"], headers=auth("bob")).status_code == 404
    assert get_hits("OPS-998", "bob")[0]["version_id"] == sibling["version_id"]

    for one_side in ("agent", default_group_id("alice")):
        assert restrict(one_side).status_code == 200
        assert get_hits("OPS-104") == []
        assert client.get(target["url"], headers=auth("alice")).status_code == 404

    assert restrict("agent", default_group_id("alice")).status_code == 200
    assert client.request("PUT", "/v1/admin/grants", headers=operator, json={
        "subject": default_group_id("alice"), "source": "operations", "allowed": False,
    }).status_code == 200
    assert get_hits("OPS-104") == []
    assert client.get(target["url"], headers=auth("alice")).status_code == 404


def test_upload_group_migration_preserves_effective_permissions():
    from importlib import import_module

    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import select

    from hub.db import (
        access_groups, document_grants, documents, file_uploads, group_members, jobs, principals, sources,
        visible_documents,
    )

    migration = import_module("migrations.versions.0005_group_uploads")
    group_migration = import_module("migrations.versions.0007_access_groups")
    db = create_engine("sqlite://")
    with db.begin() as conn:
        metadata.create_all(conn)
        group_members.drop(conn)
        access_groups.drop(conn)
        file_uploads.drop(conn)
        for principal in ("agent", "alice", "bob"):
            conn.execute(principals.insert().values(id=principal, kind="agent" if principal == "agent" else "user"))
        for index, restricted in ((1, False), (2, True)):
            source = f"upload-old-{index}"
            conn.execute(sources.insert().values(id=source, name=f"Test {index}.txt", kind="file"))
            conn.execute(jobs.insert().values(id=source, status="published", attempts=1))
            conn.execute(documents.insert().values(
                id=f"doc-{index}", source_id=source, external_id=source, published_version=f"v{index}",
                restricted=restricted,
            ))
        conn.execute(grants.insert(), [
            {"source_id": "upload-old-1", "principal_id": "agent"},
            {"source_id": "upload-old-1", "principal_id": "bob"},
            {"source_id": "upload-old-2", "principal_id": "agent"},
            {"source_id": "upload-old-2", "principal_id": "alice"},
        ])
        conn.execute(document_grants.insert(), [
            {"document_id": "doc-2", "principal_id": "agent"},
            {"document_id": "doc-2", "principal_id": "alice"},
            {"document_id": "doc-2", "principal_id": "bob"},
        ])
        with Operations.context(MigrationContext.configure(conn)):
            migration.upgrade()
            group_migration.upgrade()
        assert list(conn.scalars(select(sources.c.id))) == ["uploads"]
        assert {row["id"] for row in visible_documents(conn, ("agent", "bob"))} == {"doc-1"}
        assert {row["id"] for row in visible_documents(conn, ("agent", "alice"))} == {"doc-2"}
        assert set(conn.scalars(select(documents.c.published_version))) == {"v1", "v2"}
        with Operations.context(MigrationContext.configure(conn)):
            migration.downgrade()
        assert {row["id"] for row in visible_documents(conn, ("agent", "bob"))} == {"doc-1"}
        assert {row["id"] for row in visible_documents(conn, ("agent", "alice"))} == {"doc-2"}
    db.dispose()


def test_real_login_cookie_csrf_and_operator_roles(scenario, monkeypatch):
    from hub import auth as sessions_auth

    client, _, _ = scenario
    monkeypatch.setenv("RAG_DEMO_AUTH", "0")
    monkeypatch.setenv("RAG_COOKIE_SECURE", "1")
    monkeypatch.setenv("RERANKER", "rrf")
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-operator-test-key")
    worker.seed()
    sessions_auth.set_password("alice", "synthetic-alice-password")
    sessions_auth.set_password("bob", "synthetic-bob-password")
    sessions_auth.set_password("operator", "synthetic-operator-password", "platform_admin")

    def login(user):
        response = client.post("/v1/auth/login", json={"username": user, "password": f"synthetic-{user}-password"})
        assert response.status_code == 200
        cookie = response.headers["set-cookie"]
        assert all(flag in cookie for flag in ("HttpOnly", "Secure", "SameSite=lax"))
        return {"Cookie": cookie.split(";", 1)[0], "X-CSRF-Token": response.json()["csrf_token"]}

    assert client.get("/v1/sources", headers=auth("alice")).status_code == 401
    assert client.get("/v1/admin/sources", headers={"X-Operator-Key": "synthetic-operator-test-key"}).status_code == 401
    assert client.post("/v1/auth/login", json={"username": "absent", "password": "wrong"}).status_code == 401
    alice, bob, operator = (login(user) for user in ("alice", "bob", "operator"))
    assert client.get("/v1/auth/me", headers=alice).json()["user"] == "alice"
    assert client.get("/v1/admin/sources", headers=alice).status_code == 403
    assert client.get("/v1/admin/sources", headers=operator).status_code == 200
    assert client.get("/v1/sources", headers=operator).json() == []
    data = {"query": "OPS-208"}
    assert client.post("/v1/answer", headers={"Cookie": alice["Cookie"]}, json=data).status_code == 403
    reply = client.post("/v1/answer", headers=alice, json=data)
    assert reply.json()["status"] == "ok"
    url = reply.json()["citations"][0]["url"]
    assert client.get(url, headers=bob).status_code == 404
    assert client.get(url, headers=operator).status_code == 404
    assert client.post("/v1/auth/logout", headers=alice).status_code == 204
    assert client.get(url, headers=alice).status_code == 401


def test_external_delegation_is_agent_bound_and_revoked_with_session(scenario, monkeypatch):
    from hub import auth as sessions_auth
    from hub.db import principals

    client, engine, _ = scenario
    monkeypatch.setenv("RAG_DEMO_AUTH", "0")
    monkeypatch.setenv("RAG_DELEGATION_SECRET", "test-signing-secret-with-at-least-32-characters")
    monkeypatch.setenv("RERANKER", "rrf")
    sessions_auth.set_password("alice", "synthetic-alice-password")
    with engine.begin() as conn:
        for name in ("external-a", "external-b"):
            conn.execute(principals.insert().values(id=name, kind="agent", token_hash=sessions_auth.digest(name)))
            conn.execute(grants.insert().values(principal_id=name, source_id="internal"))
    login = client.post("/v1/auth/login", json={"username": "alice", "password": "synthetic-alice-password"})
    browser = {
        "Cookie": login.headers["set-cookie"].split(";", 1)[0],
        "X-CSRF-Token": login.json()["csrf_token"],
    }
    delegated = client.post("/v1/auth/delegation", headers=browser, json={"agent_id": "external-a"})
    assert delegated.status_code == 200 and delegated.json()["expires_in"] == 3600
    external = {"Authorization": f"Bearer {delegated.json()['access_token']}", "X-Agent-Key": "external-a"}
    assert client.post("/v1/answer", headers=external, json={"query": "OPS-208"}).json()["status"] == "ok"
    assert client.get("/v1/sources", headers={**external, "X-Agent-Key": "external-b"}).status_code == 401
    assert client.post("/v1/auth/logout", headers=browser).status_code == 204
    assert client.get("/v1/sources", headers=external).status_code == 401


def test_group_admin_creates_users_and_live_access_follows_membership(scenario, monkeypatch):
    from hub import auth as auth_module

    client, _, _ = scenario
    monkeypatch.setenv("RAG_DEMO_AUTH", "0")
    monkeypatch.setenv("RERANKER", "rrf")
    auth_module.set_password("operator", "synthetic-operator-password", "platform_admin")
    auth_module.set_password("security-reader", "synthetic-security-password", "security")

    def login(user, password):
        response = client.post("/v1/auth/login", json={"username": user, "password": password})
        assert response.status_code == 200
        return {"Cookie": response.headers["set-cookie"].split(";", 1)[0],
                "X-CSRF-Token": response.json()["csrf_token"]}

    operator = login("operator", "synthetic-operator-password")
    security = login("security-reader", "synthetic-security-password")
    assert client.post("/v1/admin/groups", headers=security, json={"name": "Forbidden"}).status_code == 403
    broad_group = client.post("/v1/admin/groups", headers=operator, json={"name": "Operations"}).json()["id"]
    empty_group = client.post("/v1/admin/groups", headers=operator, json={"name": "No access"}).json()["id"]
    password = "synthetic-new-reader-password"
    body = {"username": "new-reader", "password": password, "group_id": broad_group, "role": "user"}
    created = client.post("/v1/admin/users", headers=operator, json=body)
    assert created.status_code == 201 and password not in created.text
    reader = login("new-reader", password)
    matrix = client.get("/v1/admin/grants", headers=operator).json()
    assert {item["kind"] for item in matrix["subjects"]} == {"group", "agent"}
    assert client.request("PUT", "/v1/admin/grants", headers=operator, json={
        "subject": broad_group, "source": "internal", "allowed": True,
    }).status_code == 200
    reply = client.post("/v1/answer", headers=reader, json={"query": "OPS-208"}).json()
    assert reply["status"] == "ok"
    url = reply["citations"][0]["url"]
    assert client.get(url, headers=reader).status_code == 200
    assert client.request("DELETE", f"/v1/admin/groups/{broad_group}", headers=operator).status_code == 409
    group_path = f"/v1/admin/groups/{broad_group}"
    assert client.request("PUT", group_path, headers=security, json={"name": "Forbidden"}).status_code == 403
    assert client.request("PUT", group_path, headers=operator, json={"name": "No access"}).status_code == 409
    renamed = client.request("PUT", group_path, headers=operator, json={"name": "Operations renamed"})
    assert renamed.json() == {"id": broad_group, "name": "Operations renamed"}
    assert client.get("/v1/auth/me", headers=reader).json()["group_name"] == "Operations renamed"
    assert client.get(url, headers=reader).status_code == 200

    user_path = "/v1/admin/users/new-reader"
    assert client.request("PUT", user_path, headers=security, json={"username": "blocked"}).status_code == 403
    assert client.request("PUT", user_path, headers=operator, json={"username": "operator"}).status_code == 409
    result = client.request("PUT", user_path, headers=operator, json={"username": "renamed-reader"})
    assert result.json()["id"] == "new-reader"
    assert client.get("/v1/auth/me", headers=reader).json()["username"] == "renamed-reader"
    assert client.post("/v1/auth/login", json={"username": "new-reader", "password": password}).status_code == 401
    renamed_session = login("renamed-reader", password)
    assert client.get(url, headers=renamed_session).status_code == 200
    replacement = "synthetic-reset-reader-password"
    reset = client.request("PUT", user_path, headers=operator, json={"password": replacement})
    assert reset.status_code == 200 and replacement not in reset.text
    assert client.get(url, headers=reader).status_code == 401
    assert client.get(url, headers=renamed_session).status_code == 401
    assert client.post("/v1/auth/login", json={"username": "renamed-reader", "password": password}).status_code == 401
    reader = login("renamed-reader", replacement)
    assert client.get(url, headers=reader).status_code == 200
    account = next(row for row in client.get("/v1/admin/users", headers=operator).json() if row["id"] == "new-reader")
    assert account["username"] == "renamed-reader" and account["group_id"] == broad_group and account["role"] == "user"
    assert replacement not in client.get("/v1/admin/audit", headers=operator).text
    reused = client.post("/v1/admin/users", headers=operator, json={**body, "group_id": empty_group})
    assert reused.status_code == 201 and reused.json()["id"] != "new-reader"
    assert client.request("PUT", "/v1/admin/users/new-reader/group", headers=operator, json={
        "group_id": empty_group,
    }).status_code == 200
    assert client.get(url, headers=reader).status_code == 404
    assert client.request("DELETE", f"/v1/admin/groups/{broad_group}", headers=operator).status_code == 200


def test_monitoring_aggregates_authorized_audit_and_owned_feedback(scenario, monkeypatch):
    client, _, _ = scenario
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-operator-test-key")
    monkeypatch.setenv("RERANKER", "rrf")
    worker.seed()
    operator = {"X-Operator-Key": "synthetic-operator-test-key"}
    alice, bob = auth("alice"), auth("bob")
    payload = {"query": "OPS-208 Orion mail@example.invalid"}
    answer = client.post("/v1/answer", headers=alice, json=payload).json()
    assert answer["status"] == "ok" and answer["citations"]
    assert client.get(answer["citations"][0]["url"], headers=bob).status_code == 404
    assert client.post("/v1/answer", headers=bob, json=payload).json()["status"] == "insufficient_evidence"
    feedback_path = f"/v1/answers/{answer['request_id']}/feedback"
    feedback = {"helpful": False, "comment": "Review: feedback@example.invalid"}
    assert client.request("PUT", feedback_path, headers=bob, json=feedback).status_code == 404
    assert client.request("PUT", feedback_path, headers=alice, json=feedback).status_code == 200
    assert client.request("PUT", feedback_path, headers=alice, json={**feedback, "helpful": True}).status_code == 200

    assert client.post("/v1/answer", json=payload).status_code == 401
    base = "/v1/admin/monitoring"
    assert client.get(f"{base}/dashboard", headers=alice).status_code == 401
    result = client.get(f"{base}/dashboard", headers=operator)
    assert result.status_code == 200
    overview = result.json()
    assert overview["volume"]["requests"] == 4
    assert overview["volume"]["agents"] == 1 and overview["volume"]["users"] == 2
    assert overview["security"]["blocked_documents"] == 1
    assert overview["security"]["denied"] == 2
    assert overview["quality"]["citation_rate"] == 50
    assert overview["quality"]["unanswered_rate"] == 50
    assert overview["quality"]["helpful_rate"] == 100
    assert overview["quality"]["feedback"] == 1
    assert overview["top"]["documents"][0]["id"] == answer["citations"][0]["document_id"]

    events = client.get(f"{base}/events?operation=answer&user=alice&limit=1", headers=operator).json()
    assert events["total"] == 1
    item = events["items"][0]
    assert item["details"]["retrieval"]["strategy"] == "bm25+dense+rrf"
    assert item["details"]["policy"]["decision"] == "allow"
    assert item["details"]["hits"][0]["score_type"] == "rrf"
    assert item["feedback"] == {"helpful": True, "comment": "Review: [EMAIL]"}
    assert "mail@example.invalid" not in repr(item)
    assert client.get(f"{base}/events?start=2025-01-01&end=2025-01-02", headers=operator).json()["total"] == 0


def test_github_documents_custom_paths():
    from hub.connectors import github_documents

    tree = {"truncated": False, "tree": [
        {"path": "README.md", "mode": "100644", "type": "blob", "sha": "a" * 40},
        {"path": "docs/guide.md", "mode": "100644", "type": "blob", "sha": "b" * 40},
        {"path": "wiki/page.md", "mode": "100644", "type": "blob", "sha": "c" * 40},
    ]}
    files = {"README.md": "# R", "docs/guide.md": "# G", "wiki/page.md": "# W"}

    def transport(request):
        if request.url.path.endswith("/repos/synthetic/atlas"):
            return httpx.Response(200, json={"default_branch": "main"})
        if "/commits/" in request.url.path:
            return httpx.Response(200, json={"sha": "0" * 40})
        if "/git/trees/" in request.url.path:
            return httpx.Response(200, json=tree)
        path = request.url.path.split("/contents/")[1]
        return httpx.Response(200, text=files[path])

    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        default = github_documents(client, "synthetic/atlas", "main", "")
        assert [doc.title for doc in default] == ["README.md", "docs/guide.md"]
        custom = github_documents(client, "synthetic/atlas", "main", "", ["wiki/"])
        assert [doc.title for doc in custom] == ["README.md", "wiki/page.md"]


def test_github_uses_default_only_when_ref_is_empty():
    from hub.connectors import github_documents

    tree = {"truncated": False, "tree": [
        {"path": "README.md", "mode": "100644", "type": "blob", "sha": "a" * 40},
    ]}

    def transport(request):
        if request.url.path.endswith("/repos/synthetic/atlas"):
            return httpx.Response(200, json={"default_branch": "master"})
        if "/commits/main" in request.url.path:
            return httpx.Response(422, json={"message": "No commit found for the ref main"})
        if "/commits/master" in request.url.path:
            return httpx.Response(200, json={"sha": "b" * 40})
        if "/git/trees/" in request.url.path:
            return httpx.Response(200, json=tree)
        return httpx.Response(200, text="# R")

    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            github_documents(client, "synthetic/atlas", "main", "")
        empty = github_documents(client, "synthetic/atlas", "", "")
        assert [doc.title for doc in empty] == ["README.md"]


def test_google_folder_walks_children():
    from hub.connectors import google_folder_documents

    pages = {
        "root": [
            {"id": "doc-1", "name": "Памятка", "mimeType": "application/vnd.google-apps.document",
             "version": "1", "trashed": False},
            {"id": "sub", "name": "Sub", "mimeType": "application/vnd.google-apps.folder",
             "version": "1", "trashed": False},
        ],
        "sub": [
            {"id": "doc-2", "name": "Sub doc", "mimeType": "application/vnd.google-apps.document",
             "version": "1", "trashed": False},
            {"id": "pdf-1", "name": "Workloads _ Kubernetes.pdf", "mimeType": "application/pdf",
             "version": "2", "trashed": False},
        ],
    }
    versions = {"doc-1": "1", "doc-2": "1", "pdf-1": "2"}

    class Request:
        def __init__(self, result):
            self._result = result

        def execute(self):
            return self._result

    class Files:
        def list(self, **kwargs):
            folder = kwargs["q"].split("'")[1]
            if folder == "root" and not kwargs.get("pageToken"):
                return Request({"files": pages["root"][:1], "nextPageToken": "next"})
            if folder == "root":
                return Request({"files": pages["root"][1:]})
            return Request({"files": pages.get(folder, [])})

        def get(self, fileId, **_kwargs):
            return Request({
                "id": fileId, "name": fileId, "version": versions.get(fileId, "1"), "trashed": False,
                "mimeType": "application/vnd.google-apps.folder" if fileId == "root" else "application/vnd.google-apps.document", "webViewLink": f"https://docs.google.com/{fileId}",
            })

        def export(self, fileId, **kwargs):
            assert kwargs["mimeType"] == "text/html"
            return Request(b"<html><body>ok</body></html>")

        def get_media(self, fileId, **_kwargs):
            return Request(b"%PDF-1.7 fake kubernetes pdf")

    class Service:
        def files(self):
            return Files()

    records = google_folder_documents(Service(), "root")
    assert [doc.external_id for doc in records] == ["doc-1", "doc-2", "pdf-1"]
    assert [doc.format for doc in records] == ["html", "html", "pdf"]
    assert records[1].revision == "1" and records[2].revision == "2"
    assert records[2].body == b"%PDF-1.7 fake kubernetes pdf"


def test_managed_connector_preserves_policy_and_withdraws_only_after_complete_sync(scenario, monkeypatch):
    from cryptography.fernet import Fernet
    from hub.connectors import ImportedDocument
    from hub.db import source_connections

    client, engine, index = scenario
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-operator-test-key")
    monkeypatch.setenv("CONNECTOR_SECRET_KEY", Fernet.generate_key().decode())
    worker.seed()
    headers = {"X-Operator-Key": "synthetic-operator-test-key"}
    secret = "synthetic-connector-token"
    records = [ImportedDocument("docs/guide.txt", "Guide", "first", "OPS-987. Sample runbook.")]
    monkeypatch.setattr(admin, "test_connection", lambda *_: {"documents": len(records)})

    def fetch(connector, config, credential):
        assert connector == "github" and config["repository"] == "synthetic/atlas"
        assert credential == secret
        return records

    monkeypatch.setattr(worker, "connection_documents", fetch)
    payload = {"name": "Managed docs", "connector": "github", "repository": "synthetic/atlas", "credential": secret}
    assert client.post("/v1/admin/sources", headers=auth("alice"), json=payload).status_code == 401
    created = client.post("/v1/admin/sources", headers=headers, json=payload)
    assert created.status_code == 201
    source = created.json()["source_id"]
    assert secret not in client.get("/v1/admin/sources", headers=headers).text
    with engine.connect() as conn:
        assert secret.encode() not in conn.scalar(source_connections.select().with_only_columns(source_connections.c.secret))
    assert client.post(f"/v1/admin/sources/{source}/test", headers=headers).json() == {"documents": 1}
    assert worker.run_job({source})
    query = {"query": "OPS-987"}
    assert not client.post("/v1/search", headers=auth("alice"), json=query).json()["hits"]
    for subject in ("agent", default_group_id("alice")):
        assert client.request("PUT", "/v1/admin/grants", headers=headers, json={
            "subject": subject, "source": source, "allowed": True,
        }).status_code == 200
    hit = client.post("/v1/search", headers=auth("alice"), json=query).json()["hits"][0]
    assert client.get(hit["url"], headers=auth("bob")).status_code == 404

    def fail(*_):
        raise ValueError("partial_listing")

    monkeypatch.setattr(worker, "connection_documents", fail)
    assert client.post(f"/v1/admin/sources/{source}/sync", headers=headers).status_code == 202
    assert worker.run_job({source})
    assert client.get(hit["url"], headers=auth("alice")).status_code == 200

    records.clear()
    monkeypatch.setattr(worker, "connection_documents", fetch)
    assert worker.run_job({source})
    assert client.get(hit["url"], headers=auth("alice")).status_code == 404
    assert client.request("DELETE", f"/v1/admin/sources/{source}", headers=headers).status_code == 200
    assert client.post(f"/v1/admin/sources/{source}/sync", headers=headers).status_code == 404
    assert client.request("DELETE", "/v1/admin/sources/operations", headers=headers).status_code == 404

    url = f"/v1/admin/sources/{source}/connection"
    assert client.request("DELETE", url, headers=auth("alice")).status_code == 401
    assert client.request("DELETE", "/v1/admin/sources/operations/connection", headers=headers).status_code == 404
    assert client.request("DELETE", url, headers=headers).json()["status"] == "deleted"
    assert client.request("DELETE", url, headers=headers).status_code == 404
    assert source not in {row["id"] for row in client.get("/v1/admin/sources", headers=headers).json()}
    matrix = client.get("/v1/admin/grants", headers=headers).json()
    assert source not in matrix["sources"]
    assert not any(grant["source_id"] == source for grant in matrix["grants"])
    assert any(point["version_id"] == hit["version_id"] for point in index.indexed)
    assert worker.cleanup_retired_index()
    assert not any(point["version_id"] == hit["version_id"] for point in index.indexed)
    with engine.connect() as conn:
        assert conn.scalar(source_connections.select().where(source_connections.c.source_id == source)) is None
        assert conn.scalar(audit.select().where(audit.c.operation == "delete_source")) is not None


def test_catalog_retains_previous_version_and_answer_uses_current_version(scenario, monkeypatch):
    from hub.connectors import ImportedDocument

    client, _, index = scenario
    monkeypatch.setattr(admin, "index", lambda: index)
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-catalog-admin-key")
    monkeypatch.setenv("RAG_KNOWLEDGE_KEY", "synthetic-catalog-owner-key")
    monkeypatch.setenv("GENERATOR", "mock")
    worker.seed()
    admin_key = {"X-Operator-Key": "synthetic-catalog-admin-key"}
    owner_key = {"X-Operator-Key": "synthetic-catalog-owner-key"}
    original_url = "https://github.com/synthetic/atlas/blob/main/README.md"
    records = [ImportedDocument("README.md", "Atlas", "first", "OPS-987. First synthetic procedure.", original_url)]
    monkeypatch.setattr(worker, "connection_documents", lambda *_: records)

    result = client.post("/v1/admin/sources", headers=owner_key, json={
        "name": "Version test", "connector": "github", "repository": "synthetic/atlas",
    })
    assert result.status_code == 201
    source = result.json()["source_id"]
    catalog = f"/v1/admin/catalog?source_id={source}"
    assert client.get(catalog, headers=owner_key).json() == []
    assert worker.run_job({source})
    documents = client.get(catalog, headers=owner_key).json()
    assert len(documents) == 1 and documents[0]["published"]
    document = documents[0]["id"]
    card_path = f"/v1/admin/catalog/{document}"
    assert client.get(card_path, headers=auth("alice")).status_code == 401
    first = client.get(card_path, headers=owner_key).json()
    assert first["source_url"] is None
    assert set(first["versions"][0]) == {"id", "published_at", "fragment_count", "rules_version", "restorable"}
    first_version = first["current_version_id"]
    assert first["versions"][0]["id"] == first_version

    for subject in ("agent", default_group_id("alice")):
        assert client.request("PUT", "/v1/admin/grants", headers=admin_key, json={
            "subject": subject, "source": source, "allowed": True,
        }).status_code == 200
    query = {"query": "OPS-987"}
    answer = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert answer["citations"][0]["version_id"] == first_version

    records[0] = ImportedDocument("README.md", "Atlas révision", "second", "OPS-987. Updated synthetic procedure.", original_url)
    assert client.post(f"/v1/admin/sources/{source}/sync", headers=owner_key).status_code == 202
    assert worker.run_job({source})
    second = client.get(card_path, headers=owner_key).json()
    current_version = second["current_version_id"]
    assert second["title"] == "Atlas révision" and current_version != first_version
    assert [version["id"] for version in second["versions"]] == [current_version, first_version]
    assert all(version["published_at"] and version["fragment_count"] == 1 for version in second["versions"])
    updated = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert "Updated synthetic procedure" in updated["answer"]
    assert updated["citations"][0]["version_id"] == current_version
    assert client.get(answer["citations"][0]["url"], headers=auth("alice")).status_code == 404

    publication_path = f"{card_path}/publication"
    payload = {"version_id": first_version, "expected_version_id": current_version}
    assert client.request("PUT", publication_path, headers=auth("alice"), json=payload).status_code == 401
    assert client.request("PUT", publication_path, headers=owner_key, json={
        **payload, "expected_version_id": first_version,
    }).status_code == 409
    assert client.request("PUT", publication_path, headers=owner_key, json=payload).json() == {
        "current_version_id": first_version,
    }
    answer_after_restore = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert "First synthetic procedure" in answer_after_restore["answer"]
    assert answer_after_restore["citations"][0]["version_id"] == first_version

    assert client.request("PUT", publication_path, headers=owner_key, json={
        "version_id": None, "expected_version_id": first_version,
    }).json() == {"current_version_id": None}
    assert client.post("/v1/answer", headers=auth("alice"), json=query).json()["status"] == "insufficient_evidence"
    assert client.post(f"/v1/admin/sources/{source}/sync", headers=owner_key).status_code == 202
    assert worker.run_job({source})
    assert client.get(card_path, headers=owner_key).json()["current_version_id"] is None
    while worker.cleanup_retired_index():
        pass
    assert not any(point["version_id"] == current_version for point in index.indexed)
    assert client.request("PUT", publication_path, headers=owner_key, json={
        "version_id": current_version, "expected_version_id": None,
    }).json() == {"current_version_id": current_version}
    assert client.post("/v1/answer", headers=auth("alice"), json=query).json()["citations"][0]["version_id"] == current_version

    records.clear()
    assert client.post(f"/v1/admin/sources/{source}/sync", headers=owner_key).status_code == 202
    assert worker.run_job({source})
    assert client.get(catalog, headers=owner_key).json() == [
        {"id": document, "title": "Atlas révision", "published": False},
    ]
    retired = client.get(card_path, headers=owner_key).json()
    assert retired["current_version_id"] is None and len(retired["versions"]) == 2
    assert client.request("PUT", "/v1/admin/rules", headers=admin_key, json={
        "id": "ARCHIVE_TAG", "pattern": "synthetic procedure", "scope": "index",
    }).status_code == 200
    rejected = client.request("PUT", publication_path, headers=owner_key, json={
        "version_id": first_version, "expected_version_id": None,
    })
    assert rejected.status_code == 409 and rejected.json()["detail"] == "version_rules_outdated"


def test_source_wizard_preview_validates_connector_without_saving_it(scenario, monkeypatch):
    client, _, _ = scenario
    monkeypatch.setenv("RAG_KNOWLEDGE_KEY", "synthetic-preview-key")
    worker.seed()
    headers = {"X-Operator-Key": "synthetic-preview-key"}
    original_client = httpx.Client

    def transport(request):
        if "/commits/" in request.url.path:
            return httpx.Response(200, json={"sha": "abc"})
        assert "/git/trees/" in request.url.path
        return httpx.Response(200, json={"truncated": False, "tree": [
            {"path": "README.md", "type": "blob", "mode": "100644"},
            {"path": "application.py", "type": "blob", "mode": "100644"},
        ]})

    monkeypatch.setattr(httpx, "Client", lambda **kwargs: original_client(
        transport=httpx.MockTransport(transport), **kwargs,
    ))
    payload = {"name": "Preview", "connector": "github", "repository": "synthetic/atlas", "ref": "main"}
    before = client.get("/v1/admin/sources", headers=headers).json()
    assert client.post("/v1/admin/sources/preview", headers=auth("alice"), json=payload).status_code == 401
    response = client.post("/v1/admin/sources/preview", headers=headers, json=payload)
    assert response.status_code == 200 and response.json() == {"documents": 1}
    assert client.get("/v1/admin/sources", headers=headers).json() == before
    assert client.post("/v1/admin/sources/preview", headers=headers, json={
        **payload, "repository": "https://example.invalid",
    }).status_code == 422


def test_upload_replacement_preserves_identity_permissions_and_working_original(scenario, monkeypatch):
    from sqlalchemy import select
    from hub.db import upload_replacements, uploads

    client, engine, _ = scenario
    monkeypatch.setenv("RAG_ADMIN_KEY", "synthetic-upload-version-key")
    monkeypatch.setenv("GENERATOR", "mock")
    monkeypatch.setenv("RERANKER", "rrf")
    worker.seed()
    headers = {"X-Operator-Key": "synthetic-upload-version-key", "X-Upload-Filename": "DEMO-901.txt"}
    original = b"DEMO-901. First procedure."
    created = client.post("/v1/admin/uploads", headers=headers, content=original).json()
    job_id, document_id = created["job_id"], created["document_id"]
    assert worker.run_job({job_id})
    for subject in ("agent", default_group_id("alice")):
        assert client.request("PUT", "/v1/admin/grants", headers=headers, json={
            "subject": subject, "source": "uploads", "allowed": True,
        }).status_code == 200
    assert client.request("PUT", f"/v1/admin/documents/{document_id}/access", headers=headers, json={
        "restricted": True, "principals": ["agent", default_group_id("alice")],
    }).status_code == 200
    query = {"query": "DEMO-901"}
    first = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert "First procedure." in first["answer"]
    path = f"/v1/admin/uploads/{job_id}"
    assert client.request("PUT", path, headers=auth("alice"), content=b"unauthorized").status_code == 401
    assert client.request("PUT", path, headers=headers, content=b"   ").status_code == 202
    assert client.request("PUT", path, headers=headers, content=b"concurrent").status_code == 409
    for _ in range(3):
        assert worker.run_job({job_id})
    unchanged = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert unchanged["citations"][0]["version_id"] == first["citations"][0]["version_id"]
    with engine.connect() as conn:
        assert conn.scalar(select(uploads.c.content).where(uploads.c.job_id == job_id)) == original
        assert conn.scalar(select(upload_replacements.c.job_id)) is None

    updated = b"DEMO-901. Updated procedure."
    queued = client.request("PUT", path, headers=headers, content=updated)
    assert queued.status_code == 202 and queued.json()["document_id"] == document_id
    assert worker.run_job({job_id})
    assert len(client.get("/v1/admin/uploads", headers=headers).json()) == 1
    current = client.post("/v1/answer", headers=auth("alice"), json=query).json()
    assert "Updated procedure." in current["answer"]
    assert current["citations"][0]["document_id"] == document_id
    assert client.get(first["citations"][0]["url"], headers=auth("alice")).status_code == 404
    assert client.post("/v1/answer", headers=auth("bob"), json=query).json()["status"] == "insufficient_evidence"
    card = client.get(f"/v1/admin/catalog/{document_id}", headers=headers).json()
    assert len(card["versions"]) == 2 and card["current_version_id"] == current["citations"][0]["version_id"]
    with engine.connect() as conn:
        assert conn.scalar(select(uploads.c.content).where(uploads.c.job_id == job_id)) == updated
        assert conn.scalar(select(upload_replacements.c.job_id)) is None


def test_admin_agent_key_lifecycle(scenario, monkeypatch):
    from hub import auth as auth_module

    from hub.db import document_grants, documents

    client, engine, _ = scenario
    monkeypatch.setenv("RAG_DEMO_AUTH", "0")
    monkeypatch.setenv("RAG_DELEGATION_SECRET", "test-signing-secret-with-at-least-32-characters")
    auth_module.set_password("operator", "synthetic-operator-password", "platform_admin")
    auth_module.set_password("alice", "synthetic-alice-password")

    def login(user):
        response = client.post("/v1/auth/login", json={"username": user, "password": f"synthetic-{user}-password"})
        assert response.status_code == 200
        return {"Cookie": response.headers["set-cookie"].split(";", 1)[0],
                "X-CSRF-Token": response.json()["csrf_token"]}

    operator = login("operator")
    alice = login("alice")
    agents = "/v1/admin/agents"
    body = {"id": "external-test"}
    assert client.post(agents, headers=alice, json=body).status_code == 403
    assert client.post(agents, headers=operator, json={"id": "agent"}).status_code == 409
    created = client.post(agents, headers=operator, json=body)
    assert created.status_code == 201 and created.headers["cache-control"] == "no-store"
    assert client.post(agents, headers=operator, json=body).status_code == 409
    key = created.json()["api_key"]
    chat_agents = "/v1/auth/chat-agents"
    assert client.get(chat_agents).status_code == 401
    assert client.get(chat_agents, headers=alice).json() == []
    selected = {**alice, "X-Chat-Agent": "external-test"}
    assert client.get("/v1/sources", headers=selected).status_code == 403
    chat_grant = f"{agents}/external-test/chat-groups/{default_group_id('alice')}"
    assert client.request("PUT", chat_grant, headers=alice, json={"allowed": True}).status_code == 403
    assert client.request("PUT", chat_grant, headers=operator, json={"allowed": True}).status_code == 204
    assert client.get(chat_agents, headers=alice).json() == ["external-test"]
    assert client.get("/v1/sources", headers=selected).json() == []
    assert client.get("/v1/sources", headers={**operator, "X-Chat-Agent": "external-test"}).status_code == 403
    assert client.request("PUT", "/v1/admin/grants", headers=operator, json={
        "subject": "external-test", "source": "internal", "allowed": True,
    }).status_code == 200
    assert [source["id"] for source in client.get("/v1/sources", headers=selected).json()] == ["internal"]
    assert client.request("PUT", chat_grant, headers=operator, json={"allowed": False}).status_code == 204
    assert client.get("/v1/sources", headers=selected).status_code == 403
    assert client.request("PUT", chat_grant, headers=operator, json={"allowed": True}).status_code == 204
    assert client.request("PUT", "/v1/admin/grants", headers=operator, json={
        "subject": "external-test", "source": "internal", "allowed": False,
    }).status_code == 200
    listed = client.get(agents, headers=operator).json()
    assert {"id": "external-test", "has_key": True, "chat_groups": [default_group_id("alice")]} in listed
    delegate = "/v1/auth/delegation"
    request = {"agent_id": "external-test"}
    token = client.post(delegate, headers=alice, json=request).json()["access_token"]

    def sources(api_key):
        headers = {"Authorization": f"Bearer {token}", "X-Agent-Key": api_key}
        return client.get("/v1/sources", headers=headers)

    assert sources(key).json() == []
    path = f"{agents}/external-test/key"
    rotated = client.post(path, headers=operator)
    assert rotated.status_code == 200
    new_key = rotated.json()["api_key"]
    assert sources(key).status_code == 401
    assert sources(new_key).status_code == 401
    token = client.post(delegate, headers=alice, json=request).json()["access_token"]
    assert sources(new_key).status_code == 200
    assert client.request("DELETE", path, headers=operator).status_code == 204
    assert sources(new_key).status_code == 401
    assert client.get(chat_agents, headers=alice).json() == []
    assert client.post(delegate, headers=alice, json=request).status_code == 404

    assert client.request("DELETE", f"{agents}/external-test", headers=alice).status_code == 403
    assert client.request("DELETE", f"{agents}/agent", headers=operator).status_code == 409
    assert client.request("PUT", "/v1/admin/grants", headers=operator, json={
        "subject": "external-test", "source": "internal", "allowed": True,
    }).status_code == 200
    with engine.begin() as conn:
        document_id = conn.scalar(select(documents.c.id).limit(1))
        conn.execute(document_grants.insert().values(document_id=document_id, principal_id="external-test"))
    assert client.request("DELETE", f"{agents}/external-test", headers=operator).status_code == 204
    with engine.connect() as conn:
        assert conn.scalar(select(document_grants.c.principal_id).where(
            document_grants.c.principal_id == "external-test",
        )) is None
    assert all(agent["id"] != "external-test" for agent in client.get(agents, headers=operator).json())
    replacement = client.post(agents, headers=operator, json=body)
    assert replacement.status_code == 201
    assert client.get(chat_agents, headers=alice).json() == []
    replacement_key = replacement.json()["api_key"]
    assert sources(replacement_key).status_code == 401
    token = client.post(delegate, headers=alice, json=request).json()["access_token"]
    assert sources(replacement_key).json() == []
