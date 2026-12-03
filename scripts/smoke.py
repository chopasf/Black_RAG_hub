"""Check the running Compose demo from the host with synthetic credentials."""

import json
import os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE_URL = os.getenv("RAG_HUB_URL", "http://127.0.0.1:8000").rstrip("/")


def call(path, user="alice", body=None, status=200):
    data = json.dumps(body).encode() if body is not None else None
    request = Request(BASE_URL + path, data=data, headers={
        "Content-Type": "application/json",
        "X-Agent-Key": "demo-agent-local",
        "Authorization": f"Bearer demo-{user}-local",
    })
    try:
        with urlopen(request, timeout=120) as reply:
            assert reply.status == status
            return json.load(reply)
    except HTTPError as reply:
        if reply.code != status:
            raise RuntimeError(f"{path} returned {reply.code}, expected {status}") from None
        return json.load(reply)


def main():
    sources = call("/v1/sources")
    assert {source["kind"] for source in sources} == {"file", "github", "google_docs"}
    for query in ("OPS-104", "Как восстановить Atlas?", "Atlas failover procedure"):
        result = call("/v1/search", body={"query": query})
        assert result["hits"], f"No hits for {query}"
    result = call("/v1/answer", body={"query": "OPS-208"})
    assert result["status"] == "ok" and result["provider"] == "mock"
    assert "[API_KEY]" in result["answer"]
    assert "synthetic_key_demo_only_2026" not in repr(result)
    citation = result["citations"][0]
    document = call(citation["url"])
    assert document["fragments"][0]["chunk_id"] == citation["chunk_id"]
    call(citation["url"], user="bob", status=404)
    denied = call("/v1/answer", user="bob", body={"query": "OPS-208"})
    assert denied["status"] == "insufficient_evidence" and not denied["citations"]
    print("OK: sources, search, mock answer, citation, masking and access")


if __name__ == "__main__":
    main()
