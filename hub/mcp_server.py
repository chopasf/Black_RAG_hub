"""Local MCP transport for one configured agent and user session."""

import os
from uuid import UUID

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("RAG Hub")


def call(method, path, body=None, params=None):
    origin = os.getenv("RAG_HUB_URL", "http://127.0.0.1:8000").rstrip("/")
    headers = {
        "X-Agent-Key": os.environ["RAG_MCP_AGENT_KEY"],
        "Authorization": "Bearer " + os.environ["RAG_MCP_USER_TOKEN"],
    }
    try:
        with httpx.Client(timeout=120, follow_redirects=False) as client:
            response = client.request(method, origin + path, headers=headers, json=body, params=params)
    except httpx.RequestError:
        raise RuntimeError("hub_unavailable") from None
    if not response.is_success:
        raise RuntimeError(f"hub_http_{response.status_code}")
    return response.json()


@mcp.tool()
def search(query: str, limit: int = 5) -> dict:
    """Search the current user's accessible knowledge and return cited excerpts."""
    return call("POST", "/v1/search", {"query": query, "limit": limit})


@mcp.tool()
def answer(query: str, limit: int = 5) -> dict:
    """Answer from accessible documents and return verified citation IDs and locators."""
    return call("POST", "/v1/answer", {"query": query, "limit": limit})


@mcp.tool()
def get_document(document_id: UUID, version_id: UUID | None = None, chunk_id: UUID | None = None) -> dict:
    """Open an accessible document or the specific fragment cited in an answer."""
    params = {}
    if version_id:
        params["version_id"] = str(version_id)
    if chunk_id:
        params["chunk_id"] = str(chunk_id)
    return call("GET", f"/v1/documents/{document_id}", params=params)


@mcp.tool()
def list_sources() -> list[dict]:
    """List sources containing published documents the current user can access."""
    return call("GET", "/v1/sources")


if __name__ == "__main__":
    mcp.run(transport="stdio")
