"""Source adapters. Inject transports to replay synthetic snapshots."""

from dataclasses import dataclass
from urllib.parse import quote

import httpx


@dataclass(frozen=True)
class ImportedDocument:
    external_id: str
    title: str
    revision: str
    body: str
    url: str | None = None


def github_documents(client: httpx.Client, repository: str, ref: str, token: str):
    """Read one immutable tree. Reject truncated listings before returning any result."""
    base = f"https://api.github.com/repos/{repository}"
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def get(path, **kwargs):
        response = client.get(base + path, headers=headers, **kwargs)
        response.raise_for_status()
        return response

    commit = get(f"/commits/{quote(ref, safe='')}").json()["sha"]
    tree = get(f"/git/trees/{commit}", params={"recursive": "1"}).json()
    if tree["truncated"]:
        raise ValueError("incomplete_github_tree")
    results = []
    for item in tree["tree"]:
        path = item["path"]
        lower = path.lower()
        if item["type"] != "blob" or item["mode"] not in {"100644", "100755"}:
            continue
        if not (lower in {"readme", "readme.md", "readme.txt"} or lower.startswith(("docs/", "adr/"))):
            continue
        if not (lower.endswith((".md", ".txt")) or lower == "readme"):
            continue
        blob_headers = dict(headers, Accept="application/vnd.github.raw+json")
        response = client.get(
            f"{base}/contents/{quote(path)}", params={"ref": commit}, headers=blob_headers,
        )
        response.raise_for_status()
        results.append(ImportedDocument(
            external_id=path, title=path, revision=item["sha"], body=response.text,
            url=f"https://github.com/{repository}/blob/{commit}/{quote(path)}",
        ))
    return results


def google_documents(service, file_ids):
    """Export selected documents to HTML to preserve tables and links."""
    results = []
    for file_id in file_ids:
        metadata = service.files().get(
            fileId=file_id, fields="id,name,version,webViewLink,trashed,mimeType",
            supportsAllDrives=True,
        ).execute()
        if metadata["trashed"]:
            continue
        if metadata["mimeType"] != "application/vnd.google-apps.document":
            raise ValueError("unsupported_google_document")
        html = service.files().export(fileId=file_id, mimeType="text/html").execute()
        after = service.files().get(
            fileId=file_id, fields="version,trashed", supportsAllDrives=True,
        ).execute()
        if after["trashed"] or metadata["version"] != after["version"]:
            raise ValueError("google_document_changed_during_export")
        results.append(ImportedDocument(
            external_id=file_id, title=metadata["name"], revision=metadata["version"],
            body=html.decode("utf-8"), url=metadata.get("webViewLink"),
        ))
    return results
