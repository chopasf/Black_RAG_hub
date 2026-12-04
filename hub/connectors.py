"""Source adapters. Inject transports to replay synthetic snapshots."""

from dataclasses import dataclass
from urllib.parse import quote

import httpx

GOOGLE_DOC_MIME = "application/vnd.google-apps.document"
GOOGLE_FOLDER_MIME = "application/vnd.google-apps.folder"
README_NAMES = {"readme", "readme.md", "readme.txt"}
DEFAULT_PATHS = ("docs/", "adr/")
# Non-Google file types that are downloaded and normalized with Docling.
BINARY_FORMATS = {
    "application/pdf": "pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
}


@dataclass(frozen=True)
class ImportedDocument:
    external_id: str
    title: str
    revision: str
    body: str | bytes
    url: str | None = None
    format: str = "text"


def github_selection(client: httpx.Client, repository: str, ref: str, token: str, paths=None):
    """Select the supported files from an immutable, complete Git tree."""
    base = f"https://api.github.com/repos/{repository}"
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def get(path, **kwargs):
        response = client.get(base + path, headers=headers, **kwargs)
        response.raise_for_status()
        return response

    requested = (ref or "").strip() or get("").json()["default_branch"]
    commit = get(f"/commits/{quote(requested, safe='')}").json()["sha"]
    tree = get(f"/git/trees/{commit}", params={"recursive": "1"}).json()
    if tree["truncated"]:
        raise ValueError("incomplete_github_tree")
    prefixes = tuple(paths) if paths else DEFAULT_PATHS
    results = []
    for item in tree["tree"]:
        path = item["path"]
        lower = path.lower()
        if item["type"] != "blob" or item["mode"] not in {"100644", "100755"}:
            continue
        if not (lower in README_NAMES or any(lower == prefix or lower.startswith(prefix.rstrip("/") + "/") for prefix in prefixes)):
            continue
        if not (lower.endswith((".md", ".txt")) or lower == "readme"):
            continue
        results.append(item)
    return base, headers, commit, results


def github_documents(client: httpx.Client, repository: str, ref: str, token: str, paths=None):
    base, headers, commit, selected = github_selection(client, repository, ref, token, paths)
    blob_headers = dict(headers, Accept="application/vnd.github.raw+json")
    results = []
    for item in selected:
        path = item["path"]
        response = client.get(
            f"{base}/contents/{quote(path)}", params={"ref": commit}, headers=blob_headers,
        )
        response.raise_for_status()
        results.append(ImportedDocument(
            external_id=path, title=path, revision=item["sha"], body=response.text,
            url=f"https://github.com/{repository}/blob/{commit}/{quote(path)}",
        ))
    return results


def _drive_metadata(service, file_id):
    return service.files().get(
        fileId=file_id, fields="id,name,version,webViewLink,trashed,mimeType",
    ).execute()


def _export_google_document(service, metadata):
    """Export one Google Doc to HTML after confirming it stayed unchanged."""
    html = service.files().export(fileId=metadata["id"], mimeType="text/html").execute()
    after = service.files().get(fileId=metadata["id"], fields="version,trashed").execute()
    if after["trashed"] or metadata["version"] != after["version"]:
        raise ValueError("google_document_changed_during_export")
    return ImportedDocument(
        external_id=metadata["id"], title=metadata["name"], revision=metadata["version"],
        body=html.decode("utf-8"), url=metadata.get("webViewLink"), format="html",
    )


def _download_binary_document(service, metadata):
    """Download a Drive PDF/DOCX after confirming it stayed unchanged."""
    body = service.files().get_media(fileId=metadata["id"]).execute()
    after = service.files().get(fileId=metadata["id"], fields="version,trashed").execute()
    if after["trashed"] or metadata["version"] != after["version"]:
        raise ValueError("google_document_changed_during_download")
    return ImportedDocument(
        external_id=metadata["id"], title=metadata["name"], revision=metadata["version"],
        body=body, url=metadata.get("webViewLink"), format=BINARY_FORMATS[metadata["mimeType"]],
    )


def _drive_document(service, metadata):
    """Export or download one non-folder Drive file, or skip an unsupported type."""
    mime = metadata["mimeType"]
    if mime == GOOGLE_DOC_MIME:
        return _export_google_document(service, metadata)
    if mime in BINARY_FORMATS:
        return _download_binary_document(service, metadata)
    return None


def google_documents(service, file_ids):
    """Export selected documents (Google Docs, PDF, DOCX) to text."""
    return [_drive_document(service, metadata) for metadata in google_document_selection(service, file_ids)]


def google_document_selection(service, file_ids):
    for file_id in file_ids:
        metadata = _drive_metadata(service, file_id)
        if metadata["trashed"]:
            continue
        if metadata["mimeType"] != GOOGLE_DOC_MIME and metadata["mimeType"] not in BINARY_FORMATS:
            raise ValueError("unsupported_google_document")
        yield metadata


def _folder_children(service, folder_id):
    items = []
    token = None
    while True:
        response = service.files().list(
            q=f"'{folder_id}' in parents and trashed = false",
            fields="nextPageToken,incompleteSearch, files(id,name,mimeType,version,webViewLink,trashed)",
            pageSize=100, pageToken=token, includeItemsFromAllDrives=True, supportsAllDrives=True,
        ).execute()
        if response.get("incompleteSearch"):
            raise ValueError("incomplete_drive_listing")
        items.extend(response.get("files", []))
        token = response.get("nextPageToken")
        if not token:
            break
    return items


def google_folder_documents(service, folder_id):
    """Recursively import Google Docs and PDF/DOCX under a Drive folder.

    Listings are paged and subfolders are walked, so a partial crawl cannot
    silently drop documents. Google Docs are exported to HTML, PDF/DOCX are
    downloaded and normalized later with Docling. Other child types (Sheets,
    Slides, images, ...) are skipped.
    """
    return [_drive_document(service, metadata) for metadata in google_folder_selection(service, folder_id)]


def google_folder_selection(service, folder_id):
    root = _drive_metadata(service, folder_id)
    if root["trashed"] or root["mimeType"] != GOOGLE_FOLDER_MIME:
        raise ValueError("invalid_drive_folder")
    stack = [folder_id]
    while stack:
        for item in _folder_children(service, stack.pop()):
            if item["mimeType"] == GOOGLE_FOLDER_MIME:
                stack.append(item["id"])
                continue
            if not item.get("trashed") and (item["mimeType"] == GOOGLE_DOC_MIME or item["mimeType"] in BINARY_FORMATS):
                yield item
