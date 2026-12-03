"""Normalize file and connector snapshots before publication."""

import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx

from hub.connectors import ImportedDocument, github_documents, google_documents

FIXTURES = Path("fixtures")
FILE_EXTENSIONS = {".txt", ".pdf", ".docx", ".md", ".html"}
SOURCE_KINDS = {
    "operations": "file", "internal": "file", "attachment": "file",
    "github": "github", "google": "google_docs",
}


@lru_cache
def converter():
    from docling.document_converter import DocumentConverter

    return DocumentConverter()


def normalize(body, kind):
    from docling.datamodel.base_models import InputFormat

    return converter().convert_string(body, InputFormat(kind)).document.export_to_markdown()


def file_document(path):
    raw = path.read_bytes()
    if path.suffix.lower() == ".txt":
        body = raw.decode("utf-8")
    elif path.suffix.lower() in {".pdf", ".docx", ".md", ".html"}:
        body = converter().convert(path).document.export_to_markdown()
    else:
        raise ValueError("unsupported_file")
    return ImportedDocument(path.name, path.name, hashlib.sha256(raw).hexdigest(), body)


def github_snapshot():
    snapshot = json.loads((FIXTURES / "github.json").read_text())

    def transport(request):
        if "/commits/" in request.url.path:
            return httpx.Response(200, json={"sha": snapshot["commit"]})
        if "/git/trees/" in request.url.path:
            return httpx.Response(200, json=snapshot["tree"])
        path = request.url.path.split("/contents/", 1)[1]
        return httpx.Response(200, text=snapshot["files"][path])

    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        records = github_documents(client, "synthetic/atlas", "main", "")
    return [
        ImportedDocument(doc.external_id, doc.title, doc.revision, normalize(doc.body, "md"))
        for doc in records
    ]


def google_snapshot():
    from googleapiclient.discovery import build
    from httplib2 import Response

    class SnapshotTransport:
        def request(self, uri, method="GET", **_kwargs):
            url = urlsplit(uri)
            if method != "GET" or url.hostname != "www.googleapis.com":
                raise ValueError("unknown_snapshot_request")
            if url.path.endswith("/synthetic-atlas/export"):
                if parse_qs(url.query).get("mimeType") != ["text/html"]:
                    raise ValueError("unexpected_export_format")
                return Response({"status": "200", "content-type": "text/html"}), (
                    FIXTURES / "google.html"
                ).read_bytes()
            if not url.path.endswith("/synthetic-atlas"):
                raise ValueError("unknown_snapshot_document")
            data = {
                "id": "synthetic-atlas", "name": "Памятка Atlas", "version": "1",
                "trashed": False, "mimeType": "application/vnd.google-apps.document",
            }
            return Response({"status": "200", "content-type": "application/json"}), json.dumps(data).encode()

    service = build("drive", "v3", http=SnapshotTransport(), static_discovery=True)
    records = google_documents(service, ["synthetic-atlas"])
    return [
        ImportedDocument(doc.external_id, doc.title, doc.revision, normalize(doc.body, "html"))
        for doc in records
    ]


def configured_sources():
    sources = dict(SOURCE_KINDS)
    if os.getenv("GITHUB_REPOSITORY"):
        sources["github-live"] = "github"
    if os.getenv("GOOGLE_DOC_IDS"):
        sources["google-live"] = "google_docs"
    return sources


def snapshot(source):
    if source == "attachment":
        return [file_document(FIXTURES / "attachment.docx")]
    if source == "github":
        return github_snapshot()
    if source == "github-live":
        repo = os.environ["GITHUB_REPOSITORY"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ValueError("invalid_github_repository")
        with httpx.Client(timeout=15) as client:
            records = github_documents(client, repo, os.getenv("GITHUB_REF", "main"), os.environ["GITHUB_TOKEN"])
        return [
            ImportedDocument(
                doc.external_id, doc.title, doc.revision,
                normalize(doc.body, "md") if doc.title.lower().endswith(".md") else doc.body, doc.url,
            )
            for doc in records
        ]
    if source == "google":
        return google_snapshot()
    if source == "google-live":
        file_ids = [item.strip() for item in os.getenv("GOOGLE_DOC_IDS", "").split(",") if item.strip()]
        if not file_ids:
            raise ValueError("no_selected_google_docs")
        from google.oauth2.credentials import Credentials
        from googleapiclient.discovery import build

        credentials = Credentials.from_authorized_user_file(
            os.environ["GOOGLE_DRIVE_CREDENTIALS_FILE"],
            scopes=["https://www.googleapis.com/auth/drive.readonly"],
        )
        with build("drive", "v3", credentials=credentials, static_discovery=True) as service:
            records = google_documents(service, file_ids)
        return [
            ImportedDocument(doc.external_id, doc.title, doc.revision, normalize(doc.body, "html"), doc.url)
            for doc in records
        ]
    return [file_document(FIXTURES / f"{source}.txt")]
