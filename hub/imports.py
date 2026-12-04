"""Normalize file and connector snapshots before publication."""

import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx

from hub.connectors import (
    ImportedDocument, github_documents, github_selection, google_document_selection, google_documents,
    google_folder_documents, google_folder_selection,
)

FIXTURES = Path("fixtures")
FILE_EXTENSIONS = {".txt", ".pdf", ".docx", ".md", ".html"}
SOURCE_KINDS = {
    "operations": "file", "internal": "file", "attachment": "file",
    "github": "github", "google": "google_docs",
}


@lru_cache
def converter():
    from docling.document_converter import DocumentConverter

    from docling.datamodel.base_models import InputFormat
    from docling.datamodel.pipeline_options import PdfPipelineOptions
    from docling.document_converter import PdfFormatOption

    settings = os.getenv("DOCLING_OCR")
    if not settings:
        return DocumentConverter()
    options = PdfPipelineOptions()
    options.do_ocr = settings == "1"
    return DocumentConverter(format_options={InputFormat.PDF: PdfFormatOption(pipeline_options=options)})


def normalize(body, kind):
    from docling.datamodel.base_models import InputFormat

    if isinstance(body, (bytes, bytearray)):
        from io import BytesIO

        from docling.datamodel.base_models import DocumentStream

        source = DocumentStream(name=f"document.{kind}", stream=BytesIO(bytes(body)))
        return converter().convert(source).document.export_to_markdown()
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
        ImportedDocument(doc.external_id, doc.title, doc.revision, normalize(doc.body, doc.format))
        for doc in records
    ]


def configured_sources():
    sources = dict(SOURCE_KINDS)
    if os.getenv("GITHUB_REPOSITORY"):
        sources["github-live"] = "github"
    if os.getenv("GOOGLE_DOC_IDS"):
        sources["google-live"] = "google_docs"
    return sources


GITHUB_REPOSITORY_PATTERN = r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"


def connection_documents(connector, config, credential=""):
    """Fetch documents for an admin-managed connection.

    The crawl is all-or-nothing: a failed or partial listing raises before any
    document is returned, so an incomplete sync can never look like a deletion.
    """
    config = config or {}
    if connector == "github":
        repository = (config.get("repository") or "").strip()
        if not re.fullmatch(GITHUB_REPOSITORY_PATTERN, repository):
            raise ValueError("invalid_github_repository")
        ref = (config.get("ref") or "").strip()
        paths = tuple(config.get("paths") or ()) or None
        with httpx.Client(timeout=15) as client:
            records = github_documents(client, repository, ref, credential or "", paths)
        return [
            ImportedDocument(
                doc.external_id, doc.title, doc.revision,
                normalize(doc.body, "md") if doc.title.lower().endswith(".md") else doc.body, doc.url,
            )
            for doc in records
        ]
    if connector == "google_docs":
        folder_id = (config.get("folder_id") or "").strip()
        file_ids = [item.strip() for item in config.get("doc_ids", []) if item.strip()]
        if not folder_id and not file_ids:
            raise ValueError("no_selected_google_docs")
        if not credential:
            raise ValueError("google_credentials_required")
        with google_drive_service(credential) as service:
            records = (
                google_folder_documents(service, folder_id) if folder_id
                else google_documents(service, file_ids)
            )
        return [
            ImportedDocument(doc.external_id, doc.title, doc.revision, normalize(doc.body, doc.format), doc.url)
            for doc in records
        ]
    raise ValueError("unknown_connector")


def google_drive_service(credential):
    from google.oauth2.credentials import Credentials
    from googleapiclient.discovery import build

    credentials = Credentials.from_authorized_user_info(
        json.loads(credential), scopes=["https://www.googleapis.com/auth/drive.readonly"],
    )
    return build("drive", "v3", credentials=credentials, static_discovery=True)


def preview_connection(connector, config, credential):
    """Check access and count selected files using metadata only."""
    if connector == "github":
        with httpx.Client(timeout=15) as client:
            _, _, _, selected = github_selection(
                client, config["repository"], config.get("ref", ""), credential, config.get("paths"),
            )
        return {"documents": len(selected)}
    with google_drive_service(credential) as service:
        folder = config.get("folder_id")
        selected = google_folder_selection(service, folder) if folder else google_document_selection(service, config["doc_ids"])
        return {"documents": sum(1 for _ in selected)}


def test_connection(connector, config, credential=""):
    """Dry-run a connection using the real adapter without publishing anything."""
    records = connection_documents(connector, config, credential)
    return {"documents": len(records)}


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
            ImportedDocument(doc.external_id, doc.title, doc.revision, normalize(doc.body, doc.format), doc.url)
            for doc in records
        ]
    return [file_document(FIXTURES / f"{source}.txt")]
