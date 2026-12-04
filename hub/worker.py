"""Load synthetic demo jobs and publish complete versions."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
from getpass import getpass
import logging
import os
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert

from hub.credentials import decrypt
from hub.db import (
    UPLOAD_SOURCE_ID, UPLOAD_SOURCE_NAME, access_groups, audit, chunks, default_group_id, documents, engine,
    file_uploads, grants, group_members, jobs,
    principals, retired_index_versions, source_connections, sources, upload_document_id, upload_replacements,
    uploads, versions,
)
from hub.index import index
from hub.connectors import ImportedDocument
from hub.imports import FILE_EXTENSIONS, configured_sources, connection_documents, file_document, snapshot
from hub.masking import index_version, mask, read_config, rules_from, use_rules

logger = logging.getLogger(__name__)

def stable_id(*parts):
    return str(uuid5(NAMESPACE_URL, "/".join(parts)))


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def seed():
    with engine.begin() as conn:
        first_start = conn.execute(select(principals.c.id).limit(1)).first() is None
        for name, kind in (("agent", "agent"), ("alice", "user"), ("bob", "user")):
            conn.execute(insert(principals).values(
                id=name, kind=kind, token_hash=digest(f"demo-{name}-local"),
                username=name if kind == "user" else None,
            ).on_conflict_do_nothing())
        conn.execute(insert(sources).values(
            id=UPLOAD_SOURCE_ID, name=UPLOAD_SOURCE_NAME, kind="file",
        ).on_conflict_do_nothing())
        for source, kind in configured_sources().items():
            conn.execute(insert(sources).values(id=source, name=source, kind=kind).on_conflict_do_nothing())
            conn.execute(insert(jobs).values(id=source, status="pending", attempts=0).on_conflict_do_nothing())
        for role, setting in (
            ("platform_admin", "RAG_ADMIN_KEY"),
            ("security", "RAG_SECURITY_KEY"),
            ("knowledge_owner", "RAG_KNOWLEDGE_KEY"),
        ):
            token = os.getenv(setting)
            if token:
                conn.execute(insert(principals).values(id=role, kind=role, token_hash=digest(token)).on_conflict_do_update(
                    index_elements=[principals.c.id], set_={"token_hash": digest(token)},
                ))
            else:
                conn.execute(update(principals).where(principals.c.id == role).values(token_hash=None))
        if not first_start:
            return
        for user, label in (("alice", "Алиса"), ("bob", "Боб")):
            group_id = default_group_id(user)
            conn.execute(principals.insert().values(id=group_id, kind="group"))
            conn.execute(access_groups.insert().values(id=group_id, name=label))
            conn.execute(group_members.insert().values(user_id=user, group_id=group_id))
        for principal, source in (
            ("agent", "operations"), ("agent", "internal"),
            ("alice", "operations"), ("alice", "internal"), ("bob", "operations"),
            ("agent", "github"), ("alice", "github"), ("bob", "github"),
            ("agent", "google"), ("alice", "google"),
            ("agent", "attachment"), ("alice", "attachment"),
        ):
            principal_id = principal if principal == "agent" else default_group_id(principal)
            conn.execute(insert(grants).values(principal_id=principal_id, source_id=source).on_conflict_do_nothing())


def publish(conn, source, item, rules_version, *, document_id=None, replacing=False):
    events = []
    title = mask(item.title, events, "title")
    cleaned = mask(item.body, events, "body")
    source_url = mask(item.url, events, "source_url") if item.url else None
    if source_url and (urlsplit(source_url).scheme != "https" or "[" in source_url):
        source_url = None
    is_upload = source == UPLOAD_SOURCE_ID
    if document_id is None:
        document_id = upload_document_id(item.external_id) if is_upload else stable_id("document", source, item.external_id)
    revision = digest("\0".join((item.revision, cleaned, title, source_url or "")))
    version_id = stable_id(document_id, revision, rules_version)
    conn.execute(insert(documents).values(
        id=document_id, source_id=source, external_id=digest(item.external_id), restricted=is_upload,
    ).on_conflict_do_nothing())
    current, withdrawn = conn.execute(select(documents.c.published_version, documents.c.withdrawn).where(
        documents.c.id == document_id,
    ).with_for_update()).one()
    if withdrawn and replacing:
        raise ValueError("upload_target_withdrawn")
    if withdrawn or current == version_id:
        return
    conn.execute(insert(versions).values(
        id=version_id, document_id=document_id, revision=revision, title=title, rules_version=rules_version, source_url=source_url,
    ).on_conflict_do_nothing())

    rows = []
    lines = cleaned.splitlines()
    for start in range(0, len(lines), 10):
        section = "\n".join(lines[max(0, start - 1):start + 10]).strip()
        for offset in range(0, len(section), 1000):
            rows.append({
                "id": stable_id(version_id, str(start), str(offset)),
                "version_id": version_id, "text": section[max(0, offset - 100):offset + 1000],
                "line": max(0, start - 1) + 1 + section.count("\n", 0, max(0, offset - 100)),
            })
    if rows:
        conn.execute(insert(chunks).values(rows).on_conflict_do_nothing())
        index().put(rows)
    conn.execute(update(documents).where(documents.c.id == document_id).values(published_version=version_id))
    obsolete = select(versions.c.id).where(
        versions.c.document_id == document_id, versions.c.rules_version != rules_version,
    )
    conn.execute(insert(retired_index_versions).from_select(["version_id"], obsolete).on_conflict_do_nothing())
    conn.execute(audit.insert().values(
        request_id=version_id, operation="import", status="published",
        details={"source_id": source, "fragment_count": len(rows), "masking": events},
    ))


def import_items(conn, source_id, replacement=None):
    if not source_id.startswith("upload-"):
        return snapshot(source_id)
    row = replacement if replacement is not None else conn.execute(select(uploads, file_uploads.c.name).join(
        file_uploads, file_uploads.c.job_id == uploads.c.job_id,
    ).where(uploads.c.job_id == source_id)).mappings().one()
    if row["extension"] not in FILE_EXTENSIONS:
        raise ValueError("unsupported_file")
    with TemporaryDirectory(prefix="rag-upload-") as directory:
        path = Path(directory) / ("upload" + row["extension"])
        path.write_bytes(row["content"])
        parsed = file_document(path)
    if not parsed.body.strip():
        raise ValueError("empty_document")
    return [ImportedDocument(source_id, row["name"], parsed.revision, parsed.body)]


def retire_missing(conn, source_id, items):
    missing = list(conn.execute(select(documents.c.id, documents.c.published_version).where(
        documents.c.source_id == source_id, documents.c.published_version.is_not(None),
        documents.c.external_id.not_in({digest(item.external_id) for item in items}),
    )))
    if not missing:
        return
    conn.execute(update(documents).where(documents.c.id.in_([item.id for item in missing])).values(
        published_version=None,
    ))
    conn.execute(insert(retired_index_versions).values([
        {"version_id": item.published_version} for item in missing
    ]).on_conflict_do_nothing())
    conn.execute(audit.insert().values(
        request_id=str(uuid4()), operation="retire_missing_documents", status="allow",
        details={"source_id": source_id, "documents": len(missing)},
    ))


def schedule_due():
    now = datetime.now(timezone.utc)
    for schedule, minutes in (("15m", 15), ("60m", 60), ("24h", 1440)):
        cutoff = now - timedelta(minutes=minutes)
        due = select(source_connections.c.source_id).where(
            source_connections.c.enabled.is_(True), source_connections.c.schedule == schedule,
            or_(source_connections.c.last_attempt_at.is_(None), source_connections.c.last_attempt_at <= cutoff),
        )
        with engine.begin() as conn:
            conn.execute(update(jobs).where(
                jobs.c.id.in_(due), jobs.c.status.in_(("published", "failed")),
            ).values(status="pending", attempts=0))


def run_job(kinds=None):
    with engine.begin() as conn:
        pending = select(jobs).where(jobs.c.status == "pending")
        if kinds is not None:
            pending = pending.where(jobs.c.id.in_(kinds))
        job = conn.execute(pending.order_by(
            jobs.c.attempts, jobs.c.id,
        ).limit(1).with_for_update(skip_locked=True)).mappings().first()
        if job is None:
            return False
        connection = conn.execute(select(source_connections).where(
            source_connections.c.source_id == job["id"],
        )).mappings().one_or_none()
        if connection and not connection["enabled"]:
            conn.execute(update(jobs).where(jobs.c.id == job["id"]).values(status="disabled"))
            return True
        state = "published"
        error_type = None
        processed = 0
        is_upload = job["id"].startswith("upload-")
        source_id = UPLOAD_SOURCE_ID if is_upload else job["id"]
        replacement = None
        document_id = None
        if is_upload:
            replacement = conn.execute(select(upload_replacements).where(
                upload_replacements.c.job_id == job["id"],
            )).mappings().one_or_none()
            document_id = conn.scalar(select(file_uploads.c.document_id).where(file_uploads.c.job_id == job["id"]))
        try:
            with conn.begin_nested():
                _, overrides = read_config(conn)
                rules = rules_from(overrides)
                with use_rules(rules, "index"):
                    items = (connection_documents(connection["connector"], connection["config"], decrypt(connection["secret"]))
                             if connection else import_items(conn, job["id"], replacement))
                    for item in items:
                        publish(conn, source_id, item, index_version(rules),
                                document_id=document_id, replacing=replacement is not None)
                    if replacement is not None:
                        payload = insert(uploads).values(
                            job_id=job["id"], extension=replacement["extension"], content=replacement["content"],
                        )
                        conn.execute(payload.on_conflict_do_update(
                            index_elements=[uploads.c.job_id],
                            set_={"extension": payload.excluded.extension, "content": payload.excluded.content},
                        ))
                        conn.execute(update(file_uploads).where(file_uploads.c.job_id == job["id"]).values(
                            name=replacement["name"],
                        ))
                        conn.execute(upload_replacements.delete().where(upload_replacements.c.job_id == job["id"]))
                    if connection:
                        retire_missing(conn, source_id, items)
                        processed = len(items)
        except Exception as error:
            error_type = type(error).__name__
            attempts = job["attempts"] + 1
            state = "failed" if attempts >= 3 else "pending"
            conn.execute(audit.insert().values(
                request_id=stable_id("job", job["id"], str(attempts)),
                operation="import", status="failed", details={"error_type": error_type, "source_id": source_id},
            ))
        if state == "failed" and replacement is not None:
            conn.execute(upload_replacements.delete().where(upload_replacements.c.job_id == job["id"]))
        elif state == "failed" and is_upload:
            has_archive = conn.scalar(select(versions.c.id).where(
                versions.c.document_id == document_id,
            ).limit(1))
            if not has_archive:
                conn.execute(uploads.delete().where(uploads.c.job_id == job["id"]))
        conn.execute(update(jobs).where(jobs.c.id == job["id"]).values(
            status=state, attempts=job["attempts"] + 1,
        ))
        if connection:
            sync_update = {"last_attempt_at": func.now(), "last_error": error_type}
            if state == "published":
                sync_update.update(last_sync_at=func.now(), processed_documents=processed)
            conn.execute(update(source_connections).where(source_connections.c.source_id == source_id).values(**sync_update))
        logger.info("source=%s status=%s attempt=%s", job["id"], state, job["attempts"] + 1)
        return True


def cleanup_retired_index():
    with engine.begin() as conn:
        item = conn.execute(select(retired_index_versions.c.version_id, versions.c.document_id).outerjoin(
            versions, versions.c.id == retired_index_versions.c.version_id,
        ).order_by(retired_index_versions.c.version_id).limit(1)).mappings().first()
        if item is None:
            return False
        active = conn.scalar(select(documents.c.published_version).where(
            documents.c.id == item["document_id"],
        ).with_for_update())
        if active != item["version_id"]:
            index().remove_versions([item["version_id"]])
        conn.execute(retired_index_versions.delete().where(
            retired_index_versions.c.version_id == item["version_id"],
        ))
    return True


def unpublish(document_id):
    """Clear the PostgreSQL pointer before removing points. Safe to retry."""
    with engine.begin() as conn:
        result = conn.execute(update(documents).where(
            documents.c.id == document_id,
        ).values(published_version=None, withdrawn=True))
        if not result.rowcount:
            raise ValueError("unknown_document")
        conn.execute(audit.insert().values(
            request_id=str(uuid4()), operation="unpublish", status="allow",
            details={"document_id": document_id},
        ))
    with engine.begin() as conn:
        current = conn.execute(select(documents.c.published_version).where(
            documents.c.id == document_id,
        ).with_for_update()).scalar_one()
        retired = list(conn.scalars(select(versions.c.id).where(versions.c.document_id == document_id)))
        index().remove_versions([version for version in retired if version != current])


def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    logging.getLogger().setLevel(logging.WARNING)
    logger.setLevel(logging.INFO)
    parser = argparse.ArgumentParser()
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--requeue", choices=configured_sources())
    actions.add_argument("--create-principal", nargs=2, metavar=("ID", "KIND"))
    actions.add_argument("--unpublish", type=UUID)
    args = parser.parse_args()
    if args.create_principal:
        principal_id, kind = args.create_principal
        if kind not in {"agent", "user"} or not principal_id or len(principal_id) > 128:
            parser.error("Use a principal ID and one kind: agent or user")
        secret = getpass("Token: ")
        if len(secret) < 24:
            parser.error("Use a token of at least 24 characters")
        with engine.begin() as conn:
            conn.execute(principals.insert().values(
                id=principal_id, kind=kind, token_hash=digest(secret),
                username=principal_id if kind == "user" else None,
            ))
        return
    if args.requeue:
        with engine.begin() as conn:
            conn.execute(update(jobs).where(jobs.c.id == args.requeue).values(status="pending", attempts=0))
        return
    if args.unpublish:
        unpublish(str(args.unpublish))
        return
    index().initialize()
    seed()
    while True:
        schedule_due()
        worked = run_job()
        try:
            worked = cleanup_retired_index() or worked
        except Exception as error:
            logger.warning("index_cleanup_retry error_type=%s", type(error).__name__)
        time.sleep(2 if worked else 5)


if __name__ == "__main__":
    main()
