"""Catalog, policy and audit tables shared by the API and worker."""

import os

from sqlalchemy import (
    JSON, Boolean, Column, DateTime, Float, ForeignKey, Integer, LargeBinary, MetaData, String, Table,
    Text, UniqueConstraint, create_engine, false, func, select,
)

metadata = MetaData()
sources = Table(
    "sources", metadata, Column("id", String, primary_key=True),
    Column("name", String, nullable=False), Column("kind", String, nullable=False),
)
documents = Table(
    "documents", metadata, Column("id", String, primary_key=True),
    Column("source_id", ForeignKey("sources.id"), nullable=False),
    Column("external_id", String, nullable=False),
    Column("published_version", String),
    Column("withdrawn", Boolean, nullable=False, server_default=false()),
    UniqueConstraint("source_id", "external_id"),
)
versions = Table(
    "versions", metadata, Column("id", String, primary_key=True),
    Column("document_id", ForeignKey("documents.id"), nullable=False),
    Column("revision", String, nullable=False), Column("title", String, nullable=False),
    Column("rules_version", String, nullable=False), Column("source_url", Text),
)
chunks = Table(
    "chunks", metadata, Column("id", String, primary_key=True),
    Column("version_id", ForeignKey("versions.id"), nullable=False),
    Column("text", Text, nullable=False), Column("line", Integer, nullable=False),
)
principals = Table(
    "principals", metadata, Column("id", String, primary_key=True),
    Column("kind", String, nullable=False), Column("token_hash", String, unique=True),
)
grants = Table(
    "source_grants", metadata,
    Column("principal_id", ForeignKey("principals.id"), primary_key=True),
    Column("source_id", ForeignKey("sources.id"), primary_key=True),
)
audit = Table(
    "audit_events", metadata, Column("id", Integer, primary_key=True),
    Column("request_id", String, nullable=False, index=True),
    Column("time", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("agent", String), Column("user_id", String), Column("operation", String),
    Column("status", String), Column("duration_ms", Float), Column("details", JSON),
)
jobs = Table(
    "jobs", metadata, Column("id", String, primary_key=True),
    Column("status", String, nullable=False), Column("attempts", Integer, nullable=False),
)

uploads = Table(
    "upload_payloads", metadata,
    Column("job_id", ForeignKey("jobs.id", ondelete="CASCADE"), primary_key=True),
    Column("extension", String(5), nullable=False),
    Column("content", LargeBinary, nullable=False),
)

mask_config = Table(
    "mask_config", metadata,
    Column("id", Integer, primary_key=True),
    Column("revision", Integer, nullable=False),
    Column("overrides", JSON, nullable=False),
)
retired_index_versions = Table(
    "retired_index_versions", metadata,
    Column("version_id", ForeignKey("versions.id"), primary_key=True),
)

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg://rag:rag@localhost/rag")
engine = create_engine(DATABASE_URL, pool_pre_ping=True, hide_parameters=True)


def visible_documents(conn, identities):
    statement = select(documents).where(documents.c.published_version.is_not(None))
    for identity in identities:
        statement = statement.where(
            documents.c.source_id.in_(
                select(grants.c.source_id).where(grants.c.principal_id == identity)
            )
        )
    return conn.execute(statement).mappings().all()
