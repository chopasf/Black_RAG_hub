"""Catalog, policy and audit tables shared by the API and worker."""

import os
from uuid import NAMESPACE_URL, uuid4, uuid5

from sqlalchemy import (
    JSON, Boolean, Column, DateTime, Float, ForeignKey, Integer, LargeBinary, MetaData, String, Table,
    Text, UniqueConstraint, create_engine, false, func, select, true,
)

UPLOAD_SOURCE_ID = "uploads"
UPLOAD_SOURCE_NAME = "Загруженные файлы"


def upload_document_id(job_id):
    return str(uuid5(NAMESPACE_URL, f"document/{job_id}/{job_id}"))



def default_group_id(user):
    return "group-" + uuid5(NAMESPACE_URL, f"rag-hub-access-group/{user}").hex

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
    Column("restricted", Boolean, nullable=False, server_default=false()),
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
    Column("username", String(128), unique=True),
)
principal_username = func.coalesce(principals.c.username, principals.c.id)


def new_user_principal_id(conn, username):
    existing = conn.scalar(select(principals.c.kind).where(principals.c.id == username))
    if existing is None:
        return username
    if existing == "user":
        return "user-" + uuid4().hex
    raise ValueError("Account ID already belongs to a non-user principal.")


access_groups = Table(
    "access_groups", metadata,
    Column("id", ForeignKey("principals.id"), primary_key=True),
    Column("name", String(128), nullable=False, unique=True),
)
chat_agent_groups = Table(
    "chat_agent_groups", metadata,
    Column("agent_id", ForeignKey("principals.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", ForeignKey("access_groups.id", ondelete="CASCADE"), primary_key=True),
)
group_members = Table(
    "group_members", metadata,
    Column("user_id", ForeignKey("principals.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", ForeignKey("access_groups.id"), nullable=False, index=True),
)
accounts = Table(
    "auth_accounts", metadata,
    Column("principal_id", ForeignKey("principals.id", ondelete="CASCADE"), primary_key=True),
    Column("password_hash", String, nullable=False),
    Column("operator_role", String),
)
sessions = Table(
    "auth_sessions", metadata,
    Column("token_hash", String(64), primary_key=True),
    Column("principal_id", ForeignKey("auth_accounts.principal_id", ondelete="CASCADE"), nullable=False, index=True),
    Column("expires_at", Integer, nullable=False, index=True),
)
login_limits = Table(
    "auth_login_limits", metadata,
    Column("key", String(64), primary_key=True),
    Column("window", Integer, nullable=False),
    Column("attempts", Integer, nullable=False),
)
grants = Table(
    "source_grants", metadata,
    Column("principal_id", ForeignKey("principals.id"), primary_key=True),
    Column("source_id", ForeignKey("sources.id"), primary_key=True),
)
document_grants = Table(
    "document_grants", metadata,
    Column("document_id", ForeignKey("documents.id", ondelete="CASCADE"), primary_key=True),
    Column("principal_id", ForeignKey("principals.id", ondelete="CASCADE"), primary_key=True),
)
audit = Table(
    "audit_events", metadata, Column("id", Integer, primary_key=True),
    Column("request_id", String, nullable=False, index=True),
    Column("time", DateTime(timezone=True), nullable=False, server_default=func.now(), index=True),
    Column("agent", String), Column("user_id", String), Column("operation", String),
    Column("status", String), Column("duration_ms", Float), Column("details", JSON),
)
answer_feedback = Table(
    "answer_feedback", metadata,
    Column("audit_id", ForeignKey("audit_events.id", ondelete="CASCADE"), primary_key=True),
    Column("helpful", Boolean, nullable=False),
    Column("comment", Text, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)
jobs = Table(
    "jobs", metadata, Column("id", String, primary_key=True),
    Column("status", String, nullable=False), Column("attempts", Integer, nullable=False),
)

source_connections = Table(
    "source_connections", metadata,
    Column("source_id", ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True),
    Column("connector", String, nullable=False),
    Column("config", JSON, nullable=False),
    Column("secret", LargeBinary),
    Column("schedule", String, nullable=False, server_default="manual"),
    Column("enabled", Boolean, nullable=False, server_default=true()),
    Column("last_sync_at", DateTime(timezone=True)),
    Column("last_attempt_at", DateTime(timezone=True)),
    Column("last_error", String),
    Column("processed_documents", Integer, nullable=False, server_default="0"),
)

uploads = Table(
    "upload_payloads", metadata,
    Column("job_id", ForeignKey("jobs.id", ondelete="CASCADE"), primary_key=True),
    Column("extension", String(5), nullable=False),
    Column("content", LargeBinary, nullable=False),
)

upload_replacements = Table(
    "upload_replacements", metadata,
    Column("job_id", ForeignKey("jobs.id", ondelete="CASCADE"), primary_key=True),
    Column("extension", String(5), nullable=False),
    Column("content", LargeBinary, nullable=False),
    Column("name", String, nullable=False),
)

file_uploads = Table(
    "file_uploads", metadata,
    Column("job_id", ForeignKey("jobs.id", ondelete="CASCADE"), primary_key=True),
    Column("document_id", String, unique=True, nullable=False),
    Column("name", String, nullable=False),
)

mask_config = Table(
    "mask_config", metadata,
    Column("id", Integer, primary_key=True),
    Column("revision", Integer, nullable=False),
    Column("overrides", JSON, nullable=False),
)
retired_index_versions = Table(
    "retired_index_versions", metadata,
    Column("version_id", String, primary_key=True),
)

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg://rag:rag@localhost/rag")
engine = create_engine(DATABASE_URL, pool_pre_ping=True, hide_parameters=True)


def visible_documents(conn, identities):
    if len(identities) != 2 or not all(identities):
        return []
    agent, user = identities
    group = select(group_members.c.group_id).where(group_members.c.user_id == user).scalar_subquery()
    statement = select(documents).where(
        documents.c.published_version.is_not(None), documents.c.withdrawn.is_(False),
    )
    for identity in (agent, group):
        statement = statement.where(
            documents.c.source_id.in_(
                select(grants.c.source_id).where(grants.c.principal_id == identity)
            ),
            documents.c.restricted.is_(False) | documents.c.id.in_(
                select(document_grants.c.document_id).where(document_grants.c.principal_id == identity)
            ),
        )
    return conn.execute(statement).mappings().all()
