"""Group uploaded files under one source while preserving effective grants."""

from hashlib import sha256
from uuid import NAMESPACE_URL, uuid5

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

GROUP = "uploads"


def upgrade():
    uploads = op.create_table(
        "file_uploads",
        sa.Column("job_id", sa.String(), sa.ForeignKey("jobs.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("document_id", sa.String(), nullable=False, unique=True),
        sa.Column("name", sa.String(), nullable=False),
    )
    conn = op.get_bind()
    conn.execute(sa.text("INSERT INTO sources (id, name, kind) VALUES (:id, :name, 'file')"),
                 {"id": GROUP, "name": "Загруженные файлы"})

    old = conn.execute(sa.text("""
        SELECT s.id, s.name, d.id AS document_id, d.restricted
        FROM sources s JOIN jobs j ON j.id = s.id
        LEFT JOIN documents d ON d.source_id = s.id
        WHERE s.id LIKE 'upload-%'
        ORDER BY s.id
    """)).mappings().all()
    group_grants = set()
    for row in old:
        job_id = row["id"]
        document_id = row["document_id"] or str(uuid5(NAMESPACE_URL, f"document/{job_id}/{job_id}"))
        conn.execute(uploads.insert().values(job_id=job_id, document_id=document_id, name=row["name"]))
        old_grants = set(conn.scalars(sa.text(
            "SELECT principal_id FROM source_grants WHERE source_id = :source"
        ), {"source": job_id}))
        if row["document_id"] is None and old_grants:
            conn.execute(sa.text(
                "INSERT INTO documents (id, source_id, external_id, restricted) "
                "VALUES (:document, :source, :external, TRUE)"
            ), {"document": document_id, "source": job_id, "external": sha256(job_id.encode()).hexdigest()})
        if row["document_id"] is not None or old_grants:
            effective = old_grants
            if row["restricted"]:
                effective = old_grants.intersection(conn.scalars(sa.text(
                    "SELECT principal_id FROM document_grants WHERE document_id = :document"
                ), {"document": document_id}))
            conn.execute(sa.text("DELETE FROM document_grants WHERE document_id = :document"),
                         {"document": document_id})
            if effective:
                conn.execute(sa.text(
                    "INSERT INTO document_grants (document_id, principal_id) VALUES (:document, :principal)"
                ), [{"document": document_id, "principal": principal} for principal in sorted(effective)])
                group_grants.update(effective)
            conn.execute(sa.text(
                "UPDATE documents SET source_id = :source, restricted = TRUE WHERE id = :document"
            ), {"source": GROUP, "document": document_id})
        conn.execute(sa.text("DELETE FROM source_grants WHERE source_id = :source"), {"source": job_id})
        conn.execute(sa.text("DELETE FROM sources WHERE id = :source"), {"source": job_id})

    if group_grants:
        conn.execute(sa.text("INSERT INTO source_grants (principal_id, source_id) VALUES (:principal, :source)"),
                     [{"principal": principal, "source": GROUP} for principal in sorted(group_grants)])


def downgrade():
    conn = op.get_bind()
    group_grants = set(conn.scalars(sa.text(
        "SELECT principal_id FROM source_grants WHERE source_id = :source"
    ), {"source": GROUP}))
    rows = conn.execute(sa.text("""
        SELECT f.job_id, f.name, d.id AS document_id, d.restricted
        FROM file_uploads f LEFT JOIN documents d ON d.id = f.document_id
    """)).mappings().all()
    for row in rows:
        conn.execute(sa.text("INSERT INTO sources (id, name, kind) VALUES (:id, :name, 'file')"),
                     {"id": row["job_id"], "name": row["name"]})
        if row["document_id"] is None:
            continue
        document_id = row["document_id"]
        effective = group_grants
        if row["restricted"]:
            effective = group_grants.intersection(conn.scalars(sa.text(
                "SELECT principal_id FROM document_grants WHERE document_id = :document"
            ), {"document": document_id}))
        if effective:
            conn.execute(sa.text(
                "INSERT INTO source_grants (principal_id, source_id) VALUES (:principal, :source)"
            ), [{"principal": principal, "source": row["job_id"]} for principal in sorted(effective)])
        conn.execute(sa.text("DELETE FROM document_grants WHERE document_id = :document"),
                     {"document": document_id})
        conn.execute(sa.text(
            "UPDATE documents SET source_id = :source, restricted = FALSE WHERE id = :document"
        ), {"source": row["job_id"], "document": document_id})
    conn.execute(sa.text("DELETE FROM source_grants WHERE source_id = :source"), {"source": GROUP})
    conn.execute(sa.text("DELETE FROM sources WHERE id = :source"), {"source": GROUP})
    op.drop_table("file_uploads")
