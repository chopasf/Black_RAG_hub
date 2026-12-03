"""Move per-user access grants into individual initial groups."""

from uuid import NAMESPACE_URL, uuid5

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

ACL = (("source_grants", "source_id"), ("document_grants", "document_id"))


def upgrade():
    op.create_table(
        "access_groups",
        sa.Column("id", sa.String(), sa.ForeignKey("principals.id"), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False, unique=True),
    )
    op.create_table(
        "group_members",
        sa.Column("user_id", sa.String(), sa.ForeignKey("principals.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("group_id", sa.String(), sa.ForeignKey("access_groups.id"), nullable=False),
    )
    op.create_index("ix_group_members_group_id", "group_members", ["group_id"])
    conn = op.get_bind()
    users = list(conn.scalars(sa.text("SELECT id FROM principals WHERE kind = 'user' ORDER BY id")))
    used_names = set()
    for user in users:
        group = "group-" + uuid5(NAMESPACE_URL, f"rag-hub-access-group/{user}").hex
        name = {"alice": "Алиса", "bob": "Боб"}.get(user, f"Доступ: {user}")[:128]
        if name in used_names:
            name = f"{name[:85]} · {group[-32:]}"
        used_names.add(name)
        conn.execute(sa.text("INSERT INTO principals (id, kind) VALUES (:group, 'group')"), {"group": group})
        conn.execute(sa.text("INSERT INTO access_groups (id, name) VALUES (:group, :name)"),
                     {"group": group, "name": name})
        conn.execute(sa.text("INSERT INTO group_members (user_id, group_id) VALUES (:user, :group)"),
                     {"user": user, "group": group})
        for table, resource in ACL:
            conn.execute(sa.text(
                f"INSERT INTO {table} (principal_id, {resource}) "
                f"SELECT :group, {resource} FROM {table} WHERE principal_id = :user"
            ), {"user": user, "group": group})
            conn.execute(sa.text(f"DELETE FROM {table} WHERE principal_id = :user"), {"user": user})


def downgrade():
    conn = op.get_bind()
    for table, resource in ACL:
        conn.execute(sa.text(
            f"INSERT INTO {table} (principal_id, {resource}) "
            f"SELECT m.user_id, a.{resource} FROM {table} a JOIN group_members m ON a.principal_id=m.group_id"
        ))
        conn.execute(sa.text(f"DELETE FROM {table} WHERE principal_id IN (SELECT id FROM access_groups)"))
    op.drop_table("group_members")
    op.drop_table("access_groups")
    conn.execute(sa.text("DELETE FROM principals WHERE kind = 'group'"))
