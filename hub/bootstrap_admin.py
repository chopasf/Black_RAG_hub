"""Provision the first platform administrator when explicitly configured."""

import os
import re

from sqlalchemy import select, text

from hub.auth import USERNAME_PATTERN, hash_password
from hub.db import accounts, engine, new_user_principal_id, principal_username, principals


def bootstrap_admin():
    password = os.getenv("RAG_ADMIN_PASSWORD", "")
    if not password:
        return
    username = os.getenv("RAG_ADMIN_USERNAME", "local-admin")
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(60412012)"))
        if conn.scalar(select(accounts.c.principal_id).where(
            accounts.c.operator_role == "platform_admin",
        ).limit(1)) is not None:
            return
        if not re.fullmatch(USERNAME_PATTERN, username):
            raise SystemExit("Invalid RAG_ADMIN_USERNAME.")
        existing_user = conn.scalar(select(principals.c.id).where(
            principals.c.kind == "user", principal_username == username,
        ).limit(1))
        if existing_user is not None:
            raise SystemExit("Bootstrap login already exists. Choose another RAG_ADMIN_USERNAME.")
        try:
            principal_id = new_user_principal_id(conn, username)
            password_hash = hash_password(password)
        except ValueError as error:
            raise SystemExit(str(error)) from None
        conn.execute(principals.insert().values(id=principal_id, kind="user", username=username))
        conn.execute(accounts.insert().values(
            principal_id=principal_id, password_hash=password_hash, operator_role="platform_admin",
        ))
    print("Initial platform administrator created.", flush=True)


if __name__ == "__main__":
    bootstrap_admin()
