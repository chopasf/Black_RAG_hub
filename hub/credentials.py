"""Encrypt admin-managed connector credentials at rest with a server key.

The operator pastes a GitHub token or a Google OAuth2 authorized-user JSON into
the admin wizard. The value is encrypted with a symmetric key from
CONNECTOR_SECRET_KEY before it reaches PostgreSQL, returned write-only and never
written to logs. The same key must be present in the API and the worker.
"""

import os

from cryptography.fernet import Fernet, InvalidToken


class CredentialsUnavailable(Exception):
    """Raised when the server key is missing or a stored blob cannot be read."""


def _cipher():
    key = os.getenv("CONNECTOR_SECRET_KEY", "").strip()
    if not key:
        raise CredentialsUnavailable("connector_secret_key_required")
    try:
        return Fernet(key.encode())
    except (ValueError, TypeError):
        raise CredentialsUnavailable("invalid_connector_secret_key") from None


def encrypt(value: str) -> bytes:
    return _cipher().encrypt(value.encode("utf-8"))


def decrypt(blob) -> str:
    if blob is None:
        return ""
    try:
        return _cipher().decrypt(bytes(blob)).decode("utf-8")
    except InvalidToken:
        raise CredentialsUnavailable("credentials_unreadable") from None
