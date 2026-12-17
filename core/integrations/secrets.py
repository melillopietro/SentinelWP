"""
Encrypted storage for ticketing credentials (Jira / ServiceNow API tokens).

The credential an administrator enters is stored in Integration.secret_reference
as "enc:v1:<Fernet token>". Fernet (AES-128-CBC + HMAC-SHA256) is keyed by
WSA_INTEGRATION_KEY when set, otherwise by a key derived from the application
secret key (WSA_SECRET_KEY / the persisted per-install key).

The plaintext is bound to the integration id: a ciphertext copied onto another
integration (or another tenant) does not decrypt. If the key changes, stored
credentials can no longer be read and must be entered again.
"""
from __future__ import annotations

import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PREFIX = "enc:v1:"
_HKDF_INFO = b"sentinelwp-integration-credentials-v1"


class IntegrationSecretError(Exception):
    """The stored credential is missing or cannot be decrypted."""


def _key_material() -> bytes:
    dedicated = os.getenv("WSA_INTEGRATION_KEY", "").strip()
    if dedicated:
        return dedicated.encode("utf-8")
    from config import SECRET_KEY

    return str(SECRET_KEY).encode("utf-8")


def _fernet() -> Fernet:
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_HKDF_INFO).derive(_key_material())
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_secret(integration_id: str, secret: str) -> str:
    if not integration_id:
        raise ValueError("integration_id is required to bind the credential")
    if not secret:
        raise ValueError("secret must not be empty")
    payload = f"{integration_id}\n{secret}".encode("utf-8")
    return PREFIX + _fernet().encrypt(payload).decode("ascii")


def is_encrypted(stored: str) -> bool:
    return bool(stored) and stored.startswith(PREFIX)


def decrypt_secret(integration_id: str, stored: str) -> str:
    """Return the plaintext credential, or raise IntegrationSecretError."""
    if not is_encrypted(stored):
        raise IntegrationSecretError("No credential is stored for this integration.")
    try:
        payload = _fernet().decrypt(stored[len(PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeError) as exc:
        raise IntegrationSecretError(
            "The stored credential cannot be decrypted (the encryption key changed). Enter it again."
        ) from exc
    bound_id, _, secret = payload.partition("\n")
    if bound_id != integration_id or not secret:
        raise IntegrationSecretError("The stored credential does not belong to this integration. Enter it again.")
    return secret
