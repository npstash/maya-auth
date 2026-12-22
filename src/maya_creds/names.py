"""The checks of the names and the arguments of the credential store."""

from __future__ import annotations

from maya_creds.errors import CredentialStoreError
from maya_creds.sources.base import CredentialQuery, SecretQuery
from maya_creds.vault.model import NAME


def check_vault_name(vault: object, what: str = "vault name") -> str:
    """Give `vault` if it is a valid name. Else raise CredentialStoreError."""
    if not isinstance(vault, str) or not NAME.fullmatch(vault):
        raise CredentialStoreError(f"the {what} {vault!r} is not valid: use 1 to 64 letters, digits, '.', '_', '-'")
    return vault


def check_credential_query(vault: object, system: object) -> CredentialQuery:
    """The query of all secrets of a system. A wrong name is a CredentialStoreError."""
    if not isinstance(system, str) or not system:
        raise CredentialStoreError("the system must be a text that is not empty")
    return CredentialQuery(vault=check_vault_name(vault), system=system)


def check_secret_query(vault: object, system: object, key: object, env: object = None) -> SecretQuery:
    """The query of one secret. A wrong name, key or variable name is a CredentialStoreError."""
    query = check_credential_query(vault=vault, system=system)
    if not isinstance(key, str) or not key:
        raise CredentialStoreError("the key must be a text that is not empty")
    if env is not None and (not isinstance(env, str) or not env):
        raise CredentialStoreError("env must be None or a text that is not empty")
    return SecretQuery(vault=query.vault, system=query.system, key=key, env=env)
