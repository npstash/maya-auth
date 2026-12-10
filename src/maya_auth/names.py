"""The checks of the names and the arguments of the credential store."""

from __future__ import annotations

from maya_auth.errors import CredentialStoreError
from maya_auth.sources.base import CredentialQuery, EnvQuery, SecretQuery
from maya_auth.vault.model import NAME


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


def _check_env(env: object) -> str | None:
    if env is not None and (not isinstance(env, str) or not env):
        raise CredentialStoreError("env must be None or a text that is not empty")
    return env


def check_request(vault: object, system: object, key: object, env: object) -> SecretQuery | EnvQuery:
    """The query of the arguments of get_secret and preload.

    Give vault, system and key, and optionally env. Or give only env: then only the environment
    source is asked. Each other combination is a CredentialStoreError.
    """
    given = [value is not None for value in (vault, system, key)]
    if not any(given):
        checked = _check_env(env)
        if checked is None:
            raise CredentialStoreError("give vault, system and key, or give only env")
        return EnvQuery(env=checked)
    if not all(given):
        raise CredentialStoreError("give vault, system and key together, or give only env")
    query = check_credential_query(vault=vault, system=system)
    if not isinstance(key, str) or not key:
        raise CredentialStoreError("the key must be a text that is not empty")
    return SecretQuery(vault=query.vault, system=query.system, key=key, env=_check_env(env))
