"""The configuration section of a service: `{vault, secrets: {name: {entry, key, env}}}`."""

from __future__ import annotations

from collections.abc import Mapping

from maya_auth.errors import CredentialStoreError
from maya_auth.sources.base import CredentialQuery, SecretQuery
from maya_auth.vault.model import NAME

SECTION_KEYS = ("vault", "secrets")
SECRET_KEYS = ("entry", "key", "env")


def _check_names(vault: str, system: str) -> None:
    if not isinstance(vault, str) or not NAME.fullmatch(vault):
        raise CredentialStoreError(f"the vault name {vault!r} is not valid: "
                                   "use 1 to 64 letters, digits, '.', '_', '-'")
    if not isinstance(system, str) or not system:
        raise CredentialStoreError("the system must be a text that is not empty")


def check_credential_query(query: CredentialQuery) -> CredentialQuery:
    """Give `query` if its names are valid. A wrong name is a CredentialStoreError."""
    _check_names(query.vault, query.system)
    return query


def check_query(query: SecretQuery) -> SecretQuery:
    """Give `query` if its names are valid. A wrong name is a CredentialStoreError."""
    _check_names(query.vault, query.system)
    if not isinstance(query.key, str) or not query.key:
        raise CredentialStoreError("the key must be a text that is not empty")
    if query.env is not None and (not isinstance(query.env, str) or not query.env):
        raise CredentialStoreError("env must be None or a text that is not empty")
    return query


def parse_section(section: Mapping[str, object]) -> dict[str, SecretQuery]:
    """The query of each secret of the section, by its name."""
    if not isinstance(section, Mapping):
        raise CredentialStoreError("the credentials section must be a mapping")
    unknown = sorted(str(k) for k in section if k not in SECTION_KEYS)
    if unknown:
        raise CredentialStoreError(f"the credentials section has unknown keys: {', '.join(unknown)}; "
                                   f"give only {', '.join(SECTION_KEYS)}")
    vault = section.get("vault")
    if not isinstance(vault, str):
        raise CredentialStoreError("credentials.vault must be the name of a vault")
    secrets = section.get("secrets")
    if not isinstance(secrets, Mapping):
        raise CredentialStoreError("credentials.secrets must be a mapping")
    queries: dict[str, SecretQuery] = {}
    for name, ref in secrets.items():
        where = f"credentials.secrets.{name}"
        if not isinstance(name, str) or not isinstance(ref, Mapping):
            raise CredentialStoreError(f"{where} must be a mapping")
        unknown = sorted(str(k) for k in ref if k not in SECRET_KEYS)
        if unknown:
            raise CredentialStoreError(f"{where} has unknown keys: {', '.join(unknown)}")
        fields: dict[str, str | None] = {}
        for field in SECRET_KEYS:
            value = ref.get(field)
            if value is None and field != "env":
                raise CredentialStoreError(f"{where} has no '{field}'")
            if value is not None and (not isinstance(value, str) or not value):
                raise CredentialStoreError(f"{where}.{field} must be a text that is not empty")
            fields[field] = value
        entry, key = fields["entry"], fields["key"]
        if entry is None or key is None:
            raise CredentialStoreError(f"{where} needs 'entry' and 'key'")
        queries[name] = check_query(SecretQuery(vault, entry, key, fields["env"]))
    return queries
