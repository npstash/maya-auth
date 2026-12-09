"""The credential store over a sequence of sources."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import MappingProxyType

from maya_auth.errors import CredentialStoreError
from maya_auth.section import check_credential_query, check_query, parse_section
from maya_auth.sources.base import CredentialQuery, SecretQuery, Source
from maya_auth.sources.chain import SourceChain
from maya_auth.store import CredentialStore, LoadedSecrets


class _MapSecrets(LoadedSecrets):
    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = dict(values)

    def get(self, name: str) -> str:
        try:
            return self._values[name]
        except KeyError:
            raise CredentialStoreError(f"the configuration names no secret {name!r}") from None

    def __repr__(self) -> str:
        return f"LoadedSecrets({', '.join(sorted(self._values))})"   # the names only, never a value


class SourceCredentialStore(CredentialStore):
    """Asks the sources in their order. The first source that gives the secret ends the search."""

    def __init__(self, sources: Sequence[Source]) -> None:
        self._sources = tuple(sources)

    def get_secret(self, vault: str, system: str, key: str, env: str | None = None) -> str:
        query = check_query(SecretQuery(vault, system, key, env))
        chain = SourceChain(self._sources)
        try:
            return chain.find(query)
        finally:
            chain.close()

    def get_credential(self, vault: str, system: str) -> Mapping[str, str]:
        query = check_credential_query(CredentialQuery(vault, system))
        chain = SourceChain(self._sources)
        try:
            return MappingProxyType(dict(chain.find_credential(query)))
        finally:
            chain.close()

    def entry_id(self, vault: str, system: str) -> str:
        try:
            check_credential_query(CredentialQuery(vault, system))
        except CredentialStoreError:
            return ""
        for source in self._sources:
            found = source.entry_id(vault, system)
            if found is not None:
                return found
        return ""

    def load(self, section: Mapping[str, object]) -> LoadedSecrets:
        queries = parse_section(section)
        chain = SourceChain(self._sources)
        try:
            values = {name: chain.find(query) for name, query in queries.items()}
        finally:
            chain.close()
        for source in self._sources:
            source.release(queries.values())
        return _MapSecrets(values)
