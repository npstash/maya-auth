"""The credential store: it asks its sources in their order."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from types import MappingProxyType

from maya_auth.errors import CredentialStoreError, MissKind
from maya_auth.names import check_credential_query, check_request
from maya_auth.sources.base import EnvQuery, Miss, SecretQuery, Source
from maya_auth.sources.chain import SourceChain, not_found
from maya_auth.sources.env_source import EnvSource


class CredentialStore:
    """Gives secrets by vault name, system name and secret key.

    The store asks the sources in their order. The first source that gives the secret ends the
    search. Make a store with a preset of CredentialStoreFactory.
    """

    def __init__(self, sources: Sequence[Source]) -> None:
        self._sources = tuple(sources)
        self._kept: dict[SecretQuery | EnvQuery, str] = {}

    def get_secret(self, vault: str | None = None, system: str | None = None, key: str | None = None,
                   env: str | None = None) -> str:
        """Give the secret `key` of the system `system` in the vault `vault`.

        `env` is the name of an environment variable. The environment source reads it, or the
        file that `<env>_FILE` gives. Give only `env` to ask only the environment source. Give
        vault, system and key together, or none of them; else raise CredentialStoreError.
        Give the kept value of a preloaded secret without a new read. If no source gives the
        secret, raise SecretNotFoundError.
        """
        query = check_request(vault=vault, system=system, key=key, env=env)
        kept = self._kept.get(self._kept_key(query=query))
        return kept if kept is not None else self._read(query=query)

    def preload(self, vault: str | None = None, system: str | None = None, key: str | None = None,
                env: str | None = None) -> None:
        """Read a secret now and keep its value in the store. The arguments are as for get_secret.

        After the read, remove the variable `env` and `<env>_FILE` from the environment source.
        Thus the child processes do not get the secret. If no source gives the secret, raise
        SecretNotFoundError at once and remove no variable.
        """
        query = check_request(vault=vault, system=system, key=key, env=env)
        self._kept[self._kept_key(query=query)] = self._read(query=query)
        if query.env is not None:
            for source in self._sources:
                source.release(env=query.env)

    def get_credential(self, vault: str, system: str) -> Mapping[str, str]:
        """Give each secret of the system `system` in the vault `vault`: secret key -> value.

        The environment source does not take part. If no source gives the system, raise SecretNotFoundError.
        The result is an immutable map.
        """
        query = check_credential_query(vault=vault, system=system)
        chain = SourceChain(sources=self._sources)
        try:
            return MappingProxyType(dict(chain.find_credential(query=query)))
        finally:
            chain.close()

    def entry_id(self, vault: str, system: str) -> str | None:
        """Give the entry ID of the system in the vault: the HMAC of the name, keyed from the master key.

        The ID does not tell if the system exists, and it does not show the name. `auth --vault <vault>
        get-system <ID>` gives the system with the passphrase. Give None if the store has no vault source,
        the vault is not found or does not open, or a name is not valid. Never raise for these cases.
        """
        try:
            check_credential_query(vault=vault, system=system)
        except CredentialStoreError:
            return None
        for source in self._sources:
            found = source.entry_id(vault=vault, system=system)
            if found is not None:
                return found
        return None

    @staticmethod
    def _kept_key(query: SecretQuery | EnvQuery) -> SecretQuery | EnvQuery:
        """The key of a kept value: a secret without its variable, or the variable alone."""
        return replace(query, env=None) if isinstance(query, SecretQuery) else query

    def _read(self, query: SecretQuery | EnvQuery) -> str:
        if isinstance(query, EnvQuery):
            return self._read_env(query=query)
        chain = SourceChain(sources=self._sources)
        try:
            return chain.find(query=query)
        finally:
            chain.close()

    def _read_env(self, query: EnvQuery) -> str:
        """Ask only the environment source."""
        misses: list[tuple[str, Miss]] = []
        for source in self._sources:
            if isinstance(source, EnvSource):
                found = source.read(env=query.env)
                if not isinstance(found, Miss):
                    return found
                misses.append((EnvSource.name, found))
        if not misses:
            misses.append((EnvSource.name, Miss(kind=MissKind.ABSENT, reason="the store has no environment source")))
        raise not_found(what=f"the variable {query.env!r}", misses=misses)
