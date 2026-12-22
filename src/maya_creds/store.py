"""The credential store and its preload block."""

from __future__ import annotations

import threading
from collections.abc import Sequence
from dataclasses import replace
from types import MappingProxyType, TracebackType
from typing import Final

from maya_creds.errors import CredentialStoreError
from maya_creds.names import check_credential_query, check_secret_query
from maya_creds.records import Credential
from maya_creds.sources.base import SecretQuery, Source
from maya_creds.sources.chain import SourceChain
from maya_creds.sources.env_source import EnvSource, remove_variable

# Only the factory gives this object to the constructor of CredentialStore.
_FACTORY_KEY: Final[object] = object()

# A process has one preload. The flag never goes back to False.
_preload_lock = threading.Lock()
_preload_used = False


class Preload:
    """The block of a preload: one read over the sources that stays open for the whole block.

    The socket connection stays open, and each vault opens one time, when a read first needs it.
    """

    def __init__(self, sources: Sequence[Source], cache: dict[SecretQuery, str]) -> None:
        self._sources = tuple(sources)
        self._cache = cache
        self._chain: SourceChain | None = None
        self._entered = False
        self._variables: list[str] = []
        self._lock = threading.Lock()

    def __enter__(self) -> Preload:
        with self._lock:
            if self._entered:
                raise CredentialStoreError("a preload block opens only one time")
            self._entered = True
            self._chain = SourceChain(sources=self._sources)
        return self

    def read(self, vault: str, system: str, key: str, env: str | None = None) -> None:
        """Read the secret `key` of the system `system` in the vault `vault` and keep its value in the store.

        The sources are asked in their order. The environment source reads the variable `env`, or the
        file that `<env>_FILE` gives. If no source gives the secret, raise SecretNotFoundError at once.
        Outside the block, raise CredentialStoreError.
        """
        query = check_secret_query(vault=vault, system=system, key=key, env=env)
        with self._lock:
            chain = self._chain
            if chain is None:
                raise CredentialStoreError("read is possible only inside the preload block")
            if query.env is not None:
                self._variables.append(query.env)
            self._cache[replace(query, env=None)] = chain.find(query=query)

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 traceback: TracebackType | None) -> None:
        """Remove the variables of each read, close the read, and on an exception discard each kept value."""
        with self._lock:
            chain, self._chain = self._chain, None
            try:
                for variable in self._variables:
                    remove_variable(variable=variable)
            finally:
                if exc_type is not None:
                    self._cache.clear()
                if chain is not None:
                    chain.close()


class CredentialStore:
    """Gives secrets by vault name, system name and secret key.

    The store asks the sources in their order. The first source that gives the secret ends the
    search. Make a store with a preset of CredentialStoreFactory.
    """

    def __init__(self, sources: Sequence[Source], factory_key: object) -> None:
        if factory_key is not _FACTORY_KEY:
            raise CredentialStoreError("make a credential store with a preset of CredentialStoreFactory")
        self._sources = tuple(sources)
        self._cache: dict[SecretQuery, str] = {}

    def preload(self) -> Preload:
        """Give the preload block of the process. A second call raises CredentialStoreError."""
        global _preload_used
        with _preload_lock:
            if _preload_used:
                raise CredentialStoreError("a process has only one preload")
            _preload_used = True
        return Preload(sources=self._sources, cache=self._cache)

    def get_secret(self, vault: str, system: str, key: str) -> str:
        """Give the secret `key` of the system `system` in the vault `vault`.

        Give the value that the preload keeps, without a new read. Else read the secret from the
        socket source and the vault source; the store does not keep this value. If no source gives
        the secret, raise SecretNotFoundError.
        """
        query = check_secret_query(vault=vault, system=system, key=key)
        kept = self._cache.get(query)
        if kept is not None:
            return kept
        chain = SourceChain(sources=[source for source in self._sources if not isinstance(source, EnvSource)])
        try:
            return chain.find(query=query)
        finally:
            chain.close()

    def get_credential(self, vault: str, system: str) -> Credential:
        """Give the system `system` in the vault `vault`: its url, its authority information and each secret.

        Each call is a fresh read; the store does not keep the result, and the preload does not take part.
        The environment source does not take part. If no source gives the system, raise SecretNotFoundError.
        `secrets` is an immutable map: secret key -> value.
        """
        query = check_credential_query(vault=vault, system=system)
        chain = SourceChain(sources=self._sources)
        try:
            found = chain.find_credential(query=query)
        finally:
            chain.close()
        return Credential(url=found.url, authority_info=tuple(found.authority_info),
                          secrets=MappingProxyType(dict(found.secrets)))

    def entry_id(self, vault: str, system: str) -> str | None:
        """Give the entry ID of the system in the vault: the HMAC of the name, keyed from the master key.

        The ID does not tell if the system exists, and it does not show the name. `creds --vault <vault>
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
