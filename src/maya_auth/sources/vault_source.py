"""The vault source: the vault home of this clone, opened with a clone key."""

from __future__ import annotations

import shlex
from collections.abc import Mapping
from types import MappingProxyType

from maya_auth.errors import MissKind
from maya_auth.locator import VaultLocator
from maya_auth.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source
from maya_auth.vault.errors import CredentialError
from maya_auth.vault.store import Store


class _VaultLookup(Lookup):
    name = "vault"

    def __init__(self, locator: VaultLocator, recipient: str | None, access_log: bool) -> None:
        self._locator = locator
        self._recipient = recipient
        self._access_log = access_log
        self._stores: dict[str, Store | Miss] = {}

    def _open(self, vault: str) -> Store | Miss:
        """The open store of `vault`, or the Miss of its vault home. The result is kept for this read."""
        if vault in self._stores:
            return self._stores[vault]
        home = self._locator.locate(vault)
        found: Store | Miss
        if home is None:
            found = Miss(MissKind.ABSENT, self._locator.missing(vault))
        elif not (home / "vault.json").is_file():
            found = Miss(MissKind.ABSENT, f"the folder {home} holds no vault: vault.json is missing")
        else:
            store = Store(home, recipient=self._recipient, access_log=self._access_log)
            try:
                store.open()
                found = store
            except CredentialError as exc:
                command = ["auth", "--vault-home", str(home), "enrol"]
                if self._recipient is not None:
                    command.append(self._recipient)
                found = Miss(MissKind.LOCKED, f"the vault home does not open: {exc}", enrol_hint=shlex.join(command))
        self._stores[vault] = found
        return found

    def find(self, query: SecretQuery) -> str | Miss:
        store = self._open(query.vault)
        if isinstance(store, Miss):
            return store
        try:
            value = store.get_secret(query.system, query.key)
        except CredentialError as exc:
            return Miss(MissKind.MISSING, str(exc))
        if not value:
            return Miss(MissKind.MISSING, f"the secret {query.key!r} of the system {query.system!r} is empty")
        return value

    def find_credential(self, query: CredentialQuery) -> Mapping[str, str] | Miss:
        store = self._open(query.vault)
        if isinstance(store, Miss):
            return store
        try:
            return MappingProxyType(dict(store.get_credential(query.system).secrets()))
        except CredentialError as exc:
            return Miss(MissKind.MISSING, str(exc))


class VaultSource(Source):
    """Reads the secrets from the vault home that the locator finds.

    `recipient` selects the one clone key that opens the vault. `access_log=False` writes no
    line into the access log, e.g. for a vault home that is read-only.
    """

    def __init__(self, locator: VaultLocator, recipient: str | None = None, access_log: bool = True) -> None:
        self._locator = locator
        self._recipient = recipient
        self._access_log = access_log

    def lookup(self) -> Lookup:
        return _VaultLookup(self._locator, self._recipient, self._access_log)

    def entry_id(self, vault: str, system: str) -> str | None:
        home = self._locator.locate(vault)
        if home is None or not (home / "vault.json").is_file():
            return ""
        try:
            return Store(home, recipient=self._recipient, access_log=self._access_log).entry_id(system)
        except (CredentialError, OSError, ValueError):
            return ""
