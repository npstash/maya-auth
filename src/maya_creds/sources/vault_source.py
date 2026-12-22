"""The vault source: the vault home of a vault name, opened with a clone key."""

from __future__ import annotations

import shlex
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

from maya_creds.errors import MissKind
from maya_creds.records import Credential
from maya_creds.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source
from maya_creds.vault import search
from maya_creds.vault.errors import CredentialError
from maya_creds.vault.store import Store


class VaultSource(Source):
    """Reads the secrets from the vault home of each vault name.

    `homes` gives the vault home of each vault name. Another vault name has no vault home.
    Without `homes`, the source searches `vaults/<name>` from the working folder upwards.
    `recipient` selects the one clone key that opens the vault. `access_log=False` writes no
    line into the access log, e.g. for a vault home that is read-only.
    """

    def __init__(self, homes: Mapping[str, Path] | None, recipient: str | None, access_log: bool) -> None:
        self._homes = dict(homes) if homes is not None else None
        self._start = Path.cwd()
        self._recipient = recipient
        self._access_log = access_log

    def home(self, vault: str) -> Path | Miss:
        """The vault home of `vault` with a vault in it, or the Miss."""
        if self._homes is None:
            found = search.find_home(start=self._start, vault=vault)
            if found is None:
                return Miss(kind=MissKind.ABSENT, reason=search.not_found(start=self._start, vault=vault))
        else:
            configured = self._homes.get(vault)
            if configured is None:
                return Miss(kind=MissKind.ABSENT, reason=f"the vault {vault} is not configured")
            if not configured.is_dir():
                return Miss(kind=MissKind.ABSENT, reason=f"the vault home {configured} is not a folder")
            found = configured
        if not (found / "vault.json").is_file():
            return Miss(kind=MissKind.ABSENT, reason=f"the folder {found} holds no vault: vault.json is missing")
        return found

    def store(self, home: Path) -> Store:
        """The vault store of `home` with the clone key and the access log of this source."""
        return Store(vault_home=home, recipient=self._recipient, access_log=self._access_log)

    def enrol_hint(self, home: Path) -> str:
        """The command that enrols this clone into the vault of `home`."""
        command = ["creds", "--vault-home", str(home), "enrol"]
        if self._recipient is not None:
            command.append(self._recipient)
        return shlex.join(command)

    def lookup(self) -> Lookup:
        return _VaultLookup(source=self)

    def entry_id(self, vault: str, system: str) -> str | None:
        home = self.home(vault=vault)
        if isinstance(home, Miss):
            return None
        try:
            return self.store(home=home).entry_id(system=system)
        except (CredentialError, OSError, ValueError):
            return None


class _VaultLookup(Lookup):
    name = "vault"

    def __init__(self, source: VaultSource) -> None:
        self._source = source
        self._stores: dict[str, Store | Miss] = {}

    def _open(self, vault: str) -> Store | Miss:
        """The open store of `vault`, or the Miss of its vault home. The result is kept for this read."""
        if vault in self._stores:
            return self._stores[vault]
        home = self._source.home(vault=vault)
        found: Store | Miss
        if isinstance(home, Miss):
            found = home
        else:
            store = self._source.store(home=home)
            try:
                store.open()
                found = store
            except CredentialError as exc:
                found = Miss(kind=MissKind.LOCKED, reason=f"the vault home does not open: {exc}",
                             enrol_hint=self._source.enrol_hint(home=home))
        self._stores[vault] = found
        return found

    def find(self, query: SecretQuery) -> str | Miss:
        store = self._open(vault=query.vault)
        if isinstance(store, Miss):
            return store
        try:
            value = store.get_secret(system=query.system, key=query.key)
        except CredentialError as exc:
            return Miss(kind=MissKind.MISSING, reason=str(exc))
        if not value:
            return Miss(kind=MissKind.MISSING, reason=f"the secret {query.key!r} of the system {query.system!r} is empty")
        return value

    def find_credential(self, query: CredentialQuery) -> Credential | Miss:
        store = self._open(vault=query.vault)
        if isinstance(store, Miss):
            return store
        try:
            found = store.get_credential(system=query.system)
        except CredentialError as exc:
            return Miss(kind=MissKind.MISSING, reason=str(exc))
        return Credential(url=found.url or None, authority_info=tuple(found.authority_info),
                          secrets=MappingProxyType(dict(found.secrets())))

    def close(self) -> None:
        self._stores.clear()
