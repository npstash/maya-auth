"""The presets that make a credential store."""

from __future__ import annotations

import os
import threading
from collections.abc import Sequence
from pathlib import Path

from maya_creds.errors import CredentialStoreError
from maya_creds.names import check_vault_name
from maya_creds.records import FakeSecret, FakeSystem, VaultHome
from maya_creds.sources.base import Source
from maya_creds.sources.env_source import EnvSource
from maya_creds.sources.fake_source import FakeSource
from maya_creds.sources.socket_source import SOCKET_VARIABLE, SocketSource
from maya_creds.sources.vault_source import VaultSource
from maya_creds.store import _FACTORY_KEY, CredentialStore

# A process has one store. The flag never goes back to False.
_store_lock = threading.Lock()
_store_made = False


def _use_up() -> None:
    """Use up the one store of the process. A second call raises CredentialStoreError."""
    global _store_made
    with _store_lock:
        if _store_made:
            raise CredentialStoreError("a process has only one credential store")
        _store_made = True


def _make(sources: Sequence[Source]) -> CredentialStore:
    """The store of the sources. Call it only after _use_up."""
    return CredentialStore(sources=sources, factory_key=_FACTORY_KEY)


class CredentialStoreFactory:
    """Makes the credential store of the process. Each preset gives a finished store.

    A process has one store of any preset. Each preset call uses up this store first, also a call
    that raises. A later preset call raises CredentialStoreError.
    """

    @staticmethod
    def default(socket: str | None = None) -> CredentialStore:
        """The socket source, then the vault source, then the environment source.

        The socket path is `socket` if it is a text that is not empty, else the variable
        CREDS_TRANSPORT_SOCKET. Without both, the store has no socket source. The vault source
        searches `vaults/<name>` from the working folder upwards and writes the access log.
        """
        _use_up()
        path = socket if isinstance(socket, str) and socket else os.environ.get(SOCKET_VARIABLE, "")
        sources: list[Source] = [SocketSource(path=Path(path))] if path else []
        sources += [VaultSource(homes=None, recipient=None, access_log=True), EnvSource()]
        return _make(sources=sources)

    @staticmethod
    def vaults(homes: Sequence[VaultHome] | None = None, recipient: str | None = None,
               access_log: bool = True) -> CredentialStore:
        """Only the vault source.

        `homes` gives the vault home of each vault name. Another vault name is a miss of the kind
        ABSENT. Without `homes`, the source searches `vaults/<name>` from the working folder upwards.
        `recipient` selects the one clone key that opens the vault. `access_log=False` writes no
        line into the access log, e.g. for a vault home that is read-only.
        """
        _use_up()
        if recipient is not None:
            check_vault_name(vault=recipient, what="recipient name")
        found: dict[str, Path] | None = None
        if homes is not None:
            found = {}
            for home in homes:
                if not isinstance(home, VaultHome):
                    raise CredentialStoreError(f"a vault home must be a VaultHome, not {type(home).__name__}")
                name = check_vault_name(vault=home.name)
                if name in found:
                    raise CredentialStoreError(f"the vault {name} is given more than one time")
                found[name] = Path(home.path)
        return _make(sources=[VaultSource(homes=found, recipient=recipient, access_log=access_log)])

    @staticmethod
    def fake(secrets: Sequence[FakeSecret], systems: Sequence[FakeSystem] = ()) -> CredentialStore:
        """Only the fake source: fixed values for tests.

        `systems` gives the url and the authority information of a system. A system without a
        FakeSystem has the url None and no authority information.
        """
        _use_up()
        return _make(sources=[FakeSource(secrets=secrets, systems=systems)])
