"""The builder of the credential store."""

from __future__ import annotations

import os
from collections.abc import Mapping, MutableMapping
from pathlib import Path

from maya_auth.errors import CredentialStoreError
from maya_auth.locator import VaultLocator, make_locator
from maya_auth.source_store import SourceCredentialStore
from maya_auth.sources.base import Source
from maya_auth.sources.env_source import EnvSource
from maya_auth.sources.fake_source import FakeSource
from maya_auth.sources.socket_source import SOCKET_VARIABLE, SocketSource
from maya_auth.sources.vault_source import VaultSource
from maya_auth.store import CredentialStore
from maya_auth.vault.model import NAME


class CredentialStoreBuilder:
    """Makes a credential store.

    A preset gives a finished store. The steps give a store with the sources in the order of
    the calls. Each step can occur one time.
    """

    def __init__(self) -> None:
        self._steps: list[tuple[str, Source]] = []

    def build_default(self, socket: Path | str | None = None) -> CredentialStore:
        """The socket source, then the vault source, then the environment source.

        The socket path is `socket`, else the variable AUTH_TRANSPORT_SOCKET. Without both,
        the store has no socket.
        """
        return CredentialStoreBuilder().with_socket(socket).with_vault().with_env().build()

    def build_fake(self, values: Mapping[tuple[str, str], str]) -> CredentialStore:
        """A store with fixed values for tests: (system, key) -> value. The vault name has no effect."""
        return CredentialStoreBuilder().with_fake(values).build()

    def _add(self, name: str, source: Source) -> CredentialStoreBuilder:
        if any(step == name for step, _ in self._steps):
            raise CredentialStoreError(f"the step {name!r} is given more than one time")
        self._steps.append((name, source))
        return self

    def with_socket(self, path: Path | str | None = None) -> CredentialStoreBuilder:
        """Add the socket source. The path is `path`, else the variable AUTH_TRANSPORT_SOCKET.

        Without both, the source gives no secret, and the search continues with the next source.
        """
        value = str(path) if path is not None else os.environ.get(SOCKET_VARIABLE, "")
        return self._add("socket", SocketSource(Path(value) if value else None))

    def with_vault(self, locator: VaultLocator | Path | str | None = None, recipient: str | None = None,
                   access_log: bool = True) -> CredentialStoreBuilder:
        """Add the vault source.

        `locator` is a locator, or the vault home of each vault name. Without it, the vault home
        is `vaults/<name>` in the working folder or a parent folder. `recipient` selects the one
        clone key that opens the vault. `access_log=False` writes no access log, e.g. for a
        vault home that is read-only.
        """
        if recipient is not None and (not isinstance(recipient, str) or not NAME.fullmatch(recipient)):
            raise CredentialStoreError(f"the recipient name {recipient!r} is not valid: "
                                       "use 1 to 64 letters, digits, '.', '_', '-'")
        return self._add("vault", VaultSource(make_locator(locator), recipient, access_log))

    def with_env(self, environ: MutableMapping[str, str] | None = None) -> CredentialStoreBuilder:
        """Add the environment source. `environ` is os.environ by default."""
        return self._add("env", EnvSource(environ))

    def with_fake(self, values: Mapping[tuple[str, str], str]) -> CredentialStoreBuilder:
        """Add the fake source: (system, key) -> value."""
        return self._add("fake", FakeSource(values))

    def build(self) -> CredentialStore:
        """The store with the sources of the steps, in the order of the steps."""
        if not self._steps:
            raise CredentialStoreError("give at least one step before build()")
        return SourceCredentialStore([source for _, source in self._steps])
