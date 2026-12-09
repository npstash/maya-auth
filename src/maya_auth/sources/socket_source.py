"""The socket source: a credential daemon on a Unix socket, through the secrets protocol."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from maya_auth.errors import MissKind
from maya_auth.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source
from maya_auth.sources.secrets_client import TIMEOUT_S, SecretsClient

SOCKET_VARIABLE = "AUTH_TRANSPORT_SOCKET"


class _SocketLookup(Lookup):
    name = "socket"

    def __init__(self, path: Path | None, timeout_s: float) -> None:
        self._client = SecretsClient(path, timeout_s) if path is not None else None
        self._systems: dict[tuple[str, str], dict[str, str] | None] = {}

    def _secrets(self, vault: str, system: str) -> dict[str, str] | Miss:
        """The secrets of the system, asked one time in this read, or the Miss."""
        if self._client is None:
            return Miss(MissKind.ABSENT, f"no socket is configured: give the socket path or set {SOCKET_VARIABLE}")
        if (vault, system) not in self._systems:
            self._systems[(vault, system)] = self._client.get(vault, system)
        secrets = self._systems[(vault, system)]
        if secrets is None:
            return Miss(MissKind.NOT_GRANTED, "the daemon gave 'not granted' for the vault or the system")
        return secrets

    def find_credential(self, query: CredentialQuery) -> Mapping[str, str] | Miss:
        return self._secrets(query.vault, query.system)

    def find(self, query: SecretQuery) -> str | Miss:
        secrets = self._secrets(query.vault, query.system)
        if isinstance(secrets, Miss):
            return secrets
        value = secrets.get(query.key)
        if not value:
            return Miss(MissKind.MISSING, f"the daemon gave no value for the secret {query.key!r}")
        return value

    def close(self) -> None:
        if self._client is not None:
            self._client.close()


class SocketSource(Source):
    """Asks the daemon on the socket `path`. Without a path, each query goes to the next source."""

    def __init__(self, path: Path | None, timeout_s: float = TIMEOUT_S) -> None:
        self._path = path
        self._timeout_s = timeout_s

    def lookup(self) -> Lookup:
        return _SocketLookup(self._path, self._timeout_s)
