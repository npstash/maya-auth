"""The socket source: a credential daemon on a Unix socket, through the secrets protocol."""

from __future__ import annotations

from pathlib import Path

from maya_creds.errors import MissKind
from maya_creds.records import Credential
from maya_creds.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source
from maya_creds.sources.secrets_client import TIMEOUT_S, SecretsClient

SOCKET_VARIABLE = "CREDS_TRANSPORT_SOCKET"


class _SocketLookup(Lookup):
    name = "socket"

    def __init__(self, path: Path, timeout_s: float) -> None:
        self._client = SecretsClient(path=path, timeout_s=timeout_s)
        self._systems: dict[CredentialQuery, Credential | None] = {}

    def _credential(self, query: CredentialQuery) -> Credential | Miss:
        """The system, asked one time in this read, or the Miss."""
        if query not in self._systems:
            self._systems[query] = self._client.get(vault=query.vault, entry=query.system)
        credential = self._systems[query]
        if credential is None:
            return Miss(kind=MissKind.NOT_GRANTED, reason="the daemon gave 'not granted' for the vault or the system")
        return credential

    def find_credential(self, query: CredentialQuery) -> Credential | Miss:
        return self._credential(query=query)

    def find(self, query: SecretQuery) -> str | Miss:
        credential = self._credential(query=CredentialQuery(vault=query.vault, system=query.system))
        if isinstance(credential, Miss):
            return credential
        value = credential.secrets.get(query.key)
        if not value:
            return Miss(kind=MissKind.MISSING, reason=f"the daemon gave no value for the secret {query.key!r}")
        return value

    def close(self) -> None:
        self._client.close()


class SocketSource(Source):
    """Asks the daemon on the socket `path`."""

    def __init__(self, path: Path, timeout_s: float = TIMEOUT_S) -> None:
        self._path = path
        self._timeout_s = timeout_s

    def lookup(self) -> Lookup:
        return _SocketLookup(path=self._path, timeout_s=self._timeout_s)
