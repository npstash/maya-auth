"""The parts of a source of secrets."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass

from maya_auth.errors import MissKind


@dataclass(frozen=True)
class SecretQuery:
    """One secret: the vault, the system in the vault, the secret key and the environment variable."""

    vault: str
    system: str
    key: str
    env: str | None = None


@dataclass(frozen=True)
class EnvQuery:
    """One secret that only the environment source gives: the environment variable."""

    env: str


@dataclass(frozen=True)
class CredentialQuery:
    """All secrets of one system: the vault and the system in the vault."""

    vault: str
    system: str


@dataclass(frozen=True)
class Miss:
    """The source does not give the secret. The search continues with the next source.

    `enrol_hint` is a command that enrols this clone. It is set only if a vault home exists and does not open.
    """

    kind: MissKind
    reason: str
    enrol_hint: str | None = None


class Lookup(ABC):
    """The search of one source in one read. A read is one get_secret or one preload.

    A lookup can keep a connection or an open vault between the queries of one read.
    """

    name = ""

    @abstractmethod
    def find(self, query: SecretQuery) -> str | Miss:
        """Give the value, or a Miss. Raise CredentialStoreError to stop the search."""

    @abstractmethod
    def find_credential(self, query: CredentialQuery) -> Mapping[str, str] | Miss:
        """Give each secret of the system, or a Miss. Raise CredentialStoreError to stop the search."""

    def close(self) -> None:
        """Release the connections and the open vaults of this read."""


class Source(ABC):
    """A step of the credential store: it makes a lookup for each read."""

    @abstractmethod
    def lookup(self) -> Lookup:
        """A new lookup for one read."""

    def entry_id(self, vault: str, system: str) -> str | None:
        """The entry ID of the system in the vault of this source.

        None: the source has no vault entries, or the vault is not found or does not open."""
        return None

    def release(self, env: str) -> None:
        """Remove the secret of the variable `env` that the source keeps outside the store, after a preload."""
