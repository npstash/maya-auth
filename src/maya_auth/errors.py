"""The errors of the credential store. A message never holds a secret value."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class CredentialStoreError(RuntimeError):
    """The credential store cannot give a secret.

    Examples: a wrong argument, a wrong configuration section, a source that stops the search.
    """


class MissKind(Enum):
    """Why a source gives no secret."""

    ABSENT = "absent"            # the source is not configured, or its vault home or variable is not there
    NOT_GRANTED = "not granted"  # the daemon refuses the vault or the system
    LOCKED = "locked"            # the vault home exists and does not open
    MISSING = "missing"          # the source works and has no such system or secret key


@dataclass(frozen=True)
class SourceMiss:
    """The reason of one source: the source name, the kind and the text.

    `source` is "socket", "vault", "environment" or "fake". The text never holds a secret value.
    """

    source: str
    kind: MissKind
    text: str

    def __str__(self) -> str:
        return f"{self.source}: {self.text}"


class SecretNotFoundError(CredentialStoreError):
    """No source gives the secret. `reasons` holds the reason of each source, in the order of the sources."""

    def __init__(self, message: str, reasons: tuple[SourceMiss, ...]) -> None:
        super().__init__(message)
        self.reasons = reasons
