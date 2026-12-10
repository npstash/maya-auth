"""The input records of the presets of the credential store factory."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class VaultHome:
    """The vault home `path` of the vault `name`."""

    name: str
    path: Path


@dataclass(frozen=True)
class FakeSecret:
    """One fixed secret of the fake source: the vault, the system, the secret key and the value."""

    vault: str
    system: str
    key: str
    value: str
