"""The records of the credential store: the result of get_credential and the inputs of the presets."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Credential:
    """One system of a vault: its url, its authority information and each secret (secret key -> value).

    `url` is None if the system has no url. `secrets` is an immutable map. The repr does not show the secrets.
    """

    url: str | None
    authority_info: tuple[str, ...]
    secrets: Mapping[str, str] = field(repr=False)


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


@dataclass(frozen=True)
class FakeSystem:
    """The url and the authority information of one system of the fake source."""

    vault: str
    system: str
    url: str | None = None
    authority_info: tuple[str, ...] = ()
