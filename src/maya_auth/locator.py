"""Find the vault home of a vault name."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from maya_auth.errors import CredentialStoreError

VAULTS_FOLDER = "vaults"


class VaultLocator(ABC):
    """Finds the vault home of a vault name."""

    @abstractmethod
    def locate(self, vault: str) -> Path | None:
        """Give the vault home of `vault`, or None if no vault home is found."""

    def missing(self, vault: str) -> str:
        """The reason why `locate` finds no vault home of `vault`."""
        return f"no vault home of {vault} is found"


class SearchLocator(VaultLocator):
    """Searches `vaults/<name>` in the start folder, then in each parent folder."""

    def __init__(self, start: Path) -> None:
        self._start = start.resolve()

    def _folders(self) -> list[Path]:
        return [folder / VAULTS_FOLDER for folder in (self._start, *self._start.parents)]

    def locate(self, vault: str) -> Path | None:
        return next((folder / vault for folder in self._folders() if (folder / vault).is_dir()), None)

    def known(self) -> list[str]:
        """The names of the folders in each `vaults/` from the start folder upwards."""
        names: set[str] = set()
        for folder in self._folders():
            if folder.is_dir():
                names.update(p.name for p in folder.iterdir() if p.is_dir())
        return sorted(names)

    def missing(self, vault: str) -> str:
        return f"no folder {VAULTS_FOLDER}/{vault} in {self._start} or a parent folder"


class FixedLocator(VaultLocator):
    """Gives one vault home for each vault name."""

    def __init__(self, home: Path) -> None:
        self._home = home

    def locate(self, vault: str) -> Path | None:
        return self._home if self._home.is_dir() else None

    def missing(self, vault: str) -> str:
        return f"the vault home {self._home} is not a folder"


def default_locator(start: Path | None = None) -> VaultLocator:
    """A search of `vaults/<name>` from `start` upwards. The default start is the working folder."""
    return SearchLocator(start if start is not None else Path.cwd())


def make_locator(locator: VaultLocator | Path | str | None) -> VaultLocator:
    """The locator of an argument: a locator, a fixed vault home, or None for the default locator."""
    if isinstance(locator, VaultLocator):
        return locator
    if locator is None:
        return default_locator()
    if not str(locator):
        raise CredentialStoreError("the vault home is empty")
    return FixedLocator(Path(locator))
