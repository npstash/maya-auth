"""The search of `vaults/<name>` in a start folder, then in each parent folder."""

from __future__ import annotations

from pathlib import Path

VAULTS_FOLDER = "vaults"


def _folders(start: Path) -> list[Path]:
    resolved = start.resolve()
    return [folder / VAULTS_FOLDER for folder in (resolved, *resolved.parents)]


def find_home(start: Path, vault: str) -> Path | None:
    """The first folder `vaults/<vault>` from `start` upwards, or None."""
    return next((folder / vault for folder in _folders(start) if (folder / vault).is_dir()), None)


def known_vaults(start: Path) -> list[str]:
    """The names of the folders in each `vaults/` from `start` upwards."""
    names: set[str] = set()
    for folder in _folders(start):
        if folder.is_dir():
            names.update(p.name for p in folder.iterdir() if p.is_dir())
    return sorted(names)


def not_found(start: Path, vault: str) -> str:
    """The reason why `find_home` finds no vault home of `vault`."""
    return f"no folder {VAULTS_FOLDER}/{vault} in {start.resolve()} or a parent folder"
