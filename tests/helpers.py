"""Helpers and fixtures of the tests of the credential store: no real keyring, no real vault, no real socket.

A test module imports the fixtures that it uses.
"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from daemon_double import DaemonDouble
from maya_auth.vault import access_log, providers
from maya_auth.vault import store as vs

PW = "test-passphrase"


def make_vault(home: Path, systems: dict[str, dict[str, str]], enrol: bool = True) -> Path:
    """A temporary vault with `systems`. With `enrol`, a clone key of this clone opens it."""
    store = vs.Store(home, PW)
    store.create_vault()
    for name, secrets in systems.items():
        store.set_system(name, secrets=secrets)
    if enrol:
        vs.Store(home, PW).enrol("here", None)
    return home


@pytest.fixture(autouse=True)
def isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Backups into tmp_path, no real keyring, the caller from the Python stack, no variables of the store."""
    monkeypatch.setattr(vs, "BACKUPS", tmp_path / "backups")
    monkeypatch.setattr(providers, "PROVIDERS", [])
    monkeypatch.setattr(access_log, "CLI", False)
    monkeypatch.delenv("AUTH_TRANSPORT_SOCKET", raising=False)


@pytest.fixture
def workdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """tmp_path as the working folder. A socket path has at most 107 bytes: the tests use a relative path."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def daemons() -> Iterator[list[DaemonDouble]]:
    """The daemons that a test starts. They stop at the end of the test."""
    started: list[DaemonDouble] = []
    yield started
    for daemon in started:
        daemon.close()
