"""Helpers and fixtures of the tests of the credential store: no real keyring, no real vault, no real socket.

A test module imports the fixtures that it uses.
"""
from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

import pytest

from daemon_double import DaemonDouble
from maya_creds import CredentialStoreError, SecretNotFoundError
from maya_creds.vault import access_log, providers
from maya_creds.vault import store as vs

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"


def in_new_process(scenario: Callable[[], None], cwd: Path, env: Mapping[str, str] | None = None) -> list[str]:
    """Run `scenario` in a new Python process in the folder `cwd` and give the lines of its output.

    A process has one credential store and one preload: each scenario that makes a store runs in
    its own process. The process has the isolation of the fixture `isolate` and the environment of
    this process with `env`. The process must end with the exit code 0.
    """
    code = "\n".join([
        "import pathlib",
        "from maya_creds.vault import access_log, providers, store",
        "providers.PROVIDERS = []",
        "access_log.CLI = False",
        f"store.BACKUPS = pathlib.Path({str(cwd / 'backups')!r})",
        f"from {scenario.__module__} import {scenario.__name__}",
        f"{scenario.__name__}()",
    ])
    environment = {**os.environ, **(env or {}), "PYTHONPATH": os.pathsep.join([str(SRC), str(TESTS)])}
    done = subprocess.run([sys.executable, "-c", code], cwd=cwd, env=environment, capture_output=True, text=True,
                          timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout.splitlines()


def show(call: Callable[[], object]) -> None:
    """Print the result of `call`, or the type and the text of its CredentialStoreError.

    For a SecretNotFoundError, print the source and the kind of each reason.
    """
    try:
        print(call())
    except SecretNotFoundError as error:
        print("SecretNotFoundError: " + ", ".join(f"{r.source} {r.kind.value}" for r in error.reasons))
    except CredentialStoreError as error:
        print(f"CredentialStoreError: {str(error).splitlines()[0]}")



@pytest.fixture(autouse=True)
def isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Backups into tmp_path, no real keyring, the caller from the Python stack, no variables of the store."""
    monkeypatch.setattr(vs, "BACKUPS", tmp_path / "backups")
    monkeypatch.setattr(providers, "PROVIDERS", [])
    monkeypatch.setattr(access_log, "CLI", False)
    monkeypatch.delenv("CREDS_TRANSPORT_SOCKET", raising=False)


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
