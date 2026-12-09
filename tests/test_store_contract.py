"""Contract of the credential store: each case runs against the fake preset and against a temporary vault.

A change of the behaviour of the vault store fails here until the fake preset has the same change.
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from helpers import isolate  # noqa: F401 - fixture
from maya_auth import CredentialStore, CredentialStoreBuilder, SecretNotFoundError
from maya_auth.testing import make_vault

VAULT = "vault-example"
SYSTEMS = {"Example API 01": {"token": "t1", "user": "u1"}, "Example DB 01": {"password": "p1"}}
MakeStore = Callable[[dict[str, dict[str, str]]], CredentialStore]


@pytest.fixture(params=["fake", "vault"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> CredentialStore:
    if request.param == "fake":
        return CredentialStoreBuilder().build_fake(
            {(system, key): value for system, secrets in SYSTEMS.items() for key, value in secrets.items()})
    home = make_vault(tmp_path / "vaults" / VAULT, SYSTEMS)
    return CredentialStoreBuilder().with_vault(home).build()


def test_a_secret_gives_its_value(store: CredentialStore) -> None:
    assert store.get_secret(VAULT, "Example API 01", "token") == "t1"
    assert store.get_secret(VAULT, "Example DB 01", "password") == "p1"


def test_an_unknown_system_or_key_is_not_found(store: CredentialStore) -> None:
    for system, key in (("Example Other 01", "token"), ("Example API 01", "password")):
        with pytest.raises(SecretNotFoundError) as error:
            store.get_secret(VAULT, system, key)
        assert len(error.value.reasons) == 1 and "t1" not in str(error.value) and "u1" not in str(error.value)


def test_load_gives_each_secret_of_the_section(store: CredentialStore) -> None:
    secrets = store.load({"vault": VAULT, "secrets": {
        "api": {"entry": "Example API 01", "key": "token"},
        "user": {"entry": "Example API 01", "key": "user", "env": "EXAMPLE_USER"},
        "db": {"entry": "Example DB 01", "key": "password"}}})
    assert (secrets.get("api"), secrets.get("user"), secrets.get("db")) == ("t1", "u1", "p1")
