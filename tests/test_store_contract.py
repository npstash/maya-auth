"""Contract of the credential store: each case runs against the fake preset and against a temporary vault.

A change of the behaviour of the vault store fails here until the fake preset has the same change.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from helpers import isolate  # noqa: F401 - fixture
from maya_auth import CredentialStore, CredentialStoreFactory, FakeSecret, SecretNotFoundError, VaultHome
from maya_auth.testing import make_vault

VAULT = "vault-example"
SYSTEMS = {"Example API 01": {"token": "t1", "user": "u1"}, "Example DB 01": {"password": "p1"}}


@pytest.fixture(params=["fake", "vault"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> CredentialStore:
    if request.param == "fake":
        return CredentialStoreFactory.fake(secrets=[
            FakeSecret(vault=VAULT, system=system, key=key, value=value)
            for system, secrets in SYSTEMS.items() for key, value in secrets.items()])
    home = make_vault(home=tmp_path / "vaults" / VAULT, systems=SYSTEMS)
    return CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=home)])


def test_a_secret_gives_its_value(store: CredentialStore) -> None:
    assert store.get_secret(vault=VAULT, system="Example API 01", key="token") == "t1"
    assert store.get_secret(vault=VAULT, system="Example DB 01", key="password") == "p1"


def test_an_unknown_vault_system_or_key_is_not_found(store: CredentialStore) -> None:
    for vault, system, key in ((VAULT, "Example Other 01", "token"), (VAULT, "Example API 01", "password"),
                               ("vault-other", "Example API 01", "token")):
        with pytest.raises(SecretNotFoundError) as error:
            store.get_secret(vault=vault, system=system, key=key)
        assert len(error.value.reasons) == 1 and "t1" not in str(error.value) and "u1" not in str(error.value)


def test_get_credential_gives_each_secret_of_the_system(store: CredentialStore) -> None:
    assert store.get_credential(vault=VAULT, system="Example API 01") == SYSTEMS["Example API 01"]
    with pytest.raises(SecretNotFoundError):
        store.get_credential(vault=VAULT, system="Example Other 01")


def test_preload_keeps_each_secret(store: CredentialStore) -> None:
    store.preload(vault=VAULT, system="Example API 01", key="token")
    store.preload(vault=VAULT, system="Example API 01", key="user", env="EXAMPLE_USER")
    assert store.get_secret(vault=VAULT, system="Example API 01", key="token") == "t1"
    assert store.get_secret(vault=VAULT, system="Example API 01", key="user") == "u1"
