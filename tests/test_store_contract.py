"""Contract of the credential store: the same cases run against the fake preset and against a temporary vault.

A process has one store: each preset runs the cases in a new process. A change of the behaviour of
the vault store fails here until the fake preset has the same change.
"""
from __future__ import annotations

from pathlib import Path

from helpers import in_new_process, isolate, show  # noqa: F401 - fixture
from maya_creds import CredentialStore, CredentialStoreFactory, FakeSecret, FakeSystem, SecretNotFoundError, VaultHome
from maya_creds.testing import make_vault
from maya_creds.vault import store as vs

VAULT = "vault-example"
SYSTEMS = {"Example API 01": {"token": "t1", "user": "u1"}, "Example DB 01": {"password": "p1"}}
URL = "https://api.example.com"
AUTHORITY_INFO = ("Example authority", "Example contact")
PASSPHRASE = "contract-passphrase"
EXPECTED = [
    "t1", "p1",
    "not found: 1 reason", "not found: 1 reason", "not found: 1 reason",
    "https://api.example.com ('Example authority', 'Example contact') {'token': 't1', 'user': 'u1'}",
    "None () {'password': 'p1'}", "SecretNotFoundError",
    "t1", "u1",
]


def contract_cases(store: CredentialStore) -> None:
    """Print the result of each case of the contract."""
    show(lambda: store.get_secret(vault=VAULT, system="Example API 01", key="token"))
    show(lambda: store.get_secret(vault=VAULT, system="Example DB 01", key="password"))
    for vault, system, key in ((VAULT, "Example Other 01", "token"), (VAULT, "Example API 01", "password"),
                               ("vault-other", "Example API 01", "token")):
        try:
            store.get_secret(vault=vault, system=system, key=key)
        except SecretNotFoundError as error:
            clean = "t1" not in str(error) and "u1" not in str(error)
            print(f"not found: {len(error.reasons)} reason" if clean else "a secret is in the error")
    for system in ("Example API 01", "Example DB 01"):
        credential = store.get_credential(vault=VAULT, system=system)
        print(f"{credential.url} {credential.authority_info} {dict(credential.secrets)}")
    try:
        store.get_credential(vault=VAULT, system="Example Other 01")
    except SecretNotFoundError:
        print("SecretNotFoundError")
    with store.preload() as preload:
        preload.read(vault=VAULT, system="Example API 01", key="token")
        preload.read(vault=VAULT, system="Example API 01", key="user", env="EXAMPLE_USER")
    show(lambda: store.get_secret(vault=VAULT, system="Example API 01", key="token"))
    show(lambda: store.get_secret(vault=VAULT, system="Example API 01", key="user"))


def scenario_fake() -> None:
    contract_cases(store=CredentialStoreFactory.fake(secrets=[
        FakeSecret(vault=VAULT, system=system, key=key, value=value)
        for system, secrets in SYSTEMS.items() for key, value in secrets.items()],
        systems=[FakeSystem(vault=VAULT, system="Example API 01", url=URL, authority_info=AUTHORITY_INFO)]))


def scenario_vault() -> None:
    contract_cases(store=CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=Path("vaults") / VAULT)]))


def test_the_fake_preset_keeps_the_contract(tmp_path: Path) -> None:
    assert in_new_process(scenario=scenario_fake, cwd=tmp_path) == EXPECTED


def test_a_temporary_vault_keeps_the_contract(tmp_path: Path) -> None:
    home = make_vault(home=tmp_path / "vaults" / VAULT, systems=SYSTEMS, passphrase=PASSPHRASE)
    vs.Store(vault_home=home, passphrase=PASSPHRASE).set_system("Example API 01", url=URL,
                                                               authority_info=list(AUTHORITY_INFO))
    assert in_new_process(scenario=scenario_vault, cwd=tmp_path) == EXPECTED
