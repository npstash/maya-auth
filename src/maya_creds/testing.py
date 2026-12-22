"""Test helpers for the users of the credential store.

make_vault() makes a vault for a test in a temporary folder. The vault source opens it with a
plain clone key. The helper changes no module of maya_creds and uses no OS keyring.

    from maya_creds import CredentialStoreFactory, VaultHome
    from maya_creds.testing import make_vault

    home = make_vault(home=tmp_path / "vaults" / "vault-example", systems={"Example API 01": {"token": "t1"}})
    store = CredentialStoreFactory.vaults(homes=[VaultHome(name="vault-example", path=home)])
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from secrets import token_urlsafe

from maya_creds.errors import CredentialStoreError
from maya_creds.vault.errors import CredentialError
from maya_creds.vault.store import Store

DEFAULT_RECIPIENT = "test-clone"


def make_vault(home: Path, systems: Mapping[str, Mapping[str, str]], recipient: str | None = DEFAULT_RECIPIENT,
               passphrase: str | None = None) -> Path:
    """Make a vault in the folder `home` with `systems`: system name -> secret key -> value. Give `home`.

    `recipient` is the name of the clone key `clone.<recipient>.key` that opens the vault. The key
    file is plain, not encrypted. With None, no clone key opens the vault: the vault is locked.
    `passphrase` is the master passphrase, random by default. Use the vault only in tests:
    the key file is not protected.
    """
    passphrase = passphrase or token_urlsafe(24)
    try:
        store = Store(home, passphrase, access_log=False)
        store.create_vault()
        for system, secrets in systems.items():
            store.set_system(system, secrets=dict(secrets))
        if recipient is not None:
            Store(home, passphrase, access_log=False).enrol(recipient, None)
    except CredentialError as exc:
        raise CredentialStoreError(f"the test vault in {home} cannot be made: {exc}") from exc
    return home
