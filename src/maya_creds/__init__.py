"""maya-creds: the credential store.

    from maya_creds import CredentialStoreFactory
    store = CredentialStoreFactory.default()
    with store.preload() as preload:
        preload.read(vault="vault-example", system="Example API 01", key="token", env="EXAMPLE_TOKEN")
    token = store.get_secret(vault="vault-example", system="Example API 01", key="token")
    cred = store.get_credential(vault="vault-example", system="Example API 01")   # url, authority_info, secrets
"""

from maya_creds.errors import CredentialStoreError, MissKind, SecretNotFoundError, SourceMiss
from maya_creds.factory import CredentialStoreFactory
from maya_creds.records import Credential, FakeSecret, FakeSystem, VaultHome
from maya_creds.store import CredentialStore, Preload

__all__ = ["Credential", "CredentialStore", "CredentialStoreError", "CredentialStoreFactory", "FakeSecret",
           "FakeSystem", "MissKind", "Preload", "SecretNotFoundError", "SourceMiss", "VaultHome"]
__version__ = "0.0.6"
