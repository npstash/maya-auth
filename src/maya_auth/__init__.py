"""maya-auth: the credential store.

    from maya_auth import CredentialStoreFactory
    store = CredentialStoreFactory.default()
    token = store.get_secret(vault="vault-example", system="Example API 01", key="token", env="EXAMPLE_TOKEN")
"""

from maya_auth.errors import CredentialStoreError, MissKind, SecretNotFoundError, SourceMiss
from maya_auth.factory import CredentialStoreFactory
from maya_auth.records import FakeSecret, VaultHome
from maya_auth.store import CredentialStore

__all__ = ["CredentialStore", "CredentialStoreError", "CredentialStoreFactory", "FakeSecret", "MissKind",
           "SecretNotFoundError", "SourceMiss", "VaultHome"]
__version__ = "0.0.2"
