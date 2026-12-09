"""maya-auth: the credential store.

    from maya_auth import CredentialStoreBuilder
    store = CredentialStoreBuilder().build_default()
    token = store.get_secret("vault-example", "Example API 01", "token", env="EXAMPLE_TOKEN")
"""

from maya_auth.builder import CredentialStoreBuilder
from maya_auth.errors import CredentialStoreError, MissKind, SecretNotFoundError, SourceMiss
from maya_auth.locator import VaultLocator
from maya_auth.store import CredentialStore, LoadedSecrets

__all__ = ["CredentialStore", "CredentialStoreBuilder", "CredentialStoreError", "LoadedSecrets", "MissKind",
           "SecretNotFoundError", "SourceMiss", "VaultLocator"]
__version__ = "1.0.0"
