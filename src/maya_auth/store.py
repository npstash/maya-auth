"""The interfaces of the credential store."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping


class LoadedSecrets(ABC):
    """The secrets of a configuration section, by their names in the section."""

    @abstractmethod
    def get(self, name: str) -> str:
        """Give the value of the secret `name`. An unknown name is a CredentialStoreError."""


class CredentialStore(ABC):
    """Gives secrets by vault name, system name and secret key."""

    @abstractmethod
    def get_secret(self, vault: str, system: str, key: str, env: str | None = None) -> str:
        """Give the secret `key` of the system `system` in the vault `vault`.

        `env` is the name of an environment variable. The environment source reads it, or the
        file that `<env>_FILE` gives. If no source gives the secret, raise SecretNotFoundError.
        """

    @abstractmethod
    def get_credential(self, vault: str, system: str) -> Mapping[str, str]:
        """Give each secret of the system `system` in the vault `vault`: secret key -> value.

        The environment source does not take part. If no source gives the system, raise SecretNotFoundError.
        The result is an immutable map.
        """

    @abstractmethod
    def entry_id(self, vault: str, system: str) -> str:
        """Give the entry ID of the system in the vault: the HMAC of the name, keyed from the master key.

        The ID does not tell if the system exists, and it does not show the name. `auth --vault <vault>
        get-system <ID>` gives the system with the passphrase. Give "" if the store has no vault source,
        the vault is not found or does not open, or a name is not valid. Never raise for these cases.
        """

    @abstractmethod
    def load(self, section: Mapping[str, object]) -> LoadedSecrets:
        """Read each secret of a configuration section at once.

        The section has `vault` and `secrets`: `{name: {entry, key, env}}`. `env` is optional.
        Remove each environment variable of the section, and its `<env>_FILE`, after the read.
        Thus the child processes do not get the secrets.
        """
