"""The errors of the credential store. A message never holds a secret value."""

from __future__ import annotations


class CredentialStoreError(RuntimeError):
    """The credential store cannot give a secret.

    Examples: a wrong argument, a wrong configuration section, a source that stops the search.
    """


class SecretNotFoundError(CredentialStoreError):
    """No source gives the secret. `reasons` holds the reason of each source, in the order of the sources."""

    def __init__(self, message: str, reasons: tuple[str, ...]) -> None:
        super().__init__(message)
        self.reasons = reasons
