"""Errors of the vault store."""


class CredentialError(RuntimeError):
    """A vault operation failed. The message never holds a secret value."""


class NoWayToOpen(CredentialError):
    """No clone key opens the vault and no passphrase was given."""
