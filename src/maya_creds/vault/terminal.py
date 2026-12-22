"""Questions in an interactive terminal."""

from __future__ import annotations

import getpass
import sys

from maya_creds.vault.errors import CredentialError


def tty() -> bool:
    """Tell if stdin is an interactive terminal."""
    return sys.stdin is not None and sys.stdin.isatty()


def prompt_new_passphrase() -> str:
    """A new passphrase, typed two times in a terminal."""
    if not tty():
        raise CredentialError("a new passphrase must be typed in a terminal")
    first = getpass.getpass("New master passphrase: ")
    if not first:
        raise CredentialError("the new passphrase must not be empty")
    if first != getpass.getpass("Repeat new master passphrase: "):
        raise CredentialError("passphrases do not match")
    return first
