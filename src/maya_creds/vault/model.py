"""The entries of a vault, the names of its files, and the checks of names."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

from maya_creds.vault.errors import CredentialError

Doc = dict[str, object]   # a JSON object

RECIPIENTS = "recipients"             # public keys and wrapped master keys
LOG = "access.log"                    # in the vault home, gitignored
EDIT = "entry-*.json"                 # edit files in the vault home, gitignored
IGNORED = ("clone.*.key", LOG, EDIT)  # the vault home must ignore these
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
FORMAT = 2                            # the format of vault.json
ID_HEX = 32                           # hex digits of an entry ID (128 bits)
NAME_BYTES = 256                      # RSA-OAEP with SHA-256 and a 3072-bit key takes 318 bytes at most
EDIT_FIELDS = ("name", "revision", "url", "authority_info", "credentials")


@dataclass(frozen=True)
class Credential:
    """One system. The secrets are given as an immutable map."""

    name: str
    url: str | None = None
    authority_info: tuple[str, ...] = ()
    _secrets: dict[str, str] = field(default_factory=dict, repr=False)

    def secrets(self) -> Mapping[str, str]:
        return MappingProxyType(self._secrets)


@dataclass(frozen=True)
class Recipient:
    """A recipient of a vault: its name, its state and the fields of its .inf file."""

    name: str
    approved: bool
    this_clone: bool
    info: Mapping[str, str]


def entry_doc(c: Credential) -> Doc:
    """The plaintext of an entry in vault.json."""
    doc: Doc = {"name": c.name}
    if c.url is not None:
        doc["url"] = c.url
    if c.authority_info:
        doc["authority_info"] = list(c.authority_info)
    doc["credentials"] = dict(c._secrets)
    return doc


def _strings(value: object, source: str, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise CredentialError(f"{source}: {what} must be a list of strings")
    return value


def from_doc(doc: object, source: str) -> Credential:
    """The entry of a JSON object. A malformed object is an error."""
    if not isinstance(doc, dict) or not isinstance(doc.get("name"), str):
        raise CredentialError(f"{source}: the entry is malformed")
    creds = doc.get("credentials", {})
    if not isinstance(creds, dict) or not all(isinstance(v, str) for v in creds.values()):
        raise CredentialError(f"{source}: credentials must be an object of strings")
    url = doc.get("url")
    if not isinstance(url or "", str):
        raise CredentialError(f"{source}: url must be a string")
    return Credential(doc["name"], url or None, tuple(_strings(doc.get("authority_info", []), source, "authority_info")),
                      dict(creds))


def write(path: Path, data: bytes) -> None:
    """Write the file in one step: a failure leaves no partial file."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def check_name(name: str, what: str) -> str:
    """Give `name` if it is a valid name of a vault, a recipient or a credential."""
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise CredentialError(f"{what} name {name!r} is not valid: use letters, digits, '.', '_', '-'")
    return name


def check_system(name: str) -> str:
    """Give `name` if it is a valid system name."""
    if not isinstance(name, str) or not name.strip() or any(ord(ch) < 32 for ch in name) \
            or len(name.encode()) > NAME_BYTES:
        raise CredentialError(f"system name {name!r} is not valid: give 1 to {NAME_BYTES} bytes, no control characters")
    return name
