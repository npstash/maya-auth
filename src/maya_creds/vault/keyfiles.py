"""The private clone key files and the .gitignore of the vault home."""

from __future__ import annotations

import sys
from base64 import b64encode
from pathlib import Path
from secrets import token_bytes

from cryptography.hazmat.primitives.asymmetric import rsa

from maya_creds.vault import providers
from maya_creds.vault.errors import CredentialError
from maya_creds.vault.model import IGNORED, write
from maya_creds.vault.providers import Provider

PROVIDER_LINE = "credstore-provider:"  # first line of a key file that a provider unlocks
WSL_FIX = ('add  options = "metadata"  under [automount] in /etc/wsl.conf, '
           'then run  wsl --shutdown  in Windows and start WSL again')


def provider_line(first: bytes) -> tuple[str, str] | None:
    """(provider name, argument) of the first line of a key file, or None for a plain key."""
    if not first.startswith(PROVIDER_LINE.encode()):
        return None
    name, _, argument = first[len(PROVIDER_LINE):].strip().decode().partition(" ")
    return name, argument.strip()


def key_provider(path: Path) -> str | None:
    """The provider that a key file names in its first line, or None for a plain key."""
    found = provider_line(path.read_bytes().partition(b"\n")[0])
    return found[0] if found else None


def read_private(path: Path, name: str) -> tuple[rsa.RSAPrivateKey, str]:
    """The private key of a key file, and how it was opened: 'plain' or the provider name."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    data, password, how = path.read_bytes(), None, "plain"
    first, _, rest = data.partition(b"\n")
    found = provider_line(first)
    if found is not None:
        how, argument = found
        provider = providers.find_provider(how)
        if provider is None or not provider.available():
            raise CredentialError(f"provider {how!r} is not available")
        value = provider.key_passphrase(name, argument)
        if not value:
            raise CredentialError(f"provider {how!r} has no key passphrase for {name!r}")
        data, password = rest, value.encode()
    try:
        key = load_pem_private_key(data, password)
    except (ValueError, TypeError) as exc:
        raise CredentialError(f"{path.name} cannot be read") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CredentialError(f"{path.name} is not an RSA key")
    return key, how


def write_private(path: Path, name: str, private: rsa.RSAPrivateKey, provider: Provider | None) -> None:
    """Write the key file with mode 600. With a provider, encrypt it with the key passphrase of `name`.

    The tool uses an existing entry again and never replaces it. Without an entry, a new key
    passphrase goes into the provider."""
    from cryptography.hazmat.primitives import serialization as s
    if provider is None:
        data = private.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    else:
        line = provider.line()
        value = provider.stored_passphrase(name)
        if not value:
            value = b64encode(token_bytes(32)).decode()
            provider.set(name, value)
        data = f"{PROVIDER_LINE} {line}\n".encode() + private.private_bytes(
            s.Encoding.PEM, s.PrivateFormat.PKCS8, s.BestAvailableEncryption(value.encode()))
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    tmp.touch(mode=0o600)
    tmp.chmod(0o600)
    tmp.write_bytes(data)
    tmp.replace(path)
    check_mode(path)


def check_mode(path: Path) -> None:
    """Warn if the file system ignores the mode 600 of `path`."""
    if sys.platform == "win32" or path.stat().st_mode & 0o777 == 0o600:
        return
    import platform
    wsl = "microsoft" in platform.uname().release.lower()
    print(f"warning: {path} is not mode 600, because the file system ignores file modes" +
          (f" (WSL drvfs without the metadata option). To fix it, {WSL_FIX}." if wsl else "."),
          file=sys.stderr)


def ensure_ignored(home: Path) -> None:
    """Add the private keys, the access log and the edit files to the .gitignore of the vault home."""
    path = home / ".gitignore"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    missing = [p for p in IGNORED if p not in lines]
    if missing and home.is_dir():
        write(path, ("\n".join(lines + ["# Private keys of clones, the access log and edit files", *missing]) + "\n").encode())
