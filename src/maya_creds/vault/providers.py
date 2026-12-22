"""Providers of key passphrases: the stores that unlock an encrypted clone key file."""

from __future__ import annotations

import subprocess
import sys
from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path
from typing import Mapping

from maya_creds.vault.errors import CredentialError
from maya_creds.vault.model import check_name


class Provider(ABC):
    """A store of key passphrases by recipient name.

    The name of an entry comes only from the recipient name. One entry serves the key files of
    the recipient in each vault: a new key file uses the stored key passphrase again.
    """

    name = ""
    automatic = True   # enrol "auto" and the enrol prompt can select this provider

    @abstractmethod
    def available(self) -> bool:
        """Tell if the provider can give key passphrases here."""

    def can_write(self) -> bool:
        """Tell if enrol can store a key passphrase in this provider now."""
        return self.available()

    def line(self) -> str:
        """The text after the provider marker in a key file that this provider writes: the provider name only."""
        return self.name

    def key_passphrase(self, recipient: str, argument: str) -> str | None:
        """The key passphrase of a key file. `argument` is the text after the provider name in its first line."""
        if argument:
            raise CredentialError(f"provider {self.name!r} takes no argument in the provider line")
        return self.get(recipient)

    def stored_passphrase(self, recipient: str) -> str | None:
        """The stored key passphrase of `recipient`, for a new key file; None if there is no entry."""
        return self.get(recipient)

    @abstractmethod
    def get(self, name: str) -> str | None:
        """The entry `name`, or None."""

    @abstractmethod
    def set(self, name: str, value: str) -> None:
        """Store the entry `name`."""

    @abstractmethod
    def delete(self, name: str) -> None:
        """Delete the entry `name`."""

    @abstractmethod
    def list(self) -> list[str]:
        """The names of all entries of this tool."""


class KeyringProvider(Provider):
    """The OS keyring through the `keyring` package: service `credstore`, user <name>."""

    name = "keyring"
    SERVICE = "credstore"

    @staticmethod
    def _backends() -> list[object]:
        """The usable backends: no fail, null or plaintext-file backend."""
        try:
            import keyring
            from keyring.backends import chainer
        except ImportError:
            return []
        backend = keyring.get_keyring()
        found = backend.backends if isinstance(backend, chainer.ChainerBackend) else [backend]
        usable: list[object] = []
        for b in found:
            module = type(b).__module__
            if module.startswith(("keyring.backends.fail", "keyring.backends.null", "keyrings.alt.file")):
                continue
            try:
                if b.priority > 0:
                    usable.append(b)
            except Exception:  # noqa: BLE001 - a backend tells "not here" with an exception
                continue
        return usable

    def available(self) -> bool:
        return bool(self._backends())

    def get(self, name: str) -> str | None:
        import keyring
        return keyring.get_password(self.SERVICE, name)

    def set(self, name: str, value: str) -> None:
        import keyring
        keyring.set_password(self.SERVICE, name, value)

    def delete(self, name: str) -> None:
        import keyring
        from keyring.errors import PasswordDeleteError
        try:
            keyring.delete_password(self.SERVICE, name)
        except PasswordDeleteError:
            pass

    def list(self) -> list[str]:
        """The `keyring` package cannot list entries. Thus search each backend directly."""
        names: set[str] = set()
        for b in self._backends():
            module = type(b).__module__
            if module.endswith("SecretService"):
                from contextlib import closing

                import secretstorage
                from keyring.backends.SecretService import Keyring as SecretServiceKeyring
                if not isinstance(b, SecretServiceKeyring):
                    continue
                user = b.schemes[b.scheme]["username"]
                with closing(secretstorage.dbus_init()) as conn:
                    for item in secretstorage.search_items(conn, b._query(self.SERVICE)):
                        names.add(item.get_attributes().get(user, ""))
            elif module.endswith("Windows"):
                try:
                    from win32ctypes.pywin32 import win32cred
                except ImportError:
                    import win32cred
                try:
                    found = win32cred.CredEnumerate(None, 0)
                except Exception as exc:  # noqa: BLE001 - "no credentials" is an error there
                    if getattr(exc, "winerror", None) == 1168:
                        continue
                    raise
                for c in found:  # the backend uses <user>@<service> when a service has two users
                    if c["TargetName"] == self.SERVICE or c["TargetName"].endswith("@" + self.SERVICE):
                        names.add(c["UserName"])
            else:
                raise CredentialError(f"cannot list the entries of the keyring backend {module}")
        return sorted(n for n in names if n)


def run_with_input(argv: list[str], data: bytes) -> tuple[int, bytes]:
    """Run `argv` with `data` on stdin. Give the exit code and stdout. Show nothing: stdout can hold a secret."""
    try:
        done = subprocess.run(argv, input=data, capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        raise CredentialError(f"{argv[0]} cannot run: {exc}") from exc
    return done.returncode, done.stdout


class SystemdCredsProvider(Provider):
    """Key passphrases that systemd decrypts for a service unit (LoadCredentialEncrypted=).

    The provider line is `credstore-provider: systemd-creds`. The credential of the recipient
    <name> is `credstore.<name>`. get() reads the file credstore.<name> in the folder
    $CREDENTIALS_DIRECTORY of the unit. set() encrypts the value with `systemd-creds encrypt`
    into ENCRYPTED/credstore.<name>.cred: the key of the host and the TPM, without a PCR binding.
    stored_passphrase() decrypts that file with `systemd-creds decrypt`. Only root can write and
    decrypt the file. Thus the provider is never automatic.
    """

    name = "systemd-creds"
    automatic = False
    ENCRYPTED = Path("/etc/credstore.encrypted")
    WITH_KEY = "host+tpm2"
    PREFIX = "credstore."

    def __init__(self, environ: Mapping[str, str] | None = None, encrypted: Path | None = None,
                 run: Callable[[list[str], bytes], tuple[int, bytes]] | None = None) -> None:
        self._environ = environ
        self._encrypted = encrypted
        self._run = run or run_with_input

    @classmethod
    def credential(cls, recipient: str) -> str:
        """The name of the systemd credential of `recipient`."""
        return cls.PREFIX + check_name(recipient, "recipient")

    def encrypted_file(self, recipient: str) -> Path:
        """ENCRYPTED/credstore.<recipient>.cred."""
        return (self._encrypted or self.ENCRYPTED) / f"{self.credential(recipient)}.cred"

    def _folder(self) -> Path | None:
        """$CREDENTIALS_DIRECTORY. Read it at each call: PROVIDERS is made at the import."""
        import os
        value = (os.environ if self._environ is None else self._environ).get("CREDENTIALS_DIRECTORY")
        return Path(value) if value else None

    def available(self) -> bool:
        folder = self._folder()
        return folder is not None and folder.is_dir()

    def can_write(self) -> bool:
        """Only root can run systemd-creds encrypt and decrypt with the key of the host."""
        if sys.platform == "win32":
            return False
        from os import geteuid
        return geteuid() == 0

    def key_passphrase(self, recipient: str, argument: str) -> str | None:
        """The credential credstore.<recipient>. An old key file names its credential in `argument`."""
        return self._read(check_name(argument, "credential") if argument else self.credential(recipient))

    def get(self, name: str) -> str | None:
        return self._read(self.credential(name))

    def _read(self, credential: str) -> str | None:
        """The credential of the unit, without the line break at the end, or None."""
        folder = self._folder()
        if folder is None:
            return None
        try:
            value = (folder / credential).read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except (OSError, UnicodeDecodeError) as exc:
            raise CredentialError(f"the credential {credential!r} cannot be read") from exc
        return value.rstrip("\r\n") or None

    def stored_passphrase(self, recipient: str) -> str | None:
        """The value of ENCRYPTED/credstore.<recipient>.cred, decrypted as root; None if the file does not exist.

        The output of systemd-creds is captured. It is never printed or logged."""
        target = self.encrypted_file(recipient)
        if not target.exists():
            return None
        code, out = self._run(["systemd-creds", "decrypt", f"--name={self.credential(recipient)}",
                               str(target), "-"], b"")
        if code != 0:
            raise CredentialError(f"systemd-creds decrypt of {target} failed with exit code {code}")
        try:
            value = out.decode("utf-8").rstrip("\r\n")
        except UnicodeDecodeError:
            raise CredentialError(f"{target} holds no key passphrase") from None
        if not value:
            raise CredentialError(f"{target} holds no key passphrase")
        return value

    def set(self, name: str, value: str) -> None:
        """Encrypt `value` into ENCRYPTED/credstore.<name>.cred. Never replace a file that exists."""
        target = self.encrypted_file(name)
        if target.exists():
            raise CredentialError(f"{target} exists already: delete it first")
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        code, _ = self._run(["systemd-creds", "encrypt", f"--with-key={self.WITH_KEY}", "--tpm2-pcrs=",
                             f"--name={self.credential(name)}", "-", str(target)], value.encode())
        if code != 0:
            target.unlink(missing_ok=True)
            raise CredentialError(f"systemd-creds encrypt failed with exit code {code}")
        target.chmod(0o600)

    def delete(self, name: str) -> None:
        raise CredentialError("the systemd-creds provider cannot delete a credential: "
                              f"as root, delete {self.encrypted_file(name)}")

    def list(self) -> list[str]:
        """No entries: the credentials of a unit are not key passphrases of this tool by name."""
        return []


PROVIDERS: list[Provider] = [KeyringProvider(), SystemdCredsProvider()]   # tried in this sequence


def available_providers() -> list[Provider]:
    return [p for p in PROVIDERS if p.available()]


def automatic_providers() -> list[Provider]:
    """The available providers that enrol can select without a provider argument."""
    return [p for p in available_providers() if p.automatic]


def find_provider(name: str) -> Provider | None:
    return next((p for p in PROVIDERS if p.name == name), None)


def select_provider(provider: Provider | str | None) -> Provider | None:
    """The provider of a new key file: "auto", a provider name, a Provider, or None for a plain key file."""
    if provider is None or isinstance(provider, Provider):
        return provider
    if provider == "auto":
        return next(iter(automatic_providers()), None)
    found = find_provider(provider)
    if found is None:
        raise CredentialError(f"unknown provider {provider!r}")
    if not found.can_write():
        raise CredentialError(f"provider {provider!r} cannot store a key passphrase here"
                              + ("" if found.automatic else ": run enrol as root"))
    return found
