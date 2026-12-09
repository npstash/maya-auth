"""The vault of a vault home: its entries, its master key and its recipients.

The vault home holds these files:

vault.json              the vault: entry ID -> the encrypted name and the encrypted entry
master.enc.key          the master key, encrypted with the passphrase
admin.enc.key           the admin private key, encrypted with the passphrase
admin.pub               the admin public key: it encrypts the entry names
recipients/<name>.pub   public key of a clone; <name>.master.enc is the master key for it;
                        <name>.inf tells the approver which clone made the request
clone.<name>.key        gitignored private key of a clone for this vault: plain, or encrypted
                        with a key passphrase that a provider (the OS keyring) holds
entry-<ID>.json         gitignored edit file of one entry; `edit` writes it, `sync` applies it
access.log              gitignored access log

The entry ID is an HMAC of the name, keyed with the master key. The key of an entry comes
from the master key and the name. Thus only a caller that knows the name finds and opens an
entry. The admin public key also encrypts the names. Only the passphrase opens them, for the
rotation of the master key. No command lists the entries without the passphrase.

A clone key opens the vault. Else the passphrase does: the parameter, or a prompt of the CLI
in an interactive terminal. The store reads no environment variable. Exception: the provider
systemd-creds reads the folder $CREDENTIALS_DIRECTORY that systemd gives to a unit.
"""

from __future__ import annotations

import getpass
import json
import shutil
import sys
from base64 import b64decode, b64encode
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType

from cryptography.hazmat.primitives.asymmetric import rsa

from maya_auth.vault import access_log, clone_info, gitcmd, providers, terminal
from maya_auth.vault.crypto import (admin_key, decrypt, encrypt, entry_id, fingerprint, load_public,
                                    new_master_key, new_private_key, oaep, public_pem, read_key, revision,
                                    seal, unseal)
from maya_auth.vault.errors import CredentialError, NoWayToOpen
from maya_auth.vault.keyfiles import ensure_ignored, key_provider, read_private, write_private
from maya_auth.vault.model import (EDIT, EDIT_FIELDS, FORMAT, RECIPIENTS, Credential, Doc, Recipient,
                                   check_name, check_system, entry_doc, from_doc, write)
from maya_auth.vault.providers import Provider

BACKUPS: Path | None = None   # the folder of the backups; None: see backup_folder()


def backup_folder(home: Path) -> Path:
    """The folder of the backups of the vault home: .local_assets/ of the repository above the vault home.

    Key operations copy the vault files there first. The folder is not in the vault home: a
    backup must not go into the vault repository."""
    if BACKUPS is not None:
        return BACKUPS
    root = clone_info.root_repo(home)
    base = root if root is not None and root.resolve() != home.resolve() else home.resolve().parent
    return base / ".local_assets" / "maya-auth-backups"


class Store:
    """The vault of `vault_home`.

    `passphrase` opens the vault when no clone key does. `interactive` lets the CLI ask
    for it in a terminal. `recipient` selects the one clone key that the store uses: the other
    key files of the vault home are ignored. `access_log=False` writes no access log, e.g. for
    a service that writes its own audit log or reads a read-only vault home.
    """

    def __init__(self, vault_home: Path | str, passphrase: str | None = None,
                 interactive: bool = False, recipient: str | None = None, access_log: bool = True):
        if not vault_home:
            raise CredentialError("give the vault home")
        self.home = Path(vault_home)
        self.recipient = check_name(recipient, "recipient") if recipient is not None else None
        self.access_log = access_log       # False: write no line into access.log
        self.vault = self.home / "vault.json"
        self.admin_pub = self.home / "admin.pub"
        self.admin_enc = self.home / "admin.enc.key"
        self.recipients = self.home / RECIPIENTS
        self.key_enc = self.home / "master.enc.key"
        self.interactive = interactive
        self.prompt = "Master passphrase: "
        self.method = ""                   # how the vault was opened, for the access log
        self._passphrase = passphrase
        self._key: str | None = None       # the master key, once loaded
        self._records: dict[str, dict[str, str]] | None = None   # the entries of vault.json, once read
        self.removed_secrets = False       # sync() sets it when it removes a secret of a system

    # -- opening ------------------------------------------------------------------------

    def _ask_passphrase(self) -> str | None:
        if not self._passphrase and self.interactive:
            self._passphrase = getpass.getpass(self.prompt) or None
        return self._passphrase

    def _key_files(self) -> list[tuple[str, Path]]:
        found = [(p.name[len("clone."):-len(".key")], p) for p in sorted(self.home.glob("clone.*.key"))]
        return [(n, p) for n, p in found if self.recipient is None or n == self.recipient]

    def _access_log(self, event: str, system: str = "", secrets: Iterable[str] = (), method: str = "") -> None:
        if self.access_log:
            access_log.log(self.home, event, system, secrets, method)

    def open(self) -> None:
        """Load the master key and vault.json now, not at the first read. The error names the vault home."""
        self._open()

    def entry_id(self, system: str) -> str:
        """The entry ID of `system`. It does not tell if the system exists."""
        return self._id(system)

    def _load_key(self, log_failure: bool = True) -> str:
        """The master key: from the first clone key that opens it, else from the passphrase."""
        if self._key is not None:
            return self._key
        skipped = []
        for name, path in self._key_files():
            wrapped = self.recipients / f"{name}.master.enc"
            if not wrapped.is_file():
                continue
            try:
                private, how = read_private(path, name)
                key = private.decrypt(wrapped.read_bytes(), oaep()).decode()
            except CredentialError as exc:
                skipped.append(f"{name}: {exc}")
                continue
            except ValueError:
                skipped.append(f"{name}: does not open {wrapped.name}")
                continue
            self._key, self.method = key, f"clone-key:{name}:{how}"
            self._warn_if_moved(name)
            return key
        tried = ""
        try:
            passphrase = self._ask_passphrase()
            if not passphrase:
                raise NoWayToOpen(
                    "no way to open the vault: no clone key opens it, and no passphrase was given. "
                    "Enrol this clone with `auth enrol`")
            tried = "passphrase"
            try:
                blob = self.key_enc.read_bytes()
            except FileNotFoundError:
                raise CredentialError(f"master key not found: {self.key_enc} (run create-vault)") from None
            try:
                plain = decrypt(blob, passphrase, what="master key")
            except CredentialError as exc:
                raise CredentialError("could not decrypt the master key - wrong master passphrase?") from exc
            self._key, self.method = read_key(plain, self.key_enc), "passphrase"
            return self._key
        except CredentialError as exc:
            if log_failure:
                self._access_log("open-failed", method=tried)
            if skipped:
                raise type(exc)(f"{exc}. Skipped keys: {'; '.join(skipped)}") from exc
            raise

    def _confirm_passphrase(self) -> str:
        """The passphrase, checked against master.enc.key."""
        self._load_key()
        passphrase = self._ask_passphrase()
        if not passphrase:
            raise CredentialError("this command needs the master passphrase: run it in a terminal, "
                                  "or give passphrase= to the API")
        try:
            plain = decrypt(self.key_enc.read_bytes(), passphrase, "master key")
            same = read_key(plain, self.key_enc) == self._key
        except CredentialError:
            same = False
        if not same:
            raise CredentialError("the passphrase does not open master.enc.key")
        return passphrase

    def _admin_pem(self, passphrase: str) -> bytes:
        """The admin private key PEM from admin.enc.key."""
        try:
            blob = self.admin_enc.read_bytes()
        except FileNotFoundError:
            raise CredentialError(f"admin key not found: {self.admin_enc}") from None
        return decrypt(blob, passphrase, what="admin key")

    # -- entries --------------------------------------------------------------------------

    def _entries(self) -> dict[str, dict[str, str]]:
        """ID -> {"name", "data"} of vault.json. Nothing is decrypted."""
        if self._records is None:
            if not self.vault.is_file():
                raise CredentialError(f"no vault: {self.vault} does not exist (run create-vault)")
            try:
                doc = json.loads(self.vault.read_text(encoding="utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CredentialError(f"{self.vault} is not valid JSON") from exc
            if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("entries"), dict):
                raise CredentialError(f"{self.vault} is not a vault of format {FORMAT}")
            self._records = doc["entries"]
        return self._records

    def _save(self) -> None:
        """Write vault.json if it changed. Unchanged entries keep their ciphertext."""
        doc = {"format": FORMAT, "entries": dict(sorted(self._entries().items()))}
        data = (json.dumps(doc, indent=2) + "\n").encode()
        if not self.vault.is_file() or self.vault.read_bytes() != data:
            write(self.vault, data)

    def _id(self, name: str) -> str:
        return entry_id(self._load_key(), check_system(name))

    def _get(self, name: str) -> Credential | None:
        """The stored entry `name`, unresolved, or None."""
        eid = self._id(name)
        record = self._entries().get(eid)
        if record is None:
            return None
        try:
            c = from_doc(json.loads(unseal(self._load_key(), name, eid, record["data"])), f"entry {eid}")
        except (KeyError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CredentialError(f"entry {eid} in {self.vault} is damaged") from exc
        if c.name != name:
            raise CredentialError(f"entry {eid} in {self.vault} is damaged")
        return c

    def _need(self, name: str) -> Credential:
        c = self._get(name)
        if c is None:
            raise CredentialError(f"unknown system {name!r}")
        return c

    def _put(self, c: Credential, name_blob: str | None = None) -> None:
        """Encrypt the entry `c`. Its name is encrypted to the admin key once."""
        eid = self._id(c.name)
        old = self._entries().get(eid)
        if name_blob is None:
            name_blob = old["name"] if old else b64encode(
                load_public(self.admin_pub).encrypt(c.name.encode(), oaep())).decode()
        plain = json.dumps(entry_doc(c), sort_keys=True).encode()
        self._entries()[eid] = {"name": name_blob, "data": seal(self._load_key(), c.name, eid, plain)}

    def _drop(self, name: str) -> None:
        del self._entries()[self._id(name)]

    def _names(self, admin: rsa.RSAPrivateKey) -> dict[str, str]:
        """ID -> name of each entry. Only the admin key (the passphrase) opens the names."""
        return {eid: self._name_of(admin, eid, record) for eid, record in self._entries().items()}

    def _name_of(self, admin: rsa.RSAPrivateKey, eid: str, record: dict[str, str]) -> str:
        """The name of the entry `eid`, decrypted with the admin key and checked against the ID."""
        try:
            name = admin.decrypt(b64decode(record["name"]), oaep()).decode()
        except (KeyError, ValueError) as exc:
            raise CredentialError(f"the name of entry {eid} cannot be decrypted") from exc
        if entry_id(self._load_key(), name) != eid:
            raise CredentialError(f"entry {eid} in {self.vault} is damaged")
        return name

    def _lookup(self, key: str) -> str | None:
        """The name of the entry with the ID or the encrypted name `key`, else None.

        A match needs the passphrase: only the admin key opens the name."""
        entries = self._entries()
        eid = key if key in entries else next(
            (e for e, record in entries.items() if record.get("name") == key), None)
        if eid is None:
            return None
        name = self._name_of(admin_key(self._admin_pem(self._confirm_passphrase())), eid, entries[eid])
        self._access_log("get-system", eid, method=self.method)
        return name

    # -- wrapping and backups --------------------------------------------------------------

    def _approved(self) -> list[str]:
        """Recipients with a public key and a wrapped master key. A request has only the key."""
        if not self.recipients.is_dir():
            return []
        return sorted(p.stem for p in self.recipients.glob("*.pub")
                      if (self.recipients / f"{p.stem}.master.enc").is_file())

    def _wrap(self, name: str, key: str) -> None:
        public = load_public(self.recipients / f"{name}.pub")
        write(self.recipients / f"{name}.master.enc", public.encrypt(key.encode(), oaep()))

    def _wrap_all(self, key: str) -> None:
        """Wrap a new master key for each approved recipient; drop the unenrolled ones."""
        approved = self._approved()
        for name in approved:
            self._wrap(name, key)
        for path in self.recipients.glob("*.master.enc") if self.recipients.is_dir() else []:
            if path.name[:-len(".master.enc")] not in approved:
                path.unlink()

    def _backup(self, label: str) -> Path:
        """Copy keys and vaults aside first: a crash between two writes would strand them."""
        target = backup_folder(self.home) / f"{label}-{datetime.now():%Y%m%d-%H%M%S}"
        target.mkdir(parents=True, exist_ok=True)
        for path in (self.key_enc, self.admin_enc, self.vault, self.admin_pub):
            if path.exists():
                shutil.copy2(path, target / path.name)
        if self.recipients.is_dir():
            shutil.copytree(self.recipients, target / self.recipients.name, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("*.tmp"))
        return target

    def _new_admin_key(self, passphrase: str) -> None:
        """A new admin key pair: admin.pub, and admin.enc.key encrypted with the passphrase."""
        from cryptography.hazmat.primitives import serialization as s
        private = new_private_key()
        write(self.admin_enc, encrypt(private.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8,
                                                             s.NoEncryption()), passphrase))
        write(self.admin_pub, public_pem(private))

    # -- master key -----------------------------------------------------------------------

    def create_vault(self, templates: Path | None = None) -> list[Path]:
        """A new vault: master key, admin key, empty vault.json, and a copy of each file in `templates`.

        Stops if any vault file exists already. Template files that exist are kept.
        """
        existing = [p for p in (self.key_enc, self.admin_enc, self.vault, self.admin_pub) if p.exists()]
        if existing:
            raise CredentialError(f"a vault exists already: {', '.join(map(str, existing))}")
        passphrase = self._passphrase or terminal.prompt_new_passphrase()   # before any file is written
        self.home.mkdir(parents=True, exist_ok=True)
        self._new_key(passphrase)
        self._new_admin_key(passphrase)
        self._records = {}
        self._save()
        written = [self.key_enc, self.admin_enc, self.admin_pub, self.vault]
        sources = [] if templates is None else \
            [(p, p.relative_to(templates)) for p in sorted(templates.rglob("*")) if p.is_file()]
        for source, name in sources:
            target = self.home / name
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
                written.append(target)
        ensure_ignored(self.home)
        return written

    def _new_key(self, passphrase: str, key: str | None = None) -> None:
        """Write master.enc.key: the master key, a new random one by default."""
        key = key or new_master_key()
        write(self.key_enc, encrypt((key + "\n").encode(), passphrase))
        self._key = key

    def rotate_master_key(self, backup: Path | None = None) -> Path:
        """A new master key, wrapped for each approved recipient and with the passphrase.

        Each entry gets a new ID and a new encryption. Returns the backup.
        """
        passphrase = self._confirm_passphrase()
        names = self._names(admin_key(self._admin_pem(passphrase)))
        systems = [(self._need(name), self._entries()[eid]["name"]) for eid, name in names.items()]
        backup = backup or self._backup("rotate-master-key")
        self._new_key(passphrase)
        self._records = {}
        for c, name_blob in systems:
            self._put(c, name_blob)
        self._save()
        self._wrap_all(self._load_key())
        self._access_log("rotate-master-key", method=self.method)
        return backup

    def change_passphrase(self, new: str) -> Path:
        """Encrypt master.enc.key and admin.enc.key with a new passphrase. The keys stay."""
        passphrase = self._confirm_passphrase()
        admin_pem = self._admin_pem(passphrase)
        backup = self._backup("change-passphrase")
        self._new_key(new, key=self._key)
        write(self.admin_enc, encrypt(admin_pem, new))
        self._access_log("change-passphrase", method=self.method)
        return backup

    # -- recipients -----------------------------------------------------------------------

    def enrol(self, name: str | None = None, provider: Provider | str | None = "auto") -> tuple[str, str, bool]:
        """Make (or reuse) the key pair `name` of this clone for this vault.

        provider: "auto" takes the first available automatic provider; a provider name or a
        Provider selects that provider; None writes a plain key file. A provider entry of `name`
        that exists already gives the key passphrase: enrol never replaces it.
        If this vault opens here, the master key is wrapped for the new key at once
        (self-enrolment). Else the result is a request for approve-enrol in a trusted clone.
        Writes recipients/<name>.inf with the facts about this clone, for the approver.
        Returns (name, fingerprint, approved).
        """
        clone = clone_info.clone_info(self.home)
        name = check_name(name or clone_info.auto_name(clone, lambda n: (self.recipients / f"{n}.pub").exists()
                                              or (self.home / f"clone.{n}.key").exists()), "recipient")
        path = self.home / f"clone.{name}.key"
        pub = self.recipients / f"{name}.pub"
        if pub.exists() and not path.exists():
            raise CredentialError(f"recipient name {name!r} is taken: {pub} exists")
        ensure_ignored(self.home)
        if path.exists():
            private, _ = read_private(path, name)
        else:
            selected = providers.select_provider(provider)
            private = new_private_key()
            self.home.mkdir(parents=True, exist_ok=True)
            write_private(path, name, private, selected)
        public = public_pem(private)
        if pub.exists() and pub.read_bytes() != public:
            raise CredentialError(f"{pub} holds another key than {path.name}")
        self.recipients.mkdir(parents=True, exist_ok=True)
        if not pub.exists():
            write(pub, public)
        clone_info.write_info(self.recipients / f"{name}.inf",
                    {"name": name, "created": f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}",
                     "fingerprint": fingerprint(public), **clone})
        approved = (self.recipients / f"{name}.master.enc").is_file()
        if not approved:
            try:
                key = self._load_key(log_failure=False)
            except NoWayToOpen:
                key = None
            if key:
                self._wrap(name, key)
                approved = True
        self._access_log("enrol", name, method=self.method if approved else "")
        return name, fingerprint(public), approved

    def approve_enrol(self, name: str) -> str:
        """Wrap the master key for the request `name`. Returns the fingerprint to compare."""
        pub = self.recipients / f"{check_name(name, 'recipient')}.pub"
        if not pub.is_file():
            raise CredentialError(f"no request for {name!r}: {pub} does not exist")
        self._wrap(name, self._load_key())
        self._access_log("approve-enrol", name, method=self.method)
        return fingerprint(pub.read_bytes())

    def _warn_if_moved(self, name: str) -> None:
        """Warn if recipients/<name>.inf is missing, or names another machine or another clone path.

        No warning in a container: it mounts the vault of a host clone at another path."""
        if any(Path(marker).exists() for marker in clone_info.CONTAINER_MARKERS):
            return
        info = clone_info.read_info(self.recipients / f"{name}.inf")
        changed = []
        if not info:
            changed.append("the file is missing")
        else:
            machine, root = clone_info.machine_id(), clone_info.root_repo(self.home)
            if info.get("machine_id") and machine and info["machine_id"] != machine:
                changed.append("another machine_id")
            if info.get("clone_path") and root and info["clone_path"] != str(root):
                changed.append(f"clone_path {info['clone_path']}, not {root}")
        if changed:
            print(f"warning: recipients/{name}.inf of {self.home} is out of date ({'; '.join(changed)}). "
                  "Run `auth refresh-inf` in this clone, then commit and push the vault home", file=sys.stderr)

    def refresh_info(self, name: str | None = None) -> Path:
        """Write recipients/<name>.inf of a recipient of this clone again, with the current facts.

        Keeps the field "created" and adds "updated". No passphrase. Returns the path.
        """
        own = self.own_recipients()
        name = check_name(name, "recipient") if name else self._only(own, "recipient")
        if name not in own:
            raise CredentialError(f"{name!r} is not a recipient of this clone: {self.home} has no clone.{name}.key "
                                  "with a .pub or a .master.enc")
        pub = self.recipients / f"{name}.pub"
        if not pub.is_file():
            raise CredentialError(f"{pub} does not exist")
        path = self.recipients / f"{name}.inf"
        created = clone_info.read_info(path).get("created", "unknown")
        now = f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}"
        clone_info.write_info(path, {"name": name, "created": created, "updated": now,
                           "fingerprint": fingerprint(pub.read_bytes()), **clone_info.clone_info(self.home)})
        self._access_log("refresh-inf", name)
        return path

    def recipients_list(self) -> list[Recipient]:
        """Each recipient (approved or request) with the fields of its .inf. No passphrase."""
        if not self.recipients.is_dir():
            return []
        own = set(self.own_recipients())
        names = sorted({p.name.removesuffix(ext) for p in self.recipients.iterdir()
                        for ext in (".pub", ".master.enc") if p.name.endswith(ext)})
        return [Recipient(n, (self.recipients / f"{n}.master.enc").is_file(), n in own,
                          MappingProxyType(clone_info.read_info(self.recipients / f"{n}.inf"))) for n in names]

    def request_info(self, name: str) -> str:
        """The content of recipients/<name>.inf, or "" if the request has none."""
        path = self.recipients / f"{check_name(name, 'recipient')}.inf"
        return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""

    def _recipient_files(self, name: str) -> list[Path]:
        """.pub, .master.enc and .inf of the recipient `name`."""
        return [self.recipients / f"{check_name(name, 'recipient')}{ext}" for ext in (".pub", ".master.enc", ".inf")]

    def own_recipients(self) -> list[str]:
        """The recipients (approved or requests) whose private key is in this vault home."""
        return [n for n, _ in self._key_files() if any(p.exists() for p in self._recipient_files(n)[:2])]

    def _only(self, names: list[str], what: str) -> str:
        if not names:
            raise CredentialError(f"this clone has no {what} in {self.home}")
        if len(names) > 1:
            raise CredentialError(f"this clone has more than one {what} in {self.home}: "
                                  f"{', '.join(names)}; give a name")
        return names[0]

    def unenrol(self, name: str | None = None) -> str:
        """Delete the recipient files of `name` (default: this clone). No rotation, no passphrase.

        The recipient can be approved or a request. The private key stays: delete it with
        delete_private_clone_key() after the change is pushed. Returns the name.
        """
        name = name or self._only(self.own_recipients(), "recipient")
        files = self._recipient_files(name)
        if not any(p.exists() for p in files[:2]):
            raise CredentialError(f"unknown recipient {name!r} in {self.recipients}")
        for p in files:
            p.unlink(missing_ok=True)
        self._access_log("unenrol", name)
        return name

    def _pushed_files(self, files: list[Path]) -> list[str]:
        """The files that the upstream branch of the vault home still holds."""
        top = gitcmd.output(self.home, "rev-parse", "--show-toplevel")
        if not top or Path(top).resolve() != self.home.resolve() or not gitcmd.output(self.home, "rev-parse", "@{u}"):
            return []   # not a repository with an upstream: nothing to check
        rel = [p.relative_to(self.home).as_posix() for p in files]
        return gitcmd.output(self.home, "ls-tree", "--name-only", "@{u}", "--", *rel).split()

    def delete_private_clone_key(self, name: str | None = None) -> str:
        """Delete the private key of `name` (default: this clone). The provider entry stays.

        One provider entry can open the key files of `name` in other vaults. Refused while the
        recipient files exist here or in the upstream branch: unenrol, commit and push first.
        Returns the name.
        """
        name = name or self._only([n for n, _ in self._key_files()], "private clone key")
        path = self.home / f"clone.{check_name(name, 'recipient')}.key"
        if not path.is_file():
            raise CredentialError(f"no private clone key {path}")
        files = self._recipient_files(name)[:2]
        left = [p.name for p in files if p.exists()] or self._pushed_files(files)
        if left:
            raise CredentialError(f"{name!r} is still enrolled ({', '.join(left)}): "
                                  f"run unenrol, then commit and push the vault home first")
        method = key_provider(path) or "plain"
        path.unlink()
        self._access_log("delete-private-clone-key", name, method=method)
        return name

    def unenrol_and_rotate_master_key(self, name: str) -> Path:
        """Delete the recipient `name`, then make a new master key. Returns the backup."""
        files = self._recipient_files(name)
        if not any(p.exists() for p in files[:2]):
            raise CredentialError(f"unknown recipient {name!r} in {self.recipients}")
        self._entries()
        self._confirm_passphrase()   # before anything is deleted
        backup = self._backup("unenrol-and-rotate-master-key")
        for p in files:
            p.unlink(missing_ok=True)
        self.rotate_master_key(backup)
        self._access_log("unenrol-and-rotate-master-key", name, method=self.method)
        return backup

    def list_keyring_secrets(self) -> list[tuple[str, str]]:
        """(provider, name) for each key passphrase of this tool in the available providers."""
        return [(p.name, n) for p in providers.available_providers() for n in p.list()]

    def _delete_keyring_secrets(self, names: list[str] | None) -> list[tuple[str, str]]:
        removed = []
        for p in providers.available_providers():
            for name in p.list():
                if names is not None and name not in names:
                    continue
                p.delete(name)
                removed.append((p.name, name))
                path = self.home / f"clone.{name}.key"
                if path.is_file() and key_provider(path) == p.name:
                    path.unlink()   # it cannot open any more
                self._access_log("delete-keyring-secret", name, method=p.name)
        return removed

    def delete_keyring_secrets(self, names: list[str]) -> list[tuple[str, str]]:
        """Delete the key passphrases `names`, and the key files they unlock here.

        The key files of the same recipients in other vault clones also stop opening."""
        if not names:
            raise CredentialError("give one or more names")
        return self._delete_keyring_secrets(names)

    def delete_all_keyring_secrets(self) -> list[tuple[str, str]]:
        """Delete each key passphrase of this tool, and the key files they unlock here.

        The key files of the same recipients in other vault clones also stop opening."""
        return self._delete_keyring_secrets(None)


    # -- operations -------------------------------------------------------------------

    def list_systems(self) -> list[str]:
        """The names of all systems, sorted. Needs the passphrase: only the admin key opens the names."""
        names = self._names(admin_key(self._admin_pem(self._confirm_passphrase())))
        self._access_log("list-systems", method=self.method)
        return sorted(names.values())

    def get_system(self, system: str) -> Credential:
        """A system by its name, entry ID or encrypted name. Use get_credential() or get_secret() to hand out secrets.

        An entry ID or an encrypted name needs the passphrase, and writes an access log line.
        A name writes no log line."""
        return self._need(self._lookup(system) or system)

    def get_credential(self, system: str) -> Credential:
        """A system with all its secrets. Logs each secret."""
        c = self._need(system)
        self._access_log("get", self._id(system), list(c.secrets()), self.method)
        return c

    def get_secret(self, system: str, key: str) -> str:
        """One secret value. Logs only this secret."""
        c = self._need(system)
        if key not in c.secrets():
            raise CredentialError(f"no secret {key!r} in system {system!r} "
                                  f"(known: {', '.join(c.secrets()) or 'none'})")
        self._access_log("get", self._id(system), [key], self.method)
        return c.secrets()[key]

    def edit_path(self, system: str) -> Path:
        return self.home / f"entry-{self._id(system)}.json"

    def edit(self, systems: list[str]) -> list[Path]:
        """Write an edit file for each system: all fields, secret values empty. Returns the paths.

        Each file has each field. A field without a value is empty. sync applies the files.
        """
        if not systems:
            raise CredentialError("give one or more system names")
        paths = [self.edit_path(s) for s in systems]
        existing = [p.name for p in paths if p.exists()]
        if existing:
            raise CredentialError(f"{', '.join(existing)} exists already: run sync, or delete the file")
        ensure_ignored(self.home)
        for system, path in zip(systems, paths):
            record = self._entries().get(self._id(system))
            doc: Doc = {"name": system, "revision": revision(record) if record else ""}
            c = self._get(system)
            # Each field is in the file, also an empty one.
            doc |= {"url": (c.url or "") if c else "",
                    "authority_info": list(c.authority_info) if c else [],
                    "credentials": {k: "" for k in c._secrets} if c else {}}
            write(path, (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode())
        return paths

    def _from_edit(self, path: Path, current: Callable[[str], Credential | None]) -> tuple[str, Credential]:
        """The system of an edit file, merged with its stored values. Checks the name and the revision."""
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CredentialError(f"{path.name} is not valid JSON: {exc}") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("name"), str) \
                or not isinstance(doc.get("revision"), str):
            raise CredentialError(f"{path.name}: name and revision must be strings")
        unknown = sorted(set(doc) - set(EDIT_FIELDS))
        if unknown:
            raise CredentialError(f"{path.name}: unknown fields: {', '.join(unknown)}")
        name = doc["name"]
        if path != self.edit_path(name):
            raise CredentialError(f"{path.name}: the name {name!r} does not belong to this file; "
                                  f"to rename a system, use rename-system")
        record = self._entries().get(self._id(name))
        if doc["revision"] != (revision(record) if record else ""):
            raise CredentialError(f"{path.name}: system {name!r} changed after edit; run edit again")
        new = from_doc({k: v for k, v in doc.items() if k != "revision"}, path.name)
        old = current(name)
        secrets = {}
        for key, value in new._secrets.items():
            kept = value or (old._secrets.get(key, "") if old else "")
            if not kept:
                raise CredentialError(f"system {name!r}: secret {key!r} is blank and the vault has no value "
                                      f"for it - fill it in {path.name}, or remove the key")
            secrets[key] = kept
        return name, replace(new, _secrets=secrets)

    def sync(self) -> list[str]:
        """Apply each edit file of the vault home, then delete the files. Returns the system names.

        An empty secret keeps the stored value. A field that the file does not have is removed.
        All files are applied, or none.
        """
        files = sorted(self.home.glob(EDIT))
        if not files:
            raise CredentialError(f"no {EDIT} in {self.home}: run edit NAME first")
        changed: dict[str, Credential] = {}
        names = []
        def current(n: str) -> Credential | None:
            return changed[n] if n in changed else self._get(n)

        for path in files:
            name, new = self._from_edit(path, current)
            names.append(name)
            changed[name] = new
        old = {c.name: self._get(c.name) for c in changed.values()}
        updates = [c for c in changed.values() if c != old[c.name]]
        self.removed_secrets = any(set(prev._secrets) - set(c._secrets)
                                   for c in updates if (prev := old[c.name]) is not None)
        for c in updates:
            self._put(c)
        self._save()
        for path in files:
            path.unlink()
        return names

    def set_system(self, system: str, url: str | None = None, authority_info: list[str] | None = None,
                   secrets: dict[str, str] | None = None) -> Credential:
        old = self._get(system)
        new = Credential(
            system,
            url if url is not None else (old.url if old else None),
            tuple(authority_info) if authority_info is not None else (old.authority_info if old else ()),
            {**(old._secrets if old else {}), **{k: v for k, v in (secrets or {}).items()}},
        )
        if new != old:
            self._put(new)
            self._save()
        return new

    def delete_system(self, system: str) -> None:
        """Delete a system."""
        self._need(system)
        eid = self._id(system)
        self._drop(system)
        self._save()
        self._access_log("delete-system", eid, method=self.method)

    def rename_system(self, system: str, new: str) -> None:
        """Rename a system, keeping the stored values. The entry gets a new ID."""
        c = self._need(system)
        if self._get(new) is not None:
            raise CredentialError(f"system {new!r} already exists")
        self._drop(system)
        self._put(replace(c, name=new))
        self._save()

    def copy_system(self, system: str, target: Store) -> Credential:
        """Copy a system into the vault `target`. The name, url, authority info and secrets stay.

        Opens both vaults before a file is written. Refuses a system that exists in the target."""
        return self._transfer(system, target, "copy-system")

    def move_system(self, system: str, target: Store) -> Credential:
        """Copy a system into the vault `target`, then delete it in this vault."""
        return self._transfer(system, target, "move-system")

    def _open(self) -> None:
        """Load the master key and vault.json. The error names the vault home."""
        try:
            self._entries()
            self._load_key()
        except CredentialError as exc:
            raise type(exc)(f"{self.home}: {exc}") from exc

    def _transfer(self, system: str, target: Store, event: str) -> Credential:
        if self.home.resolve() == target.home.resolve():
            raise CredentialError("the source and the target are the same vault")
        self._open()
        target._open()
        c = self._need(system)
        if target._get(system) is not None:
            raise CredentialError(f"system {system!r} already exists in {target.home}")
        busy = [p for p in (target.edit_path(system), self.edit_path(system) if event == "move-system" else None)
                if p is not None and p.exists()]
        if busy:
            raise CredentialError(f"{', '.join(map(str, busy))} exists: run sync, or delete the file")
        target._put(c)
        target._save()
        eid = self._id(system)
        if event == "move-system":
            self._drop(system)
            self._save()
        self._access_log(event, eid, list(c.secrets()), self.method)
        target._access_log(event, target._id(system), list(c.secrets()), target.method)
        return c

    def rename_secret(self, system: str, old: str, new: str) -> None:
        """Rename a secret key of a system, keeping the stored value."""
        c = self._need(system)
        keys = c._secrets
        if not new or old not in keys or new in keys:
            raise CredentialError(f"cannot rename secret {old!r} to {new!r} in system {system!r}")
        self._put(replace(c, _secrets={(new if k == old else k): v for k, v in keys.items()}))
        self._save()

