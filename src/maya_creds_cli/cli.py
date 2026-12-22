"""The command `creds`: the CLI of the vault store.

The CLI takes the vault home with --vault-home DIR, or the vault name with --vault NAME. It
finds `vaults/NAME` in the working folder or a parent folder. The CLI has no default vault.
"""

from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path

from maya_creds.vault import access_log, search, terminal
from maya_creds.vault.errors import CredentialError
from maya_creds.vault.keyfiles import key_provider
from maya_creds.vault.model import Credential, check_name
from maya_creds.vault.providers import Provider, automatic_providers
from maya_creds.vault.push_enrol import push_enrol, push_enrol_plan
from maya_creds.vault.store import Store

COMMAND = "creds"
TEMPLATES = Path(__file__).resolve().parent / "templates"   # the files that create-vault puts next to a new vault


def yes(question: str, default: bool) -> bool:
    """The answer to a yes/no question."""
    answer = input(f"{question} [{'Y/n' if default else 'y/N'}] ").strip().lower()
    return default if not answer else answer in ("y", "yes")


def known_vaults() -> list[str]:
    """The folders in `vaults/` of the working folder and its parents."""
    return search.known_vaults(start=Path.cwd())


def find_vault(name: str) -> Path:
    """The vault home of the vault `name`."""
    start = Path.cwd()
    home = search.find_home(start=start, vault=check_name(name, "vault"))
    if home is None:
        raise CredentialError(f"the vault {name} is not found: {search.not_found(start=start, vault=name)}\n"
                              "give the vault home with --vault-home DIR")
    return home


def vault_home(vault: str | None = None, home: Path | str | None = None) -> Path:
    """The vault home of the options --vault-home and --vault. There is no default vault."""
    if home:
        return Path(home)
    if vault:
        return find_vault(vault)
    raise CredentialError("give the vault with --vault NAME or --vault-home DIR; vaults found: "
                          + (", ".join(known_vaults()) or "none"))


def _print_system(c: Credential) -> None:
    """The name, then one labelled line for the url, the secret names and each authority info line. "-" is empty."""
    pad = " " * len("  authority info: ")
    info = list(c.authority_info) or ["-"]
    print(c.name)
    print(f"  url:            {c.url or '-'}")
    print(f"  secrets:        {', '.join(c.secrets()) or '-'}")
    print(f"  authority info: {info[0]}")
    for line in info[1:]:
        print(f"{pad}{line}")


def _push_enrol_cli() -> None:
    if not (terminal.tty() and sys.stdout.isatty()):
        raise CredentialError("push-enrol runs only in a terminal")
    steps = push_enrol_plan()
    if not steps:
        print("no new recipient files in the vaults of the repositories from here upwards")
        return
    for s in steps:
        print(f"{s.repo}\t{s.branch} -> {s.upstream}\n  {s.message}")
        for path in s.paths:
            print(f"    {path}")
    if not yes("Commit and push these changes?", False):
        print("nothing changed")
        return
    push_enrol(steps)
    for s in steps:
        print(f"pushed {s.repo}")


ENROL_PROVIDERS = ("auto", "keyring", "systemd-creds", "none")   # the values of enrol --provider


def _enrol_cli(store: Store, name: str | None, choice: str = "auto") -> None:
    """enrol --provider CHOICE: "auto" selects an automatic provider, "none" writes a plain key file."""
    provider: Provider | str | None = None if choice == "none" else choice
    if terminal.tty():
        for p, n in store.list_keyring_secrets():
            if yes(f"Delete the key passphrase of {n!r} in {p} (the key files that it opens stop working, "
                   "also in other vault clones)?", False):
                store.delete_keyring_secrets([n])
        if choice == "auto":
            found = automatic_providers()
            provider = found[0] if found and yes(f"Keep the key passphrase in {found[0].name}?", True) else None
        store.prompt = "Master passphrase (empty: leave a request): "
    name, fp, approved = store.enrol(name, provider)
    print(f"recipient\t{name}\nfingerprint\t{fp}")
    provider_name = key_provider(store.home / f"clone.{name}.key")
    if provider_name:
        print(f"key\tencrypted, key passphrase in {provider_name}")
    else:
        print("key\tplain, not encrypted: no keyring was used")
    if approved:
        print(f"enrolled: commit and push {store.recipients}")
    else:
        print(f"request: commit and push {store.recipients / (name + '.pub')}, then run "
              f"`approve-enrol {name}` in a trusted clone")


def _split(option: str, item: str, value_name: str) -> tuple[str, str]:
    """The key and the value of an option value KEY=VALUE."""
    key, sep, value = item.partition("=")
    if not sep or not key:
        raise CredentialError(f"{option} expects KEY={value_name}")
    return key, value


def _read_secret_file(key: str, path: str) -> str:
    """The content of the file `path`, read as UTF-8 and not changed."""
    try:
        return Path(path).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        raise CredentialError(f"the file of the secret {key!r} cannot be read: {reason}") from None


def _secrets(pairs: list[str], files: list[str]) -> dict[str, str]:
    """The secrets of --secret KEY=VALUE and --secret-file KEY=PATH. A key that is given twice is an error."""
    given = [_split(option="--secret", item=item, value_name="VALUE") for item in pairs]
    for item in files:
        key, path = _split(option="--secret-file", item=item, value_name="PATH")
        given.append((key, _read_secret_file(key=key, path=path)))
    secrets: dict[str, str] = {}
    for key, value in given:
        if key in secrets:
            raise CredentialError(f"the secret {key!r} is given more than one time")
        secrets[key] = value
    return secrets


def _recommend_rotation(vault: str | None, home: str | None, what: str) -> None:
    """Tell the user to rotate the master key after a removal. The CLI does not rotate."""
    where = ["--vault", vault] if vault else ["--vault-home", home or ""]
    command = shlex.join([COMMAND, *where, "rotate-master-key"])
    print(f"recommended: {what} was removed, but each clone that opened the vault knows the master key. "
          f"Rotate the master key: run this command in a terminal, it needs the passphrase:\n  {command}")


def _complete_vault(prefix: str, **_: object) -> list[str]:
    """The names of the found vaults that start with `prefix`, for bash completion of --vault and --to-vault."""
    return [n for n in known_vaults() if n.startswith(prefix)]


def main(argv: list[str] | None = None) -> int:
    """Run the CLI. Give the exit code."""
    access_log.CLI = True
    ap = argparse.ArgumentParser(prog=COMMAND, description="The vault CLI of maya-creds.")
    where = ap.add_mutually_exclusive_group()
    where.add_argument("--vault-home", metavar="DIR", help="the folder of the vault")
    vault = where.add_argument("--vault", metavar="NAME",
                               help="the name of the vault, e.g. vault-example: the folder vaults/NAME in the working folder "
                                    "or a parent folder")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("create-vault", help="create a vault: master key, admin key, empty vault.json, git hook")
    p = sub.add_parser("enrol", help="make a key pair for this clone; self-enrol in a terminal, else leave a request")
    p.add_argument("name", nargs="?", help="recipient name (default: a generated one)")
    p.add_argument("--provider", choices=ENROL_PROVIDERS, default="auto",
                   help="where the key passphrase goes: auto (an automatic provider, else a plain key file), "
                        "keyring, systemd-creds (needs root) or none (a plain key file)")
    p = sub.add_parser("refresh-inf", help="write recipients/<name>.inf of this clone again, with the current facts")
    p.add_argument("name", nargs="?", help="recipient name (default: this clone)")
    sub.add_parser("recipients", help="list the recipients: state, this clone, and the facts of their .inf files")
    p = sub.add_parser("approve-enrol", help="wrap the master key for a request")
    p.add_argument("name")
    p = sub.add_parser("unenrol", help="delete the recipient files of this clone, or of NAME; no rotation")
    p.add_argument("name", nargs="?", help="recipient name (default: this clone)")
    p = sub.add_parser("delete-private-clone-key", help="delete the private key of this clone, or of NAME, "
                                                        "after unenrol is pushed; the provider entry stays")
    p.add_argument("name", nargs="?", help="recipient name (default: this clone)")
    p = sub.add_parser("unenrol-and-rotate-master-key", help="delete a recipient, then make a new master key")
    p.add_argument("name")
    sub.add_parser("rotate-master-key", help="new master key, same passphrase")
    sub.add_parser("change-passphrase", help="encrypt master.enc.key with a new passphrase")
    sub.add_parser("list-keyring-secrets", help="key passphrases of this tool in the providers")
    p = sub.add_parser("delete-keyring-secret", help="delete key passphrases, and the key files of this clone they open; "
                                                     "key files of other vault clones with the same recipient also stop opening")
    p.add_argument("names", nargs="+", metavar="NAME", help="recipient name")
    sub.add_parser("delete-all-keyring-secrets", help="delete each key passphrase, and the key files of this clone they "
                                                      "open; key files of other vault clones with the same recipient "
                                                      "also stop opening")
    sub.add_parser("push-enrol", help="commit and push the new recipient files of each vault, and the submodule "
                                      "pointers above them; only in a terminal")
    p = sub.add_parser("list-systems", help="print the names of all systems; only in a terminal, needs the passphrase")
    p.add_argument("--details", action="store_true",
                   help="print each system as get-system does: url, secret names, authority info; no values")
    p = sub.add_parser("edit", help="write an edit file for each system; secret values empty")
    p.add_argument("systems", nargs="+", metavar="SYSTEM")
    sub.add_parser("sync", help="apply the edit files to the vault, then delete them")
    p = sub.add_parser("get-system", help="show a system: url, secret names, authority info; no values")
    p.add_argument("system", help="name, entry ID or encrypted name; an ID or an encrypted name needs the passphrase")
    p = sub.add_parser("get-secret", help="print one secret value")
    p.add_argument("system")
    p.add_argument("key")
    p = sub.add_parser("set-system", help="add or update a system")
    p.add_argument("system")
    p.add_argument("--url")
    p.add_argument("--info", action="append", help="authority_info line (repeatable)")
    p.add_argument("--secret", action="append", default=[], metavar="KEY=VALUE")
    p.add_argument("--secret-file", action="append", default=[], metavar="KEY=PATH",
                   help="the content of the file PATH, read as UTF-8, is the value of KEY (repeatable)")
    p = sub.add_parser("delete-system", help="delete a system")
    p.add_argument("system")
    p = sub.add_parser("rename-system", help="rename a system")
    p.add_argument("system")
    p.add_argument("new")
    p = sub.add_parser("rename-secret", help="rename a secret key of a system")
    p.add_argument("system")
    p.add_argument("old")
    p.add_argument("new")
    for cmd, text in (("copy-system", "copy a system into another vault"),
                      ("move-system", "copy a system into another vault, then delete it in this vault")):
        p = sub.add_parser(cmd, help=text)
        p.add_argument("system")
        to = p.add_mutually_exclusive_group(required=True)
        to.add_argument("--to-vault-home", metavar="DIR", help="the folder of the target vault")
        to_vault = to.add_argument("--to-vault", metavar="NAME", help="the name of the target vault, e.g. vault-example")
        setattr(to_vault, "completer", _complete_vault)
    setattr(vault, "completer", _complete_vault)
    try:
        import argcomplete                # only the CLI needs it
    except ImportError:                   # without argcomplete, the CLI has no completion
        pass
    else:
        argcomplete.autocomplete(ap)      # bash completion: answers and exits only when bash asks
    a = ap.parse_args(argv)
    try:
        if a.cmd == "create-vault":
            if not a.vault_home:
                raise CredentialError("give the folder of the new vault with --vault-home DIR")
            store = Store(a.vault_home, interactive=terminal.tty())
            for path in store.create_vault(TEMPLATES):
                print(f"wrote {path}")
            print(f"next: enrol this clone, add systems with edit and sync, then run setup.sh in {store.home}")
            return 0
        if a.cmd == "push-enrol":
            _push_enrol_cli()
            return 0
        store = Store(vault_home(a.vault, a.vault_home), interactive=terminal.tty())
        if a.cmd == "enrol":
            _enrol_cli(store, a.name, a.provider)
        elif a.cmd == "refresh-inf":
            print(f"wrote {store.refresh_info(a.name)}; commit and push the vault home")
        elif a.cmd == "recipients":
            for r in store.recipients_list():
                i = r.info
                place = " ".join(f"{k}={i[k]}" for k in ("computer", "user", "clone_path", "machine_id") if i.get(k))
                when = i.get("updated") or i.get("created") or "-"
                print("\t".join([r.name, "approved" if r.approved else "request",
                                 "this clone" if r.this_clone else "-", when, place or "no .inf"]))
        elif a.cmd == "approve-enrol":
            info = store.request_info(a.name) or "no request info\n"
            print(f"approved {a.name}\n{info}fingerprint\t{store.approve_enrol(a.name)}\n"
                  f"compare it with the output of enrol, then commit and push {store.recipients}")
        elif a.cmd == "unenrol":
            name = store.unenrol(a.name)
            print(f"unenrolled {name}; commit and push the vault home"
                  + ("" if a.name else ", then run delete-private-clone-key"))
        elif a.cmd == "delete-private-clone-key":
            print(f"deleted the private clone key of {store.delete_private_clone_key(a.name)}")
        elif a.cmd == "unenrol-and-rotate-master-key":
            backup = store.unenrol_and_rotate_master_key(a.name)
            print(f"unenrolled {a.name}; new master key (backup: {backup}); commit and push the vault home")
        elif a.cmd == "rotate-master-key":
            backup = store.rotate_master_key()
            print(f"new master key; vault re-encrypted (backup: {backup}); commit and push the vault home")
        elif a.cmd == "change-passphrase":
            store._confirm_passphrase()
            backup = store.change_passphrase(terminal.prompt_new_passphrase())
            print(f"passphrase changed (backup: {backup})")
        elif a.cmd == "list-keyring-secrets":
            for provider, name in store.list_keyring_secrets():
                print(f"{provider}\t{name}")
        elif a.cmd in ("delete-keyring-secret", "delete-all-keyring-secrets"):
            removed = (store.delete_keyring_secrets(a.names) if a.cmd == "delete-keyring-secret"
                       else store.delete_all_keyring_secrets())
            for provider, name in removed:
                print(f"removed {name} from {provider}")
        elif a.cmd == "list-systems":
            if not terminal.tty():
                raise CredentialError("list-systems runs only in a terminal: it needs the master passphrase")
            for name in store.list_systems():
                if a.details:
                    _print_system(store.get_system(name))
                else:
                    print(name)
        elif a.cmd == "edit":
            for path in store.edit(a.systems):
                print(path)
        elif a.cmd == "sync":
            print(f"synced {len(store.sync())} system(s); commit and push the vault home")
            if store.removed_secrets:
                _recommend_rotation(a.vault, a.vault_home, "a secret")
        elif a.cmd == "get-system":
            _print_system(store.get_system(a.system))
        elif a.cmd == "get-secret":
            print(store.get_secret(a.system, a.key))
        elif a.cmd == "set-system":
            store.set_system(system=a.system, url=a.url, authority_info=a.info,
                             secrets=_secrets(pairs=a.secret, files=a.secret_file))
            print(f"stored {a.system!r}")
        elif a.cmd == "delete-system":
            store.delete_system(a.system)
            print(f"deleted {a.system!r}")
            _recommend_rotation(a.vault, a.vault_home, "a system")
        elif a.cmd == "rename-system":
            store.rename_system(a.system, a.new)
            print("renamed")
        elif a.cmd == "rename-secret":
            store.rename_secret(a.system, a.old, a.new)
            print("renamed")
        elif a.cmd in ("copy-system", "move-system"):
            target = Store(vault_home(a.to_vault, a.to_vault_home), interactive=terminal.tty())
            for s in (store, target):
                s.prompt = f"Master passphrase of {s.home.name}: "
            if a.cmd == "copy-system":
                store.copy_system(a.system, target)
                print(f"copied {a.system!r} to {target.home}; commit and push {target.home}")
            else:
                store.move_system(a.system, target)
                print(f"moved {a.system!r} to {target.home}; commit and push {target.home} and {store.home}")
                _recommend_rotation(a.vault, a.vault_home, "a system")
        return 0
    except CredentialError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1



if __name__ == "__main__":
    sys.exit(main())
