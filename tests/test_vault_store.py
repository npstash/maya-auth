"""Tests of the vault store and the command creds, with temporary vaults in tmp_path."""
import base64
from collections.abc import Callable
import getpass
import hashlib
import inspect
import json
import re
import shutil
import subprocess
import sys
from types import ModuleType
from typing import cast
from pathlib import Path

import pytest

from helpers import isolate  # noqa: F401 - fixture
from maya_creds_cli import cli
from maya_creds.vault import access_log, clone_info, crypto, gitcmd, model, providers, push_enrol, terminal
from maya_creds.vault import store as vs
from maya_creds.vault.errors import CredentialError, NoWayToOpen

PW = "test-passphrase"
SYS = "Example API 01"


class FakeProvider(providers.Provider):
    name = "fake"

    def __init__(self) -> None:
        self.entries: dict[str, str] = {}

    def available(self) -> bool:
        return True

    def get(self, name: str) -> str | None:
        return self.entries.get(name)

    def set(self, name: str, value: str) -> None:
        self.entries[name] = value

    def delete(self, name: str) -> None:
        self.entries.pop(name, None)

    def list(self) -> list[str]:
        return sorted(self.entries)


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeProvider:
    provider = FakeProvider()
    monkeypatch.setattr(providers, "PROVIDERS", [provider])
    return provider


@pytest.fixture
def home(tmp_path: Path) -> Path:
    vault = tmp_path / "vault-home"
    vs.Store(vault, PW).create_vault(cli.TEMPLATES)
    return vault


def edit(home: Path, system: str, passphrase: str = PW, **fields: object) -> Path:
    """Write the edit file of `system`, change `fields` in it, and give its path."""
    path = vs.Store(home, passphrase).edit([system])[0]
    doc = json.loads(path.read_text())
    for key, value in fields.items():
        if value is None:
            doc.pop(key, None)
        else:
            doc[key] = value
    path.write_text(json.dumps(doc))
    return path


def put(home: Path, name: str, url: str = "https://g", info: tuple[str, ...] = ("scope line",), **secrets: str) -> None:
    """Add or change a system as a user does: edit, then sync."""
    edit(home, name, url=url, authority_info=list(info), credentials=dict(secrets))
    vs.Store(home, PW).sync()


def secrets(home: Path, name: str, passphrase: str = PW) -> dict[str, str]:
    return dict(vs.Store(home, passphrase).get_credential(name).secrets())


def stamp(path: Path) -> tuple[bytes, int]:
    return path.read_bytes(), path.stat().st_mtime_ns


def recording_getpass(asked: list[str]) -> Callable[[str], str]:
    """A getpass that notes each prompt and answers with the passphrase."""
    def getpass_(prompt: str) -> str:
        asked.append(prompt)
        return PW
    return getpass_


def vault_doc(home: Path) -> dict[str, object]:
    doc: dict[str, object] = json.loads((home / "vault.json").read_text())
    return doc


def vault_entries(home: Path) -> dict[str, dict[str, str]]:
    return cast("dict[str, dict[str, str]]", vault_doc(home)["entries"])


# -- encryption --------------------------------------------------------------------------

@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 2000])
def test_master_enc_key_has_the_openssl_enc_aes_256_cbc_format(size: int) -> None:
    data = (bytes(range(256)) * 8)[:size]
    out = crypto.encrypt(data, "pw")
    assert out.startswith(b"Salted__")
    assert len(out) == 16 + 16 * (size // 16 + 1)          # header + salt + PKCS7-padded blocks
    assert crypto.decrypt(out, "pw") == data
    assert crypto.encrypt(data, "pw") != out                   # a fresh salt every time
    try:                                                   # CBC carries no MAC, so a wrong
        assert crypto.decrypt(out, "wrong") != data            # key may pass the padding check
    except CredentialError:
        pass


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not installed")
def test_openssl_opens_the_two_key_files_with_the_passphrase(home: Path) -> None:
    def run(name: str) -> bytes:
        return subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-in", str(home / name),
                               "-pass", f"pass:{PW}"], check=True, capture_output=True).stdout

    key = run("master.enc.key")
    assert key.endswith(b"\n") and len(base64.b64decode(key.strip())) == 32 and key.count(b"\n") == 1
    assert run("admin.enc.key").startswith(b"-----BEGIN PRIVATE KEY-----")


def test_vault_json_shows_no_names_and_no_secrets(home: Path) -> None:
    put(home, SYS, username="example-user", token="ghp_x")
    text = (home / "vault.json").read_text()
    assert SYS not in text and "example-user" not in text and "ghp_x" not in text and "https://g" not in text
    doc = vault_doc(home)
    entries = vault_entries(home)
    assert doc["format"] == 2 and list(entries) == [crypto.entry_id(vs.Store(home, PW)._load_key(), SYS)]
    assert re.fullmatch(r"[0-9a-f]{32}", next(iter(entries)))
    assert set(entries[next(iter(entries))]) == {"name", "data"}


def test_the_entry_id_depends_on_the_master_key_and_the_name() -> None:
    a, b = crypto.new_master_key(), crypto.new_master_key()
    assert crypto.entry_id(a, SYS) == crypto.entry_id(a, SYS)
    assert crypto.entry_id(a, SYS) != crypto.entry_id(b, SYS) and crypto.entry_id(a, SYS) != crypto.entry_id(a, "jira")


def test_a_damaged_or_moved_entry_is_rejected(home: Path) -> None:
    put(home, SYS, token="t")
    put(home, "jira", password="p")
    doc = vault_doc(home)
    sys_id, jira_id = (crypto.entry_id(vs.Store(home, PW)._load_key(), n) for n in (SYS, "jira"))
    entries = cast("dict[str, dict[str, str]]", doc["entries"])
    good = json.dumps(doc)
    data = base64.b64decode(entries[sys_id]["data"])
    entries[sys_id]["data"] = base64.b64encode(data[:-1] + bytes([data[-1] ^ 1])).decode()
    (home / "vault.json").write_text(json.dumps(doc))
    with pytest.raises(CredentialError, match="cannot be decrypted"):
        vs.Store(home, PW).get_credential(SYS)
    doc = json.loads(good)                                 # the data of jira in the slot of SYS
    doc["entries"][sys_id]["data"] = doc["entries"][jira_id]["data"]
    (home / "vault.json").write_text(json.dumps(doc))
    with pytest.raises(CredentialError, match="cannot be decrypted"):
        vs.Store(home, PW).get_credential(SYS)


def test_the_names_open_only_with_the_admin_key(home: Path) -> None:
    put(home, SYS, token="t")
    store = vs.Store(home, PW)
    pem = store._admin_pem(store._confirm_passphrase())
    assert list(store._names(crypto.admin_key(pem)).values()) == [SYS]


# -- edit and sync -------------------------------------------------------------------------

def test_edit_writes_all_fields_with_empty_secrets(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    put(home, SYS, username="example-user", token="ghp_x")
    assert cli.main(["--vault-home", str(home), "edit", SYS]) == 1     # no clone key, no terminal
    vs.Store(home, PW).enrol("here", None)
    capsys.readouterr()
    assert cli.main(["--vault-home", str(home), "edit", SYS]) == 0
    path = Path(capsys.readouterr().out.strip())
    assert path == home / f"entry-{crypto.entry_id(vs.Store(home)._load_key(), SYS)}.json"
    doc = json.loads(path.read_text())
    assert doc == {"name": SYS, "revision": doc["revision"], "url": "https://g", "authority_info": ["scope line"],
                   "credentials": {"username": "", "token": ""}}
    assert re.fullmatch(r"[0-9a-f]{16}", doc["revision"])


def test_edit_of_a_new_system_writes_an_empty_entry(home: Path) -> None:
    path = vs.Store(home, PW).edit(["new one"])[0]
    assert json.loads(path.read_text()) == {"name": "new one", "revision": "", "url": "",
                                            "authority_info": [], "credentials": {}}


def test_edit_of_a_system_without_url_and_authority_info_writes_empty_fields(home: Path) -> None:
    store = vs.Store(home, PW)
    store.set_system("bare", secrets={"token": "t"})
    path = store.edit(["bare"])[0]
    doc = json.loads(path.read_text())
    assert doc == {"name": "bare", "revision": doc["revision"], "url": "", "authority_info": [],
                   "credentials": {"token": ""}}
    before = (home / "vault.json").read_bytes()
    store.sync()
    assert (home / "vault.json").read_bytes() == before          # the empty fields change nothing


def test_get_system_shows_each_field_with_a_label(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store = vs.Store(home, PW)
    store.set_system("bare", secrets={"user": "u", "token": "t"})
    store.set_system("full", url="https://x", authority_info=["read", "write"], secrets={"token": "t"})
    store.enrol("here", None)
    capsys.readouterr()
    assert cli.main(["--vault-home", str(home), "get-system", "bare"]) == 0
    assert capsys.readouterr().out == "bare\n  url:            -\n  secrets:        token, user\n  authority info: -\n"
    assert cli.main(["--vault-home", str(home), "get-system", "full"]) == 0
    assert capsys.readouterr().out == ("full\n  url:            https://x\n  secrets:        token\n"
                                       "  authority info: read\n                  write\n")


def test_edit_refuses_an_existing_edit_file(home: Path) -> None:
    vs.Store(home, PW).edit([SYS])
    with pytest.raises(CredentialError, match="exists already"):
        vs.Store(home, PW).edit(["other", SYS])
    assert len(list(home.glob("entry-*.json"))) == 1       # nothing written


def test_sync_applies_the_changes_and_deletes_the_files(home: Path) -> None:
    put(home, SYS, username="example-user", token="t", pw="p")
    put(home, "jira", password="j")
    edit(home, SYS, url=None, authority_info=["new scope"],
         credentials={"username": "", "token": "changed", "new": "n"})     # pw removed, url removed
    edit(home, "jira")                                     # unchanged
    assert sorted(vs.Store(home, PW).sync()) == sorted([SYS, "jira"])
    c = vs.Store(home, PW).get_credential(SYS)
    assert (c.url, c.authority_info) == (None, ("new scope",))
    assert dict(c.secrets()) == {"username": "example-user", "token": "changed", "new": "n"}
    assert secrets(home, "jira") == {"password": "j"}
    assert not list(home.glob("entry-*.json"))


def test_sync_without_edit_files_is_an_error(home: Path) -> None:
    with pytest.raises(CredentialError, match=r"no entry-\*\.json .*run edit NAME first"):
        vs.Store(home, PW).sync()


def test_an_unchanged_edit_file_leaves_vault_json_alone(home: Path) -> None:
    put(home, SYS, token="t")
    before = stamp(home / "vault.json")
    edit(home, SYS)
    vs.Store(home, PW).sync()
    vs.Store(home, PW).get_credential(SYS)
    assert stamp(home / "vault.json") == before


def test_a_blank_secret_without_a_stored_value_is_an_error(home: Path) -> None:
    edit(home, SYS, credentials={"username": "example-user", "token": ""})
    with pytest.raises(CredentialError, match="blank and the vault has no value"):
        vs.Store(home, PW).sync()


def test_sync_refuses_a_stale_edit_file(home: Path) -> None:
    put(home, SYS, token="t")
    edit(home, SYS, credentials={"token": "from the file"})
    vs.Store(home, PW).set_system(SYS, secrets={"token": "set later"})
    with pytest.raises(CredentialError, match="changed after edit; run edit again"):
        vs.Store(home, PW).sync()
    assert secrets(home, SYS) == {"token": "set later"}


def test_sync_refuses_an_edit_file_of_a_system_that_was_added_since(home: Path) -> None:
    edit(home, SYS, credentials={"token": "a"})
    vs.Store(home, PW).set_system(SYS, secrets={"token": "b"})
    with pytest.raises(CredentialError, match="changed after edit"):
        vs.Store(home, PW).sync()


def test_sync_refuses_a_changed_name_and_unknown_fields(home: Path) -> None:
    put(home, SYS, token="t")
    path = edit(home, SYS, name="renamed")
    with pytest.raises(CredentialError, match="does not belong to this file; to rename a system, use rename"):
        vs.Store(home, PW).sync()
    path.unlink()
    edit(home, SYS, alias_of="x")
    with pytest.raises(CredentialError, match="unknown fields: alias_of"):
        vs.Store(home, PW).sync()


def test_sync_applies_all_files_or_none(home: Path) -> None:
    put(home, SYS, token="t")
    edit(home, SYS, credentials={"token": "new"})
    edit(home, "bad", credentials={"k": ""})
    before = stamp(home / "vault.json")
    with pytest.raises(CredentialError, match="blank"):
        vs.Store(home, PW).sync()
    assert stamp(home / "vault.json") == before and len(list(home.glob("entry-*.json"))) == 2


def test_edit_files_are_ignored_by_git(home: Path) -> None:
    assert "entry-*.json" in (home / ".gitignore").read_text().splitlines()


# -- API ---------------------------------------------------------------------------------

def test_secrets_map_is_immutable(home: Path) -> None:
    put(home, SYS, token="t")
    with pytest.raises(TypeError):
        cast("dict[str, str]", vs.Store(home, PW).get_credential(SYS).secrets())["token"] = "x"


def test_no_listing_without_the_passphrase(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    put(home, SYS, token="t")
    assert not hasattr(vs, "list_systems") and not hasattr(vs.Store, "read_index")
    with pytest.raises(SystemExit):
        cli.main(["--vault-home", str(home), "list"])
    with pytest.raises(CredentialError) as error:
        vs.Store(home, PW).get_credential("Github")
    assert str(error.value) == "unknown system 'Github'"   # no names of other systems


def test_list_systems_needs_a_terminal_and_the_passphrase(home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    put(home, "b", token="t")
    put(home, "a", token="t")
    vs.Store(home, PW).enrol("here", None)
    with pytest.raises(CredentialError, match="needs the master passphrase"):
        vs.Store(home).list_systems()                      # a clone key alone does not open the names
    assert vs.Store(home, PW).list_systems() == ["a", "b"]
    assert log_lines(home)[-1][1:4] == ["vault-home", "list-systems", ""]
    asked: list[str] = []
    monkeypatch.setattr(getpass, "getpass", recording_getpass(asked))
    monkeypatch.setattr(terminal, "tty", lambda: False)
    capsys.readouterr()
    assert cli.main(["--vault-home", str(home), "list-systems"]) == 1 and not asked
    assert "list-systems runs only in a terminal" in capsys.readouterr().err
    monkeypatch.setattr(terminal, "tty", lambda: True)
    assert cli.main(["--vault-home", str(home), "list-systems"]) == 0 and asked == ["Master passphrase: "]
    assert capsys.readouterr().out == "a\nb\n"                 # only the names
    assert cli.main(["--vault-home", str(home), "list-systems", "--details"]) == 0
    assert capsys.readouterr().out == ("a\n  url:            https://g\n  secrets:        token\n  authority info: scope line\n"
                                       "b\n  url:            https://g\n  secrets:        token\n  authority info: scope line\n")


def test_get_system_by_entry_id_or_encrypted_name_needs_the_passphrase(home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    vs.Store(home, PW).set_system(SYS, url="https://g", authority_info=["scope"], secrets={"token": "t"})
    vs.Store(home, PW).enrol("here", None)
    [(eid, record)] = vault_entries(home).items()
    for key in (eid, record["name"]):
        with pytest.raises(CredentialError, match="needs the master passphrase"):
            vs.Store(home).get_system(key)                 # a clone key alone does not open the name
        c = vs.Store(home, PW).get_system(key)
        assert (c.name, c.url, list(c.secrets())) == (SYS, "https://g", ["token"])
        line = log_lines(home)[-1]
        assert line[1:4] == ["vault-home", "get-system", eid]
    with pytest.raises(CredentialError, match="unknown system"):
        vs.Store(home, PW).get_secret(eid, "token")        # only get-system takes an ID
    before = len(log_lines(home))
    assert vs.Store(home).get_system(SYS).name == SYS      # a name needs no passphrase and no log line
    assert len(log_lines(home)) == before
    asked: list[str] = []
    monkeypatch.setattr(getpass, "getpass", recording_getpass(asked))
    monkeypatch.setattr(terminal, "tty", lambda: True)
    capsys.readouterr()
    assert cli.main(["--vault-home", str(home), "get-system", eid]) == 0 and asked == ["Master passphrase: "]
    assert capsys.readouterr().out == f"{SYS}\n  url:            https://g\n  secrets:        token\n  authority info: scope\n"


def test_set_system_adds_and_updates(home: Path) -> None:
    vs.Store(home, PW).set_system(SYS, url="https://g", authority_info=["a"], secrets={"token": "t"})
    vs.Store(home, PW).set_system(SYS, secrets={"user": "u"})
    c = vs.Store(home, PW).get_credential(SYS)
    assert (c.url, c.authority_info, dict(c.secrets())) == ("https://g", ("a",), {"token": "t", "user": "u"})


def test_delete_system(home: Path) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).delete_system(SYS)
    assert vault_entries(home) == {}
    with pytest.raises(CredentialError, match="unknown system"):
        vs.Store(home, PW).delete_system(SYS)


def test_system_names_are_checked(home: Path) -> None:
    for bad in ("", "  ", "a\nb", "x" * 300):
        with pytest.raises(CredentialError, match="system name .* is not valid"):
            vs.Store(home, PW).get_system(bad)


# -- rename ------------------------------------------------------------------------------

def test_rename_system_keeps_secrets_and_changes_the_id(home: Path) -> None:
    put(home, "old", token="t")
    before = set(vault_entries(home))
    vs.Store(home, PW).rename_system("old", "new")
    assert secrets(home, "new") == {"token": "t"} and set(vault_entries(home)) != before
    with pytest.raises(CredentialError, match="unknown system 'old'"):
        vs.Store(home, PW).get_system("old")


def test_rename_secret_keeps_value(home: Path) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).rename_secret(SYS, "token", "pat")
    assert secrets(home, SYS) == {"pat": "t"}


def test_rename_refuses_conflicts(home: Path) -> None:
    put(home, "a", x="1", y="2")
    put(home, "b", z="3")
    for system, new in (("a", "b"), ("missing", "c"), ("a", "")):
        with pytest.raises(CredentialError):
            vs.Store(home, PW).rename_system(system, new)
    with pytest.raises(CredentialError):
        vs.Store(home, PW).rename_secret("a", "x", "y")


# -- errors, CLI -------------------------------------------------------------------------

def test_error_messages(home: Path) -> None:
    put(home, SYS, token="t")
    with pytest.raises(CredentialError, match="unknown system 'zz'"):
        vs.Store(home, PW).get_credential("zz")
    # CBC carries no MAC, so roughly 0.4% of wrong passphrases pass the padding check and
    # the failure surfaces one step later. Every route gives a clear CredentialError.
    with pytest.raises(CredentialError, match="could not decrypt the master key|"
                                                 "does not hold a usable master key|"
                                                 "cannot be decrypted|Incorrect padding"):
        vs.Store(home, "wrong").get_credential(SYS)
    with pytest.raises(NoWayToOpen, match="no way to open the vault.*enrol"):
        vs.Store(home).get_credential(SYS)  # neither a clone key nor a passphrase


def test_set_system_reads_a_secret_file(home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    vs.Store(vault_home=home, passphrase=PW).enrol(name="here", provider=None)
    key = tmp_path / "id_ed25519"
    content = "-----BEGIN KEY-----\r\n  line ä \n-----END KEY-----\n\n"
    key.write_bytes(content.encode("utf-8"))

    def run(*a: str) -> int:
        return cli.main(argv=["--vault-home", str(home), *a])

    assert run("set-system", SYS, "--secret", "user=u", "--secret-file", f"key={key}",
               "--secret-file", f"other={key}") == 0
    secrets = vs.Store(vault_home=home).get_credential(system=SYS).secrets()
    assert dict(secrets) == {"user": "u", "key": content, "other": content}     # the content is not changed
    capsys.readouterr()
    for args, message in ((["--secret-file", f"key={key}", "--secret-file", f"key={key}"], "'key' is given more than one time"),
                          (["--secret", "key=v", "--secret-file", f"key={key}"], "'key' is given more than one time"),
                          (["--secret", "k=a", "--secret", "k=b"], "'k' is given more than one time"),
                          (["--secret-file", str(key)], "--secret-file expects KEY=PATH"),
                          (["--secret-file", f"key={tmp_path / 'missing'}"], "the file of the secret 'key' cannot be read")):
        assert run("set-system", SYS, *args) == 1
        assert message in capsys.readouterr().err
    key.write_bytes(b"\xff\xfe")
    assert run("set-system", SYS, "--secret-file", f"key={key}") == 1
    assert "UnicodeDecodeError" in capsys.readouterr().err
    assert dict(vs.Store(vault_home=home).get_credential(system=SYS).secrets())["key"] == content


def test_cli(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    vs.Store(home, PW).enrol("here", None)                 # the CLI opens the vault with this key
    def run(*a: str) -> int:
        return cli.main(["--vault-home", str(home), *a])

    assert run("set-system", SYS, "--url", "https://g", "--info", "scope", "--secret", "token=t") == 0
    assert run("rename-secret", SYS, "token", "pat") == 0
    capsys.readouterr()
    assert run("get-secret", SYS, "pat") == 0
    assert capsys.readouterr().out == "t\n"
    assert run("get-system", SYS) == 0
    assert capsys.readouterr().out == f"{SYS}\n  url:            https://g\n  secrets:        pat\n  authority info: scope\n"
    assert run("edit", SYS, "new") == 0
    paths = capsys.readouterr().out.splitlines()
    assert [Path(p).parent for p in paths] == [home, home]
    Path(paths[1]).write_text(json.dumps({**json.loads(Path(paths[1]).read_text()), "credentials": {"k": "v"}}))
    assert run("sync") == 0
    assert capsys.readouterr().out.startswith("synced 2 system(s)")
    assert run("rename-system", SYS, "other") == 0
    assert run("get-secret", "other", "nope") == 1
    assert run("get-system", "nope") == 1
    assert run("delete-system", "new") == 0 and run("get-system", "new") == 1
    for old in ("init", "approve", "revoke", "rotate-key", "key-list", "key-remove", "get", "set", "rename", "list"):
        with pytest.raises(SystemExit):
            run(old)                                       # the old names are gone
    with pytest.raises(SystemExit):
        run("--passphrase", PW, "get-system", SYS)         # the option is gone


def test_cli_without_a_key_or_terminal_cannot_open_the_vault(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    put(home, SYS, token="t")
    assert cli.main(["--vault-home", str(home), "get-system", SYS]) == 1
    assert "no way to open the vault" in capsys.readouterr().err


def test_the_cli_asks_for_the_passphrase_only_in_a_terminal(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    put(home, SYS, token="t")
    asked: list[str] = []
    monkeypatch.setattr(getpass, "getpass", recording_getpass(asked))
    monkeypatch.setattr(terminal, "tty", lambda: False)
    assert cli.main(["--vault-home", str(home), "get-system", SYS]) == 1 and not asked
    monkeypatch.setattr(terminal, "tty", lambda: True)
    assert cli.main(["--vault-home", str(home), "get-system", SYS]) == 0 and asked == ["Master passphrase: "]


# -- key rotation ----------------------------------------------------------------------------

def master_key(home: Path) -> bytes:
    return (home / "master.enc.key").read_bytes()


def test_rotate_master_key_keeps_passphrase_and_secrets(home: Path) -> None:
    put(home, SYS, token="t")
    put(home, "LDAP", password="p")
    old_key, old_ids, admin = master_key(home), set(vault_entries(home)), (home / "admin.enc.key").read_bytes()

    backup = vs.Store(home, PW).rotate_master_key()

    assert master_key(home) != old_key
    assert set(vault_entries(home)).isdisjoint(old_ids)            # new IDs
    assert secrets(home, SYS) == {"token": "t"} and secrets(home, "LDAP") == {"password": "p"}
    assert (backup / "master.enc.key").read_bytes() == old_key             # old key kept
    assert crypto.decrypt(old_key, PW) != crypto.decrypt(master_key(home), PW)    # a genuinely new key
    assert (home / "admin.enc.key").read_bytes() == admin                  # the same admin key


def test_rotate_master_key_needs_the_passphrase_and_rewraps_for_each_clone(home: Path) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).enrol("a", None)
    vs.Store(home, PW).enrol("b", None)
    with pytest.raises(CredentialError, match="needs the master passphrase"):
        vs.Store(home).rotate_master_key()                        # a clone key alone cannot write master.enc.key
    with pytest.raises(CredentialError, match="does not open master.enc.key"):
        vs.Store(home, "wrong").rotate_master_key()
    old = (home / "recipients" / "b.master.enc").read_bytes()
    vs.Store(home, PW).rotate_master_key()
    assert (home / "recipients" / "b.master.enc").read_bytes() != old
    (home / "clone.a.key").unlink()
    store = vs.Store(home)
    assert dict(store.get_credential(SYS).secrets()) == {"token": "t"} and store.method == "clone-key:b:plain"


def test_change_passphrase_leaves_the_keys_and_vault_alone(home: Path) -> None:
    put(home, SYS, token="t")
    content, vault = crypto.decrypt(master_key(home), PW), (home / "vault.json").read_bytes()
    admin = crypto.decrypt((home / "admin.enc.key").read_bytes(), PW)

    vs.Store(home, PW).change_passphrase("brand-new")

    assert crypto.decrypt(master_key(home), "brand-new") == content   # same keys, new wrapping
    assert crypto.decrypt((home / "admin.enc.key").read_bytes(), "brand-new") == admin
    assert (home / "vault.json").read_bytes() == vault
    with pytest.raises(CredentialError, match="could not decrypt the master key"):
        vs.Store(home, PW).get_credential(SYS)
    assert secrets(home, SYS, "brand-new") == {"token": "t"}


def test_change_passphrase_needs_the_old_passphrase(home: Path) -> None:
    vs.Store(home, PW).enrol("a", None)
    with pytest.raises(CredentialError, match="needs the master passphrase"):
        vs.Store(home).change_passphrase("brand-new")           # admin.enc.key needs it too
    vs.Store(home, PW).change_passphrase("brand-new")
    (home / "clone.a.key").unlink()
    vs.Store(home, "brand-new").set_system(SYS, secrets={"k": "v"})


def test_rotation_and_passphrase_change_combine(home: Path) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).rotate_master_key()
    vs.Store(home, PW).change_passphrase("second")
    vs.Store(home, "second").rotate_master_key()
    assert secrets(home, SYS, "second") == {"token": "t"}


def test_the_tool_never_reads_the_environment(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CREDSTORE_PASSPHRASE", PW)
    put(home, SYS, token="t")
    with pytest.raises(CredentialError, match="no way to open the vault"):
        vs.Store(home).get_credential(SYS)         # the variable is set, and ignored
    source = "".join(path.read_text() for path in sorted(Path(vs.__file__).parent.glob("*.py")))
    # The one exception: the systemd-creds provider reads the folder $CREDENTIALS_DIRECTORY of a unit.
    folder = inspect.getsource(providers.SystemdCredsProvider._folder)
    assert folder in source and '.get("CREDENTIALS_DIRECTORY")' in folder
    source = source.replace(folder, "")
    assert not any(call in source for call in ("os.environ", "import environ", "getenv", "import os"))


def test_new_passphrase_is_typed_twice(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terminal, "tty", lambda: True)
    typed = iter(["abc", "xyz"])
    monkeypatch.setattr(getpass, "getpass", lambda *a: next(typed))
    with pytest.raises(CredentialError, match="do not match"):
        terminal.prompt_new_passphrase()
    typed = iter(["abc", "abc"])
    assert terminal.prompt_new_passphrase() == "abc"


# -- clone keys ------------------------------------------------------------------------------

def clone(home: Path, target: Path) -> Path:
    """A second clone of the vault home: the committed files only."""
    shutil.copytree(home, target, ignore=shutil.ignore_patterns("clone.*.key", "access.log"))
    return target


def pull(source: Path, target: Path) -> None:
    """Bring the committed files of one clone to another."""
    for path in source.rglob("*"):
        rel = path.relative_to(source)
        if path.is_file() and not path.name.startswith("clone.") and path.name != "access.log":
            (target / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target / rel)
    for path in list(target.rglob("*")):   # deletions too
        rel = path.relative_to(target)
        if path.is_file() and not (source / rel).exists() and not path.name.startswith("clone.") \
                and path.name != "access.log":
            path.unlink()


def mode_works(folder: Path) -> bool:
    probe = folder / "probe"
    probe.touch()
    probe.chmod(0o600)
    works = probe.stat().st_mode & 0o777 == 0o600
    probe.unlink()
    return works


def test_self_enrolment_with_the_passphrase(home: Path) -> None:
    put(home, SYS, token="t")
    name, fp, approved = vs.Store(home, PW).enrol("laptop", None)
    assert (name, approved) == ("laptop", True) and fp.startswith("SHA256:")
    key = home / "clone.laptop.key"
    assert key.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    if mode_works(home):
        assert key.stat().st_mode & 0o777 == 0o600
    assert {"clone.*.key", "access.log"} <= set((home / ".gitignore").read_text().splitlines())
    store = vs.Store(home)                                  # no passphrase any more
    assert dict(store.get_credential(SYS).secrets()) == {"token": "t"}
    assert store.method == "clone-key:laptop:plain"


def test_a_request_is_approved_in_a_trusted_clone(home: Path, tmp_path: Path) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).enrol("trusted", None)
    new = clone(home, tmp_path / "new")
    name, fp, approved = vs.Store(new).enrol(None, None)   # no passphrase: a request
    assert not approved and re.fullmatch(r"auto-.*-\d{8}(-\d+)?", name)
    with pytest.raises(NoWayToOpen):
        vs.Store(new).get_credential(SYS)
    pull(new, home)
    assert vs.Store(home).approve_enrol(name) == fp               # the fingerprints match
    pull(home, new)
    assert dict(vs.Store(new).get_credential(SYS).secrets()) == {"token": "t"}


def git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "protocol.file.allow=always", "-C", str(cwd), *args],
                   check=True, capture_output=True)


def test_a_request_has_an_inf_file_that_approve_shows(home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gitcmd, "output", lambda *a: None)         # tmp_path is in this repository
    vs.Store(home, PW).enrol("trusted", None)
    new = clone(home, tmp_path / "new")
    name, fp, _ = vs.Store(new).enrol("req", None)
    info = (new / "recipients" / "req.inf").read_text()
    assert info.startswith(f"[clone]\nname = req\ncreated = ")
    assert f"fingerprint = {fp}\n" in info and "computer = " in info and "os = " in info
    assert "clone_path" not in info and "repository" not in info   # no git repository: no value
    pull(new, home)
    capsys.readouterr()
    assert cli.main(["--vault-home", str(home), "approve-enrol", "req"]) == 0
    assert capsys.readouterr().out.startswith(f"approved req\n{info}fingerprint\t{fp}\n")


def test_generated_names_fit_and_do_not_repeat(monkeypatch: pytest.MonkeyPatch) -> None:
    info = {"computer": "DESKTOP-ABCDEFG12345-WORKSTATION", "user": "Tester",
            "repository": "git@github.com:o/my_repo.git"}
    name = clone_info.auto_name(info, lambda n: False)
    assert re.fullmatch(r"auto-desktopabcdefg12345work-tester-\d{8}", name)   # no part of the repository
    assert len(name) - len("auto-") - len("-yyyymmdd") == clone_info.ID_LIMIT   # auto- and the date do not count
    assert clone_info.auto_name(info, lambda n: n in (name, name + "-2")) == name + "-3"
    assert re.fullmatch(r"auto-pc-\d{8}", clone_info.auto_name({"computer": "PC", "user": "?"}, lambda n: False))
    assert clone_info.fit(["a" * 20, "bb", "c" * 20], 30) == ["a" * 13, "bb", "c" * 13]


def test_the_root_repository_is_the_top_superproject(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")     # no url.<base>.insteadOf of the user
    vault = tmp_path / "vault-src"
    vault.mkdir()
    git(vault, "init", "-q")
    git(vault, "remote", "add", "origin", "https://u:secret@github.com/o/vault.git")
    git(vault, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x")
    assert clone_info.clone_info(vault)["repository"] == "https://github.com/o/vault.git"   # no credentials
    root = tmp_path / "root"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "remote", "add", "upstream", "https://github.com/o/root.git")
    git(root, "submodule", "add", "-q", str(vault), "vault-home")
    info = clone_info.clone_info(root / "vault-home")
    assert Path(info["clone_path"]).resolve() == root.resolve()
    assert info["repository"] == "https://github.com/o/root.git"
    assert "root" not in clone_info.auto_name(info, lambda n: False)


def test_a_recipient_name_of_another_clone_is_refused(home: Path, tmp_path: Path) -> None:
    vs.Store(home, PW).enrol("taken", None)
    with pytest.raises(CredentialError, match="is taken"):
        vs.Store(clone(home, tmp_path / "other")).enrol("taken", None)
    with pytest.raises(CredentialError, match="not valid"):
        vs.Store(home).enrol("../x", None)


def test_enrol_cli_tells_if_the_keyring_was_used(home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(terminal, "tty", lambda: False)
    assert cli.main(["--vault-home", str(home), "enrol", "plain"]) == 0
    assert "key\tplain, not encrypted: no keyring was used" in capsys.readouterr().out
    provider = FakeProvider()
    monkeypatch.setattr(providers, "PROVIDERS", [provider])
    assert cli.main(["--vault-home", str(home), "enrol", "kept"]) == 0
    assert "key\tencrypted, key passphrase in fake" in capsys.readouterr().out
    assert provider.entries


def test_enrol_again_reuses_the_key(home: Path) -> None:
    first = vs.Store(home).enrol("x", None)
    assert vs.Store(home, PW).enrol("x", None) == ("x", first[1], True)


def test_one_clone_can_have_more_key_pairs(home: Path) -> None:
    vs.Store(home, PW).enrol("win", None)
    vs.Store(home, PW).enrol("wsl", None)
    (home / "clone.win.key").write_text("not a key")       # e.g. the other OS cannot read it
    store = vs.Store(home)
    store.set_system(SYS, secrets={"k": "v"})
    assert store.method == "clone-key:wsl:plain"


def test_a_provider_keeps_the_key_passphrase(home: Path, fake: FakeProvider) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).enrol("kr")                         # "auto": the first available provider
    key = (home / "clone.kr.key").read_bytes()
    assert key.startswith(b"credstore-provider: fake\n-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert list(fake.entries) == ["kr"]
    store = vs.Store(home)
    assert dict(store.get_credential(SYS).secrets()) == {"token": "t"} and store.method == "clone-key:kr:fake"
    fake.entries.clear()
    with pytest.raises(NoWayToOpen, match="Skipped keys: kr: provider 'fake' has no key passphrase"):
        vs.Store(home).get_credential(SYS)


class FakeSystemdCreds:
    """systemd-creds: `encrypt` writes the value into the target, `decrypt` gives it back on stdout;
    the unit gets it in its credentials folder."""

    def __init__(self, tmp_path: Path) -> None:
        self.encrypted = tmp_path / "credstore.encrypted"
        self.unit = tmp_path / "credentials"
        self.calls: list[list[str]] = []

    def run(self, argv: list[str], data: bytes) -> tuple[int, bytes]:
        self.calls.append(argv)
        if argv[1] == "decrypt":
            return 0, Path(argv[-2]).read_bytes() + b"\n"
        Path(argv[-1]).write_bytes(data)
        return 0, b""

    def writer(self) -> providers.SystemdCredsProvider:
        return providers.SystemdCredsProvider(environ={}, encrypted=self.encrypted, run=self.run)

    def start_unit(self, credential: str) -> dict[str, str]:
        """LoadCredentialEncrypted=<credential>: the decrypted file in $CREDENTIALS_DIRECTORY."""
        self.unit.mkdir(exist_ok=True)
        (self.unit / credential).write_bytes((self.encrypted / f"{credential}.cred").read_bytes())
        return {"CREDENTIALS_DIRECTORY": str(self.unit)}


def test_systemd_creds_provider_writes_and_reads_the_key_passphrase(
        home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    put(home, SYS, token="t")
    creds = FakeSystemdCreds(tmp_path)
    name, _, approved = vs.Store(home, recipient="vk", access_log=False).enrol("vk", creds.writer())
    assert (name, approved) == ("vk", False)                       # a request: the store opens no other key
    key = (home / "clone.vk.key").read_bytes()
    assert key.startswith(b"credstore-provider: systemd-creds\n-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert creds.calls == [["systemd-creds", "encrypt", "--with-key=host+tpm2", "--tpm2-pcrs=",
                            "--name=credstore.vk", "-", str(creds.encrypted / "credstore.vk.cred")]]
    if mode_works(tmp_path):
        assert (creds.encrypted / "credstore.vk.cred").stat().st_mode & 0o777 == 0o600
    vs.Store(home, PW).approve_enrol("vk")

    reader = providers.SystemdCredsProvider(environ=creds.start_unit("credstore.vk"))
    monkeypatch.setattr(providers, "PROVIDERS", [reader])
    assert reader.available() and not reader.automatic and reader.list() == []
    store = vs.Store(home, recipient="vk", access_log=False)
    assert dict(store.get_credential(SYS).secrets()) == {"token": "t"}
    assert store.method == "clone-key:vk:systemd-creds"


def test_systemd_creds_names_come_only_from_the_recipient(tmp_path: Path) -> None:
    provider = providers.SystemdCredsProvider(environ={}, encrypted=tmp_path)
    assert providers.SystemdCredsProvider.credential("service-host1") == "credstore.service-host1"
    assert model.check_name("credstore.service-host1", "credential")      # "." is a valid name character
    assert provider.encrypted_file("service-host1") == tmp_path / "credstore.service-host1.cred"
    assert providers.SystemdCredsProvider().encrypted_file("x") == Path("/etc/credstore.encrypted/credstore.x.cred")
    assert provider.line() == "systemd-creds"
    with pytest.raises(CredentialError, match="recipient name"):
        provider.encrypted_file("../x")


def test_a_second_vault_reuses_the_systemd_credential(home: Path, tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    other = tmp_path / "other-vault"
    vs.Store(other, PW).create_vault()
    put(home, SYS, token="t")
    creds = FakeSystemdCreds(tmp_path)
    vs.Store(home, recipient="vk").enrol("vk", creds.writer())
    sealed = (creds.encrypted / "credstore.vk.cred").read_bytes()
    vs.Store(other, recipient="vk").enrol("vk", creds.writer())
    assert [c[1] for c in creds.calls] == ["encrypt", "decrypt"]          # no second encrypt
    assert creds.calls[1] == ["systemd-creds", "decrypt", "--name=credstore.vk",
                              str(creds.encrypted / "credstore.vk.cred"), "-"]
    assert (creds.encrypted / "credstore.vk.cred").read_bytes() == sealed
    for vault in (home, other):
        vs.Store(vault, PW).approve_enrol("vk")
    monkeypatch.setattr(providers, "PROVIDERS", [providers.SystemdCredsProvider(environ=creds.start_unit("credstore.vk"))])
    assert dict(vs.Store(home, recipient="vk").get_credential(SYS).secrets()) == {"token": "t"}
    vs.Store(other, recipient="vk").open()                              # one credential opens both key files


def test_a_failed_systemd_creds_decrypt_writes_no_key(home: Path, tmp_path: Path) -> None:
    folder = tmp_path / "credstore.encrypted"
    folder.mkdir()
    (folder / "credstore.vk.cred").write_bytes(b"sealed")
    writer = providers.SystemdCredsProvider(environ={}, encrypted=folder, run=lambda argv, data: (1, b""))
    with pytest.raises(CredentialError, match="decrypt .* exit code 1"):
        vs.Store(home, recipient="vk").enrol("vk", writer)
    assert not (home / "clone.vk.key").exists() and (folder / "credstore.vk.cred").read_bytes() == b"sealed"


def test_systemd_creds_provider_outside_a_unit(home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    creds = FakeSystemdCreds(tmp_path)
    writer = creds.writer()
    vs.Store(home, recipient="vk").enrol("vk", writer)
    vs.Store(home, PW).approve_enrol("vk")
    reader = providers.SystemdCredsProvider(environ={})
    monkeypatch.setattr(providers, "PROVIDERS", [reader])
    assert not reader.available()
    with pytest.raises(NoWayToOpen, match="vk: provider 'systemd-creds' is not available"):
        vs.Store(home).get_credential(SYS)
    with pytest.raises(CredentialError, match="exists already"):   # never overwrite a sealed passphrase
        writer.set("vk", "other")


def test_systemd_creds_provider_reads_an_old_provider_line_with_a_credential(
        home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    put(home, SYS, token="t")
    creds = FakeSystemdCreds(tmp_path)
    vs.Store(home, recipient="vk").enrol("vk", creds.writer())
    vs.Store(home, PW).approve_enrol("vk")
    key = home / "clone.vk.key"
    key.write_bytes(key.read_bytes().replace(b"systemd-creds\n", b"systemd-creds old-cred\n", 1))
    environ = creds.start_unit("credstore.vk")
    (creds.unit / "old-cred").write_bytes((creds.unit / "credstore.vk").read_bytes())
    (creds.unit / "credstore.vk").unlink()
    monkeypatch.setattr(providers, "PROVIDERS", [providers.SystemdCredsProvider(environ=environ)])
    assert dict(vs.Store(home).get_credential(SYS).secrets()) == {"token": "t"}
    key.write_bytes(key.read_bytes().replace(b"systemd-creds old-cred", b"systemd-creds ../x", 1))
    with pytest.raises(NoWayToOpen, match="credential name"):
        vs.Store(home).get_credential(SYS)


def test_a_failed_systemd_creds_encrypt_writes_no_key(home: Path, tmp_path: Path) -> None:
    folder = tmp_path / "credstore.encrypted"
    writer = providers.SystemdCredsProvider(environ={}, encrypted=folder, run=lambda argv, data: (1, b""))
    with pytest.raises(CredentialError, match="exit code 1"):
        vs.Store(home, recipient="vk").enrol("vk", writer)
    assert not (home / "clone.vk.key").exists() and not (folder / "credstore.vk.cred").exists()


def test_the_keyring_provider_takes_no_argument(home: Path, fake: FakeProvider) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).enrol("kr")
    key = home / "clone.kr.key"
    key.write_bytes(key.read_bytes().replace(b"credstore-provider: fake", b"credstore-provider: fake extra", 1))
    with pytest.raises(NoWayToOpen, match="takes no argument"):
        vs.Store(home).get_credential(SYS)


def test_a_second_vault_reuses_the_provider_entry(home: Path, tmp_path: Path, fake: FakeProvider) -> None:
    other = tmp_path / "other-vault"
    vs.Store(other, PW).create_vault()
    put(home, SYS, token="t")
    vs.Store(home, PW).enrol("kr")
    first = fake.entries["kr"]
    vs.Store(other, PW).enrol("kr")
    assert fake.entries == {"kr": first}                       # reused, not replaced
    assert (other / "clone.kr.key").read_bytes().startswith(b"credstore-provider: fake\n")
    assert dict(vs.Store(home).get_credential(SYS).secrets()) == {"token": "t"}   # the first key still opens
    vs.Store(other).open()


def test_enrol_without_an_entry_stores_a_new_key_passphrase(home: Path, fake: FakeProvider) -> None:
    vs.Store(home, PW).enrol("a")
    vs.Store(home, PW).enrol("b")
    assert sorted(fake.entries) == ["a", "b"] and fake.entries["a"] != fake.entries["b"]
    assert len(base64.b64decode(fake.entries["a"])) == 32


def test_the_keyring_provider_reuses_the_stored_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str]] = []

    def get_password(service: str, user: str) -> str:
        calls.append((service, user))
        return "stored"
    keyring = ModuleType("keyring")
    setattr(keyring, "get_password", get_password)
    monkeypatch.setitem(sys.modules, "keyring", keyring)
    assert providers.KeyringProvider().stored_passphrase("kr") == "stored"
    assert calls == [("credstore", "kr")]


def test_enrol_provider_option(home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                               capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(terminal, "tty", lambda: False)
    creds = FakeSystemdCreds(tmp_path)
    fake = FakeProvider()
    fake.name = "keyring"
    monkeypatch.setattr(providers, "PROVIDERS", [fake, creds.writer()])
    monkeypatch.setattr(providers.SystemdCredsProvider, "can_write", lambda self: False)
    assert cli.main(["--vault-home", str(home), "enrol", "vk", "--provider", "systemd-creds"]) == 1
    assert "run enrol as root" in capsys.readouterr().err and not (home / "clone.vk.key").exists()
    monkeypatch.setattr(providers.SystemdCredsProvider, "can_write", lambda self: True)
    assert cli.main(["--vault-home", str(home), "enrol", "vk", "--provider", "systemd-creds"]) == 0
    assert "key\tencrypted, key passphrase in systemd-creds" in capsys.readouterr().out
    assert (home / "clone.vk.key").read_bytes().startswith(b"credstore-provider: systemd-creds\n")
    assert (creds.encrypted / "credstore.vk.cred").is_file() and fake.entries == {}
    assert cli.main(["--vault-home", str(home), "enrol", "pl", "--provider", "none"]) == 0
    assert (home / "clone.pl.key").read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    assert cli.main(["--vault-home", str(home), "enrol", "kr", "--provider", "keyring"]) == 0
    assert list(fake.entries) == ["kr"]
    assert cli.main(["--vault-home", str(home), "enrol", "au"]) == 0          # auto: the automatic provider
    assert sorted(fake.entries) == ["au", "kr"]
    with pytest.raises(SystemExit):
        cli.main(["--vault-home", str(home), "enrol", "x", "--provider", "other"])


def test_enrol_provider_option_in_a_terminal_asks_no_provider_question(
        home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terminal, "tty", lambda: True)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: "")
    asked: list[str] = []

    def answer(question: str) -> str:
        asked.append(question)
        return ""
    monkeypatch.setattr("builtins.input", answer)
    fake = FakeProvider()
    monkeypatch.setattr(providers, "PROVIDERS", [fake])
    assert cli.main(["--vault-home", str(home), "enrol", "pl", "--provider", "none"]) == 0
    assert asked == [] and fake.entries == {}
    assert cli.main(["--vault-home", str(home), "enrol", "kr"]) == 0
    assert asked == ["Keep the key passphrase in fake? [Y/n] "]
    assert list(fake.entries) == ["kr"]


def test_enrol_auto_never_selects_systemd_creds(home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "credentials").mkdir()
    monkeypatch.setattr(providers, "PROVIDERS", [providers.SystemdCredsProvider(environ={"CREDENTIALS_DIRECTORY": str(tmp_path / "credentials")})])
    vs.Store(home, PW).enrol("auto-one")
    assert (home / "clone.auto-one.key").read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")


def test_the_recipient_selects_one_clone_key(home: Path) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).enrol("a", None)
    vs.Store(home, PW).enrol("b", None)
    store = vs.Store(home, recipient="b")
    assert dict(store.get_credential(SYS).secrets()) == {"token": "t"} and store.method == "clone-key:b:plain"
    with pytest.raises(NoWayToOpen):
        vs.Store(home, recipient="c").get_credential(SYS)      # the other keys are not tried
    with pytest.raises(CredentialError, match="recipient name"):
        vs.Store(home, recipient="../a")


def test_without_the_access_log_no_line_is_written(home: Path) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).enrol("a", None)
    log = home / "access.log"
    before = log.read_text()
    store = vs.Store(home, access_log=False)
    store.get_credential(SYS)
    store.get_secret(SYS, "token")
    with pytest.raises(NoWayToOpen):
        vs.Store(home, recipient="none", access_log=False).get_credential(SYS)   # no open-failed line
    assert log.read_text() == before
    vs.Store(home).get_credential(SYS)
    assert log.read_text() != before                              # the default writes the log


def test_list_and_delete_keyring_secrets(home: Path, fake: FakeProvider) -> None:
    vs.Store(home, PW).enrol("one")
    vs.Store(home, PW).enrol("two")
    fake.set("stale", "x")
    store = vs.Store(home)
    assert store.list_keyring_secrets() == [("fake", "one"), ("fake", "stale"), ("fake", "two")]
    assert store.delete_keyring_secrets(["one"]) == [("fake", "one")]
    assert not (home / "clone.one.key").exists()            # it cannot open any more
    assert (home / "clone.two.key").exists()
    assert store.delete_all_keyring_secrets() == [("fake", "stale"), ("fake", "two")]
    assert fake.entries == {}


def test_unenrol_and_rotate_master_key_rotates_and_locks_the_clone_out(home: Path, tmp_path: Path) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).enrol("keep", None)
    lost = clone(home, tmp_path / "lost")
    name = vs.Store(lost).enrol("lost", None)[0]
    pull(lost, home)
    vs.Store(home).approve_enrol(name)
    pull(home, lost)
    assert vs.Store(lost).get_credential(SYS)
    with pytest.raises(CredentialError, match="needs the master passphrase"):
        vs.Store(home).unenrol_and_rotate_master_key("lost")
    assert (home / "recipients" / "lost.pub").exists()     # nothing deleted before the check
    old_master = master_key(home)
    vs.Store(home, PW).unenrol_and_rotate_master_key("lost")
    assert not list((home / "recipients").glob("lost.*")) and master_key(home) != old_master
    pull(home, lost)
    with pytest.raises(NoWayToOpen):
        vs.Store(lost).get_credential(SYS)
    assert vs.Store(home).get_credential(SYS)


def test_unenrol_this_clone_keeps_the_master_key_and_the_private_key(home: Path, tmp_path: Path) -> None:
    put(home, SYS, token="t")
    vs.Store(home, PW).enrol("keep", None)
    gone = clone(home, tmp_path / "gone")
    vs.Store(gone).enrol("gone", None)
    pull(gone, home)
    vs.Store(home).approve_enrol("gone")
    pull(home, gone)
    old_master = master_key(home)
    assert vs.Store(gone).unenrol() == "gone"              # no name: the recipient of this clone
    assert not list((gone / "recipients").glob("gone.*"))
    assert (gone / "clone.gone.key").exists() and master_key(gone) == old_master
    assert log_lines(gone)[-1][1:4] == ["gone", "unenrol", ""]
    with pytest.raises(NoWayToOpen):
        vs.Store(gone).get_credential(SYS)
    pull(gone, home)
    assert vs.Store(home).get_credential(SYS)             # the other clones are not changed


def test_unenrol_another_clone_and_a_request(home: Path, tmp_path: Path) -> None:
    vs.Store(home, PW).enrol("trusted", None)
    other = clone(home, tmp_path / "other")
    vs.Store(other).enrol("req", None)                     # a request: only .pub and .inf
    pull(other, home)
    assert vs.Store(home).unenrol("req") == "req"
    assert not list((home / "recipients").glob("req.*"))
    assert (home / "recipients" / "trusted.master.enc").exists()
    with pytest.raises(CredentialError, match="unknown recipient 'req'"):
        vs.Store(home).unenrol("req")


def test_unenrol_without_a_name_needs_exactly_one_own_recipient(home: Path) -> None:
    with pytest.raises(CredentialError, match="no recipient"):
        vs.Store(home).unenrol()
    vs.Store(home, PW).enrol("a", None)
    vs.Store(home, PW).enrol("b", None)
    with pytest.raises(CredentialError, match="more than one recipient.*a, b; give a name"):
        vs.Store(home).unenrol()


def test_delete_private_clone_key_only_after_unenrol(home: Path, fake: FakeProvider) -> None:
    vs.Store(home, PW).enrol("c")
    with pytest.raises(CredentialError, match="'c' is still enrolled .*c.pub, c.master.enc"):
        vs.Store(home).delete_private_clone_key()
    vs.Store(home).unenrol()
    entry = fake.entries["c"]
    assert vs.Store(home).delete_private_clone_key() == "c"
    assert not (home / "clone.c.key").exists() and fake.entries == {"c": entry}   # other vaults can use the entry
    assert log_lines(home)[-1][1:4] == ["vault-home", "delete-private-clone-key", ""]
    with pytest.raises(CredentialError, match="no private clone key"):
        vs.Store(home).delete_private_clone_key()


def test_delete_private_clone_key_waits_for_the_push(tmp_path: Path) -> None:
    remote, home = tmp_path / "remote.git", tmp_path / "vault"
    git(tmp_path, "init", "-q", "--bare", str(remote))
    vs.Store(home, PW).create_vault()
    vs.Store(home, PW).enrol("c", None)
    def commit() -> None:
        git(home, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--no-verify", "-am", "x")

    git(home, "init", "-q", "-b", "main")
    git(home, "add", ".")
    commit()
    git(home, "remote", "add", "origin", str(remote))
    git(home, "push", "-q", "-u", "origin", "main")
    vs.Store(home).unenrol()
    commit()
    with pytest.raises(CredentialError, match="still enrolled .*recipients/c.pub"):
        vs.Store(home).delete_private_clone_key()        # committed, not pushed
    git(home, "push", "-q")
    assert vs.Store(home).delete_private_clone_key() == "c"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not installed")
def test_openssl_opens_the_wrapped_master_key_with_a_clone_key(home: Path) -> None:
    vs.Store(home, PW).enrol("c", None)
    key = subprocess.run(["openssl", "pkeyutl", "-decrypt", "-inkey", str(home / "clone.c.key"),
                          "-in", str(home / "recipients" / "c.master.enc"),
                          "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256",
                          "-pkeyopt", "rsa_mgf1_md:sha256"], check=True, capture_output=True).stdout
    assert key.decode() == vs.Store(home)._load_key()
    der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(home / "recipients" / "c.pub"),
                          "-outform", "DER"], check=True, capture_output=True).stdout
    assert crypto.fingerprint((home / "recipients" / "c.pub").read_bytes()) == \
        "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")


@pytest.fixture
def two(home: Path) -> Path:
    """A vault with two systems and an enrolled clone."""
    put(home, SYS, token="t")
    put(home, "jira", password="p")
    vs.Store(home, PW).enrol("main", None)
    return home


# -- access log ------------------------------------------------------------------------------

def log_lines(home: Path) -> list[list[str]]:
    lines = (home / "access.log").read_text().splitlines()
    assert lines[0] == "time\tvault\tfunction\tentry_id\tcaller"   # the header
    return [line.split("\t") for line in lines[1:]]


def test_a_log_of_another_format_is_replaced(home: Path) -> None:
    (home / "access.log").write_text("time\tevent\tvault\tsystem\tsecrets\tmethod\tcaller\nold line\n")
    access_log.log(home, "get_secret", "0123")
    lines = (home / "access.log").read_text().splitlines()
    assert lines[0] == access_log.LOG_HEADER and len(lines) == 2
    assert lines[1].split("\t")[1:] == ["vault-home", "get_secret", "0123", '"test_vault_store.py"']


def test_access_log(two: Path) -> None:
    vs.Store(two).get_credential(SYS)
    vs.Store(two).get_secret("jira", "password")
    vs.Store(two, "wrong").get_system(SYS)                  # a clone key opens it: no failure
    (two / "clone.main.key").rename(two / "away")
    with pytest.raises(CredentialError):
        vs.Store(two).get_system(SYS)
    events = log_lines(two)
    assert all(len(line) == 5 for line in events)
    assert events[0][1:] == ["vault-home", "enrol", "", '"test_vault_store.py"']
    key = vs.Store(two, PW)._load_key()
    get = events[1]
    assert get[1:] == ["vault-home", "get_credential", crypto.entry_id(key, SYS), '"test_vault_store.py"']
    assert events[2][1:4] == ["vault-home", "get_secret", crypto.entry_id(key, "jira")]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", get[0])
    assert events[-1][1:4] == ["vault-home", "open-failed", ""]
    text = (two / "access.log").read_text()
    for name in (SYS, "jira", "token", "password", "main", "clone-key"):   # no system, secret or recipient name
        assert name not in text, name


def test_cli_get_logs_the_entry_id_only(two: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--vault-home", str(two), "get-secret", "jira", "password"]) == 0
    assert capsys.readouterr().out == "p\n"
    eid = crypto.entry_id(vs.Store(two)._load_key(), "jira")
    assert log_lines(two)[-1][1:4] == ["vault-home", "get_secret", eid]


# -- vault home and init -------------------------------------------------------------------

def test_cli_finds_a_vault_in_the_folders_above_the_working_folder(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    workspace = tmp_path / "ws"
    (workspace / "vaults" / "vault-x").mkdir(parents=True)
    (workspace / "project" / "vaults" / "vault-y").mkdir(parents=True)
    (workspace / "project" / "src").mkdir()
    monkeypatch.chdir(workspace / "project" / "src")
    assert cli.find_vault("vault-x") == workspace / "vaults" / "vault-x"
    assert cli.find_vault("vault-y") == workspace / "project" / "vaults" / "vault-y"
    with pytest.raises(CredentialError, match="vault-other is not found: no folder vaults/vault-other in (.|\n)*--vault-home"):
        cli.find_vault("vault-other")
    with pytest.raises(CredentialError, match="vault name '../x' is not valid"):
        cli.find_vault("../x")
    assert {"vault-x", "vault-y"} <= set(cli.known_vaults())
    monkeypatch.setattr(cli, "known_vaults", lambda: ["vault-x", "vault-y"])
    with pytest.raises(CredentialError, match="give the vault with --vault NAME or --vault-home DIR; "
                                                 "vaults found: vault-x, vault-y"):
        cli.vault_home()


def test_cli_reads_no_variable_for_the_vault_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "vaults" / "vault-x").mkdir(parents=True)
    (tmp_path / "mounted").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CREDS_VAULT_HOME", str(tmp_path / "mounted"))
    assert cli.find_vault("vault-x") == tmp_path / "vaults" / "vault-x"


def test_cli_has_no_default_vault(home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "known_vaults", lambda: ["vault-a", "vault-b"])
    assert cli.main(["get-system", SYS]) == 1
    assert "give the vault with --vault NAME or --vault-home DIR; vaults found: vault-a, vault-b" in capsys.readouterr().err


def test_cli_takes_the_vault_name(home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    found: list[str] = []

    def find_vault(name: str) -> Path:
        found.append(name)
        return home

    monkeypatch.setattr(cli, "find_vault", find_vault)
    vs.Store(home, PW).enrol("here", None)
    assert cli.main(["--vault", "vault-x", "set-system", SYS, "--secret", "k=v"]) == 0 and found == ["vault-x"]
    with pytest.raises(SystemExit):
        cli.main(["--vault", "vault-x", "--vault-home", str(home), "get-system", SYS])


def test_the_api_needs_the_vault_home() -> None:
    with pytest.raises(CredentialError, match="give the vault home"):
        vs.Store("")


def test_create_vault_writes_an_empty_vault(home: Path) -> None:
    for name in ("master.enc.key", "admin.enc.key", "admin.pub", "vault.json", ".gitignore", ".gitattributes",
                 ".githooks/pre-commit", "setup.sh"):
        assert (home / name).is_file(), name
    assert {"clone.*.key", "access.log", "entry-*.json"} <= set((home / ".gitignore").read_text().splitlines())
    assert vault_doc(home) == {"format": 2, "entries": {}}


def test_create_vault_refuses_an_existing_vault(home: Path) -> None:
    with pytest.raises(CredentialError, match="a vault exists already"):
        vs.Store(home, PW).create_vault()


def test_create_vault_needs_the_vault_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli.main(["create-vault"]) != 0
    assert "--vault-home" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def test_backups_go_to_the_backup_folder_not_the_vault(home: Path, tmp_path: Path) -> None:
    put(home, SYS, token="t")
    backup = vs.Store(home, PW).rotate_master_key()
    assert backup.parent == tmp_path / "backups" and not (home / ".local_assets").exists()


def test_the_default_backup_folder_is_above_the_vault_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vs, "BACKUPS", None)
    monkeypatch.setattr(gitcmd, "output", lambda *a: None)         # tmp_path can be in a repository
    home = tmp_path / "vaults" / "vault-x"
    assert vs.backup_folder(home) == tmp_path / "vaults" / ".local_assets" / "maya-creds-backups"
    root = tmp_path / "root"
    monkeypatch.setattr(clone_info, "root_repo", lambda home: root)
    assert vs.backup_folder(root / "vaults" / "vault-x") == root / ".local_assets" / "maya-creds-backups"


def test_create_vault_without_templates_writes_only_the_vault(tmp_path: Path) -> None:
    home = tmp_path / "bare"
    vs.Store(home, PW).create_vault()
    assert sorted(p.name for p in home.iterdir()) == [".gitignore", "admin.enc.key", "admin.pub", "master.enc.key",
                                                      "vault.json"]


def test_create_vault_copies_the_setup_script(home: Path) -> None:
    source = cli.TEMPLATES / "setup.sh"
    assert (home / "setup.sh").read_bytes() == source.read_bytes()


# -- pre-commit hook -------------------------------------------------------------------------

HOOK = cli.TEMPLATES / ".githooks" / "pre-commit"


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh is not installed")
def test_hook_blocks_edit_files_private_keys_and_the_log(tmp_path: Path) -> None:
    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], cwd=tmp_path, capture_output=True, text=True)

    git("init", "-q")
    git("config", "user.email", "t@t.invalid")
    git("config", "user.name", "t")
    (tmp_path / ".githooks").mkdir()
    shutil.copy(HOOK, tmp_path / ".githooks" / "pre-commit")
    (tmp_path / ".githooks" / "pre-commit").chmod(0o755)
    git("config", "core.hooksPath", ".githooks")
    for name, reason in (("entry-0123abcd.json", "edit file of the vault tool"),
                         ("sub/entry-x.json", "edit file of the vault tool"),
                         ("clone.x.key", "private key or access log"), ("access.log", "private key or access log")):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("x")
        git("add", "-f", name)
        blocked = git("commit", "-qm", "x")
        assert blocked.returncode != 0 and f"{name}: {reason}" in blocked.stderr
        git("rm", "-q", "--cached", name)
    for name in ("vault.json", "credentials.json"):
        (tmp_path / name).write_text('{"a": {"credentials": {"k": "v"}}}')
        git("add", name)
    assert git("commit", "-qm", "x").returncode == 0      # only the file name counts


def test_the_keyring_provider_reports_a_missing_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    import keyring
    from keyring.backends import fail
    monkeypatch.setattr(keyring, "get_keyring", lambda: fail.Keyring())  # type: ignore[no-untyped-call]
    assert not providers.KeyringProvider().available()


@pytest.mark.parametrize("cmdline, caller", [
    (["/bin/bash", "--init-file", "/x/shellIntegration-bash.sh"], "bash"),
    (["-bash"], "bash"),
    (["bash", "./run.sh", "odswiez"], "run.sh"),
    (["bash", "-c", "run.sh get x"], "bash"),
    (["/usr/bin/python3", "-m", "pytest"], "python3"),
    (["/usr/bin/python3", "sync.py"], "sync.py"),
])
def test_cli_caller_from_the_parent_process(monkeypatch: pytest.MonkeyPatch, cmdline: list[str], caller: str) -> None:
    real = Path.read_bytes
    monkeypatch.setattr(access_log, "CLI", True)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: "1 (python) S 4242 1 1")
    monkeypatch.setattr(Path, "read_bytes", lambda self: "\0".join(cmdline).encode() + b"\0"
                        if str(self) == "/proc/4242/cmdline" else real(self))
    assert access_log.caller() == caller


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    """A repository `top` with the vault submodule vaults/vault-x; each has a bare remote."""
    for key in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{key}_NAME", "t")
        monkeypatch.setenv(f"GIT_{key}_EMAIL", "t@t")
    vault_remote, top_remote, top = tmp_path / "vault-x.git", tmp_path / "top.git", tmp_path / "top"
    seed = tmp_path / "seed"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(vault_remote))
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(top_remote))
    git(tmp_path, "clone", "-q", str(vault_remote), str(seed))
    (seed / "recipients").mkdir()
    (seed / "recipients" / "old.pub").write_text("old\n")
    git(seed, "add", ".")
    git(seed, "commit", "-q", "-m", "x")
    git(seed, "push", "-q", "origin", "HEAD:main")
    git(tmp_path, "clone", "-q", str(top_remote), str(top))
    git(top, "submodule", "add", "-q", str(vault_remote), "vaults/vault-x")
    git(top, "commit", "-q", "-m", "x")
    git(top, "push", "-q", "-u", "origin", "HEAD:main")
    vault = top / "vaults" / "vault-x"
    git(vault, "checkout", "-q", "main")
    return top, vault, seed


def subject(repo: Path) -> str:
    return subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%s", "main"],
                          capture_output=True, text=True, check=True).stdout.strip()


def test_push_enrol_commits_the_vault_and_the_pointer(workspace: tuple[Path, Path, Path]) -> None:
    top, vault, seed = workspace
    (vault / "recipients" / "c.pub").write_text("c\n")
    (vault / "recipients" / "c.inf").write_text("c\n")
    (top / "other.txt").write_text("x\n")
    git(top, "add", "other.txt")                                     # an unrelated staged change
    (seed / "recipients" / "d.pub").write_text("d\n")
    git(seed, "add", ".")
    git(seed, "commit", "-q", "-m", "Enrol d")
    git(seed, "push", "-q", "origin", "HEAD:main")                   # the vault remote is ahead
    steps = push_enrol.push_enrol_plan(vault / "recipients")
    assert [(s.repo, s.paths, s.message) for s in steps] == [
        (vault, ["recipients/c.inf", "recipients/c.pub"], "Enrol c"),
        (top, ["vaults/vault-x"], "Point vault-x to the enrolment of c")]
    push_enrol.push_enrol(steps)
    assert subject(top.parent / "vault-x.git") == "Enrol c"
    assert subject(top.parent / "top.git") == "Point vault-x to the enrolment of c"
    assert (vault / "recipients" / "d.pub").is_file()
    assert push_enrol.status(top) == [("A ", "other.txt")]


def test_push_enrol_has_nothing_without_new_recipient_files(workspace: tuple[Path, Path, Path]) -> None:
    top, vault, _ = workspace
    (vault / "recipients" / "old.pub").unlink()                     # a deletion is not an enrolment
    assert push_enrol.push_enrol_plan(top) == []


def test_push_enrol_refuses_other_changes_behind_the_remote(workspace: tuple[Path, Path, Path]) -> None:
    _, vault, seed = workspace
    (vault / "recipients" / "c.pub").write_text("c\n")
    (vault / "recipients" / "old.pub").unlink()
    git(seed, "commit", "-q", "--allow-empty", "-m", "x")
    git(seed, "push", "-q", "origin", "HEAD:main")
    with pytest.raises(CredentialError, match="behind origin/main and has other changes"):
        push_enrol.push_enrol_plan(vault)


def test_push_enrol_refuses_a_detached_head(workspace: tuple[Path, Path, Path]) -> None:
    _, vault, _ = workspace
    git(vault, "checkout", "-q", "--detach")
    (vault / "recipients" / "c.pub").write_text("c\n")
    with pytest.raises(CredentialError, match="detached HEAD"):
        push_enrol.push_enrol_plan(vault)


def test_push_enrol_runs_only_in_a_terminal(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["push-enrol"]) == 1
    assert "only in a terminal" in capsys.readouterr().err


# -- copy-system and move-system ---------------------------------------------------------------

@pytest.fixture
def other(tmp_path: Path) -> Path:
    """A second vault with an enrolled clone."""
    vault = tmp_path / "vault-other"
    vs.Store(vault, PW).create_vault()
    vs.Store(vault, PW).enrol("main", None)
    return vault


def test_copy_system_keeps_the_entry_in_both_vaults(two: Path, other: Path) -> None:
    before = vs.Store(two).get_credential(SYS)
    vs.Store(two).copy_system(SYS, vs.Store(other))
    assert vs.Store(other).get_credential(SYS) == before == vs.Store(two).get_credential(SYS)
    eid = crypto.entry_id(vs.Store(other)._load_key(), SYS)
    assert log_lines(other)[-2][1:4] == ["vault-other", "copy-system", eid]


def test_move_system_deletes_the_entry_in_the_source(two: Path, other: Path) -> None:
    before = vs.Store(two).get_credential("jira")
    vs.Store(two).move_system("jira", vs.Store(other))
    assert vs.Store(other).get_credential("jira") == before
    assert vs.Store(two)._get("jira") is None
    assert vs.Store(two)._get(SYS) is not None
    assert log_lines(two)[-1][1:3] == ["vault-home", "move-system"]


def test_transfer_refuses_conflicts(two: Path, other: Path) -> None:
    put(other, SYS, token="other")
    with pytest.raises(CredentialError, match="already exists"):
        vs.Store(two).move_system(SYS, vs.Store(other))
    with pytest.raises(CredentialError, match="unknown system"):
        vs.Store(two).copy_system("nope", vs.Store(other))
    with pytest.raises(CredentialError, match="same vault"):
        vs.Store(two).copy_system(SYS, vs.Store(two))
    vs.Store(two).edit(["jira"])
    with pytest.raises(CredentialError, match="run sync"):
        vs.Store(two).move_system("jira", vs.Store(other))
    assert secrets(other, SYS) == {"token": "other"} and vs.Store(two)._get(SYS) is not None
    assert vs.Store(other)._get("jira") is None


def test_transfer_opens_both_vaults_before_a_write(two: Path, home: Path, tmp_path: Path) -> None:
    locked = tmp_path / "vault-locked"
    vs.Store(locked, PW).create_vault()                    # no clone key
    data = (locked / "vault.json").read_bytes(), (two / "vault.json").read_bytes()
    with pytest.raises(NoWayToOpen, match="vault-locked"):
        vs.Store(two).move_system(SYS, vs.Store(locked))
    assert ((locked / "vault.json").read_bytes(), (two / "vault.json").read_bytes()) == data
    vs.Store(two).move_system(SYS, vs.Store(locked, PW))   # the passphrase opens it
    assert secrets(locked, SYS) == {"token": "t"}
    with pytest.raises(CredentialError, match="no vault"):
        vs.Store(two).copy_system("jira", vs.Store(tmp_path / "missing"))


def test_cli_transfer_without_a_terminal(two: Path, other: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--vault-home", str(two), "copy-system", "jira", "--to-vault-home", str(other)]) == 0
    assert cli.main(["--vault-home", str(two), "move-system", SYS, "--to-vault-home", str(other)]) == 0
    assert secrets(other, "jira") == {"password": "p"} and secrets(other, SYS) == {"token": "t"}
    assert vs.Store(two)._get(SYS) is None and vs.Store(two)._get("jira") is not None
    with pytest.raises(SystemExit):
        cli.main(["--vault-home", str(two), "copy-system", "jira"])   # no target


def test_cli_transfer_asks_for_each_passphrase_only_in_a_terminal(two: Path, tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    locked = tmp_path / "vault-locked"
    vs.Store(locked, PW).create_vault()
    (two / "clone.main.key").rename(tmp_path / "away")       # neither vault opens with a clone key
    asked: list[str] = []
    monkeypatch.setattr(getpass, "getpass", recording_getpass(asked))
    args = ["--vault-home", str(two), "copy-system", SYS, "--to-vault-home", str(locked)]
    monkeypatch.setattr(terminal, "tty", lambda: False)
    assert cli.main(args) == 1 and not asked
    monkeypatch.setattr(terminal, "tty", lambda: True)
    assert cli.main(args) == 0
    assert asked == ["Master passphrase of vault-home: ", "Master passphrase of vault-locked: "]
    assert secrets(locked, SYS) == {"token": "t"}


# -- recommendation to rotate the master key --------------------------------------------------

def rotation_command(home: Path) -> str:
    return f"creds --vault-home {home} rotate-master-key"


def test_cli_recommends_a_rotation_after_delete_and_move(two: Path, other: Path,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--vault-home", str(two), "delete-system", "jira"]) == 0
    out = capsys.readouterr().out
    assert "recommended: a system was removed" in out and rotation_command(two) in out
    assert cli.main(["--vault-home", str(two), "move-system", SYS, "--to-vault-home", str(other)]) == 0
    assert rotation_command(two) in capsys.readouterr().out
    assert vs.Store(two)._get("jira") is None                 # the vault is not rotated
    assert vault_entries(two) == {}


def test_cli_recommends_a_rotation_only_when_sync_removes_a_secret(two: Path,
                                                                   capsys: pytest.CaptureFixture[str]) -> None:
    edit(two, SYS, credentials={"token": "", "new": "n"})     # a secret added
    assert cli.main(["--vault-home", str(two), "sync"]) == 0
    assert "recommended" not in capsys.readouterr().out
    edit(two, SYS, credentials={"new": ""})                   # token removed
    assert cli.main(["--vault-home", str(two), "sync"]) == 0
    out = capsys.readouterr().out
    assert "recommended: a secret was removed" in out and rotation_command(two) in out


def test_cli_rotation_command_uses_the_vault_name(two: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "find_vault", lambda name: two)
    assert cli.main(["--vault", "vault-x", "delete-system", "jira"]) == 0
    assert "creds --vault vault-x rotate-master-key" in capsys.readouterr().out


def test_copy_and_rename_recommend_no_rotation(two: Path, other: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--vault-home", str(two), "copy-system", SYS, "--to-vault-home", str(other)]) == 0
    assert cli.main(["--vault-home", str(two), "rename-secret", SYS, "token", "tok"]) == 0
    assert "recommended" not in capsys.readouterr().out


# -- recipient information: machine_id, refresh-inf, recipients, moved clones -----------

def test_the_inf_has_the_machine_id(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(clone_info, "machine_id", lambda: "m1")
    vs.Store(home, PW).enrol("a", None)
    assert clone_info.read_info(home / "recipients" / "a.inf")["machine_id"] == "m1"


def test_refresh_inf_keeps_created_and_writes_the_current_facts(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(clone_info, "machine_id", lambda: "m1")
    vs.Store(home, PW).enrol("a", None)
    inf = home / "recipients" / "a.inf"
    created = clone_info.read_info(inf)["created"]
    monkeypatch.setattr(clone_info, "machine_id", lambda: "m2")
    assert vs.Store(home).refresh_info() == inf
    info = clone_info.read_info(inf)
    assert info["created"] == created and info["machine_id"] == "m2" and info["updated"]
    assert info["fingerprint"] == crypto.fingerprint((home / "recipients" / "a.pub").read_bytes())


def test_refresh_inf_writes_a_missing_inf(home: Path) -> None:
    vs.Store(home, PW).enrol("a", None)
    (home / "recipients" / "a.inf").unlink()
    vs.Store(home).refresh_info("a")
    assert clone_info.read_info(home / "recipients" / "a.inf")["created"] == "unknown"


def test_refresh_inf_needs_a_key_of_this_clone(home: Path, tmp_path: Path) -> None:
    other = tmp_path / "other"
    shutil.copytree(home, other)
    vs.Store(other).enrol("req", None)
    (home / "recipients").mkdir(exist_ok=True)
    shutil.copy(other / "recipients" / "req.pub", home / "recipients" / "req.pub")
    with pytest.raises(CredentialError, match="not a recipient of this clone"):
        vs.Store(home).refresh_info("req")


def test_recipients_list_gives_state_and_this_clone(home: Path, tmp_path: Path) -> None:
    vs.Store(home, PW).enrol("me.1", None)
    other = tmp_path / "other"
    shutil.copytree(home, other)
    (other / "clone.me.1.key").unlink()
    vs.Store(other).enrol("req", None)
    for ext in (".pub", ".inf"):
        shutil.copy(other / "recipients" / f"req{ext}", home / "recipients" / f"req{ext}")
    got = {r.name: (r.approved, r.this_clone, bool(r.info)) for r in vs.Store(home).recipients_list()}
    assert got == {"me.1": (True, True, True), "req": (False, False, True)}


def test_a_moved_clone_gets_a_warning(home: Path, monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(clone_info, "machine_id", lambda: "m1")
    vs.Store(home, PW).enrol("a", None)
    put(home, SYS, token="t")
    capsys.readouterr()
    vs.Store(home).get_credential(SYS)
    assert "out of date" not in capsys.readouterr().err
    monkeypatch.setattr(clone_info, "machine_id", lambda: "m2")
    vs.Store(home).get_credential(SYS)
    err = capsys.readouterr().err
    assert "recipients/a.inf" in err and "another machine_id" in err and "refresh-inf" in err


def test_recipients_cli_marks_this_clone(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    vs.Store(home, PW).enrol("a", None)
    assert cli.main(["--vault-home", str(home), "recipients"]) == 0
    line = capsys.readouterr().out.strip()
    assert line.startswith("a\tapproved\tthis clone\t")


def test_a_container_gets_no_moved_warning(home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(clone_info, "machine_id", lambda: "m1")
    vs.Store(home, PW).enrol("a", None)
    put(home, SYS, token="t")
    marker = tmp_path / ".dockerenv"
    marker.write_text("")
    monkeypatch.setattr(clone_info, "CONTAINER_MARKERS", (str(marker),))
    monkeypatch.setattr(clone_info, "machine_id", lambda: "m2")
    capsys.readouterr()
    vs.Store(home).get_credential(SYS)
    assert "out of date" not in capsys.readouterr().err
