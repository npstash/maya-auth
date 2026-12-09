"""Tests of the credential store: the builder, the search over the sources, the error text and load()."""
from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol, cast

import pytest

from daemon_double import Answer, DaemonDouble
from helpers import daemons, isolate, workdir  # noqa: F401 - fixtures
from maya_auth import (CredentialStore, CredentialStoreBuilder, CredentialStoreError, LoadedSecrets, MissKind,
                       SecretNotFoundError, SourceMiss, VaultLocator)
from maya_auth.testing import make_vault
from maya_auth.vault import store as vs

VAULT = "vault-example"
SYSTEM = "Example API 01"
OTHER = "Example DB 01"
SECRET = "s3cr3t-value-01"
PASSPHRASE = "test-passphrase"     # a value that no error message may show

class StartDaemon(Protocol):
    def __call__(self, name: str = "auth.sock", granted: Mapping[tuple[str, str], Mapping[str, str]] | None = None,
                 failed: frozenset[str] = frozenset(), answer: Answer | None = None) -> DaemonDouble: ...


@pytest.fixture
def start_daemon(workdir: Path, daemons: list[DaemonDouble]) -> StartDaemon:
    """Start a daemon on the socket `name` in the working folder."""
    def start(name: str = "auth.sock", granted: Mapping[tuple[str, str], Mapping[str, str]] | None = None,
              failed: frozenset[str] = frozenset(), answer: Answer | None = None) -> DaemonDouble:
        daemon = DaemonDouble(Path(name), granted, failed, answer)
        daemons.append(daemon)
        return daemon
    return start


def vault_in_workdir(workdir: Path, enrol: bool = True) -> Path:
    return make_vault(workdir / "vaults" / VAULT, {SYSTEM: {"token": "from-vault"}}, "here" if enrol else None)


def texts(error: SecretNotFoundError) -> tuple[str, ...]:
    """The reason of each source as the error message shows it."""
    return tuple(str(reason) for reason in error.reasons)


def not_found(store: CredentialStore, key: str = "token", env: str | None = None) -> SecretNotFoundError:
    with pytest.raises(SecretNotFoundError) as error:
        store.get_secret(VAULT, SYSTEM, key, env)
    return error.value


# -- builder ----------------------------------------------------------------------------------

def test_the_package_exports_only_the_public_api() -> None:
    import maya_auth
    assert sorted(maya_auth.__all__) == ["CredentialStore", "CredentialStoreBuilder", "CredentialStoreError",
                                         "LoadedSecrets", "MissKind", "SecretNotFoundError", "SourceMiss",
                                         "VaultLocator"]
    assert issubclass(SecretNotFoundError, CredentialStoreError)


def test_the_fake_preset_gives_its_values_for_each_vault() -> None:
    store = CredentialStoreBuilder().build_fake({(SYSTEM, "token"): "t1"})
    assert isinstance(store, CredentialStore)
    assert store.get_secret(VAULT, SYSTEM, "token") == "t1"
    assert store.get_secret("vault-other", SYSTEM, "token") == "t1"
    assert texts(not_found(store, "user")) == ("fake: no value for the secret 'user' of the system 'Example API 01'",)


def test_each_step_can_occur_one_time() -> None:
    for step in ("with_socket", "with_vault", "with_env"):
        builder = getattr(CredentialStoreBuilder(), step)()
        with pytest.raises(CredentialStoreError, match="more than one time"):
            getattr(builder, step)()
    with pytest.raises(CredentialStoreError, match="'fake' is given more than one time"):
        CredentialStoreBuilder().with_fake({}).with_fake({})


def test_build_needs_a_step() -> None:
    with pytest.raises(CredentialStoreError, match="at least one step"):
        CredentialStoreBuilder().build()


def test_the_steps_give_the_order_of_the_sources() -> None:
    environ = {"EXAMPLE_TOKEN": "from-env"}
    fake = {(SYSTEM, "token"): "from-fake"}
    first_env = CredentialStoreBuilder().with_env(environ).with_fake(fake).build()
    first_fake = CredentialStoreBuilder().with_fake(fake).with_env(environ).build()
    assert first_env.get_secret(VAULT, SYSTEM, "token", "EXAMPLE_TOKEN") == "from-env"
    assert first_fake.get_secret(VAULT, SYSTEM, "token", "EXAMPLE_TOKEN") == "from-fake"


def test_the_fake_step_combines_with_other_steps(workdir: Path) -> None:
    store = CredentialStoreBuilder().with_vault().with_fake({(SYSTEM, "token"): "from-fake"}).build()
    assert store.get_secret(VAULT, SYSTEM, "token") == "from-fake"


def test_the_default_preset_asks_the_socket_then_the_vault_then_the_environment(
        workdir: Path, start_daemon: StartDaemon, monkeypatch: pytest.MonkeyPatch) -> None:
    vault_in_workdir(workdir)
    start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}})
    monkeypatch.setenv("EXAMPLE_TOKEN", "from-env")
    store = CredentialStoreBuilder().build_default(socket="auth.sock")
    assert store.get_secret(VAULT, SYSTEM, "token", "EXAMPLE_TOKEN") == "from-socket"
    assert store.get_secret(VAULT, OTHER, "token", "EXAMPLE_TOKEN") == "from-env"   # no grant, not in the vault
    store = CredentialStoreBuilder().build_default()       # no socket
    assert store.get_secret(VAULT, SYSTEM, "token", "EXAMPLE_TOKEN") == "from-vault"


def test_the_socket_path_is_the_argument_else_the_variable(start_daemon: StartDaemon,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    start_daemon("a.sock", granted={(VAULT, SYSTEM): {"token": "from-a"}})
    start_daemon("b.sock", granted={(VAULT, SYSTEM): {"token": "from-b"}})
    monkeypatch.setenv("AUTH_TRANSPORT_SOCKET", "a.sock")
    assert CredentialStoreBuilder().build_default().get_secret(VAULT, SYSTEM, "token") == "from-a"
    assert CredentialStoreBuilder().build_default("b.sock").get_secret(VAULT, SYSTEM, "token") == "from-b"
    assert CredentialStoreBuilder().with_socket(Path("b.sock")).build().get_secret(VAULT, SYSTEM, "token") == "from-b"


def test_the_names_are_checked_before_a_source_is_asked() -> None:
    store = CredentialStoreBuilder().build_fake({(SYSTEM, "token"): "t"})
    for vault, system, key in (("../x", SYSTEM, "token"), ("", SYSTEM, "token"), (VAULT, "", "token"),
                               (VAULT, SYSTEM, "")):
        with pytest.raises(CredentialStoreError) as error:
            store.get_secret(vault, system, key)
        assert not isinstance(error.value, SecretNotFoundError)
    with pytest.raises(CredentialStoreError, match="env"):
        store.get_secret(VAULT, SYSTEM, "token", "")


# -- the search: each row of the table ---------------------------------------------------------

def test_no_socket_configured_goes_to_the_next_source() -> None:
    store = CredentialStoreBuilder().with_socket().with_fake({(SYSTEM, "token"): "t"}).build()
    assert store.get_secret(VAULT, SYSTEM, "token") == "t"
    error = not_found(CredentialStoreBuilder().with_socket().build())
    assert texts(error)[0].startswith("socket: no socket is configured")


def test_not_granted_goes_to_the_next_source(start_daemon: StartDaemon) -> None:
    daemon = start_daemon(granted={})
    store = CredentialStoreBuilder().with_socket("auth.sock").with_fake({(SYSTEM, "token"): "t"}).build()
    assert store.get_secret(VAULT, SYSTEM, "token") == "t"
    assert len(daemon.requests) == 1


def test_failed_stops_the_search(start_daemon: StartDaemon) -> None:
    start_daemon(failed=frozenset({VAULT}))
    store = CredentialStoreBuilder().with_socket("auth.sock").with_fake({(SYSTEM, "token"): "t"}).build()
    with pytest.raises(CredentialStoreError, match=r"error -32002 \(failed\)") as error:
        store.get_secret(VAULT, SYSTEM, "token")
    assert not isinstance(error.value, SecretNotFoundError)


@pytest.mark.parametrize("raw", [b"not json\n", b'{"jsonrpc": "2.0", "id": 99, "result": {"secrets": {}}}\n',
                                 b"[]\n"])
def test_a_damaged_response_stops_the_search(start_daemon: StartDaemon, raw: bytes) -> None:
    start_daemon(answer=lambda request: raw)
    store = CredentialStoreBuilder().with_socket("auth.sock").with_fake({(SYSTEM, "token"): "t"}).build()
    with pytest.raises(CredentialStoreError, match="damaged response") as error:
        store.get_secret(VAULT, SYSTEM, "token")
    assert not isinstance(error.value, SecretNotFoundError)


def test_a_socket_without_a_daemon_stops_the_search(workdir: Path) -> None:
    store = CredentialStoreBuilder().with_socket("missing.sock").with_fake({(SYSTEM, "token"): "t"}).build()
    with pytest.raises(CredentialStoreError, match="the socket missing.sock cannot be used"):
        store.get_secret(VAULT, SYSTEM, "token")


def test_no_vault_home_goes_to_the_next_source(workdir: Path) -> None:
    store = CredentialStoreBuilder().with_vault().with_fake({(SYSTEM, "token"): "t"}).build()
    assert store.get_secret(VAULT, SYSTEM, "token") == "t"
    error = not_found(CredentialStoreBuilder().with_vault().build())
    assert texts(error) == (f"vault: no folder vaults/{VAULT} in {workdir.resolve()} or a parent folder",)
    assert "To enrol" not in str(error)


def test_a_vault_home_that_does_not_open_goes_to_the_next_source(workdir: Path) -> None:
    home = vault_in_workdir(workdir, enrol=False)
    store = CredentialStoreBuilder().with_vault().with_fake({(SYSTEM, "token"): "t"}).build()
    assert store.get_secret(VAULT, SYSTEM, "token") == "t"
    error = not_found(CredentialStoreBuilder().with_vault().build())
    assert texts(error)[0].startswith("vault: the vault home does not open: ")
    assert str(error).endswith(f"To enrol this clone, run this command in a terminal: auth --vault-home {home} enrol")


def test_an_unset_environment_variable_ends_the_search() -> None:
    error = not_found(CredentialStoreBuilder().with_env({}).build(), env="EXAMPLE_TOKEN")
    assert texts(error) == ("environment: EXAMPLE_TOKEN and EXAMPLE_TOKEN_FILE are not set or empty",)


# -- the error text --------------------------------------------------------------------------

def test_the_error_gives_the_reason_of_each_source_in_order(workdir: Path) -> None:
    store = CredentialStoreBuilder().build_default()
    error = not_found(store, env="EXAMPLE_TOKEN")
    assert [reason.split(":")[0] for reason in texts(error)] == ["socket", "vault", "environment"]
    assert str(error).splitlines() == [
        f"no source gives the secret 'token' of the system '{SYSTEM}' in the vault '{VAULT}':",
        *(f"  {reason}" for reason in texts(error))]


def test_the_enrol_hint_appears_only_for_a_vault_home_that_does_not_open(workdir: Path) -> None:
    store = CredentialStoreBuilder().with_vault().build()
    (workdir / "vaults" / VAULT).mkdir(parents=True)                 # a folder without vault.json
    error = not_found(store)
    assert "holds no vault" in texts(error)[0] and "To enrol" not in str(error)
    (workdir / "vaults" / VAULT).rmdir()
    vault_in_workdir(workdir)                                         # opens: the system is unknown
    with pytest.raises(SecretNotFoundError) as unknown:
        store.get_secret(VAULT, OTHER, "token")
    assert "unknown system" in str(unknown.value) and "To enrol" not in str(unknown.value)


def test_no_error_message_holds_a_secret_value(workdir: Path, start_daemon: StartDaemon,
                                               tmp_path: Path) -> None:
    make_vault(workdir / "vaults" / VAULT, {SYSTEM: {"password": SECRET}})
    start_daemon(granted={(VAULT, SYSTEM): {"password": SECRET}})
    environ = {"EXAMPLE_TOKEN": SECRET, "EXAMPLE_TOKEN_FILE": str(tmp_path / "missing")}
    store = CredentialStoreBuilder().with_socket("auth.sock").with_vault().with_env(environ).build()
    error = not_found(store, "token", "EXAMPLE_TOKEN")
    assert SECRET not in str(error) and all(SECRET not in reason for reason in texts(error))
    assert "both set" in texts(error)[2]
    damaged = f'{{"jsonrpc": "2.0", "id": 1, "result": {{"secrets": {{"token": "{SECRET}"}}, "x": "{SECRET}"}}}}\n'
    start_daemon("damaged.sock", answer=lambda request: damaged.encode())
    with pytest.raises(CredentialStoreError) as stopped:
        CredentialStoreBuilder().with_socket("damaged.sock").build().get_secret(VAULT, SYSTEM, "token")
    assert SECRET not in str(stopped.value)


# -- sources ---------------------------------------------------------------------------------

def test_the_environment_source_reads_the_variable_or_the_file(tmp_path: Path) -> None:
    file = tmp_path / "token"
    file.write_text("from-file\n", encoding="utf-8")
    environ = {"EXAMPLE_TOKEN": "from-env", "EXAMPLE_FILE_TOKEN_FILE": str(file)}
    store = CredentialStoreBuilder().with_env(environ).build()
    assert store.get_secret(VAULT, SYSTEM, "token", "EXAMPLE_TOKEN") == "from-env"
    assert store.get_secret(VAULT, SYSTEM, "token", "EXAMPLE_FILE_TOKEN") == "from-file"
    assert environ == {"EXAMPLE_TOKEN": "from-env", "EXAMPLE_FILE_TOKEN_FILE": str(file)}   # get_secret removes nothing
    assert texts(not_found(store)) == ("environment: no environment variable is given",)
    environ["EXAMPLE_MISSING_FILE"] = str(tmp_path / "missing")
    assert "cannot be read" in texts(not_found(store, env="EXAMPLE_MISSING"))[0]


def test_the_environment_source_uses_os_environ_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "from-os")
    assert CredentialStoreBuilder().with_env().build().get_secret(VAULT, SYSTEM, "token", "EXAMPLE_TOKEN") == "from-os"


def test_the_vault_source_finds_the_vault_from_the_working_folder(workdir: Path) -> None:
    vault_in_workdir(workdir)
    (workdir / "deep" / "folder").mkdir(parents=True)
    os.chdir(workdir / "deep" / "folder")
    assert CredentialStoreBuilder().with_vault().build().get_secret(VAULT, SYSTEM, "token") == "from-vault"


def test_the_vault_source_writes_the_access_log_with_the_caller(workdir: Path) -> None:
    home = vault_in_workdir(workdir)
    CredentialStoreBuilder().with_vault().build().get_secret(VAULT, SYSTEM, "token")
    line = (home / "access.log").read_text().splitlines()[-1].split("\t")
    assert line[1:3] == [VAULT, "get_secret"] and line[4] == '"test_credential_store.py"'
    assert len(line) == 5 and "token" not in line and SYSTEM not in line


def test_the_vault_source_reads_no_variable_for_the_vault_home(workdir: Path, tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    vault_in_workdir(workdir)
    mounted = make_vault(tmp_path / "mounted", {SYSTEM: {"token": "from-mounted"}})
    monkeypatch.setenv("AUTH_VAULT_HOME", str(mounted))
    assert CredentialStoreBuilder().with_vault().build().get_secret(VAULT, SYSTEM, "token") == "from-vault"


def test_the_recipient_selects_the_clone_key(workdir: Path) -> None:
    home = vault_in_workdir(workdir)
    store = CredentialStoreBuilder().with_vault(recipient="here").build()
    assert store.get_secret(VAULT, SYSTEM, "token") == "from-vault"
    error = not_found(CredentialStoreBuilder().with_vault(recipient="other").build())
    assert texts(error)[0].startswith("vault: the vault home does not open: ")
    assert str(error).endswith(f"auth --vault-home {home} enrol other")
    with pytest.raises(CredentialStoreError, match="recipient name '../x' is not valid"):
        CredentialStoreBuilder().with_vault(recipient="../x")


def test_without_the_access_log_a_read_only_vault_home_works(workdir: Path) -> None:
    home = vault_in_workdir(workdir)
    assert not (home / "access.log").exists()
    home.chmod(0o555)
    try:
        store = CredentialStoreBuilder().with_vault(access_log=False).build()
        assert store.get_secret(VAULT, SYSTEM, "token") == "from-vault"
        assert store.get_credential(VAULT, SYSTEM) == {"token": "from-vault"}
    finally:
        home.chmod(0o755)
    assert not (home / "access.log").exists()
    CredentialStoreBuilder().with_vault().build().get_secret(VAULT, SYSTEM, "token")
    assert (home / "access.log").is_file()                               # the default writes the log


def test_the_vault_argument_replaces_the_search(workdir: Path, tmp_path: Path) -> None:
    vault_in_workdir(workdir)
    other = make_vault(tmp_path / "other", {SYSTEM: {"token": "from-other"}})
    assert CredentialStoreBuilder().with_vault(other).build().get_secret(VAULT, SYSTEM, "token") == "from-other"
    assert CredentialStoreBuilder().with_vault(str(other)).build().get_secret(VAULT, SYSTEM, "token") == "from-other"


def test_a_custom_locator_selects_the_vault_home(tmp_path: Path) -> None:
    homes = {VAULT: make_vault(tmp_path / "a", {SYSTEM: {"token": "from-a"}})}

    class MapLocator(VaultLocator):
        def locate(self, vault: str) -> Path | None:
            return homes.get(vault)

    store = CredentialStoreBuilder().with_vault(MapLocator()).build()
    assert store.get_secret(VAULT, SYSTEM, "token") == "from-a"
    with pytest.raises(SecretNotFoundError, match="no vault home of vault-other is found"):
        store.get_secret("vault-other", SYSTEM, "token")


def test_the_vault_source_opens_each_vault_one_time_in_a_load(workdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_vault(workdir / "vaults" / VAULT, {SYSTEM: {"token": "t", "user": "u"}, OTHER: {"password": "p"}})
    opened: list[Path] = []
    real = vs.Store.open

    def open_(self: vs.Store) -> None:
        opened.append(self.home)
        real(self)

    monkeypatch.setattr(vs.Store, "open", open_)
    secrets = CredentialStoreBuilder().with_vault().build().load({"vault": VAULT, "secrets": {
        "token": {"entry": SYSTEM, "key": "token"}, "user": {"entry": SYSTEM, "key": "user"},
        "password": {"entry": OTHER, "key": "password"}}})
    assert [secrets.get(n) for n in ("token", "user", "password")] == ["t", "u", "p"]
    assert len(opened) == 1


# -- get_credential ---------------------------------------------------------------------------

def test_get_credential_gives_each_secret_of_the_system(workdir: Path, start_daemon: StartDaemon) -> None:
    make_vault(workdir / "vaults" / VAULT, {SYSTEM: {"token": "t", "user": "u"}})
    start_daemon(granted={(VAULT, OTHER): {"password": "p"}})
    store = CredentialStoreBuilder().build_default("auth.sock")
    assert store.get_credential(VAULT, OTHER) == {"password": "p"}                 # socket
    credential = store.get_credential(VAULT, SYSTEM)                               # not granted: vault
    assert credential == {"token": "t", "user": "u"}
    with pytest.raises(TypeError):
        cast("dict[str, str]", credential)["token"] = "x"
    fake = CredentialStoreBuilder().build_fake({(SYSTEM, "token"): "t", (SYSTEM, "user"): "u", (OTHER, "k"): "v"})
    assert fake.get_credential(VAULT, SYSTEM) == {"token": "t", "user": "u"}


def test_the_environment_gives_no_whole_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    with pytest.raises(SecretNotFoundError) as error:
        CredentialStoreBuilder().with_socket().with_env().build().get_credential(VAULT, SYSTEM)
    assert texts(error.value)[1] == "environment: the environment gives no whole credential"
    assert str(error.value).startswith(f"no source gives the system '{SYSTEM}' in the vault '{VAULT}':")


def test_get_credential_has_the_same_rules_of_the_search(workdir: Path, start_daemon: StartDaemon) -> None:
    home = vault_in_workdir(workdir, enrol=False)
    fake = {(SYSTEM, "token"): "from-fake"}
    start_daemon("failed.sock", failed=frozenset({VAULT}))
    with pytest.raises(CredentialStoreError, match="-32002") as stopped:
        CredentialStoreBuilder().with_socket("failed.sock").with_fake(fake).build().get_credential(VAULT, SYSTEM)
    assert not isinstance(stopped.value, SecretNotFoundError)
    store = CredentialStoreBuilder().with_socket().with_vault().with_fake(fake).build()
    assert store.get_credential(VAULT, SYSTEM) == {"token": "from-fake"}          # no socket, no open vault
    with pytest.raises(SecretNotFoundError) as error:
        CredentialStoreBuilder().with_vault().build().get_credential(VAULT, SYSTEM)
    assert str(error.value).endswith(f"auth --vault-home {home} enrol")
    with pytest.raises(CredentialStoreError, match="vault name"):
        store.get_credential("../x", SYSTEM)


# -- load ------------------------------------------------------------------------------------

SECTION: dict[str, object] = {"vault": VAULT, "secrets": {
    "api_token": {"entry": SYSTEM, "key": "token", "env": "EXAMPLE_API_TOKEN"},
    "db_password": {"entry": OTHER, "key": "password", "env": "EXAMPLE_DB_PASSWORD"},
}}


def test_load_reads_each_secret_and_removes_the_variables(start_daemon: StartDaemon, tmp_path: Path) -> None:
    start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}})
    file = tmp_path / "password"
    file.write_text("from-file\n")
    environ = {"EXAMPLE_API_TOKEN": "from-env", "EXAMPLE_DB_PASSWORD_FILE": str(file), "OTHER": "x"}
    store = CredentialStoreBuilder().with_socket("auth.sock").with_env(environ).build()
    secrets = store.load(SECTION)
    assert isinstance(secrets, LoadedSecrets)
    assert secrets.get("api_token") == "from-socket" and secrets.get("db_password") == "from-file"
    assert environ == {"OTHER": "x"}
    with pytest.raises(CredentialStoreError, match="names no secret 'other'"):
        secrets.get("other")
    assert "from-" not in repr(secrets)


def test_load_uses_one_connection_and_one_request_for_each_system(start_daemon: StartDaemon) -> None:
    daemon = start_daemon(granted={(VAULT, SYSTEM): {"token": "t", "user": "u"}, (VAULT, OTHER): {"password": "p"}})
    section = {"vault": VAULT, "secrets": {"token": {"entry": SYSTEM, "key": "token"},
                                           "user": {"entry": SYSTEM, "key": "user"},
                                           "password": {"entry": OTHER, "key": "password"}}}
    secrets = CredentialStoreBuilder().build_default("auth.sock").load(section)
    assert [secrets.get(n) for n in ("token", "user", "password")] == ["t", "u", "p"]
    assert daemon.connections == 1
    assert [r["params"] for r in daemon.requests] == [{"vault": VAULT, "entry": SYSTEM}, {"vault": VAULT, "entry": OTHER}]
    assert [r["id"] for r in daemon.requests] == [1, 2]


def test_a_failed_load_removes_no_variable() -> None:
    environ = {"EXAMPLE_API_TOKEN": "t"}
    with pytest.raises(SecretNotFoundError, match="EXAMPLE_DB_PASSWORD"):
        CredentialStoreBuilder().with_env(environ).build().load(SECTION)
    assert environ == {"EXAMPLE_API_TOKEN": "t"}


def test_load_without_an_environment_source_removes_no_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_API_TOKEN", "t")
    store = CredentialStoreBuilder().build_fake({(SYSTEM, "token"): "a", (OTHER, "password"): "b"})
    assert store.load(SECTION).get("api_token") == "a"
    assert os.environ["EXAMPLE_API_TOKEN"] == "t"


@pytest.mark.parametrize("section, message", [
    ({"vault": VAULT, "vaultkeeper": "x", "secrets": {}}, "unknown keys: vaultkeeper"),
    ({"vault": VAULT, "secrets": {}, "provider": "x"}, "unknown keys: provider"),
    ({"secrets": {}}, "credentials.vault"),
    ({"vault": "../x", "secrets": {"a": {"entry": SYSTEM, "key": "k"}}}, "vault name"),
    ({"vault": VAULT}, "credentials.secrets must be a mapping"),
    ({"vault": VAULT, "secrets": {"a": "x"}}, "credentials.secrets.a must be a mapping"),
    ({"vault": VAULT, "secrets": {"a": {"key": "k"}}}, "credentials.secrets.a has no 'entry'"),
    ({"vault": VAULT, "secrets": {"a": {"entry": SYSTEM}}}, "credentials.secrets.a has no 'key'"),
    ({"vault": VAULT, "secrets": {"a": {"entry": SYSTEM, "key": "k", "env": ""}}}, "env must be a text"),
    ({"vault": VAULT, "secrets": {"a": {"entry": SYSTEM, "key": "k", "other": "x"}}}, "unknown keys: other"),
])
def test_load_refuses_a_wrong_section(section: dict[str, object], message: str) -> None:
    with pytest.raises(CredentialStoreError, match=message):
        CredentialStoreBuilder().build_fake({}).load(section)


def test_the_env_key_of_a_secret_is_optional() -> None:
    section = {"vault": VAULT, "secrets": {"a": {"entry": SYSTEM, "key": "token"}}}
    assert CredentialStoreBuilder().build_fake({(SYSTEM, "token"): "t"}).load(section).get("a") == "t"


# -- the kind of each reason -------------------------------------------------------------------

def test_each_reason_tells_its_source_and_its_kind(workdir: Path, start_daemon: StartDaemon) -> None:
    start_daemon(granted={(VAULT, OTHER): {"password": "p"}})
    socket_first = CredentialStoreBuilder().with_socket("auth.sock").with_vault().with_env({}).build()
    error = not_found(socket_first, env="EXAMPLE_TOKEN")
    assert [(r.source, r.kind) for r in error.reasons] == [
        ("socket", MissKind.NOT_GRANTED), ("vault", MissKind.ABSENT), ("environment", MissKind.MISSING)]
    assert all(isinstance(r, SourceMiss) for r in error.reasons)
    with pytest.raises(SecretNotFoundError) as granted:
        socket_first.get_secret(VAULT, OTHER, "token")
    assert granted.value.reasons[0].kind is MissKind.MISSING
    no_env = not_found(CredentialStoreBuilder().with_socket().with_env({}).build())
    assert [r.kind for r in no_env.reasons] == [MissKind.ABSENT, MissKind.ABSENT]
    fake = not_found(CredentialStoreBuilder().build_fake({}))
    assert [(r.source, r.kind) for r in fake.reasons] == [("fake", MissKind.MISSING)]


def test_a_locked_vault_differs_from_a_missing_system(workdir: Path) -> None:
    vault_in_workdir(workdir, enrol=False)
    locked = not_found(CredentialStoreBuilder().with_vault().build())
    assert locked.reasons[0].kind is MissKind.LOCKED
    other = make_vault(workdir / "other", {OTHER: {"token": "t"}})
    missing = not_found(CredentialStoreBuilder().with_vault(other).build())
    assert missing.reasons[0].kind is MissKind.MISSING and missing.reasons[0].source == "vault"
    (workdir / "empty").mkdir()
    absent = not_found(CredentialStoreBuilder().with_vault(workdir / "empty").build())
    assert absent.reasons[0].kind is MissKind.ABSENT


# -- entry_id ----------------------------------------------------------------------------------

def test_entry_id_is_the_id_of_the_vault(workdir: Path) -> None:
    home = vault_in_workdir(workdir)
    store = CredentialStoreBuilder().build_default()
    found = store.entry_id(VAULT, SYSTEM)
    assert re.fullmatch(r"[0-9a-f]{32}", found) and SYSTEM not in found
    assert found == vs.Store(home, recipient="here").entry_id(SYSTEM)
    assert store.entry_id(VAULT, OTHER) not in ("", found)            # it does not tell if the system exists
    assert CredentialStoreBuilder().with_vault(recipient="here", access_log=False).build().entry_id(VAULT, SYSTEM) \
        == found


def test_the_passphrase_resolves_the_entry_id(workdir: Path) -> None:
    home = make_vault(workdir / "vaults" / VAULT, {SYSTEM: {"token": "t"}}, "here", passphrase=PASSPHRASE)
    eid = CredentialStoreBuilder().with_vault().build().entry_id(VAULT, SYSTEM)
    assert vs.Store(home, PASSPHRASE).get_system(eid).name == SYSTEM


def test_entry_id_gives_an_empty_text_and_never_raises(workdir: Path, tmp_path: Path) -> None:
    vault_in_workdir(workdir, enrol=False)
    assert CredentialStoreBuilder().with_vault().build().entry_id(VAULT, SYSTEM) == ""          # locked
    assert CredentialStoreBuilder().with_vault().build().entry_id("vault-other", SYSTEM) == ""  # not found
    assert CredentialStoreBuilder().build_fake({(SYSTEM, "t"): "v"}).entry_id(VAULT, SYSTEM) == ""   # no vault source
    assert CredentialStoreBuilder().with_env({}).build().entry_id(VAULT, SYSTEM) == ""
    store = CredentialStoreBuilder().with_vault(make_vault(tmp_path / "open", {})).build()
    for vault, system in (("../x", SYSTEM), (VAULT, ""), (VAULT, "a\nb"), (VAULT, "x" * 300)):
        assert store.entry_id(vault, system) == ""


# -- maya_auth.testing -------------------------------------------------------------------------

def test_the_test_vault_opens_with_its_clone_key(tmp_path: Path) -> None:
    home = make_vault(tmp_path / "vault-example", {SYSTEM: {"token": "t", "user": "u"}}, recipient="ci-runner")
    assert (home / "clone.ci-runner.key").is_file() and not (home / "access.log").exists()
    store = CredentialStoreBuilder().with_vault(home, recipient="ci-runner").build()
    assert store.get_credential(VAULT, SYSTEM) == {"token": "t", "user": "u"}
    locked = make_vault(tmp_path / "locked", {SYSTEM: {"token": "t"}}, recipient=None)
    assert not list(locked.glob("clone.*.key"))
    with pytest.raises(CredentialStoreError, match="cannot be made"):
        make_vault(home, {})                                             # a vault exists there already
