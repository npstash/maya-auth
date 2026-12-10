"""Tests of the credential store: the presets, the search over the sources, the error text, preload and entry_id."""
from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol, cast

import pytest

from daemon_double import Answer, DaemonDouble
from helpers import daemons, isolate, workdir  # noqa: F401 - fixtures
from maya_auth import (CredentialStore, CredentialStoreError, CredentialStoreFactory, FakeSecret, MissKind,
                       SecretNotFoundError, SourceMiss, VaultHome)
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
        daemon = DaemonDouble(path=Path(name), granted=granted, failed=failed, answer=answer)
        daemons.append(daemon)
        return daemon
    return start


def vault_in_workdir(workdir: Path, enrol: bool = True) -> Path:
    return make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"token": "from-vault"}},
                      recipient="here" if enrol else None)


def fake(*secrets: tuple[str, str, str]) -> CredentialStore:
    """The fake preset with the secrets (system, key, value) in the vault VAULT."""
    return CredentialStoreFactory.fake(
        secrets=[FakeSecret(vault=VAULT, system=system, key=key, value=value) for system, key, value in secrets])


def texts(error: SecretNotFoundError) -> tuple[str, ...]:
    """The reason of each source as the error message shows it."""
    return tuple(str(reason) for reason in error.reasons)


def not_found(store: CredentialStore, key: str = "token", env: str | None = None,
              system: str = SYSTEM) -> SecretNotFoundError:
    with pytest.raises(SecretNotFoundError) as error:
        store.get_secret(vault=VAULT, system=system, key=key, env=env)
    return error.value


def get(store: CredentialStore, system: str = SYSTEM, key: str = "token", env: str | None = None,
        vault: str = VAULT) -> str:
    return store.get_secret(vault=vault, system=system, key=key, env=env)


# -- the public API and the presets --------------------------------------------------------------

def test_the_package_exports_only_the_public_api() -> None:
    import maya_auth
    assert sorted(maya_auth.__all__) == ["CredentialStore", "CredentialStoreError", "CredentialStoreFactory",
                                         "FakeSecret", "MissKind", "SecretNotFoundError", "SourceMiss", "VaultHome"]
    assert issubclass(SecretNotFoundError, CredentialStoreError)
    assert not hasattr(CredentialStore, "load")
    assert {name for name in vars(CredentialStoreFactory) if not name.startswith("_")} == {"default", "vaults", "fake"}


def test_the_records_are_frozen(tmp_path: Path) -> None:
    home = VaultHome(name=VAULT, path=tmp_path)
    secret = FakeSecret(vault=VAULT, system=SYSTEM, key="token", value="t")
    with pytest.raises(AttributeError):
        home.name = "x"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        secret.value = "x"  # type: ignore[misc]


def test_the_fake_preset_gives_the_values_of_its_vault() -> None:
    store = fake((SYSTEM, "token", "t1"))
    assert isinstance(store, CredentialStore)
    assert get(store) == "t1"
    assert texts(not_found(store, key="user")) == ("fake: no value for the secret 'user' of the system 'Example API 01'",)
    with pytest.raises(SecretNotFoundError):
        get(store, vault="vault-other")


def test_the_fake_preset_refuses_a_secret_that_is_given_two_times() -> None:
    with pytest.raises(CredentialStoreError, match="more than one time"):
        fake((SYSTEM, "token", "a"), (SYSTEM, "token", "b"))


def test_the_default_preset_asks_the_socket_then_the_vault_then_the_environment(
        workdir: Path, start_daemon: StartDaemon, monkeypatch: pytest.MonkeyPatch) -> None:
    vault_in_workdir(workdir=workdir)
    start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}})
    monkeypatch.setenv("EXAMPLE_TOKEN", "from-env")
    store = CredentialStoreFactory.default(socket="auth.sock")
    assert get(store, env="EXAMPLE_TOKEN") == "from-socket"
    assert get(store, system=OTHER, env="EXAMPLE_TOKEN") == "from-env"   # no grant, not in the vault
    store = CredentialStoreFactory.default()                            # no socket
    assert get(store, env="EXAMPLE_TOKEN") == "from-vault"


def test_the_socket_path_is_the_argument_else_the_variable(start_daemon: StartDaemon,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    start_daemon(name="a.sock", granted={(VAULT, SYSTEM): {"token": "from-a"}})
    start_daemon(name="b.sock", granted={(VAULT, SYSTEM): {"token": "from-b"}})
    monkeypatch.setenv("AUTH_TRANSPORT_SOCKET", "a.sock")
    assert get(CredentialStoreFactory.default()) == "from-a"
    assert get(CredentialStoreFactory.default(socket="")) == "from-a"
    assert get(CredentialStoreFactory.default(socket="b.sock")) == "from-b"


def test_without_a_socket_path_the_default_preset_has_no_socket_source(workdir: Path) -> None:
    error = not_found(CredentialStoreFactory.default(), env="EXAMPLE_TOKEN")
    assert [reason.source for reason in error.reasons] == ["vault", "environment"]


def test_the_vaults_preset_has_only_the_vault_source(workdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "from-env")
    monkeypatch.setenv("AUTH_TRANSPORT_SOCKET", "auth.sock")
    error = not_found(CredentialStoreFactory.vaults(), env="EXAMPLE_TOKEN")
    assert [reason.source for reason in error.reasons] == ["vault"]


def test_the_vaults_preset_takes_the_homes(workdir: Path, tmp_path: Path) -> None:
    vault_in_workdir(workdir=workdir)
    other = make_vault(home=tmp_path / "other", systems={SYSTEM: {"token": "from-other"}})
    store = CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=other)])
    assert get(store) == "from-other"                                   # the homes replace the search


def test_a_vault_name_that_is_not_in_the_homes_is_absent(tmp_path: Path) -> None:
    home = make_vault(home=tmp_path / "a", systems={SYSTEM: {"token": "from-a"}})
    store = CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=home)])
    with pytest.raises(SecretNotFoundError) as error:
        get(store, vault="vault-other")
    assert [(r.source, r.kind) for r in error.value.reasons] == [("vault", MissKind.ABSENT)]
    assert texts(error.value) == ("vault: the vault vault-other is not configured",)
    empty = CredentialStoreFactory.vaults(homes=[])
    assert not_found(empty).reasons[0].kind is MissKind.ABSENT


def test_a_home_that_is_not_a_folder_is_absent(tmp_path: Path) -> None:
    store = CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=tmp_path / "missing")])
    error = not_found(store)
    assert error.reasons[0].kind is MissKind.ABSENT and "is not a folder" in texts(error)[0]


def test_the_vaults_preset_refuses_wrong_homes(tmp_path: Path) -> None:
    with pytest.raises(CredentialStoreError, match="vault name '../x' is not valid"):
        CredentialStoreFactory.vaults(homes=[VaultHome(name="../x", path=tmp_path)])
    with pytest.raises(CredentialStoreError, match="more than one time"):
        CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=tmp_path), VaultHome(name=VAULT, path=tmp_path)])


# -- the arguments -------------------------------------------------------------------------------

def test_the_names_are_checked_before_a_source_is_asked() -> None:
    store = fake((SYSTEM, "token", "t"))
    for vault, system, key in (("../x", SYSTEM, "token"), ("", SYSTEM, "token"), (VAULT, "", "token"),
                               (VAULT, SYSTEM, "")):
        with pytest.raises(CredentialStoreError) as error:
            store.get_secret(vault=vault, system=system, key=key)
        assert not isinstance(error.value, SecretNotFoundError)
    with pytest.raises(CredentialStoreError, match="env"):
        store.get_secret(vault=VAULT, system=SYSTEM, key="token", env="")


@pytest.mark.parametrize("vault, system, key, env", [
    (None, None, None, None),
    (VAULT, None, None, None),
    (VAULT, SYSTEM, None, None),
    (None, SYSTEM, "token", None),
    (VAULT, None, "token", "EXAMPLE_TOKEN"),
    (None, None, "token", "EXAMPLE_TOKEN"),
    (None, None, None, ""),
])
def test_an_invalid_combination_of_arguments_is_an_error(vault: str | None, system: str | None, key: str | None,
                                                         env: str | None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    store = CredentialStoreFactory.default()
    for method in (store.get_secret, store.preload):
        with pytest.raises(CredentialStoreError) as error:
            method(vault=vault, system=system, key=key, env=env)
        assert not isinstance(error.value, SecretNotFoundError)
    assert os.environ["EXAMPLE_TOKEN"] == "t"


# -- the search: each row of the table -----------------------------------------------------------

def test_not_granted_goes_to_the_next_source(workdir: Path, start_daemon: StartDaemon,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    daemon = start_daemon(granted={})
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    assert get(CredentialStoreFactory.default(socket="auth.sock"), env="EXAMPLE_TOKEN") == "t"
    assert len(daemon.requests) == 1


def test_failed_stops_the_search(start_daemon: StartDaemon, monkeypatch: pytest.MonkeyPatch) -> None:
    start_daemon(failed=frozenset({VAULT}))
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    with pytest.raises(CredentialStoreError, match=r"error -32002 \(failed\)") as error:
        get(CredentialStoreFactory.default(socket="auth.sock"), env="EXAMPLE_TOKEN")
    assert not isinstance(error.value, SecretNotFoundError)


@pytest.mark.parametrize("raw", [b"not json\n", b'{"jsonrpc": "2.0", "id": 99, "result": {"secrets": {}}}\n',
                                 b"[]\n"])
def test_a_damaged_response_stops_the_search(start_daemon: StartDaemon, raw: bytes,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    start_daemon(answer=lambda request: raw)
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    with pytest.raises(CredentialStoreError, match="damaged response") as error:
        get(CredentialStoreFactory.default(socket="auth.sock"), env="EXAMPLE_TOKEN")
    assert not isinstance(error.value, SecretNotFoundError)


def test_a_socket_without_a_daemon_stops_the_search(workdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    with pytest.raises(CredentialStoreError, match="the socket missing.sock cannot be used"):
        get(CredentialStoreFactory.default(socket="missing.sock"), env="EXAMPLE_TOKEN")


def test_no_vault_home_goes_to_the_next_source(workdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    assert get(CredentialStoreFactory.default(), env="EXAMPLE_TOKEN") == "t"
    error = not_found(CredentialStoreFactory.vaults())
    assert texts(error) == (f"vault: no folder vaults/{VAULT} in {workdir.resolve()} or a parent folder",)
    assert "To enrol" not in str(error)


def test_a_vault_home_that_does_not_open_goes_to_the_next_source(workdir: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    home = vault_in_workdir(workdir=workdir, enrol=False)
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    assert get(CredentialStoreFactory.default(), env="EXAMPLE_TOKEN") == "t"
    error = not_found(CredentialStoreFactory.vaults())
    assert texts(error)[0].startswith("vault: the vault home does not open: ")
    assert str(error).endswith(f"To enrol this clone, run this command in a terminal: auth --vault-home {home} enrol")


def test_an_unset_environment_variable_ends_the_search(workdir: Path) -> None:
    error = not_found(CredentialStoreFactory.default(), env="EXAMPLE_TOKEN")
    assert texts(error)[-1] == "environment: EXAMPLE_TOKEN and EXAMPLE_TOKEN_FILE are not set or empty"


# -- the error text ------------------------------------------------------------------------------

def test_the_error_gives_the_reason_of_each_source_in_order(workdir: Path, start_daemon: StartDaemon) -> None:
    start_daemon(granted={})
    error = not_found(CredentialStoreFactory.default(socket="auth.sock"), env="EXAMPLE_TOKEN")
    assert [reason.split(":")[0] for reason in texts(error)] == ["socket", "vault", "environment"]
    assert str(error).splitlines() == [
        f"no source gives the secret 'token' of the system '{SYSTEM}' in the vault '{VAULT}':",
        *(f"  {reason}" for reason in texts(error))]


def test_the_enrol_hint_appears_only_for_a_vault_home_that_does_not_open(workdir: Path) -> None:
    store = CredentialStoreFactory.vaults()
    (workdir / "vaults" / VAULT).mkdir(parents=True)                 # a folder without vault.json
    error = not_found(store)
    assert "holds no vault" in texts(error)[0] and "To enrol" not in str(error)
    (workdir / "vaults" / VAULT).rmdir()
    vault_in_workdir(workdir=workdir)                                 # opens: the system is unknown
    unknown = not_found(store, system=OTHER)
    assert "unknown system" in str(unknown) and "To enrol" not in str(unknown)


def test_no_error_message_holds_a_secret_value(workdir: Path, start_daemon: StartDaemon, tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"password": SECRET}})
    start_daemon(granted={(VAULT, SYSTEM): {"password": SECRET}})
    monkeypatch.setenv("EXAMPLE_TOKEN", SECRET)
    monkeypatch.setenv("EXAMPLE_TOKEN_FILE", str(tmp_path / "missing"))
    error = not_found(CredentialStoreFactory.default(socket="auth.sock"), key="token", env="EXAMPLE_TOKEN")
    assert SECRET not in str(error) and all(SECRET not in reason for reason in texts(error))
    assert "both set" in texts(error)[2]
    damaged = f'{{"jsonrpc": "2.0", "id": 1, "result": {{"secrets": {{"token": "{SECRET}"}}, "x": "{SECRET}"}}}}\n'
    start_daemon(name="damaged.sock", answer=lambda request: damaged.encode())
    with pytest.raises(CredentialStoreError) as stopped:
        get(CredentialStoreFactory.default(socket="damaged.sock"))
    assert SECRET not in str(stopped.value)


# -- sources -------------------------------------------------------------------------------------

def test_the_environment_source_reads_the_variable_or_the_file(workdir: Path, tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    file = tmp_path / "token"
    file.write_text("from-file\n", encoding="utf-8")
    monkeypatch.setenv("EXAMPLE_TOKEN", "from-env")
    monkeypatch.setenv("EXAMPLE_FILE_TOKEN_FILE", str(file))
    store = CredentialStoreFactory.default()
    assert get(store, env="EXAMPLE_TOKEN") == "from-env"
    assert get(store, env="EXAMPLE_FILE_TOKEN") == "from-file"
    assert os.environ["EXAMPLE_TOKEN"] == "from-env" and os.environ["EXAMPLE_FILE_TOKEN_FILE"] == str(file)
    assert texts(not_found(store))[-1] == "environment: no environment variable is given"
    monkeypatch.setenv("EXAMPLE_MISSING_FILE", str(tmp_path / "missing"))
    assert "cannot be read" in texts(not_found(store, env="EXAMPLE_MISSING"))[-1]


def test_the_vault_source_finds_the_vault_from_the_working_folder(workdir: Path) -> None:
    vault_in_workdir(workdir=workdir)
    (workdir / "deep" / "folder").mkdir(parents=True)
    os.chdir(workdir / "deep" / "folder")
    assert get(CredentialStoreFactory.vaults()) == "from-vault"


def test_the_vault_source_writes_the_access_log_with_the_caller(workdir: Path) -> None:
    home = vault_in_workdir(workdir=workdir)
    get(CredentialStoreFactory.default())
    line = (home / "access.log").read_text().splitlines()[-1].split("\t")
    assert line[1:3] == [VAULT, "get_secret"] and line[4] == '"test_credential_store.py"'
    assert len(line) == 5 and "token" not in line and SYSTEM not in line


def test_the_vault_source_reads_no_variable_for_the_vault_home(workdir: Path, tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    vault_in_workdir(workdir=workdir)
    mounted = make_vault(home=tmp_path / "mounted", systems={SYSTEM: {"token": "from-mounted"}})
    monkeypatch.setenv("AUTH_VAULT_HOME", str(mounted))
    assert get(CredentialStoreFactory.vaults()) == "from-vault"


def test_the_recipient_selects_the_clone_key(workdir: Path) -> None:
    home = vault_in_workdir(workdir=workdir)
    assert get(CredentialStoreFactory.vaults(recipient="here")) == "from-vault"
    error = not_found(CredentialStoreFactory.vaults(recipient="other"))
    assert texts(error)[0].startswith("vault: the vault home does not open: ")
    assert str(error).endswith(f"auth --vault-home {home} enrol other")
    with pytest.raises(CredentialStoreError, match="recipient name '../x' is not valid"):
        CredentialStoreFactory.vaults(recipient="../x")


def test_without_the_access_log_a_read_only_vault_home_works(workdir: Path) -> None:
    home = vault_in_workdir(workdir=workdir)
    assert not (home / "access.log").exists()
    home.chmod(0o555)
    try:
        store = CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=home)], access_log=False)
        assert get(store) == "from-vault"
        assert store.get_credential(vault=VAULT, system=SYSTEM) == {"token": "from-vault"}
    finally:
        home.chmod(0o755)
    assert not (home / "access.log").exists()
    get(CredentialStoreFactory.vaults())
    assert (home / "access.log").is_file()                               # the default writes the log


def test_the_vault_source_opens_each_vault_one_time_in_a_read(workdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"token": "t", "user": "u"}})
    opened: list[Path] = []
    real = vs.Store.open

    def open_(self: vs.Store) -> None:
        opened.append(self.home)
        real(self)

    monkeypatch.setattr(vs.Store, "open", open_)
    store = CredentialStoreFactory.vaults()
    assert store.get_credential(vault=VAULT, system=SYSTEM) == {"token": "t", "user": "u"}
    assert len(opened) == 1


# -- get_credential ------------------------------------------------------------------------------

def test_get_credential_gives_each_secret_of_the_system(workdir: Path, start_daemon: StartDaemon) -> None:
    make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"token": "t", "user": "u"}})
    start_daemon(granted={(VAULT, OTHER): {"password": "p"}})
    store = CredentialStoreFactory.default(socket="auth.sock")
    assert store.get_credential(vault=VAULT, system=OTHER) == {"password": "p"}         # socket
    credential = store.get_credential(vault=VAULT, system=SYSTEM)                       # not granted: vault
    assert credential == {"token": "t", "user": "u"}
    with pytest.raises(TypeError):
        cast("dict[str, str]", credential)["token"] = "x"
    store = fake((SYSTEM, "token", "t"), (SYSTEM, "user", "u"), (OTHER, "k", "v"))
    assert store.get_credential(vault=VAULT, system=SYSTEM) == {"token": "t", "user": "u"}


def test_the_environment_gives_no_whole_credential(workdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    with pytest.raises(SecretNotFoundError) as error:
        CredentialStoreFactory.default().get_credential(vault=VAULT, system=SYSTEM)
    assert texts(error.value)[-1] == "environment: the environment gives no whole credential"
    assert str(error.value).startswith(f"no source gives the system '{SYSTEM}' in the vault '{VAULT}':")


def test_get_credential_has_the_same_rules_of_the_search(workdir: Path, start_daemon: StartDaemon) -> None:
    home = vault_in_workdir(workdir=workdir, enrol=False)
    start_daemon(name="failed.sock", failed=frozenset({VAULT}))
    with pytest.raises(CredentialStoreError, match="-32002") as stopped:
        CredentialStoreFactory.default(socket="failed.sock").get_credential(vault=VAULT, system=SYSTEM)
    assert not isinstance(stopped.value, SecretNotFoundError)
    with pytest.raises(SecretNotFoundError) as error:
        CredentialStoreFactory.vaults().get_credential(vault=VAULT, system=SYSTEM)
    assert str(error.value).endswith(f"auth --vault-home {home} enrol")
    with pytest.raises(CredentialStoreError, match="vault name"):
        CredentialStoreFactory.vaults().get_credential(vault="../x", system=SYSTEM)


# -- env only ------------------------------------------------------------------------------------

def test_get_secret_with_only_env_asks_only_the_environment(workdir: Path, start_daemon: StartDaemon,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    daemon = start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}})
    vault_in_workdir(workdir=workdir)
    monkeypatch.setenv("EXAMPLE_TOKEN", "from-env")
    store = CredentialStoreFactory.default(socket="auth.sock")
    assert store.get_secret(env="EXAMPLE_TOKEN") == "from-env"
    assert daemon.connections == 0 and not (workdir / "vaults" / VAULT / "access.log").exists()
    monkeypatch.delenv("EXAMPLE_TOKEN")
    with pytest.raises(SecretNotFoundError) as error:
        store.get_secret(env="EXAMPLE_TOKEN")
    assert [(r.source, r.kind) for r in error.value.reasons] == [("environment", MissKind.MISSING)]
    assert str(error.value).startswith("no source gives the variable 'EXAMPLE_TOKEN':")


def test_env_only_without_an_environment_source_is_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    with pytest.raises(SecretNotFoundError) as error:
        fake().get_secret(env="EXAMPLE_TOKEN")
    assert [(r.source, r.kind) for r in error.value.reasons] == [("environment", MissKind.ABSENT)]


# -- preload -------------------------------------------------------------------------------------

def test_preload_keeps_the_value_and_removes_the_variables(workdir: Path, start_daemon: StartDaemon, tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    daemon = start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}})
    monkeypatch.setenv("EXAMPLE_API_TOKEN", "from-env")
    monkeypatch.setenv("EXAMPLE_API_TOKEN_FILE", str(tmp_path / "unused"))
    monkeypatch.setenv("OTHER", "x")
    store = CredentialStoreFactory.default(socket="auth.sock")
    with pytest.raises(SecretNotFoundError):                             # both set: the environment refuses
        store.get_secret(env="EXAMPLE_API_TOKEN")
    store.preload(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_API_TOKEN")
    assert "EXAMPLE_API_TOKEN" not in os.environ and "EXAMPLE_API_TOKEN_FILE" not in os.environ
    assert os.environ["OTHER"] == "x"
    requests = len(daemon.requests)
    daemon.close()
    assert get(store) == "from-socket"                                   # the kept value, no new read
    assert get(store, env="EXAMPLE_API_TOKEN") == "from-socket"
    assert len(daemon.requests) == requests


def test_preload_with_only_env_keeps_the_value_and_removes_the_variable(tmp_path: Path,
                                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    file = tmp_path / "password"
    file.write_text("from-file\n")
    monkeypatch.setenv("EXAMPLE_DB_PASSWORD_FILE", str(file))
    store = CredentialStoreFactory.default()
    store.preload(env="EXAMPLE_DB_PASSWORD")
    assert "EXAMPLE_DB_PASSWORD_FILE" not in os.environ
    file.unlink()
    assert store.get_secret(env="EXAMPLE_DB_PASSWORD") == "from-file"


def test_a_failed_preload_raises_at_once_and_removes_no_variable(workdir: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_API_TOKEN", "t")
    store = CredentialStoreFactory.default()
    with pytest.raises(SecretNotFoundError, match="EXAMPLE_DB_PASSWORD"):
        store.preload(vault=VAULT, system=OTHER, key="password", env="EXAMPLE_DB_PASSWORD")
    with pytest.raises(SecretNotFoundError):
        store.preload(env="EXAMPLE_DB_PASSWORD")
    assert os.environ["EXAMPLE_API_TOKEN"] == "t"


def test_preload_without_an_environment_source_removes_no_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_API_TOKEN", "t")
    store = fake((SYSTEM, "token", "a"))
    store.preload(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_API_TOKEN")
    assert get(store) == "a" and os.environ["EXAMPLE_API_TOKEN"] == "t"


def test_preload_uses_one_connection_for_each_read(start_daemon: StartDaemon, workdir: Path) -> None:
    daemon = start_daemon(granted={(VAULT, SYSTEM): {"token": "t", "user": "u"}})
    store = CredentialStoreFactory.default(socket="auth.sock")
    store.preload(vault=VAULT, system=SYSTEM, key="token")
    store.preload(vault=VAULT, system=SYSTEM, key="user")
    assert [get(store, key=k) for k in ("token", "user")] == ["t", "u"]
    assert daemon.connections == 2
    assert [r["params"] for r in daemon.requests] == [{"vault": VAULT, "entry": SYSTEM}] * 2


# -- the kind of each reason ---------------------------------------------------------------------

def test_each_reason_tells_its_source_and_its_kind(workdir: Path, start_daemon: StartDaemon) -> None:
    start_daemon(granted={(VAULT, OTHER): {"password": "p"}})
    store = CredentialStoreFactory.default(socket="auth.sock")
    error = not_found(store, env="EXAMPLE_TOKEN")
    assert [(r.source, r.kind) for r in error.reasons] == [
        ("socket", MissKind.NOT_GRANTED), ("vault", MissKind.ABSENT), ("environment", MissKind.MISSING)]
    assert all(isinstance(r, SourceMiss) for r in error.reasons)
    granted = not_found(store, system=OTHER)
    assert granted.reasons[0].kind is MissKind.MISSING
    no_env = not_found(CredentialStoreFactory.default())
    assert [r.kind for r in no_env.reasons] == [MissKind.ABSENT, MissKind.ABSENT]
    assert [(r.source, r.kind) for r in not_found(fake()).reasons] == [("fake", MissKind.MISSING)]


def test_a_locked_vault_differs_from_a_missing_system(workdir: Path) -> None:
    vault_in_workdir(workdir=workdir, enrol=False)
    locked = not_found(CredentialStoreFactory.vaults())
    assert locked.reasons[0].kind is MissKind.LOCKED
    other = make_vault(home=workdir / "other", systems={OTHER: {"token": "t"}})
    missing = not_found(CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=other)]))
    assert missing.reasons[0].kind is MissKind.MISSING and missing.reasons[0].source == "vault"
    (workdir / "empty").mkdir()
    absent = not_found(CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=workdir / "empty")]))
    assert absent.reasons[0].kind is MissKind.ABSENT


# -- entry_id ------------------------------------------------------------------------------------

def test_entry_id_is_the_id_of_the_vault(workdir: Path) -> None:
    home = vault_in_workdir(workdir=workdir)
    store = CredentialStoreFactory.default()
    found = store.entry_id(vault=VAULT, system=SYSTEM)
    assert found is not None and re.fullmatch(r"[0-9a-f]{32}", found) and SYSTEM not in found
    assert found == vs.Store(vault_home=home, recipient="here").entry_id(system=SYSTEM)
    assert store.entry_id(vault=VAULT, system=OTHER) not in (None, found)   # it does not tell if the system exists
    homes = [VaultHome(name=VAULT, path=home)]
    assert CredentialStoreFactory.vaults(homes=homes, recipient="here", access_log=False).entry_id(
        vault=VAULT, system=SYSTEM) == found


def test_the_passphrase_resolves_the_entry_id(workdir: Path) -> None:
    home = make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"token": "t"}}, recipient="here",
                      passphrase=PASSPHRASE)
    eid = CredentialStoreFactory.vaults().entry_id(vault=VAULT, system=SYSTEM)
    assert eid is not None and vs.Store(vault_home=home, passphrase=PASSPHRASE).get_system(system=eid).name == SYSTEM


def test_entry_id_gives_none_and_never_raises(workdir: Path, tmp_path: Path) -> None:
    vault_in_workdir(workdir=workdir, enrol=False)
    assert CredentialStoreFactory.vaults().entry_id(vault=VAULT, system=SYSTEM) is None          # locked
    assert CredentialStoreFactory.vaults().entry_id(vault="vault-other", system=SYSTEM) is None  # not found
    assert fake((SYSTEM, "t", "v")).entry_id(vault=VAULT, system=SYSTEM) is None                 # no vault source
    open_home = make_vault(home=tmp_path / "open", systems={})
    homes = CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=open_home)])
    assert homes.entry_id(vault="vault-other", system=SYSTEM) is None                            # not configured
    for vault, system in (("../x", SYSTEM), (VAULT, ""), (VAULT, "a\nb"), (VAULT, "x" * 300)):
        assert homes.entry_id(vault=vault, system=system) is None


# -- maya_auth.testing ---------------------------------------------------------------------------

def test_the_test_vault_opens_with_its_clone_key(tmp_path: Path) -> None:
    home = make_vault(home=tmp_path / "vault-example", systems={SYSTEM: {"token": "t", "user": "u"}},
                      recipient="ci-runner")
    assert (home / "clone.ci-runner.key").is_file() and not (home / "access.log").exists()
    store = CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=home)], recipient="ci-runner")
    assert store.get_credential(vault=VAULT, system=SYSTEM) == {"token": "t", "user": "u"}
    locked = make_vault(home=tmp_path / "locked", systems={SYSTEM: {"token": "t"}}, recipient=None)
    assert not list(locked.glob("clone.*.key"))
    with pytest.raises(CredentialStoreError, match="cannot be made"):
        make_vault(home=home, systems={})                               # a vault exists there already
