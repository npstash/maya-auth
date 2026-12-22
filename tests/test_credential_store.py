"""Tests of the credential store: the sources, the search, the error text, the preload block and the presets.

The tests of the sources and the preload block use the internal classes. Each test that needs a store of
the factory runs its scenario in a new process: a process has one store and one preload.
"""
from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Protocol

import pytest

from daemon_double import Answer, DaemonDouble
from helpers import daemons, in_new_process, isolate, show, workdir  # noqa: F401 - fixtures
from maya_creds import (Credential, CredentialStore, CredentialStoreError, CredentialStoreFactory, FakeSecret,
                       FakeSystem, MissKind, Preload, SecretNotFoundError, SourceMiss, VaultHome)
from maya_creds.names import check_secret_query
from maya_creds.sources.base import CredentialQuery, SecretQuery, Source
from maya_creds.sources.chain import SourceChain
from maya_creds.sources.env_source import EnvSource
from maya_creds.sources.fake_source import FakeSource
from maya_creds.sources.socket_source import SocketSource
from maya_creds.sources.vault_source import VaultSource
from maya_creds.testing import make_vault
from maya_creds.vault import store as vs

VAULT = "vault-example"
SYSTEM = "Example API 01"
OTHER = "Example DB 01"
VAULT_ONLY = "Example Vault 01"
SECRET = "s3cr3t-value-01"
PASSPHRASE = "test-passphrase"     # a value that no error message may show


class StartDaemon(Protocol):
    def __call__(self, name: str = "creds.sock", granted: Mapping[tuple[str, str], Mapping[str, str]] | None = None,
                 failed: frozenset[str] = frozenset(), answer: Answer | None = None,
                 systems: Mapping[tuple[str, str], tuple[str | None, tuple[str, ...]]] | None = None) -> DaemonDouble: ...


@pytest.fixture
def start_daemon(workdir: Path, daemons: list[DaemonDouble]) -> StartDaemon:
    """Start a daemon on the socket `name` in the working folder."""
    def start(name: str = "creds.sock", granted: Mapping[tuple[str, str], Mapping[str, str]] | None = None,
              failed: frozenset[str] = frozenset(), answer: Answer | None = None,
              systems: Mapping[tuple[str, str], tuple[str | None, tuple[str, ...]]] | None = None) -> DaemonDouble:
        daemon = DaemonDouble(path=Path(name), granted=granted, failed=failed, answer=answer, systems=systems)
        daemons.append(daemon)
        return daemon
    return start


def vault_in_workdir(workdir: Path, enrol: bool = True) -> Path:
    return make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"token": "from-vault"}},
                      recipient="here" if enrol else None)


def default_sources(socket: str | None = None) -> list[Source]:
    """The sources of the preset default."""
    sources: list[Source] = [SocketSource(path=Path(socket))] if socket else []
    return [*sources, VaultSource(homes=None, recipient=None, access_log=True), EnvSource()]


def vault_sources(homes: Mapping[str, Path] | None = None, recipient: str | None = None,
                  access_log: bool = True) -> list[Source]:
    """The source of the preset vaults."""
    return [VaultSource(homes=homes, recipient=recipient, access_log=access_log)]


def fake_sources(*secrets: tuple[str, str, str]) -> list[Source]:
    """The source of the preset fake with the secrets (system, key, value) in the vault VAULT."""
    return [FakeSource(secrets=[FakeSecret(vault=VAULT, system=system, key=key, value=value)
                                for system, key, value in secrets])]


def find(sources: Sequence[Source], system: str = SYSTEM, key: str = "token", env: str | None = None,
         vault: str = VAULT) -> str:
    """The value of one read over the sources."""
    chain = SourceChain(sources=sources)
    try:
        return chain.find(query=SecretQuery(vault=vault, system=system, key=key, env=env))
    finally:
        chain.close()


def find_credential(sources: Sequence[Source], system: str = SYSTEM) -> Credential:
    chain = SourceChain(sources=sources)
    try:
        return chain.find_credential(query=CredentialQuery(vault=VAULT, system=system))
    finally:
        chain.close()


def not_found(sources: Sequence[Source], system: str = SYSTEM, key: str = "token", env: str | None = None,
              vault: str = VAULT) -> SecretNotFoundError:
    with pytest.raises(SecretNotFoundError) as error:
        find(sources=sources, system=system, key=key, env=env, vault=vault)
    return error.value


def described(credential: Credential) -> str:
    """The url, the authority information and the secrets of a credential in one line."""
    return f"{credential.url} {credential.authority_info} {dict(credential.secrets)}"


def texts(error: SecretNotFoundError) -> tuple[str, ...]:
    """The reason of each source as the error message shows it."""
    return tuple(str(reason) for reason in error.reasons)


# -- the public API ------------------------------------------------------------------------------

def test_the_package_exports_only_the_public_api() -> None:
    import maya_creds
    assert sorted(maya_creds.__all__) == ["Credential", "CredentialStore", "CredentialStoreError",
                                         "CredentialStoreFactory", "FakeSecret", "FakeSystem", "MissKind", "Preload",
                                         "SecretNotFoundError", "SourceMiss", "VaultHome"]
    assert issubclass(SecretNotFoundError, CredentialStoreError)
    assert {name for name in vars(CredentialStoreFactory) if not name.startswith("_")} == {"default", "vaults", "fake"}
    assert {name for name in vars(CredentialStore) if not name.startswith("_")} == {
        "preload", "get_secret", "get_credential", "entry_id"}


def test_a_store_made_without_the_factory_is_refused() -> None:
    with pytest.raises(CredentialStoreError, match="preset of CredentialStoreFactory"):
        CredentialStore(sources=[], factory_key=object())


def test_the_records_are_frozen(tmp_path: Path) -> None:
    home = VaultHome(name=VAULT, path=tmp_path)
    secret = FakeSecret(vault=VAULT, system=SYSTEM, key="token", value="t")
    system = FakeSystem(vault=VAULT, system=SYSTEM, url="https://example.com", authority_info=("a",))
    credential = Credential(url=None, authority_info=(), secrets={"token": SECRET})
    with pytest.raises(AttributeError):
        home.name = "x"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        secret.value = "x"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        system.url = "x"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        credential.url = "x"  # type: ignore[misc]
    assert SECRET not in repr(credential)
    assert (system.url, system.authority_info) == ("https://example.com", ("a",))
    assert (FakeSystem(vault=VAULT, system=SYSTEM).url, FakeSystem(vault=VAULT, system=SYSTEM).authority_info) == (None, ())


@pytest.mark.parametrize("vault, system, key, env", [
    ("../x", SYSTEM, "token", None), ("", SYSTEM, "token", None), (VAULT, "", "token", None),
    (VAULT, SYSTEM, "", None), (VAULT, SYSTEM, "token", ""),
])
def test_the_names_are_checked_before_a_source_is_asked(vault: str, system: str, key: str, env: str | None) -> None:
    with pytest.raises(CredentialStoreError) as error:
        check_secret_query(vault=vault, system=system, key=key, env=env)
    assert not isinstance(error.value, SecretNotFoundError)


# -- the search: each row of the table -----------------------------------------------------------

def test_the_sources_are_asked_in_their_order(workdir: Path, start_daemon: StartDaemon,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    vault_in_workdir(workdir=workdir)
    start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}})
    monkeypatch.setenv("EXAMPLE_TOKEN", "from-env")
    assert find(sources=default_sources(socket="creds.sock"), env="EXAMPLE_TOKEN") == "from-socket"
    assert find(sources=default_sources(socket="creds.sock"), system=OTHER, env="EXAMPLE_TOKEN") == "from-env"
    assert find(sources=default_sources(), env="EXAMPLE_TOKEN") == "from-vault"


def test_not_granted_goes_to_the_next_source(workdir: Path, start_daemon: StartDaemon,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    daemon = start_daemon(granted={})
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    assert find(sources=default_sources(socket="creds.sock"), env="EXAMPLE_TOKEN") == "t"
    assert len(daemon.requests) == 1


def test_failed_stops_the_search(start_daemon: StartDaemon, monkeypatch: pytest.MonkeyPatch) -> None:
    start_daemon(failed=frozenset({VAULT}))
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    with pytest.raises(CredentialStoreError, match=r"error -32002 \(failed\)") as error:
        find(sources=default_sources(socket="creds.sock"), env="EXAMPLE_TOKEN")
    assert not isinstance(error.value, SecretNotFoundError)


@pytest.mark.parametrize("raw", [b"not json\n", b'{"jsonrpc": "2.0", "id": 99, "result": {"secrets": {}}}\n',
                                 b"[]\n"])
def test_a_damaged_response_stops_the_search(start_daemon: StartDaemon, raw: bytes,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    start_daemon(answer=lambda request: raw)
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    with pytest.raises(CredentialStoreError, match="damaged response") as error:
        find(sources=default_sources(socket="creds.sock"), env="EXAMPLE_TOKEN")
    assert not isinstance(error.value, SecretNotFoundError)


def test_a_socket_without_a_daemon_stops_the_search(workdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    with pytest.raises(CredentialStoreError, match="the socket missing.sock cannot be used"):
        find(sources=default_sources(socket="missing.sock"), env="EXAMPLE_TOKEN")


def test_no_vault_home_goes_to_the_next_source(workdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    assert find(sources=default_sources(), env="EXAMPLE_TOKEN") == "t"
    error = not_found(sources=vault_sources())
    assert texts(error) == (f"vault: no folder vaults/{VAULT} in {workdir.resolve()} or a parent folder",)
    assert "To enrol" not in str(error)


def test_a_vault_home_that_does_not_open_goes_to_the_next_source(workdir: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    home = vault_in_workdir(workdir=workdir, enrol=False)
    monkeypatch.setenv("EXAMPLE_TOKEN", "t")
    assert find(sources=default_sources(), env="EXAMPLE_TOKEN") == "t"
    error = not_found(sources=vault_sources())
    assert texts(error)[0].startswith("vault: the vault home does not open: ")
    assert str(error).endswith(f"To enrol this clone, run this command in a terminal: creds --vault-home {home} enrol")


def test_an_unset_environment_variable_ends_the_search(workdir: Path) -> None:
    error = not_found(sources=default_sources(), env="EXAMPLE_TOKEN")
    assert texts(error)[-1] == "environment: EXAMPLE_TOKEN and EXAMPLE_TOKEN_FILE are not set or empty"


# -- the error text ------------------------------------------------------------------------------

def test_the_error_gives_the_reason_of_each_source_in_order(workdir: Path, start_daemon: StartDaemon) -> None:
    start_daemon(granted={})
    error = not_found(sources=default_sources(socket="creds.sock"), env="EXAMPLE_TOKEN")
    assert [reason.split(":")[0] for reason in texts(error)] == ["socket", "vault", "environment"]
    assert str(error).splitlines() == [
        f"no source gives the secret 'token' of the system '{SYSTEM}' in the vault '{VAULT}':",
        *(f"  {reason}" for reason in texts(error))]


def test_the_enrol_hint_appears_only_for_a_vault_home_that_does_not_open(workdir: Path) -> None:
    (workdir / "vaults" / VAULT).mkdir(parents=True)                 # a folder without vault.json
    error = not_found(sources=vault_sources())
    assert "holds no vault" in texts(error)[0] and "To enrol" not in str(error)
    (workdir / "vaults" / VAULT).rmdir()
    vault_in_workdir(workdir=workdir)                                 # opens: the system is unknown
    unknown = not_found(sources=vault_sources(), system=OTHER)
    assert "unknown system" in str(unknown) and "To enrol" not in str(unknown)


def test_no_error_message_holds_a_secret_value(workdir: Path, start_daemon: StartDaemon, tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"password": SECRET}})
    start_daemon(granted={(VAULT, SYSTEM): {"password": SECRET}})
    monkeypatch.setenv("EXAMPLE_TOKEN", SECRET)
    monkeypatch.setenv("EXAMPLE_TOKEN_FILE", str(tmp_path / "missing"))
    error = not_found(sources=default_sources(socket="creds.sock"), env="EXAMPLE_TOKEN")
    assert SECRET not in str(error) and all(SECRET not in reason for reason in texts(error))
    assert "both set" in texts(error)[2]
    damaged = f'{{"jsonrpc": "2.0", "id": 1, "result": {{"secrets": {{"token": "{SECRET}"}}, "x": "{SECRET}"}}}}\n'
    start_daemon(name="damaged.sock", answer=lambda request: damaged.encode())
    with pytest.raises(CredentialStoreError) as stopped:
        find(sources=default_sources(socket="damaged.sock"))
    assert SECRET not in str(stopped.value)


def test_each_reason_tells_its_source_and_its_kind(workdir: Path, start_daemon: StartDaemon) -> None:
    start_daemon(granted={(VAULT, OTHER): {"password": "p"}})
    error = not_found(sources=default_sources(socket="creds.sock"), env="EXAMPLE_TOKEN")
    assert [(r.source, r.kind) for r in error.reasons] == [
        ("socket", MissKind.NOT_GRANTED), ("vault", MissKind.ABSENT), ("environment", MissKind.MISSING)]
    assert all(isinstance(r, SourceMiss) for r in error.reasons)
    granted = not_found(sources=default_sources(socket="creds.sock"), system=OTHER)
    assert granted.reasons[0].kind is MissKind.MISSING
    no_env = not_found(sources=default_sources())
    assert [r.kind for r in no_env.reasons] == [MissKind.ABSENT, MissKind.ABSENT]
    assert [(r.source, r.kind) for r in not_found(sources=fake_sources()).reasons] == [("fake", MissKind.MISSING)]


def test_a_locked_vault_differs_from_a_missing_system(workdir: Path) -> None:
    vault_in_workdir(workdir=workdir, enrol=False)
    assert not_found(sources=vault_sources()).reasons[0].kind is MissKind.LOCKED
    other = make_vault(home=workdir / "other", systems={OTHER: {"token": "t"}})
    missing = not_found(sources=vault_sources(homes={VAULT: other}))
    assert missing.reasons[0].kind is MissKind.MISSING and missing.reasons[0].source == "vault"
    (workdir / "empty").mkdir()
    assert not_found(sources=vault_sources(homes={VAULT: workdir / "empty"})).reasons[0].kind is MissKind.ABSENT


# -- the sources ---------------------------------------------------------------------------------

def test_the_environment_source_reads_the_variable_or_the_file(workdir: Path, tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    file = tmp_path / "token"
    file.write_text("from-file\n", encoding="utf-8")
    monkeypatch.setenv("EXAMPLE_TOKEN", "from-env")
    monkeypatch.setenv("EXAMPLE_FILE_TOKEN_FILE", str(file))
    assert find(sources=[EnvSource()], env="EXAMPLE_TOKEN") == "from-env"
    assert find(sources=[EnvSource()], env="EXAMPLE_FILE_TOKEN") == "from-file"
    assert os.environ["EXAMPLE_TOKEN"] == "from-env" and os.environ["EXAMPLE_FILE_TOKEN_FILE"] == str(file)
    assert texts(not_found(sources=[EnvSource()])) == ("environment: no environment variable is given",)
    monkeypatch.setenv("EXAMPLE_MISSING_FILE", str(tmp_path / "missing"))
    assert "cannot be read" in texts(not_found(sources=[EnvSource()], env="EXAMPLE_MISSING"))[-1]


def test_the_fake_source_gives_its_values_and_refuses_a_secret_given_two_times() -> None:
    sources = fake_sources((SYSTEM, "token", "t1"), (SYSTEM, "user", "u1"))
    assert find(sources=sources) == "t1"
    assert dict(find_credential(sources=sources).secrets) == {"token": "t1", "user": "u1"}
    assert texts(not_found(sources=sources, key="x")) == ("fake: no value for the secret 'x' of the system 'Example API 01'",)
    assert not_found(sources=sources, vault="vault-other").reasons[0].kind is MissKind.MISSING
    with pytest.raises(CredentialStoreError, match="more than one time"):
        fake_sources((SYSTEM, "token", "a"), (SYSTEM, "token", "b"))


def test_the_vault_source_finds_the_vault_from_the_working_folder(workdir: Path) -> None:
    vault_in_workdir(workdir=workdir)
    (workdir / "deep" / "folder").mkdir(parents=True)
    os.chdir(workdir / "deep" / "folder")
    assert find(sources=vault_sources()) == "from-vault"


def test_the_vault_source_reads_no_variable_for_the_vault_home(workdir: Path, tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    vault_in_workdir(workdir=workdir)
    mounted = make_vault(home=tmp_path / "mounted", systems={SYSTEM: {"token": "from-mounted"}})
    monkeypatch.setenv("CREDS_VAULT_HOME", str(mounted))
    assert find(sources=vault_sources()) == "from-vault"


def test_the_vault_source_takes_the_homes(workdir: Path, tmp_path: Path) -> None:
    vault_in_workdir(workdir=workdir)
    other = make_vault(home=tmp_path / "other", systems={SYSTEM: {"token": "from-other"}})
    assert find(sources=vault_sources(homes={VAULT: other})) == "from-other"     # the homes replace the search
    error = not_found(sources=vault_sources(homes={VAULT: other}), vault="vault-other")
    assert [(r.source, r.kind) for r in error.reasons] == [("vault", MissKind.ABSENT)]
    assert texts(error) == ("vault: the vault vault-other is not configured",)
    missing = not_found(sources=vault_sources(homes={VAULT: tmp_path / "missing"}))
    assert missing.reasons[0].kind is MissKind.ABSENT and "is not a folder" in texts(missing)[0]


def test_the_recipient_selects_the_clone_key(workdir: Path) -> None:
    home = vault_in_workdir(workdir=workdir)
    assert find(sources=vault_sources(recipient="here")) == "from-vault"
    error = not_found(sources=vault_sources(recipient="other"))
    assert texts(error)[0].startswith("vault: the vault home does not open: ")
    assert str(error).endswith(f"creds --vault-home {home} enrol other")


def test_without_the_access_log_a_read_only_vault_home_works(workdir: Path) -> None:
    home = vault_in_workdir(workdir=workdir)
    home.chmod(0o555)
    try:
        sources = vault_sources(homes={VAULT: home}, access_log=False)
        assert find(sources=sources) == "from-vault"
        assert dict(find_credential(sources=sources).secrets) == {"token": "from-vault"}
    finally:
        home.chmod(0o755)
    assert not (home / "access.log").exists()
    find(sources=vault_sources())
    assert (home / "access.log").is_file()                               # the default writes the log


def test_the_vault_source_opens_each_vault_one_time_in_a_read(workdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"token": "t", "user": "u"}})
    opened: list[Path] = []
    real = vs.Store.open

    def open_(self: vs.Store) -> None:
        opened.append(self.home)
        real(self)

    monkeypatch.setattr(vs.Store, "open", open_)
    assert dict(find_credential(sources=vault_sources()).secrets) == {"token": "t", "user": "u"}
    assert len(opened) == 1


def test_get_credential_asks_the_socket_then_the_vault(workdir: Path, start_daemon: StartDaemon) -> None:
    make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"token": "t", "user": "u"}})
    start_daemon(granted={(VAULT, OTHER): {"password": "p"}})
    assert dict(find_credential(sources=default_sources(socket="creds.sock"), system=OTHER).secrets) == {"password": "p"}
    assert dict(find_credential(sources=default_sources(socket="creds.sock")).secrets) == {"token": "t", "user": "u"}
    with pytest.raises(SecretNotFoundError) as error:
        find_credential(sources=default_sources(), system=OTHER)
    assert texts(error.value)[-1] == "environment: the environment gives no whole credential"
    assert str(error.value).startswith(f"no source gives the system '{OTHER}' in the vault '{VAULT}':")


def test_get_credential_has_the_same_rules_of_the_search(workdir: Path, start_daemon: StartDaemon) -> None:
    home = vault_in_workdir(workdir=workdir, enrol=False)
    start_daemon(name="failed.sock", failed=frozenset({VAULT}))
    with pytest.raises(CredentialStoreError, match="-32002") as stopped:
        find_credential(sources=default_sources(socket="failed.sock"))
    assert not isinstance(stopped.value, SecretNotFoundError)
    with pytest.raises(SecretNotFoundError) as error:
        find_credential(sources=vault_sources())
    assert str(error.value).endswith(f"creds --vault-home {home} enrol")


def test_get_credential_gives_the_url_and_the_authority_information(workdir: Path, start_daemon: StartDaemon) -> None:
    home = make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"token": "t"}, OTHER: {"password": "p"}},
                      recipient="here", passphrase=PASSPHRASE)
    vs.Store(vault_home=home, passphrase=PASSPHRASE).set_system(SYSTEM, url="https://vault.example.com",
                                                               authority_info=["first", "second"])
    start_daemon(granted={(VAULT, SYSTEM): {"token": "s"}, (VAULT, OTHER): {"password": "q"}},
                 systems={(VAULT, SYSTEM): ("https://socket.example.com", ("socket",))})
    fake = FakeSource(secrets=[FakeSecret(vault=VAULT, system=SYSTEM, key="token", value="f"),
                               FakeSecret(vault=VAULT, system=OTHER, key="password", value="g")],
                      systems=[FakeSystem(vault=VAULT, system=SYSTEM, url="https://fake.example.com",
                                          authority_info=("fake",))])
    assert described(credential=find_credential(sources=vault_sources())) == \
        "https://vault.example.com ('first', 'second') {'token': 't'}"
    assert described(credential=find_credential(sources=default_sources(socket="creds.sock"))) == \
        "https://socket.example.com ('socket',) {'token': 's'}"
    assert described(credential=find_credential(sources=[fake])) == "https://fake.example.com ('fake',) {'token': 'f'}"
    assert [described(credential=find_credential(sources=sources, system=OTHER))
            for sources in (vault_sources(), default_sources(socket="creds.sock"), [fake])] == [
        "None () {'password': 'p'}", "None () {'password': 'q'}", "None () {'password': 'g'}"]


def test_a_fake_system_without_secrets_gives_an_empty_map_and_is_given_only_one_time() -> None:
    fake = FakeSource(secrets=[], systems=[FakeSystem(vault=VAULT, system=SYSTEM, url="https://fake.example.com")])
    assert described(credential=find_credential(sources=[fake])) == "https://fake.example.com () {}"
    with pytest.raises(SecretNotFoundError):
        find_credential(sources=[fake], system=OTHER)
    with pytest.raises(CredentialStoreError, match="more than one time"):
        FakeSource(secrets=[], systems=[FakeSystem(vault=VAULT, system=SYSTEM)] * 2)
    with pytest.raises(CredentialStoreError, match="must be a FakeSystem"):
        FakeSource(secrets=[], systems=[FakeSecret(vault=VAULT, system=SYSTEM, key="k", value="v")])  # type: ignore[list-item]
    with pytest.raises(CredentialStoreError, match="must be a tuple of texts"):
        FakeSource(secrets=[], systems=[FakeSystem(vault=VAULT, system=SYSTEM, authority_info=["a"])])  # type: ignore[arg-type]


def test_the_entry_id_is_the_id_of_the_vault(workdir: Path) -> None:
    home = vault_in_workdir(workdir=workdir)
    source = VaultSource(homes=None, recipient=None, access_log=True)
    found = source.entry_id(vault=VAULT, system=SYSTEM)
    assert found is not None and re.fullmatch(r"[0-9a-f]{32}", found) and SYSTEM not in found
    assert found == vs.Store(vault_home=home, recipient="here").entry_id(system=SYSTEM)
    assert source.entry_id(vault=VAULT, system=OTHER) not in (None, found)   # it does not tell if the system exists


def test_the_passphrase_resolves_the_entry_id(workdir: Path) -> None:
    home = make_vault(home=workdir / "vaults" / VAULT, systems={SYSTEM: {"token": "t"}}, recipient="here",
                      passphrase=PASSPHRASE)
    eid = VaultSource(homes=None, recipient=None, access_log=True).entry_id(vault=VAULT, system=SYSTEM)
    assert eid is not None and vs.Store(vault_home=home, passphrase=PASSPHRASE).get_system(system=eid).name == SYSTEM


def test_the_entry_id_is_none_when_the_vault_does_not_open(workdir: Path) -> None:
    vault_in_workdir(workdir=workdir, enrol=False)
    source = VaultSource(homes=None, recipient=None, access_log=True)
    assert source.entry_id(vault=VAULT, system=SYSTEM) is None                    # locked
    assert source.entry_id(vault="vault-other", system=SYSTEM) is None            # not found
    assert EnvSource().entry_id(vault=VAULT, system=SYSTEM) is None               # no vault entries


# -- the preload block ---------------------------------------------------------------------------

def test_the_block_keeps_each_value_and_removes_the_variables(workdir: Path, start_daemon: StartDaemon,
                                                              tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_vault(home=workdir / "vaults" / VAULT, systems={VAULT_ONLY: {"token": "from-vault"}})
    start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}})
    file = tmp_path / "password"
    file.write_text("from-file\n")
    monkeypatch.setenv("EXAMPLE_API_TOKEN", "from-env")
    monkeypatch.setenv("EXAMPLE_DB_PASSWORD_FILE", str(file))
    monkeypatch.setenv("OTHER", "x")
    cache: dict[SecretQuery, str] = {}
    with Preload(sources=default_sources(socket="creds.sock"), cache=cache) as preload:
        preload.read(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_API_TOKEN")
        preload.read(vault=VAULT, system=VAULT_ONLY, key="token")
        preload.read(vault=VAULT, system=OTHER, key="password", env="EXAMPLE_DB_PASSWORD")
        assert os.environ["EXAMPLE_API_TOKEN"] == "from-env"                 # removed only at the end
    assert cache == {SecretQuery(vault=VAULT, system=SYSTEM, key="token"): "from-socket",
                     SecretQuery(vault=VAULT, system=VAULT_ONLY, key="token"): "from-vault",
                     SecretQuery(vault=VAULT, system=OTHER, key="password"): "from-file"}
    assert "EXAMPLE_API_TOKEN" not in os.environ and "EXAMPLE_DB_PASSWORD_FILE" not in os.environ
    assert os.environ["OTHER"] == "x"


def test_the_block_keeps_one_read_open(workdir: Path, start_daemon: StartDaemon, monkeypatch: pytest.MonkeyPatch) -> None:
    make_vault(home=workdir / "vaults" / VAULT, systems={VAULT_ONLY: {"token": "t", "user": "u"}})
    daemon = start_daemon(granted={(VAULT, SYSTEM): {"token": "t", "user": "u"}, (VAULT, OTHER): {"password": "p"}})
    opened: list[Path] = []
    real = vs.Store.open

    def open_(self: vs.Store) -> None:
        opened.append(self.home)
        real(self)

    monkeypatch.setattr(vs.Store, "open", open_)
    with Preload(sources=default_sources(socket="creds.sock"), cache={}) as preload:
        assert opened == []                                                   # the vault opens at the first need
        for system, key in ((SYSTEM, "token"), (SYSTEM, "user"), (OTHER, "password"), (VAULT_ONLY, "token"),
                            (VAULT_ONLY, "user")):
            preload.read(vault=VAULT, system=system, key=key)
    assert daemon.connections == 1 and len(opened) == 1
    assert [r["params"] for r in daemon.requests] == [{"vault": VAULT, "entry": e} for e in (SYSTEM, OTHER, VAULT_ONLY)]


def test_a_failed_read_raises_at_once(workdir: Path, start_daemon: StartDaemon) -> None:
    start_daemon(failed=frozenset({"vault-failed"}))
    with Preload(sources=default_sources(socket="creds.sock"), cache={}) as preload:
        with pytest.raises(SecretNotFoundError) as error:
            preload.read(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_TOKEN")
        assert [(r.source, r.kind) for r in error.value.reasons] == [
            ("socket", MissKind.NOT_GRANTED), ("vault", MissKind.ABSENT), ("environment", MissKind.MISSING)]
        with pytest.raises(CredentialStoreError, match="-32002") as stopped:
            preload.read(vault="vault-failed", system=SYSTEM, key="token")
        assert not isinstance(stopped.value, SecretNotFoundError)
        with pytest.raises(CredentialStoreError, match="vault name"):
            preload.read(vault="../x", system=SYSTEM, key="token")


def test_an_exception_in_the_block_discards_each_value_and_removes_the_variables(
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_API_TOKEN", "t")
    cache: dict[SecretQuery, str] = {}
    with pytest.raises(RuntimeError, match="stop"):
        with Preload(sources=[EnvSource()], cache=cache) as preload:
            preload.read(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_API_TOKEN")
            assert cache != {}
            raise RuntimeError("stop")
    assert cache == {} and "EXAMPLE_API_TOKEN" not in os.environ


def test_the_variables_are_removed_also_without_an_environment_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_API_TOKEN", "t")
    cache: dict[SecretQuery, str] = {}
    with Preload(sources=fake_sources((SYSTEM, "token", "a")), cache=cache) as preload:
        preload.read(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_API_TOKEN")
    assert cache == {SecretQuery(vault=VAULT, system=SYSTEM, key="token"): "a"}
    assert "EXAMPLE_API_TOKEN" not in os.environ


def test_a_read_outside_the_block_raises() -> None:
    block = Preload(sources=fake_sources((SYSTEM, "token", "a")), cache={})
    with pytest.raises(CredentialStoreError, match="only inside the preload block"):
        block.read(vault=VAULT, system=SYSTEM, key="token")
    with block as preload:
        preload.read(vault=VAULT, system=SYSTEM, key="token")
    with pytest.raises(CredentialStoreError, match="only inside the preload block"):
        preload.read(vault=VAULT, system=SYSTEM, key="token")
    with pytest.raises(CredentialStoreError, match="only one time"):
        with block:
            pass


# -- the presets and the store: each scenario runs in a new process ------------------------------

def scenario_default_store() -> None:
    store = CredentialStoreFactory.default(socket="creds.sock")
    with store.preload() as preload:
        preload.read(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_API_TOKEN")
        preload.read(vault=VAULT, system=VAULT_ONLY, key="token", env="EXAMPLE_API_TOKEN")
        preload.read(vault=VAULT, system=OTHER, key="password", env="EXAMPLE_DB_PASSWORD")
    for system, key in ((SYSTEM, "token"), (VAULT_ONLY, "token"), (OTHER, "password")):
        show(lambda: store.get_secret(vault=VAULT, system=system, key=key))
    print("EXAMPLE_DB_PASSWORD" in os.environ, "EXAMPLE_DB_PASSWORD_FILE" in os.environ, os.environ["OTHER"])
    show(lambda: preload.read(vault=VAULT, system=SYSTEM, key="token"))
    show(lambda: store.preload())


def test_the_default_store_preloads_from_the_socket_the_vault_and_the_environment(
        workdir: Path, start_daemon: StartDaemon, tmp_path: Path) -> None:
    make_vault(home=workdir / "vaults" / VAULT, systems={VAULT_ONLY: {"token": "from-vault"}})
    start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}})
    env = {"EXAMPLE_API_TOKEN": "from-env-api", "EXAMPLE_DB_PASSWORD": "from-env", "OTHER": "x",
           "EXAMPLE_DB_PASSWORD_FILE": ""}
    assert in_new_process(scenario=scenario_default_store, cwd=workdir, env=env) == [
        "from-socket", "from-vault", "from-env", "False False x",
        "CredentialStoreError: read is possible only inside the preload block",
        "CredentialStoreError: a process has only one preload"]


def scenario_fresh_read() -> None:
    store = CredentialStoreFactory.default(socket="creds.sock")
    show(lambda: store.get_secret(vault=VAULT, system=SYSTEM, key="token"))
    show(lambda: store.get_secret(vault=VAULT, system=SYSTEM, key="token"))
    show(lambda: store.get_secret(vault=VAULT, system=OTHER, key="token"))


def test_get_secret_without_a_preload_reads_from_the_socket_and_the_vault_only(
        workdir: Path, start_daemon: StartDaemon) -> None:
    daemon = start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}})
    lines = in_new_process(scenario=scenario_fresh_read, cwd=workdir, env={"EXAMPLE_TOKEN": "from-env"})
    assert lines == ["from-socket", "from-socket", "SecretNotFoundError: socket not granted, vault absent"]
    assert daemon.connections == 3                                       # a fresh value is not kept


def scenario_credential_read() -> None:
    store = CredentialStoreFactory.default(socket="creds.sock")
    with store.preload() as preload:
        preload.read(vault=VAULT, system=SYSTEM, key="token")
    for _ in range(2):
        credential = store.get_credential(vault=VAULT, system=SYSTEM)
        print(isinstance(credential, Credential), described(credential=credential))
    show(lambda: setitem(credential.secrets, "token", "x"))


def setitem(target: object, key: str, value: str) -> None:
    """Set `target[key]`: the call raises TypeError for an immutable map."""
    try:
        target[key] = value  # type: ignore[index]
    except TypeError:
        print("immutable")


def test_get_credential_is_a_fresh_read_each_time(workdir: Path, start_daemon: StartDaemon) -> None:
    daemon = start_daemon(granted={(VAULT, SYSTEM): {"token": "from-socket"}},
                          systems={(VAULT, SYSTEM): ("https://api.example.com", ("a",))})
    lines = in_new_process(scenario=scenario_credential_read, cwd=workdir)
    assert lines == ["True https://api.example.com ('a',) {'token': 'from-socket'}"] * 2 + ["immutable", "None"]
    assert daemon.connections == 3                                       # the preload, then one read for each call


def scenario_socket_from_the_variable() -> None:
    show(lambda: CredentialStoreFactory.default().get_secret(vault=VAULT, system=SYSTEM, key="token"))


def scenario_socket_from_the_argument() -> None:
    show(lambda: CredentialStoreFactory.default(socket="b.sock").get_secret(vault=VAULT, system=SYSTEM, key="token"))


def test_the_socket_path_is_the_argument_else_the_variable(workdir: Path, start_daemon: StartDaemon) -> None:
    start_daemon(name="a.sock", granted={(VAULT, SYSTEM): {"token": "from-a"}})
    start_daemon(name="b.sock", granted={(VAULT, SYSTEM): {"token": "from-b"}})
    env = {"CREDS_TRANSPORT_SOCKET": "a.sock"}
    assert in_new_process(scenario=scenario_socket_from_the_variable, cwd=workdir, env=env) == ["from-a"]
    assert in_new_process(scenario=scenario_socket_from_the_argument, cwd=workdir, env=env) == ["from-b"]


def scenario_bad_vault_name() -> None:
    show(lambda: CredentialStoreFactory.vaults(homes=[VaultHome(name="../x", path=Path("other"))]))


def scenario_vault_given_two_times() -> None:
    show(lambda: CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=Path("other"))] * 2))


def scenario_bad_recipient() -> None:
    show(lambda: CredentialStoreFactory.vaults(recipient="../x"))


def test_the_vaults_preset_refuses_bad_arguments(workdir: Path) -> None:
    assert in_new_process(scenario=scenario_bad_vault_name, cwd=workdir) == [
        "CredentialStoreError: the vault name '../x' is not valid: use 1 to 64 letters, digits, '.', '_', '-'"]
    assert in_new_process(scenario=scenario_vault_given_two_times, cwd=workdir) == [
        "CredentialStoreError: the vault vault-example is given more than one time"]
    assert in_new_process(scenario=scenario_bad_recipient, cwd=workdir) == [
        "CredentialStoreError: the recipient name '../x' is not valid: use 1 to 64 letters, digits, '.', '_', '-'"]


def scenario_vaults_store() -> None:
    store = CredentialStoreFactory.vaults(homes=[VaultHome(name=VAULT, path=Path("other"))], recipient="here",
                                          access_log=False)
    show(lambda: store.get_secret(vault=VAULT, system=SYSTEM, key="token"))
    show(lambda: store.get_secret(vault="vault-other", system=SYSTEM, key="token"))
    show(lambda: described(credential=store.get_credential(vault=VAULT, system=SYSTEM)))
    show(lambda: store.entry_id(vault=VAULT, system=SYSTEM) is not None)
    show(lambda: store.entry_id(vault="vault-other", system=SYSTEM))
    show(lambda: store.entry_id(vault="../x", system=SYSTEM))
    with store.preload() as preload:
        preload.read(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_TOKEN")
    show(lambda: store.get_secret(vault=VAULT, system=SYSTEM, key="token"))


def test_the_vaults_store_has_only_the_vault_source(workdir: Path) -> None:
    vault_in_workdir(workdir=workdir)
    other = make_vault(home=workdir / "other", systems={SYSTEM: {"token": "from-other", "user": "u"}},
                       recipient="here")
    lines = in_new_process(scenario=scenario_vaults_store, cwd=workdir,
                           env={"EXAMPLE_TOKEN": "from-env", "CREDS_TRANSPORT_SOCKET": "creds.sock"})
    assert lines == [
        "from-other", "SecretNotFoundError: vault absent", "None () {'token': 'from-other', 'user': 'u'}", "True", "None",
        "None", "from-other"]
    assert not (other / "access.log").exists()


def scenario_fake_store() -> None:
    store = CredentialStoreFactory.fake(secrets=[FakeSecret(vault=VAULT, system=SYSTEM, key="token", value="t1")])
    show(lambda: store.get_secret(vault=VAULT, system=SYSTEM, key="token"))
    show(lambda: store.get_secret(vault=VAULT, system=SYSTEM, key="user"))
    show(lambda: described(credential=store.get_credential(vault=VAULT, system=SYSTEM)))
    show(lambda: store.entry_id(vault=VAULT, system=SYSTEM))
    with store.preload() as preload:
        preload.read(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_TOKEN")
        show(lambda: preload.read(vault=VAULT, system=SYSTEM, key="user", env="EXAMPLE_TOKEN"))
    show(lambda: store.get_secret(vault=VAULT, system=SYSTEM, key="token"))
    print("EXAMPLE_TOKEN" in os.environ)


def test_the_fake_store_has_only_the_fake_source(workdir: Path) -> None:
    assert in_new_process(scenario=scenario_fake_store, cwd=workdir, env={"EXAMPLE_TOKEN": "from-env"}) == [
        "t1", "SecretNotFoundError: fake missing", "None () {'token': 't1'}", "None", "SecretNotFoundError: fake missing",
        "t1", "False"]


def scenario_second_store() -> None:
    CredentialStoreFactory.fake(secrets=[])
    show(lambda: CredentialStoreFactory.fake(secrets=[]))
    show(lambda: CredentialStoreFactory.default())
    show(lambda: CredentialStoreFactory.vaults())


def test_a_process_has_one_store(workdir: Path) -> None:
    assert in_new_process(scenario=scenario_second_store, cwd=workdir) == [
        "CredentialStoreError: a process has only one credential store"] * 3


def scenario_failed_vaults_call() -> None:
    show(lambda: CredentialStoreFactory.vaults(recipient="../x"))
    show(lambda: CredentialStoreFactory.vaults())


def scenario_failed_fake_call() -> None:
    show(lambda: CredentialStoreFactory.fake(secrets=[FakeSecret(vault=VAULT, system=SYSTEM, key="token", value="a")] * 2))
    show(lambda: CredentialStoreFactory.default())


def test_a_preset_call_that_raises_uses_up_the_store(workdir: Path) -> None:
    second = "CredentialStoreError: a process has only one credential store"
    [vaults_error, vaults_second] = in_new_process(scenario=scenario_failed_vaults_call, cwd=workdir)
    assert vaults_error.startswith("CredentialStoreError: the recipient name") and vaults_second == second
    [fake_error, fake_second] = in_new_process(scenario=scenario_failed_fake_call, cwd=workdir)
    assert fake_error.startswith("CredentialStoreError: the fake secret") and fake_second == second


def scenario_preload_after_a_failed_preload() -> None:
    store = CredentialStoreFactory.default()
    try:
        with store.preload() as preload:
            preload.read(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_TOKEN")
    except SecretNotFoundError:
        print("failed")
    show(lambda: store.preload())


def test_a_process_has_one_preload_also_after_a_failed_one(workdir: Path) -> None:
    assert in_new_process(scenario=scenario_preload_after_a_failed_preload, cwd=workdir) == [
        "failed", "CredentialStoreError: a process has only one preload"]


def scenario_exception_in_the_block() -> None:
    store = CredentialStoreFactory.default()
    try:
        with store.preload() as preload:
            preload.read(vault=VAULT, system=SYSTEM, key="token", env="EXAMPLE_TOKEN")
            show(lambda: store.get_secret(vault=VAULT, system=SYSTEM, key="token"))
            raise RuntimeError("stop")
    except RuntimeError as error:
        print(error)
    show(lambda: store.get_secret(vault=VAULT, system=SYSTEM, key="token"))
    print("EXAMPLE_TOKEN" in os.environ, "EXAMPLE_TOKEN_FILE" in os.environ)


def test_an_exception_in_the_block_discards_each_kept_value(workdir: Path, tmp_path: Path) -> None:
    file = tmp_path / "token"
    file.write_text("from-file\n")
    lines = in_new_process(scenario=scenario_exception_in_the_block, cwd=workdir,
                           env={"EXAMPLE_TOKEN_FILE": str(file)})
    assert lines == ["from-file", "stop", "SecretNotFoundError: vault absent", "False False"]


def scenario_access_log() -> None:
    CredentialStoreFactory.default().get_secret(vault=VAULT, system=SYSTEM, key="token")


def test_the_vault_source_writes_the_access_log_with_the_caller(workdir: Path) -> None:
    home = vault_in_workdir(workdir=workdir)
    in_new_process(scenario=scenario_access_log, cwd=workdir)
    line = (home / "access.log").read_text().splitlines()[-1].split("\t")
    assert line[1:3] == [VAULT, "get_secret"] and line[4] == '"test_credential_store.py"'
    assert len(line) == 5 and "token" not in line and SYSTEM not in line


# -- maya_creds.testing ---------------------------------------------------------------------------

def test_the_test_vault_opens_with_its_clone_key(tmp_path: Path) -> None:
    home = make_vault(home=tmp_path / "vault-example", systems={SYSTEM: {"token": "t", "user": "u"}},
                      recipient="ci-runner")
    assert (home / "clone.ci-runner.key").is_file() and not (home / "access.log").exists()
    assert dict(find_credential(sources=vault_sources(homes={VAULT: home}, recipient="ci-runner")).secrets) == {"token": "t", "user": "u"}
    locked = make_vault(home=tmp_path / "locked", systems={SYSTEM: {"token": "t"}}, recipient=None)
    assert not list(locked.glob("clone.*.key"))
    with pytest.raises(CredentialStoreError, match="cannot be made"):
        make_vault(home=home, systems={})                               # a vault exists there already
