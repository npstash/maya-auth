"""Tests of the vault locator."""
from __future__ import annotations

from pathlib import Path

import pytest

from helpers import isolate  # noqa: F401 - fixture
from maya_auth import CredentialStoreError, VaultLocator
from maya_auth.locator import FixedLocator, SearchLocator, default_locator, make_locator


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "vaults" / "vault-example").mkdir(parents=True)
    (tmp_path / "vaults" / "vault-top").mkdir()
    (tmp_path / "project" / "vaults" / "vault-example").mkdir(parents=True)
    (tmp_path / "project" / "src").mkdir()
    return tmp_path


def test_the_search_finds_the_nearest_vaults_folder(tree: Path) -> None:
    locator = SearchLocator(tree / "project" / "src")
    assert locator.locate("vault-example") == (tree / "project" / "vaults" / "vault-example").resolve()
    assert locator.locate("vault-top") == (tree / "vaults" / "vault-top").resolve()
    assert locator.locate("vault-other") is None
    assert locator.missing("vault-other") == f"no folder vaults/vault-other in {(tree / 'project' / 'src').resolve()} " \
                                             "or a parent folder"
    assert {"vault-example", "vault-top"} <= set(locator.known())


def test_a_file_is_not_a_vault_home(tmp_path: Path) -> None:
    (tmp_path / "vaults").mkdir()
    (tmp_path / "vaults" / "vault-example").write_text("x")
    assert SearchLocator(tmp_path).locate("vault-example") is None


def test_the_fixed_locator_gives_one_home_for_each_name(tmp_path: Path) -> None:
    locator = FixedLocator(tmp_path)
    assert locator.locate("vault-example") == locator.locate("vault-other") == tmp_path
    assert FixedLocator(tmp_path / "missing").locate("vault-example") is None


def test_the_default_locator_reads_no_variable(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUTH_VAULT_HOME", str(tree / "project"))
    locator = default_locator(start=tree)
    assert isinstance(locator, SearchLocator)
    assert locator.locate("vault-example") == (tree / "vaults" / "vault-example").resolve()


def test_the_default_start_is_the_working_folder(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tree / "project")
    assert default_locator().locate("vault-example") == (tree / "project" / "vaults" / "vault-example").resolve()


def test_the_argument_selects_the_locator(tree: Path) -> None:
    class Custom(VaultLocator):
        def locate(self, vault: str) -> Path | None:
            return None

    custom = Custom()
    assert make_locator(custom) is custom
    assert custom.missing("vault-x") == "no vault home of vault-x is found"
    assert make_locator(tree).locate("vault-any") == tree
    assert make_locator(str(tree)).locate("vault-any") == tree
    assert isinstance(make_locator(None), SearchLocator)
    with pytest.raises(CredentialStoreError, match="empty"):
        make_locator("")
