"""Tests of the search of `vaults/<name>` from a start folder upwards."""
from __future__ import annotations

from pathlib import Path

import pytest

from helpers import isolate  # noqa: F401 - fixture
from maya_creds.vault import search


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "vaults" / "vault-example").mkdir(parents=True)
    (tmp_path / "vaults" / "vault-top").mkdir()
    (tmp_path / "project" / "vaults" / "vault-example").mkdir(parents=True)
    (tmp_path / "project" / "src").mkdir()
    return tmp_path


def test_the_search_finds_the_nearest_vaults_folder(tree: Path) -> None:
    start = tree / "project" / "src"
    assert search.find_home(start=start, vault="vault-example") == (tree / "project" / "vaults" / "vault-example").resolve()
    assert search.find_home(start=start, vault="vault-top") == (tree / "vaults" / "vault-top").resolve()
    assert search.find_home(start=start, vault="vault-other") is None
    assert search.not_found(start=start, vault="vault-other") == \
        f"no folder vaults/vault-other in {start.resolve()} or a parent folder"
    assert {"vault-example", "vault-top"} <= set(search.known_vaults(start=start))


def test_the_search_ignores_a_file(tmp_path: Path) -> None:
    (tmp_path / "vaults").mkdir()
    (tmp_path / "vaults" / "vault-example").write_text("x")
    assert search.find_home(start=tmp_path, vault="vault-example") is None
