"""Tests of the packages: the wheel of the library, its metadata, the CLI and the text of the library and its documents."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import maya_creds

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = re.compile(r"vaultkeeper|\.sock\b", re.IGNORECASE)


def project() -> dict[str, object]:
    data: dict[str, object] = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    return data


def test_the_version_and_the_dependencies_match() -> None:
    meta = project()
    assert meta["name"] == "maya-creds" and meta["version"] == maya_creds.__version__ == "0.0.6"
    pins = [line.strip() for line in (ROOT / "requirements.txt").read_text().splitlines()
            if line.strip() and not line.startswith("#")]
    assert meta["dependencies"] == pins


def test_the_wheel_holds_only_the_library(tmp_path: Path) -> None:
    source = tmp_path / "project"
    shutil.copytree(ROOT, source, ignore=shutil.ignore_patterns(".venv", ".local_assets", ".git", "build", "*.egg-info"))
    subprocess.run([sys.executable, "-m", "pip", "wheel", "--quiet", "--no-deps", "--no-build-isolation",
                    "-w", str(tmp_path / "dist"), str(source)], check=True, cwd=tmp_path, capture_output=True)
    [wheel] = (tmp_path / "dist").glob("maya_creds-0.0.6-*.whl")
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
    for name in ("maya_creds/__init__.py", "maya_creds/py.typed", "maya_creds/vault/store.py", "maya_creds/testing.py",
                 "maya_creds/sources/secrets_client.py"):
        assert name in names, name
    assert all(n.startswith(("maya_creds/", "maya_creds-0.0.6.dist-info/")) for n in names), names
    assert not any("templates" in n or n.endswith("/cli.py") or "maya_creds_cli" in n for n in names), names
    assert "maya_creds-0.0.6.dist-info/entry_points.txt" not in names


def test_the_library_does_not_import_the_cli() -> None:
    found = [str(p.relative_to(ROOT)) for p in (ROOT / "src" / "maya_creds").rglob("*.py")
             if "maya_creds_cli" in p.read_text()]
    assert found == []
    code = "import sys, maya_creds, maya_creds.factory, maya_creds.sources.vault_source; " \
           "print('maya_creds_cli' in sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, check=True)
    assert done.stdout.strip() == "False"


def test_the_cli_runs_as_a_module() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    done = subprocess.run([sys.executable, "-m", "maya_creds_cli", "--help"], capture_output=True, text=True, env=env)
    assert done.returncode == 0 and done.stdout.startswith("usage: creds ")


def test_the_library_and_its_documents_do_not_name_the_daemon() -> None:
    files = [p for p in (ROOT / "src").rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    files += [ROOT / "README.md", *(ROOT / "docs").glob("*.md")]
    found = [f"{p.relative_to(ROOT)}: {m.group(0)}" for p in files
             for m in FORBIDDEN.finditer(p.read_text(encoding="utf-8", errors="replace"))]
    assert found == []
