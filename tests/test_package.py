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

import maya_auth

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = re.compile(r"vaultkeeper|\.sock\b", re.IGNORECASE)


def project() -> dict[str, object]:
    data: dict[str, object] = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    return data


def test_the_version_and_the_dependencies_match() -> None:
    meta = project()
    assert meta["name"] == "maya-auth" and meta["version"] == maya_auth.__version__ == "1.0.1"
    pins = [line.strip() for line in (ROOT / "requirements.txt").read_text().splitlines()
            if line.strip() and not line.startswith("#")]
    assert meta["dependencies"] == pins


def test_the_wheel_holds_only_the_library(tmp_path: Path) -> None:
    source = tmp_path / "project"
    shutil.copytree(ROOT, source, ignore=shutil.ignore_patterns(".venv", ".local_assets", ".git", "build", "*.egg-info"))
    subprocess.run([sys.executable, "-m", "pip", "wheel", "--quiet", "--no-deps", "--no-build-isolation",
                    "-w", str(tmp_path / "dist"), str(source)], check=True, cwd=tmp_path, capture_output=True)
    [wheel] = (tmp_path / "dist").glob("maya_auth-1.0.1-*.whl")
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
    for name in ("maya_auth/__init__.py", "maya_auth/py.typed", "maya_auth/vault/store.py", "maya_auth/testing.py",
                 "maya_auth/sources/secrets_client.py"):
        assert name in names, name
    assert all(n.startswith(("maya_auth/", "maya_auth-1.0.1.dist-info/")) for n in names), names
    assert not any("templates" in n or n.endswith("/cli.py") or "maya_auth_cli" in n for n in names), names
    assert "maya_auth-1.0.1.dist-info/entry_points.txt" not in names


def test_the_library_does_not_import_the_cli() -> None:
    found = [str(p.relative_to(ROOT)) for p in (ROOT / "src" / "maya_auth").rglob("*.py")
             if "maya_auth_cli" in p.read_text()]
    assert found == []
    code = "import sys, maya_auth, maya_auth.builder, maya_auth.sources.vault_source; " \
           "print('maya_auth_cli' in sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, check=True)
    assert done.stdout.strip() == "False"


def test_the_cli_runs_as_a_module() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    done = subprocess.run([sys.executable, "-m", "maya_auth_cli", "--help"], capture_output=True, text=True, env=env)
    assert done.returncode == 0 and done.stdout.startswith("usage: auth ")


def test_the_library_and_its_documents_do_not_name_the_daemon() -> None:
    files = [p for p in (ROOT / "src").rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    files += [ROOT / "README.md", *(ROOT / "docs").glob("*.md")]
    found = [f"{p.relative_to(ROOT)}: {m.group(0)}" for p in files
             for m in FORBIDDEN.finditer(p.read_text(encoding="utf-8", errors="replace"))]
    assert found == []
