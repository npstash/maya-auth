"""Tests of packaging/build-deb.sh: build the package into .local_assets/ and check the .deb."""
from __future__ import annotations

import io
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT: Path = Path(__file__).resolve().parent.parent
PACKAGING: Path = ROOT / "packaging"
VERSION: str = (PACKAGING / "VERSION").read_text().strip()
WHEEL_URL: str = (f"https://github.com/npstash/maya-creds/releases/download/maya-creds-v{VERSION}/"
                  f"maya_creds-{VERSION}-py3-none-any.whl")
CLI_FILES: list[str] = sorted(str(p.relative_to(ROOT / "src")) for p in (ROOT / "src" / "maya_creds_cli").rglob("*")
                              if p.is_file() and "__pycache__" not in p.parts and p.suffix not in (".pyc", ".pyo"))

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="dpkg-deb and bash")


@pytest.fixture(scope="module")
def deb(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The .deb that build-deb.sh writes into a folder below .local_assets/."""
    out = tmp_path_factory.mktemp("deb")
    env = {**os.environ, "PYTHON": sys.executable}
    subprocess.run(["bash", str(PACKAGING / "build-deb.sh"), str(out)], check=True, env=env, capture_output=True)
    return out / f"maya-creds_{VERSION}_all.deb"


def members(archive: bytes) -> dict[str, tarfile.TarInfo]:
    """The members of a tar archive, by the path without the leading './'."""
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        return {m.name.removeprefix("./").rstrip("/"): m for m in tar.getmembers() if m.name not in (".", "./")}


def read(archive: bytes, name: str) -> str:
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        member = tar.extractfile("./" + name)
        if member is None:
            raise FileNotFoundError(name)
        return member.read().decode()


def fsys(deb: Path) -> bytes:
    return subprocess.run(["dpkg-deb", "--fsys-tarfile", str(deb)], check=True, capture_output=True).stdout


def ctrl(deb: Path) -> bytes:
    return subprocess.run(["dpkg-deb", "--ctrl-tarfile", str(deb)], check=True, capture_output=True).stdout


def regular(entries: dict[str, tarfile.TarInfo]) -> Iterator[tuple[str, tarfile.TarInfo]]:
    return ((n, m) for n, m in entries.items() if m.isfile())


def test_the_versions_match() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert VERSION == pyproject


def test_the_control_fields(deb: Path) -> None:
    fields = ["Package", "Version", "Architecture", "Maintainer", "Depends"]
    done = subprocess.run(["dpkg-deb", "--field", str(deb), *fields], check=True, capture_output=True, text=True)
    assert done.stdout.splitlines() == [
        "Package: maya-creds",
        f"Version: {VERSION}",
        "Architecture: all",
        "Maintainer: npstash <45963326+npstash@users.noreply.github.com>",
        "Depends: python3 (>= 3.12), python3 (<< 3.15), python3-venv",
    ]


def test_the_file_list(deb: Path) -> None:
    files = sorted(n for n, _ in regular(members(fsys(deb))))
    expected = sorted(["opt/maya-creds/requirements.txt", "usr/bin/creds", "usr/share/bash-completion/completions/creds",
                       *(f"opt/maya-creds/src/{f}" for f in CLI_FILES)])
    assert files == expected
    assert "maya_creds_cli/templates/.githooks/pre-commit" in CLI_FILES        # hidden files are in the list


def test_the_owners_and_the_modes(deb: Path) -> None:
    entries = members(fsys(deb)) | {f"DEBIAN/{n}": m for n, m in members(ctrl(deb)).items()}
    executable = {"usr/bin/creds", "DEBIAN/postinst", "DEBIAN/postrm",
                  "opt/maya-creds/src/maya_creds_cli/templates/setup.sh",
                  "opt/maya-creds/src/maya_creds_cli/templates/.githooks/pre-commit"}
    for name, m in entries.items():
        assert (m.uid, m.gid, m.uname, m.gname) == (0, 0, "root", "root"), name
        assert m.mode & 0o022 == 0, name                                     # not writable by group or others
        expected = 0o755 if m.isdir() or name in executable else 0o644
        assert m.mode == expected, f"{name}: {oct(m.mode)}"


def test_the_wrapper(deb: Path) -> None:
    text = read(fsys(deb), "usr/bin/creds")
    assert text.startswith("#!/bin/sh\n")
    assert ('PYTHONPATH=/opt/maya-creds/src exec /opt/maya-creds/.venv/bin/python -P -B -m maya_creds_cli "$@"\n'
            in text)


def test_the_requirements_pin_the_wheel_of_the_same_release(deb: Path) -> None:
    lines = [line for line in read(fsys(deb), "opt/maya-creds/requirements.txt").splitlines()
             if line and not line.startswith("#")]
    # The wheel declares each third-party import of the CLI, thus pip resolves the rest from its metadata.
    assert lines == [f"maya-creds @ {WHEEL_URL}"]


def test_the_wheel_declares_the_imports_of_the_cli() -> None:
    direct = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    declared = {re.split(r"[<>=!~ ]", d)[0].lower() for d in direct}
    imports = {m.group(1) for p in (ROOT / "src" / "maya_creds_cli").rglob("*.py")
               for m in re.finditer(r"^\s*(?:import|from)\s+(\w+)", p.read_text(), re.MULTILINE)}
    third_party = imports - set(sys.stdlib_module_names) - {"maya_creds", "maya_creds_cli", "__future__"}
    assert third_party <= declared, third_party - declared


def test_the_completion(deb: Path) -> None:
    text = read(fsys(deb), "usr/share/bash-completion/completions/creds")
    assert "_python_argcomplete" in text and " creds" in text


def test_the_scripts_are_valid_shell(deb: Path) -> None:
    for name in ("usr/bin/creds",):
        subprocess.run(["sh", "-n", "-c", read(fsys(deb), name)], check=True)
    for name in ("postinst", "postrm"):
        subprocess.run(["sh", "-n", "-c", read(ctrl(deb), name)], check=True)
    subprocess.run(["bash", "-n", "-c", read(fsys(deb), "usr/share/bash-completion/completions/creds")], check=True)
