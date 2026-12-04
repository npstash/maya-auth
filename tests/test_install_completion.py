"""Tests of install-completion.sh, with a copy of the script and a home folder in tmp_path."""
import os
import shlex
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

SCRIPT: Path = Path(__file__).resolve().parents[1] / "install-completion.sh"
MANUAL: str = '#!/usr/bin/env bash\nexec "/old/maya/tools/auth/run.sh" "$@"\n'

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="bash script")


def executable(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def make_tool(folder: Path, argcomplete: bool = True) -> Path:
    """A tool folder with a run.sh that prints its arguments."""
    executable(folder / "run.sh", '#!/usr/bin/env bash\nprintf "%s|" "$0" "$@"\n')
    # -S: no site-packages, thus no argcomplete.
    flags = "" if argcomplete else " -I -S"
    executable(folder / ".venv/bin/python", f'#!/usr/bin/env bash\nexec {shlex.quote(sys.executable)}{flags} "$@"\n')
    shutil.copy(SCRIPT, folder)
    return folder


def install(tool: Path, home: Path, on_path: bool = True) -> subprocess.CompletedProcess[str]:
    home.mkdir(exist_ok=True)
    env = {"HOME": str(home), "PATH": os.defpath + (f":{home}/.local/bin" if on_path else "")}
    return subprocess.run(["bash", str(tool / SCRIPT.name)], env=env, capture_output=True, text=True)


def command(home: Path) -> Path:
    return home / ".local/bin/auth"


def completion(home: Path) -> Path:
    return home / ".local/share/bash-completion/completions/auth"


def test_install_again_from_another_location(tmp_path: Path) -> None:
    home = tmp_path / "home"
    for name in ("first", "a b'$c"):
        tool = make_tool(tmp_path / name / "tools/auth")
        result = install(tool, home)
        assert result.returncode == 0 and result.stderr == ""
        out = subprocess.run([command(home), "x y", "z"], capture_output=True, text=True, check=True).stdout
        assert out == f"{tool}/run.sh|x y|z|"
    subprocess.run(["bash", "-n", str(completion(home))], check=True)
    assert "-F _python_argcomplete auth" in completion(home).read_text()
    assert [p.name for p in command(home).parent.iterdir()] == ["auth"]     # no temporary file


def test_replaces_the_manual_installation(tmp_path: Path) -> None:
    home, tool = tmp_path / "home", make_tool(tmp_path / "tool")
    executable(command(home), MANUAL)
    executable(completion(home), "complete -F _python_argcomplete auth\n")
    assert install(tool, home).returncode == 0
    assert str(tool) in command(home).read_text()


@pytest.mark.parametrize("target", [command, completion])
def test_keeps_an_unrelated_file(tmp_path: Path, target: Callable[[Path], Path]) -> None:
    home, tool = tmp_path / "home", make_tool(tmp_path / "tool")
    executable(target(home), "other\n")
    result = install(tool, home)
    assert result.returncode == 1 and str(target(home)) in result.stderr
    assert target(home).read_text() == "other\n"
    assert command(home).exists() == (target is command)                   # it wrote nothing


def test_keeps_a_symlink(tmp_path: Path) -> None:
    home, tool = tmp_path / "home", make_tool(tmp_path / "tool")
    command(home).parent.mkdir(parents=True)
    command(home).symlink_to(tmp_path / "missing")
    assert install(tool, home).returncode == 1 and command(home).is_symlink()


def test_warns_and_prints_the_fixes(tmp_path: Path) -> None:
    home, tool = tmp_path / "home", make_tool(tmp_path / "tool", argcomplete=False)
    result = install(tool, home, on_path=False)
    assert result.returncode == 0 and command(home).exists() and not completion(home).exists()
    assert f"{tool}/.venv/bin/python -m pip install" in result.stderr
    assert 'export PATH="$HOME/.local/bin:$PATH"' in result.stderr
