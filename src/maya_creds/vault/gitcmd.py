"""Run git commands."""

from __future__ import annotations

import subprocess
from pathlib import Path

from maya_creds.vault.errors import CredentialError


def output(cwd: Path, *args: str) -> str | None:
    """The output of a git command without the outer white space, or None if git or the command fails."""
    try:
        done = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def run(cwd: Path, *args: str) -> str:
    """The output of a git command. A failure is a CredentialError."""
    done = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True)
    if done.returncode != 0:
        raise CredentialError(f"git {' '.join(args)} in {cwd}: {(done.stderr or done.stdout).strip()}")
    return done.stdout
