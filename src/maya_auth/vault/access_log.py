"""The access log of the vault home: one line for each secret given out, key operation and failed open."""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from types import FrameType

from maya_auth.vault.keyfiles import ensure_ignored
from maya_auth.vault.model import LOG, write

PACKAGE = Path(__file__).resolve().parents[1]   # the folder of maya_auth
CLI = False   # the CLI sets it: then the caller is the parent process, not a Python frame
SHELLS = re.compile(r"(ba|da|z|k|fi)?sh|python[0-9.]*|node|pwsh|perl|ruby")
WITH_VALUE = {"--init-file", "--rcfile", "-o", "-O", "-W", "-X", "-m"}   # options that take the next argument
LOG_HEADER = "\t".join(["time", "event", "vault", "system", "secrets", "method", "caller"])


def caller() -> str:
    """The file name of the caller. No path, arguments or function."""
    if not CLI:
        frame: FrameType | None = sys._getframe(1)
        while frame is not None and PACKAGE in Path(frame.f_code.co_filename).resolve().parents:
            frame = frame.f_back
        return Path(frame.f_code.co_filename).name if frame is not None else Path(sys.argv[0]).name
    if sys.platform == "win32":
        return Path(sys.argv[0]).name
    try:
        ppid = Path("/proc/self/stat").read_text().rpartition(")")[2].split()[1]
        args = [a for a in Path(f"/proc/{ppid}/cmdline").read_bytes().decode(errors="replace").split("\0") if a]
    except (OSError, IndexError):
        return Path(sys.argv[0]).name
    if not args:
        return "?"
    exe = Path(args[0].lstrip("-")).name
    if SHELLS.fullmatch(exe) and "-c" not in args:
        rest = iter(args[1:])
        for a in rest:
            if a in WITH_VALUE:
                next(rest, None)       # e.g. bash --init-file <file> of an interactive terminal
            elif not a.startswith("-"):
                return Path(a).name
    return exe


def log(home: Path, event: str, system: str = "", secrets: Iterable[str] = (), method: str = "") -> None:
    """Write one tab-separated line. The system and the caller are in quotes: they can hold spaces.

    The system column holds the entry ID, never the name, or a recipient name. The vault
    column is always "main": it stays for the format of existing logs."""
    def clean(s: str) -> str:
        return re.sub(r"[\t\r\n\"]", " ", s)

    line = "\t".join([datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), event, "main",
                      f'"{clean(system)}"', clean(",".join(secrets)), method, f'"{clean(caller())}"'])
    path = home / LOG
    try:
        if not path.exists():
            ensure_ignored(home)
        old = path.read_text(encoding="utf-8") if path.exists() else ""
        if not old.startswith(LOG_HEADER + "\n"):   # a new log, or one from before the header
            write(path, (LOG_HEADER + "\n" + old).encode())
        with path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError as exc:
        print(f"warning: cannot write {path}: {exc}", file=sys.stderr)
