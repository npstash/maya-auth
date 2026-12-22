"""The facts about a clone: recipients/<name>.inf and the generated recipient names."""

from __future__ import annotations

import configparser
import io
import ipaddress
import platform
import re
import socket
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from maya_creds.vault import gitcmd
from maya_creds.vault.model import write

ID_LIMIT = 30                         # generated names: computer-user, without auto- and the date
CONTAINER_MARKERS = ("/.dockerenv", "/run/.containerenv")   # Docker, Podman


def root_repo(home: Path) -> Path | None:
    """The top superproject of the repository that holds `home`; the vault home if it is the root."""
    top = gitcmd.output(home, "rev-parse", "--show-toplevel")
    while top:
        parent = gitcmd.output(Path(top), "rev-parse", "--show-superproject-working-tree")
        if not parent:
            return Path(top)
        top = parent
    return None


def repo_url(root: Path) -> str | None:
    """The URL of origin, else of the first remote; without credentials. None if there is no remote."""
    remotes = (gitcmd.output(root, "remote") or "").split()
    if not remotes:
        return None
    url = gitcmd.output(root, "remote", "get-url", "origin" if "origin" in remotes else remotes[0])
    if not url:
        return None
    return re.sub(pattern=r"^([a-z][a-z0-9+.-]*://)[^/@]*@", repl=r"\1", string=url, flags=re.I)


def user_name() -> str | None:
    """The OS user name, without environment variables (getpass.getuser() reads them). None if it is not known."""
    try:
        if sys.platform == "win32":
            from os import getlogin   # GetUserNameW
            return getlogin()
        from os import getuid
        from pwd import getpwuid
        return getpwuid(getuid()).pw_name
    except (OSError, KeyError, ImportError):
        return None


def ip_addresses() -> list[str]:
    """The addresses of the outbound routes and of the host name; no loopback. No packet is sent."""
    found = set()
    for family, probe in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((probe, 9))   # a UDP connect only selects the route
                found.add(s.getsockname()[0])
        except OSError:
            pass
    try:
        found.update(info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None))
    except OSError:
        pass
    addresses = []
    for a in found:
        try:
            ip = ipaddress.ip_address(a.split("%")[0])
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_unspecified or ip.is_link_local):
            addresses.append(ip)
    return [str(ip) for ip in sorted(addresses, key=lambda ip: (ip.version, ip))]


def machine_id() -> str | None:
    """A stable ID of the OS installation: /etc/machine-id, else the MachineGuid of Windows; else None."""
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            value = Path(path).read_text(errors="replace").strip()
        except OSError:
            continue
        if value:
            return value
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                return str(winreg.QueryValueEx(key, "MachineGuid")[0])
        except OSError:
            return None
    return None


def os_info() -> dict[str, str]:
    """uname, the Linux distribution and WSL, if detected."""
    u = platform.uname()
    info = {"os": u.system, "os_release": u.release, "os_version": u.version, "machine": u.machine,
            "platform": platform.platform()}
    if u.system == "Linux":
        try:
            release = platform.freedesktop_os_release()
        except OSError:
            release = {}
        info |= {"distro": release.get("PRETTY_NAME") or release.get("NAME", ""),
                 "distro_id": release.get("ID", ""), "distro_version": release.get("VERSION_ID", "")}
        try:
            kernel = Path("/proc/version").read_text(errors="replace")
        except OSError:
            kernel = u.release
        if "microsoft" in kernel.lower():
            info["wsl"] = "WSL2" if "wsl2" in kernel.lower() or "microsoft-standard" in kernel.lower() else "WSL1"
    return info


def clone_info(home: Path) -> dict[str, str]:
    """The facts about this clone that recipients/<name>.inf records. Empty values are dropped."""
    root = root_repo(home=home)
    url = repo_url(root=root) if root else None
    info: dict[str, str | None] = {
        "computer": socket.gethostname(), "machine_id": machine_id(), "user": user_name(), **os_info(),
        "ip_addresses": ", ".join(ip_addresses()), "clone_path": str(root) if root else None, "repository": url}
    return {k: v for k, v in info.items() if v}


def fit(fields: list[str], limit: int) -> list[str]:
    """Cut the longest fields first, so that the fields and the '-' between them fit in limit."""
    budget = limit - (len(fields) - 1)
    cap = max(map(len, fields), default=0)
    while cap > 0 and sum(min(len(f), cap) for f in fields) > budget:
        cap -= 1
    return [f[:cap] for f in fields if f[:cap]]


def auto_name(info: dict[str, str], taken: Callable[[str], bool]) -> str:
    """auto-<computer>-<user>-<yyyymmdd>[-N], for a clone that enrols with no user input.

    The name has no part of the vault or the repository: one provider entry serves the key files
    of this recipient in each vault. Only the identification fields count for ID_LIMIT.
    taken(name) tells a name that is used in this vault."""
    fields = [re.sub(r"[^a-z0-9._]", "", v.lower()) for v in (info.get("computer", ""), info.get("user", ""))]
    base = "-".join(["auto", *fit([f for f in fields if f], ID_LIMIT), f"{datetime.now(timezone.utc):%Y%m%d}"])
    name, n = base, 1
    while taken(name):
        n += 1
        name = f"{base}-{n}"
    return name


class _CaseParser(configparser.ConfigParser):
    """A parser that keeps the case of the keys."""

    def optionxform(self, optionstr: str) -> str:
        return optionstr


def read_info(path: Path) -> dict[str, str]:
    """The fields of a recipients/<name>.inf file, or {} if it is missing or not readable."""
    parser = _CaseParser(interpolation=None)
    try:
        parser.read_string(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, configparser.Error):
        return {}
    return dict(parser["clone"]) if parser.has_section("clone") else {}


def write_info(path: Path, info: dict[str, str]) -> None:
    parser = _CaseParser(interpolation=None)
    parser["clone"] = {k: v.replace("\n", " ") for k, v in info.items()}
    buffer = io.StringIO()
    parser.write(buffer)
    write(path, buffer.getvalue().rstrip("\n").encode() + b"\n")
