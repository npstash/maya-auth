"""push-enrol: commit and push the recipient files and the submodule pointers above them."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from maya_creds.vault import gitcmd
from maya_creds.vault.errors import CredentialError

RECIPIENT_FILE = re.compile(r"^(.+)\.(pub|inf|master\.enc)$")


@dataclass
class PushStep:
    """One commit and push of push-enrol."""
    repo: Path
    branch: str
    upstream: str
    paths: list[str]
    message: str


def repo_name(url: str) -> str:
    """The name of a repository from its URL: '../vault-example.git' gives 'vault-example'."""
    name = url.strip().rstrip("/").replace(":", "/").rsplit("/", 1)[-1]
    return name[:-len(".git")] if name.endswith(".git") else name


def submodules(root: Path) -> dict[str, str]:
    """Repository name -> path of each submodule in root/.gitmodules."""
    file = root / ".gitmodules"
    if not file.is_file():
        return {}
    entries: list[dict[str, str]] = []
    for line in file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("["):
            entries.append({})
        elif entries and "=" in line:
            key, value = line.split("=", 1)
            entries[-1][key.strip()] = value.strip()
    return {repo_name(e["url"]): e["path"] for e in entries if "url" in e and "path" in e}


def roots(start: Path) -> Iterator[Path]:
    """Each folder with .git from `start` upwards: the root of `start`, then the root above it, and so on."""
    folder = start.resolve()
    for candidate in (folder, *folder.parents):
        if (candidate / ".git").exists():
            yield candidate


def status(repo: Path, *args: str) -> list[tuple[str, str]]:
    """(XY, path) of each entry of `git status --porcelain -z`."""
    tokens = gitcmd.run(repo, "status", "--porcelain", "-z", *args).split("\0")
    entries, i = [], 0
    while i < len(tokens):
        if tokens[i]:
            entries.append((tokens[i][:2], tokens[i][3:]))
            if tokens[i][0] in "RC":
                i += 1      # the next token is the old path of a rename or copy
        i += 1
    return entries


def walk_roots(start: Path) -> list[Path]:
    """The git repositories from `start` upwards. The walk stops at a repository that does not
    hold the one before it as a submodule."""
    found: list[Path] = []
    for root in roots(start):
        if found and found[-1].relative_to(root).as_posix() not in submodules(root).values():
            break
        found.append(root)
    return found


def new_recipient_files(vault: Path) -> list[str]:
    """The untracked and changed files in recipients/ of the vault; no deleted files."""
    return sorted(path for xy, path in status(vault, "--untracked-files=all", "--", "recipients")
                  if "D" not in xy and RECIPIENT_FILE.match(Path(path).name))


def behind(repo: Path) -> int:
    return int(gitcmd.run(repo, "rev-list", "--count", "HEAD..@{u}").strip())


def push_enrol_plan(start: Path | str | None = None) -> list[PushStep]:
    """The commits of push-enrol, innermost repository first.

    Each vault-* submodule of the repositories from `start` (default: the working folder)
    upwards gives a commit of its new recipient files. Each repository on the walk gives a
    commit of the pointers of the submodules that get a commit. Nothing is changed.
    """
    walk = walk_roots(Path(start) if start is not None else Path.cwd())
    commits: dict[Path, tuple[list[str], str]] = {}
    names: dict[Path, list[str]] = {}
    for root in walk:
        for name, rel in submodules(root).items():
            vault = (root / rel).resolve()
            if name.startswith("vault-") and vault not in commits and (vault / ".git").exists():
                files = new_recipient_files(vault)
                if files:
                    names[vault] = sorted({m[1] for m in (RECIPIENT_FILE.match(Path(f).name) for f in files) if m})
                    commits[vault] = (files, "Enrol " + ", ".join(names[vault]))
    for root in walk:
        moved = [(name, rel, (root / rel).resolve()) for name, rel in submodules(root).items()]
        moved = [(name, rel, path) for name, rel, path in moved if path in commits and path != root]
        if moved and root not in commits:
            names[root] = sorted({n for _, _, path in moved for n in names[path]})
            commits[root] = ([rel for _, rel, _ in moved],
                             f"Point {', '.join(name for name, _, _ in moved)} to the enrolment of "
                             + ", ".join(names[root]))
    steps = []
    for repo, (paths, message) in commits.items():
        branch = gitcmd.output(repo, "symbolic-ref", "-q", "--short", "HEAD")
        if not branch:
            raise CredentialError(f"{repo} has a detached HEAD: check out a branch first")
        upstream = gitcmd.output(repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
        if not upstream:
            raise CredentialError(f"the branch {branch} in {repo} has no upstream branch")
        gitcmd.run(repo, "fetch", "-q")
        others = [path for _, path in status(repo, "--untracked-files=no") if path not in paths]
        if behind(repo) and others:
            raise CredentialError(f"{repo} is behind {upstream} and has other changes: pull first")
        steps.append(PushStep(repo, branch, upstream, paths, message))
    return steps


def push_enrol(steps: list[PushStep]) -> None:
    """Commit and push each step. Only the paths of a step go into its commit."""
    for s in steps:
        gitcmd.run(s.repo, "add", "--", *s.paths)
        gitcmd.run(s.repo, "commit", "-q", "-m", s.message, "--", *s.paths)
        if behind(s.repo):
            try:
                gitcmd.run(s.repo, "pull", "-q", "--rebase")
            except CredentialError as exc:
                gitcmd.output(s.repo, "rebase", "--abort")
                raise CredentialError(f"{exc}\nthe commit in {s.repo} is not pushed: "
                                      f"rebase it on {s.upstream}, then run push-enrol again") from None
        gitcmd.run(s.repo, "push", "-q")
