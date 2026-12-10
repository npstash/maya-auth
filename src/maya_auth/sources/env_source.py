"""The environment source: the variable `env`, or the file that `<env>_FILE` gives."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from maya_auth.errors import MissKind
from maya_auth.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source

FILE_SUFFIX = "_FILE"


def read_variable(variable: str) -> str | Miss:
    """The value of `variable` in the process environment, or of the file that `<variable>_FILE` gives."""
    value = os.environ.get(variable)
    file = os.environ.get(variable + FILE_SUFFIX)
    if value and file:
        return Miss(kind=MissKind.MISSING, reason=f"{variable} and {variable}{FILE_SUFFIX} are both set: set only one")
    if file:
        try:
            value = Path(file).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
            return Miss(kind=MissKind.MISSING, reason=f"the file of {variable}{FILE_SUFFIX} cannot be read: {reason}")
    if not value:
        return Miss(kind=MissKind.MISSING, reason=f"{variable} and {variable}{FILE_SUFFIX} are not set or empty")
    return value


class _EnvLookup(Lookup):
    name = "environment"

    def find(self, query: SecretQuery) -> str | Miss:
        if not query.env:
            return Miss(kind=MissKind.ABSENT, reason="no environment variable is given")
        return read_variable(variable=query.env)

    def find_credential(self, query: CredentialQuery) -> Mapping[str, str] | Miss:
        return Miss(kind=MissKind.ABSENT, reason="the environment gives no whole credential")


class EnvSource(Source):
    """Reads the secrets from the variables of the process environment."""

    name = _EnvLookup.name

    def lookup(self) -> Lookup:
        return _EnvLookup()

    def read(self, env: str) -> str | Miss:
        """The value of the variable `env`, or a Miss."""
        return read_variable(variable=env)

    def release(self, env: str) -> None:
        os.environ.pop(env, None)
        os.environ.pop(env + FILE_SUFFIX, None)
