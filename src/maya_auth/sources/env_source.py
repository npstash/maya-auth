"""The environment source: the variable `env`, or the file that `<env>_FILE` gives."""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping, MutableMapping
from pathlib import Path

from maya_auth.errors import MissKind
from maya_auth.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source

FILE_SUFFIX = "_FILE"


class _EnvLookup(Lookup):
    name = "environment"

    def __init__(self, environ: MutableMapping[str, str]) -> None:
        self._environ = environ

    def find(self, query: SecretQuery) -> str | Miss:
        variable = query.env
        if not variable:
            return Miss(MissKind.ABSENT, "no environment variable is given")
        value = self._environ.get(variable)
        file = self._environ.get(variable + FILE_SUFFIX)
        if value and file:
            return Miss(MissKind.MISSING, f"{variable} and {variable}{FILE_SUFFIX} are both set: set only one")
        if file:
            try:
                value = Path(file).read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError) as exc:
                reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
                return Miss(MissKind.MISSING, f"the file of {variable}{FILE_SUFFIX} cannot be read: {reason}")
        if not value:
            return Miss(MissKind.MISSING, f"{variable} and {variable}{FILE_SUFFIX} are not set or empty")
        return value

    def find_credential(self, query: CredentialQuery) -> Mapping[str, str] | Miss:
        return Miss(MissKind.ABSENT, "the environment gives no whole credential")


class EnvSource(Source):
    """Reads the secrets from environment variables. `environ` is os.environ by default."""

    def __init__(self, environ: MutableMapping[str, str] | None = None) -> None:
        self._environ = environ

    def _mapping(self) -> MutableMapping[str, str]:
        return os.environ if self._environ is None else self._environ

    def lookup(self) -> Lookup:
        return _EnvLookup(self._mapping())

    def release(self, queries: Iterable[SecretQuery]) -> None:
        environ = self._mapping()
        for query in queries:
            if query.env:
                environ.pop(query.env, None)
                environ.pop(query.env + FILE_SUFFIX, None)
