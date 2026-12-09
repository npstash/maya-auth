"""The fake source: fixed values for tests."""

from __future__ import annotations

from collections.abc import Mapping

from maya_auth.errors import MissKind
from maya_auth.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source


class _FakeLookup(Lookup):
    name = "fake"

    def __init__(self, values: Mapping[tuple[str, str], str]) -> None:
        self._values = values

    def find(self, query: SecretQuery) -> str | Miss:
        value = self._values.get((query.system, query.key))
        if not value:
            return Miss(MissKind.MISSING, f"no value for the secret {query.key!r} of the system {query.system!r}")
        return value

    def find_credential(self, query: CredentialQuery) -> Mapping[str, str] | Miss:
        found = {key: value for (system, key), value in self._values.items() if system == query.system and value}
        if not found:
            return Miss(MissKind.MISSING, f"no value for the system {query.system!r}")
        return found


class FakeSource(Source):
    """Gives the values of a fixed map: (system, key) -> value. It ignores the vault name."""

    def __init__(self, values: Mapping[tuple[str, str], str]) -> None:
        self._values = dict(values)

    def lookup(self) -> Lookup:
        return _FakeLookup(self._values)
