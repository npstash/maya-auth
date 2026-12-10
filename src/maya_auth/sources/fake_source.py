"""The fake source: fixed values for tests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from maya_auth.errors import CredentialStoreError, MissKind
from maya_auth.records import FakeSecret
from maya_auth.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source


def _same(secret: FakeSecret, vault: str, system: str, key: str) -> bool:
    return secret.vault == vault and secret.system == system and secret.key == key


class _FakeLookup(Lookup):
    name = "fake"

    def __init__(self, secrets: Sequence[FakeSecret]) -> None:
        self._secrets = secrets

    def find(self, query: SecretQuery) -> str | Miss:
        value = next((s.value for s in self._secrets
                      if _same(secret=s, vault=query.vault, system=query.system, key=query.key)), "")
        if not value:
            return Miss(kind=MissKind.MISSING, reason=f"no value for the secret {query.key!r} of the system {query.system!r}")
        return value

    def find_credential(self, query: CredentialQuery) -> Mapping[str, str] | Miss:
        found = {s.key: s.value for s in self._secrets if s.vault == query.vault and s.system == query.system and s.value}
        if not found:
            return Miss(kind=MissKind.MISSING, reason=f"no value for the system {query.system!r}")
        return found


class FakeSource(Source):
    """Gives the values of fixed secrets. Two secrets with the same vault, system and key are an error."""

    def __init__(self, secrets: Sequence[FakeSecret]) -> None:
        checked: list[FakeSecret] = []
        for secret in secrets:
            if not isinstance(secret, FakeSecret):
                raise CredentialStoreError(f"a fake secret must be a FakeSecret, not {type(secret).__name__}")
            if any(_same(secret=s, vault=secret.vault, system=secret.system, key=secret.key) for s in checked):
                raise CredentialStoreError(f"the fake secret {secret.key!r} of the system {secret.system!r} "
                                           f"in the vault {secret.vault!r} is given more than one time")
            checked.append(secret)
        self._secrets = tuple(checked)

    def lookup(self) -> Lookup:
        return _FakeLookup(secrets=self._secrets)
