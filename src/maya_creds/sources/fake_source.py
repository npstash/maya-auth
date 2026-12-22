"""The fake source: fixed values for tests."""

from __future__ import annotations

from collections.abc import Sequence
from types import MappingProxyType

from maya_creds.errors import CredentialStoreError, MissKind
from maya_creds.records import Credential, FakeSecret, FakeSystem
from maya_creds.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source


def _same(secret: FakeSecret, vault: str, system: str, key: str) -> bool:
    return secret.vault == vault and secret.system == system and secret.key == key


class _FakeLookup(Lookup):
    name = "fake"

    def __init__(self, secrets: Sequence[FakeSecret], systems: Sequence[FakeSystem]) -> None:
        self._secrets = secrets
        self._systems = systems

    def find(self, query: SecretQuery) -> str | Miss:
        value = next((s.value for s in self._secrets
                      if _same(secret=s, vault=query.vault, system=query.system, key=query.key)), "")
        if not value:
            return Miss(kind=MissKind.MISSING, reason=f"no value for the secret {query.key!r} of the system {query.system!r}")
        return value

    def find_credential(self, query: CredentialQuery) -> Credential | Miss:
        found = {s.key: s.value for s in self._secrets if s.vault == query.vault and s.system == query.system and s.value}
        system = next((s for s in self._systems if s.vault == query.vault and s.system == query.system), None)
        if not found and system is None:
            return Miss(kind=MissKind.MISSING, reason=f"no value for the system {query.system!r}")
        return Credential(url=system.url if system is not None else None,
                          authority_info=system.authority_info if system is not None else (),
                          secrets=MappingProxyType(found))


class FakeSource(Source):
    """Gives the values of fixed secrets and the url and the authority information of fixed systems.

    Two secrets with the same vault, system and key are an error. Two systems with the same vault and
    system are an error. A system without a FakeSystem has no url and no authority information.
    """

    def __init__(self, secrets: Sequence[FakeSecret], systems: Sequence[FakeSystem] = ()) -> None:
        checked: list[FakeSecret] = []
        for secret in secrets:
            if not isinstance(secret, FakeSecret):
                raise CredentialStoreError(f"a fake secret must be a FakeSecret, not {type(secret).__name__}")
            if any(_same(secret=s, vault=secret.vault, system=secret.system, key=secret.key) for s in checked):
                raise CredentialStoreError(f"the fake secret {secret.key!r} of the system {secret.system!r} "
                                           f"in the vault {secret.vault!r} is given more than one time")
            checked.append(secret)
        known: list[FakeSystem] = []
        for system in systems:
            if not isinstance(system, FakeSystem):
                raise CredentialStoreError(f"a fake system must be a FakeSystem, not {type(system).__name__}")
            if not isinstance(system.authority_info, tuple) or not all(isinstance(i, str) for i in system.authority_info):
                raise CredentialStoreError(f"the authority information of the fake system {system.system!r} "
                                           "must be a tuple of texts")
            if any(s.vault == system.vault and s.system == system.system for s in known):
                raise CredentialStoreError(f"the fake system {system.system!r} in the vault {system.vault!r} "
                                           "is given more than one time")
            known.append(system)
        self._secrets = tuple(checked)
        self._systems = tuple(known)

    def lookup(self) -> Lookup:
        return _FakeLookup(secrets=self._secrets, systems=self._systems)
