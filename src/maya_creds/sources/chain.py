"""The search over the sources: a chain of responsibility. Each handler asks its source, else its successor."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import TypeVar

from maya_creds.errors import SecretNotFoundError, SourceMiss
from maya_creds.records import Credential
from maya_creds.sources.base import CredentialQuery, Lookup, Miss, SecretQuery, Source

T = TypeVar("T")


class _Handler:
    """One link of the chain: one lookup and its successor."""

    def __init__(self, lookup: Lookup, successor: _Handler | None) -> None:
        self._lookup = lookup
        self._successor = successor

    def handle(self, ask: Callable[[Lookup], T | Miss], misses: list[tuple[str, Miss]]) -> T | None:
        """The result of the first source that gives it, else None. `misses` gets the Miss of each source."""
        found = ask(self._lookup)
        if not isinstance(found, Miss):
            return found
        misses.append((self._lookup.name, found))
        return self._successor.handle(ask=ask, misses=misses) if self._successor is not None else None


def not_found(what: str, misses: Sequence[tuple[str, Miss]]) -> SecretNotFoundError:
    """The error of a search without a result: the reason of each source, and the enrol hint if there is one."""
    reasons = tuple(SourceMiss(source=name, kind=miss.kind, text=miss.reason) for name, miss in misses)
    hints = [miss.enrol_hint for _, miss in misses if miss.enrol_hint]
    message = f"no source gives {what}:" + "".join(f"\n  {reason}" for reason in reasons)
    if hints:
        message += f"\nTo enrol this clone, run this command in a terminal: {hints[0]}"
    return SecretNotFoundError(message=message, reasons=reasons)


class SourceChain:
    """The chain of one read: one lookup for each source, in the order of the sources."""

    def __init__(self, sources: Sequence[Source]) -> None:
        self._lookups: list[Lookup] = [source.lookup() for source in sources]
        head: _Handler | None = None
        for lookup in reversed(self._lookups):
            head = _Handler(lookup=lookup, successor=head)
        self._head = head

    def _search(self, ask: Callable[[Lookup], T | Miss], what: str) -> T:
        misses: list[tuple[str, Miss]] = []
        found = self._head.handle(ask=ask, misses=misses) if self._head is not None else None
        if found is not None:
            return found
        raise not_found(what=what, misses=misses)

    def find(self, query: SecretQuery) -> str:
        """The value of the secret. If no source gives it, raise SecretNotFoundError with each reason."""
        return self._search(ask=lambda lookup: lookup.find(query=query),
                            what=f"the secret {query.key!r} of the system {query.system!r} in the vault {query.vault!r}")

    def find_credential(self, query: CredentialQuery) -> Credential:
        """The system with its url, its authority information and each secret. If no source gives it, raise SecretNotFoundError with each reason."""
        return self._search(ask=lambda lookup: lookup.find_credential(query=query),
                            what=f"the system {query.system!r} in the vault {query.vault!r}")

    def close(self) -> None:
        for lookup in self._lookups:
            lookup.close()
