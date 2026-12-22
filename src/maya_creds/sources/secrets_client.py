"""The client of the secrets protocol (secrets.openrpc.json): JSON-RPC 2.0 over a Unix stream socket.

Each request and each response is one JSON object in UTF-8 on one line, ended by LF. The client
sends the next request only after the response of the previous request.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from types import MappingProxyType
from typing import BinaryIO

from maya_creds.errors import CredentialStoreError
from maya_creds.records import Credential

TIMEOUT_S = 10.0                  # the time limit of each socket operation
RESPONSE_MAX = 1024 * 1024        # the largest response line in bytes
NOT_GRANTED = -32001
FAILED = -32002
INVALID_PARAMS = -32602
_ERRORS = {FAILED: "failed", INVALID_PARAMS: "invalid params", -32700: "parse error",
           -32600: "invalid request", -32601: "method not found"}


class SecretsClient:
    """One connection to the socket. Connect at the first request. close() ends the connection."""

    def __init__(self, path: Path, timeout_s: float = TIMEOUT_S, response_max: int = RESPONSE_MAX) -> None:
        self._path = path
        self._timeout_s = timeout_s
        self._response_max = response_max
        self._conn: socket.socket | None = None
        self._lines: BinaryIO | None = None
        self._next_id = 1

    def _connect(self) -> tuple[socket.socket, BinaryIO]:
        if self._conn is None or self._lines is None:
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                conn.settimeout(self._timeout_s)
                conn.connect(str(self._path))
            except OSError as exc:
                conn.close()
                raise CredentialStoreError(
                    f"the socket {self._path} cannot be used: {exc.strerror or type(exc).__name__}") from None
            self._conn, self._lines = conn, conn.makefile("rb")
        return self._conn, self._lines

    def get(self, vault: str, entry: str) -> Credential | None:
        """The system `entry` in `vault`, or None if the daemon gives "not granted"."""
        request_id = self._next_id
        self._next_id += 1
        request = {"jsonrpc": "2.0", "id": request_id, "method": "secrets.get",
                   "params": {"vault": vault, "entry": entry}}
        try:
            conn, lines = self._connect()
            conn.sendall(json.dumps(request).encode() + b"\n")
            line = lines.readline(self._response_max + 1)
        except OSError as exc:
            self.close()
            raise CredentialStoreError(
                f"the socket {self._path} cannot be used: {exc.strerror or type(exc).__name__}") from None
        try:
            return self._result(line, request_id)
        except CredentialStoreError:
            self.close()
            raise

    def _damaged(self, what: str) -> CredentialStoreError:
        return CredentialStoreError(f"the socket {self._path} gave a damaged response: {what}")

    def _result(self, line: bytes, request_id: int) -> Credential | None:
        if len(line) > self._response_max:
            raise self._damaged(f"the response is larger than {self._response_max} bytes")
        if not line.endswith(b"\n"):
            raise self._damaged("no complete line")
        try:
            response: object = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise self._damaged("not JSON") from None
        if not isinstance(response, dict) or response.get("jsonrpc") != "2.0":
            raise self._damaged("not a JSON-RPC 2.0 response")
        if response.get("id") != request_id or isinstance(response.get("id"), bool):
            raise self._damaged("the id is not the id of the request")
        if ("error" in response) == ("result" in response):
            raise self._damaged("give either result or error")
        if "error" in response:
            self._raise_error(response["error"])
            return None
        result = response["result"]
        if not isinstance(result, dict) or set(result) != {"url", "authority_info", "secrets"}:
            raise self._damaged("the result is not an object with only 'url', 'authority_info' and 'secrets'")
        url = result["url"]
        if url is not None and not isinstance(url, str):
            raise self._damaged("'url' is not a string or null")
        info = result["authority_info"]
        if not isinstance(info, list) or not all(isinstance(i, str) for i in info):
            raise self._damaged("'authority_info' is not an array of strings")
        secrets = result["secrets"]
        if not isinstance(secrets, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                    for k, v in secrets.items()):
            raise self._damaged("'secrets' is not an object of strings")
        return Credential(url=url or None, authority_info=tuple(str(i) for i in info),
                          secrets=MappingProxyType({str(k): str(v) for k, v in secrets.items()}))

    def _raise_error(self, error: object) -> None:
        """Raise the error of the response. Return only for "not granted"."""
        if not isinstance(error, dict) or not isinstance(error.get("code"), int) or isinstance(error.get("code"), bool):
            raise self._damaged("the error has no integer code")
        code = error["code"]
        if code == NOT_GRANTED:
            return
        raise CredentialStoreError(f"the socket {self._path} gave the error {code} ({_ERRORS.get(code, 'unknown')})")

    def close(self) -> None:
        if self._lines is not None:
            self._lines.close()
        if self._conn is not None:
            self._conn.close()
        self._conn, self._lines = None, None
