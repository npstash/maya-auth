"""A credential daemon for the tests, made from secrets.openrpc.json.

It serves JSON-RPC 2.0 on a Unix socket: one JSON object on each line. It answers the method
secrets.get with the parameters vault and entry. A connection can send more requests.
"""
from __future__ import annotations

import json
import re
import socket
import threading
from collections.abc import Callable, Mapping
from pathlib import Path

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
Answer = Callable[[dict[str, object]], bytes | None]


class DaemonDouble:
    """Serves each connection on a thread, until close().

    `granted`: (vault, entry) -> secrets. `systems`: (vault, entry) -> url and authority information; a granted
    entry without it gives the url null and no authority information. `failed`: the vaults that give -32002.
    `answer`: if it gives bytes for a request, the daemon sends them as they are.
    """

    def __init__(self, path: Path, granted: Mapping[tuple[str, str], Mapping[str, str]] | None = None,
                 failed: frozenset[str] = frozenset(), answer: Answer | None = None,
                 systems: Mapping[tuple[str, str], tuple[str | None, tuple[str, ...]]] | None = None) -> None:
        self.requests: list[dict[str, object]] = []
        self.connections = 0
        self._granted = dict(granted or {})
        self._systems = dict(systems or {})
        self._failed = failed
        self._answer = answer
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(str(path))
        self._server.listen(4)
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn, conn.makefile("rb") as lines:
            for line in lines:
                try:
                    request = json.loads(line)
                except json.JSONDecodeError:
                    conn.sendall(self._error(None, -32700, "parse error"))
                    return
                if not isinstance(request, dict):
                    conn.sendall(self._error(None, -32600, "invalid request"))
                    continue
                self.requests.append(request)
                raw = self._answer(request) if self._answer is not None else None
                conn.sendall(raw if raw is not None else self._respond(request))

    @staticmethod
    def _error(request_id: object, code: int, message: str) -> bytes:
        return json.dumps({"jsonrpc": "2.0", "id": request_id,
                           "error": {"code": code, "message": message}}).encode() + b"\n"

    def _respond(self, request: dict[str, object]) -> bytes:
        request_id = request.get("id")
        if request.get("jsonrpc") != "2.0" or "id" not in request:
            return self._error(request_id, -32600, "invalid request")
        if request.get("method") != "secrets.get":
            return self._error(request_id, -32601, "method not found")
        params = request.get("params")
        if not isinstance(params, dict) or set(params) != {"vault", "entry"}:
            return self._error(request_id, -32602, "invalid params")
        vault, entry = params["vault"], params["entry"]
        if not isinstance(vault, str) or not NAME.fullmatch(vault) or not isinstance(entry, str) \
                or not 1 <= len(entry) <= 256:
            return self._error(request_id, -32602, "invalid params")
        if vault in self._failed:
            return self._error(request_id, -32002, "failed")
        secrets = self._granted.get((vault, entry))
        if secrets is None:
            return self._error(request_id, -32001, "not granted")
        url, info = self._systems.get((vault, entry), (None, ()))
        return json.dumps({"jsonrpc": "2.0", "id": request_id,
                           "result": {"url": url, "authority_info": list(info), "secrets": dict(secrets)}}).encode() + b"\n"

    def close(self) -> None:
        self._server.close()
