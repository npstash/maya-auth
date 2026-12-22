"""Tests of the client of secrets.openrpc.json against a daemon made from the same document."""
from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from daemon_double import DaemonDouble
from helpers import daemons, isolate, workdir  # noqa: F401 - fixtures
from maya_creds import Credential, CredentialStoreError
from maya_creds.sources.secrets_client import RESPONSE_MAX, TIMEOUT_S, SecretsClient

ROOT = Path(__file__).resolve().parent.parent
VAULT = "vault-example"
SYSTEM = "Example API 01"
SOCKET = Path("creds.sock")
EMPTY = b'{"url": null, "authority_info": [], "secrets": {}}'


@pytest.fixture
def client(workdir: Path) -> Iterator[SecretsClient]:
    found = SecretsClient(SOCKET)
    yield found
    found.close()


def serve(daemons: list[DaemonDouble], **granted: dict[str, str]) -> DaemonDouble:
    daemon = DaemonDouble(SOCKET, {(VAULT, entry.replace("_", " ")): secrets for entry, secrets in granted.items()})
    daemons.append(daemon)
    return daemon


def answer_with(daemons: list[DaemonDouble], raw: bytes) -> None:
    daemons.append(DaemonDouble(SOCKET, answer=lambda request: raw))


def test_the_spec_has_the_method_and_the_error_codes_of_the_client() -> None:
    spec = json.loads((ROOT / "secrets.openrpc.json").read_text())
    [method] = spec["methods"]
    assert method["name"] == "secrets.get" and method["paramStructure"] == "by-name"
    assert [p["name"] for p in method["params"]] == ["vault", "entry"]
    assert method["result"]["schema"]["required"] == ["url", "authority_info", "secrets"]
    assert spec["info"]["version"] == "0.0.2"
    codes = {name: error["code"] for name, error in spec["components"]["errors"].items()}
    assert codes == {"NotGranted": -32001, "Failed": -32002, "InvalidParams": -32602}


def test_a_request_is_one_json_rpc_line_with_the_parameters_by_name(daemons: list[DaemonDouble],
                                                                    client: SecretsClient) -> None:
    daemon = serve(daemons, Example_API_01={"token": "t", "user": "u"})
    for _ in range(2):
        found = client.get(VAULT, SYSTEM)
        assert found is not None and dict(found.secrets) == {"token": "t", "user": "u"}
        assert found.url is None and found.authority_info == ()
    assert daemon.requests == [
        {"jsonrpc": "2.0", "id": 1, "method": "secrets.get", "params": {"vault": VAULT, "entry": SYSTEM}},
        {"jsonrpc": "2.0", "id": 2, "method": "secrets.get", "params": {"vault": VAULT, "entry": SYSTEM}}]
    assert daemon.connections == 1                         # more requests on one connection


def test_the_result_gives_the_url_and_the_authority_information(daemons: list[DaemonDouble],
                                                                client: SecretsClient) -> None:
    daemons.append(DaemonDouble(SOCKET, {(VAULT, SYSTEM): {"token": "s3cr3t-01"}},
                                systems={(VAULT, SYSTEM): ("https://api.example.com", ("first", "second"))}))
    found = client.get(VAULT, SYSTEM)
    assert isinstance(found, Credential)
    assert (found.url, found.authority_info, dict(found.secrets)) == ("https://api.example.com", ("first", "second"),
                                                                       {"token": "s3cr3t-01"})
    assert "s3cr3t-01" not in repr(found)


def test_not_granted_gives_none(daemons: list[DaemonDouble], client: SecretsClient) -> None:
    serve(daemons)
    assert client.get(VAULT, SYSTEM) is None


@pytest.mark.parametrize("code, text", [(-32002, "failed"), (-32602, "invalid params"),
                                        (-32601, "method not found"), (-32000, "unknown")])
def test_other_errors_stop(daemons: list[DaemonDouble], client: SecretsClient, code: int, text: str) -> None:
    answer_with(daemons, json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": "m"}}).encode() + b"\n")
    with pytest.raises(CredentialStoreError, match=f"gave the error {code} \\({text}\\)"):
        client.get(VAULT, SYSTEM)


def test_invalid_params_of_the_daemon(daemons: list[DaemonDouble], client: SecretsClient) -> None:
    serve(daemons)
    with pytest.raises(CredentialStoreError, match="-32602"):
        client.get("../x", SYSTEM)


@pytest.mark.parametrize("raw, what", [
    (b"not json\n", "not JSON"),
    (b"[1]\n", "not a JSON-RPC 2.0 response"),
    (b'{"jsonrpc": "1.0", "id": 1, "result": ' + EMPTY + b'}\n', "not a JSON-RPC 2.0 response"),
    (b'{"jsonrpc": "2.0", "id": 7, "result": ' + EMPTY + b'}\n', "the id is not the id of the request"),
    (b'{"jsonrpc": "2.0", "id": true, "result": ' + EMPTY + b'}\n', "the id is not the id of the request"),
    (b'{"jsonrpc": "2.0", "id": 1}\n', "either result or error"),
    (b'{"jsonrpc": "2.0", "id": 1, "result": ' + EMPTY + b', "error": {"code": -32001}}\n', "either result or error"),
    (b'{"jsonrpc": "2.0", "id": 1, "result": {"secrets": {}}}\n', "only 'url', 'authority_info' and 'secrets'"),
    (b'{"jsonrpc": "2.0", "id": 1, "result": {"url": null, "authority_info": [], "secrets": {}, "x": 1}}\n',
     "only 'url', 'authority_info' and 'secrets'"),
    (b'{"jsonrpc": "2.0", "id": 1, "result": {"url": 1, "authority_info": [], "secrets": {}}}\n',
     "'url' is not a string or null"),
    (b'{"jsonrpc": "2.0", "id": 1, "result": {"url": null, "authority_info": "x", "secrets": {}}}\n',
     "'authority_info' is not an array of strings"),
    (b'{"jsonrpc": "2.0", "id": 1, "result": {"url": null, "authority_info": [1], "secrets": {}}}\n',
     "'authority_info' is not an array of strings"),
    (b'{"jsonrpc": "2.0", "id": 1, "result": {"url": null, "authority_info": [], "secrets": {"token": 1}}}\n',
     "not an object of strings"),
    (b'{"jsonrpc": "2.0", "id": 1, "result": {"url": null, "authority_info": [], "secrets": ["token"]}}\n',
     "not an object of strings"),
    (b'{"jsonrpc": "2.0", "id": 1, "error": {"code": "x"}}\n', "no integer code"),
])
def test_a_damaged_response_is_an_error(daemons: list[DaemonDouble], client: SecretsClient,
                                        raw: bytes, what: str) -> None:
    answer_with(daemons, raw)
    with pytest.raises(CredentialStoreError, match=f"damaged response: .*{what}"):
        client.get(VAULT, SYSTEM)


def test_a_closed_connection_is_a_damaged_response(workdir: Path) -> None:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(SOCKET))
    server.listen(1)

    def close_after_the_request() -> None:
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b'{"jsonrpc": "2.0"')

    thread = threading.Thread(target=close_after_the_request, daemon=True)
    thread.start()
    try:
        with pytest.raises(CredentialStoreError, match="no complete line"):
            SecretsClient(SOCKET).get(VAULT, SYSTEM)
    finally:
        thread.join(5)
        server.close()


def test_a_response_larger_than_the_limit_is_an_error(daemons: list[DaemonDouble], workdir: Path) -> None:
    serve(daemons, Example_API_01={"token": "x" * 200})
    client = SecretsClient(SOCKET, response_max=100)
    with pytest.raises(CredentialStoreError, match="larger than 100 bytes"):
        client.get(VAULT, SYSTEM)
    assert RESPONSE_MAX == 1024 * 1024 and TIMEOUT_S == 10.0


def test_a_daemon_that_does_not_answer_is_an_error(workdir: Path) -> None:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(SOCKET))
    server.listen(1)
    try:
        with pytest.raises(CredentialStoreError, match="cannot be used: (timed out|TimeoutError)"):
            SecretsClient(SOCKET, timeout_s=0.2).get(VAULT, SYSTEM)
    finally:
        server.close()


def test_no_daemon_is_an_error(workdir: Path) -> None:
    with pytest.raises(CredentialStoreError, match="the socket creds.sock cannot be used"):
        SecretsClient(SOCKET).get(VAULT, SYSTEM)


def test_after_an_error_the_next_request_uses_a_new_connection(daemons: list[DaemonDouble], workdir: Path) -> None:
    answers = iter([b"not json\n", json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"url": None, "authority_info": [], "secrets": {"k": "v"}}}).encode() + b"\n"])
    daemon = DaemonDouble(SOCKET, answer=lambda request: next(answers))
    daemons.append(daemon)
    client = SecretsClient(SOCKET)
    with pytest.raises(CredentialStoreError):
        client.get(VAULT, SYSTEM)
    found = client.get(VAULT, SYSTEM)
    assert found is not None and dict(found.secrets) == {"k": "v"}
    assert daemon.connections == 2
    client.close()
