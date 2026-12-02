"""Mock servers: upstreams that record what reaches them and can be told to fail, and the HTTP
server under both them and the mock OIDC provider."""

from __future__ import annotations

import json
import socket
import socketserver
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any

from .rawhttp import Headers, find_header, read_body, read_head


@dataclass
class Recorded:
    """A request as the mock received it."""

    method: str
    path: str
    headers: Headers
    body: bytes

    def header(self, name: str) -> str | None:
        return find_header(self.headers, name)


@dataclass
class Reply:
    status: int
    body: bytes = b""
    headers: Headers = field(default_factory=list)
    delay: float = 0.0
    cut_after: int | None = None
    """Closes the connection after this many body bytes, short of the Content-Length."""

    @classmethod
    def json(cls, status: int, value: Any) -> Reply:
        return cls(status, json.dumps(value).encode(), [("Content-Type", "application/json")])


CLOSE = None
"""Returned by a handler to close the connection without a response."""

Handler = Callable[[Recorded], "Reply | None"]


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, handler: Handler, port: int = 0):
        super().__init__(("127.0.0.1", port), _Connection)
        self.handler = handler
        self.requests: list[Recorded] = []
        self.connections = 0
        self.open: set[socket.socket] = set()
        self.lock = threading.Lock()


class _Connection(socketserver.StreamRequestHandler):
    server: _Server

    def handle(self) -> None:
        with self.server.lock:
            self.server.connections += 1
            self.server.open.add(self.connection)
        self.connection.settimeout(10)
        try:
            while self._serve_one():
                pass
        except (OSError, EOFError, ValueError):
            pass
        finally:
            with self.server.lock:
                self.server.open.discard(self.connection)

    def _serve_one(self) -> bool:
        first = self.rfile.readline()
        if not first:
            return False
        method, path = (first.split() + [b"", b""])[:2]
        _, headers = read_head(_Prepend(first, self.rfile))
        body = read_body(self.rfile, headers, to_close=False)

        recorded = Recorded(method.decode(), path.decode(), headers, body)
        with self.server.lock:
            self.server.requests.append(recorded)

        reply = self.server.handler(recorded)
        if reply is CLOSE:
            self.connection.shutdown(socket.SHUT_RDWR)
            return False
        if reply.delay:
            time.sleep(reply.delay)

        try:
            reason = HTTPStatus(reply.status).phrase
        except ValueError:
            reason = "Status"
        out = f"HTTP/1.1 {reply.status} {reason}\r\n".encode()
        for name, value in reply.headers:
            out += f"{name}: {value}\r\n".encode()
        out += f"Content-Length: {len(reply.body)}\r\n\r\n".encode()
        if recorded.method != "HEAD":
            out += reply.body if reply.cut_after is None else reply.body[: reply.cut_after]
        self.wfile.write(out)
        self.wfile.flush()
        if reply.cut_after is not None:
            self.connection.shutdown(socket.SHUT_RDWR)
            return False
        return (recorded.header("connection") or "").lower() != "close"


class _Prepend:
    """A reader that returns `first` before the rest of `reader`, so `read_head` sees the
    request line it skips."""

    def __init__(self, first: bytes, reader: Any):
        self.pending: bytes | None = first
        self.reader = reader

    def readline(self) -> bytes:
        if self.pending is not None:
            line, self.pending = self.pending, None
            return line
        return self.reader.readline()


class MockServer:
    def __init__(self, handler: Handler, port: int = 0):
        self._server = _Server(handler, port)
        self.port: int = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    @property
    def address(self) -> str:
        return f"127.0.0.1:{self.port}"

    def requests(self) -> list[Recorded]:
        with self._server.lock:
            return list(self._server.requests)

    def count(self) -> int:
        return len(self.requests())

    def connections(self) -> int:
        with self._server.lock:
            return self._server.connections

    def clear(self) -> None:
        with self._server.lock:
            self._server.requests.clear()

    def stop(self) -> None:
        """Stops listening and closes the open connections."""
        self._server.shutdown()
        self._server.server_close()
        with self._server.lock:
            for sock in self._server.open:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


HEALTH_PATH = "/__health"


class Upstream:
    """An upstream server whose behavior can change while the gateway runs.

    Behaviors: `echo()` answers 200 with a JSON description of the request (server, method,
    path, headers, body_len); `status(code)`; `slow(seconds)` echoes after a delay; `drop()`
    closes the connection without answering; `cut()` announces a 64 KiB body and closes the
    connection after 1 KiB of it; `reply(Reply)` answers with a fixed reply. Requests under `/__health` are health checks:
    they answer the configured status, or 200.
    """

    def __init__(self, name: str):
        self.name = name
        self._behavior: tuple[str, Any] = ("echo", None)
        self._server = MockServer(self._handle)
        self._port = self._server.port

    def _handle(self, request: Recorded) -> Reply | None:
        kind, arg = self._behavior
        if request.path.startswith(HEALTH_PATH):
            return Reply(arg, b"down") if kind == "status" else Reply(200, b"ok")
        if kind == "status":
            return Reply(arg, f"status {arg}".encode())
        if kind == "drop":
            return CLOSE
        if kind == "reply":
            return arg
        if kind == "cut":
            return Reply(200, b"x" * 65536, cut_after=1024)
        echo = Reply.json(
            200,
            {
                "server": self.name,
                "method": request.method,
                "path": request.path,
                "headers": {k.lower(): v for k, v in request.headers},
                "body_len": len(request.body),
            },
        )
        if kind == "slow":
            echo.delay = arg
        return echo

    def echo(self) -> None:
        self._behavior = ("echo", None)

    def status(self, code: int) -> None:
        self._behavior = ("status", code)

    def slow(self, seconds: float) -> None:
        self._behavior = ("slow", seconds)

    def drop(self) -> None:
        self._behavior = ("drop", None)

    def cut(self) -> None:
        self._behavior = ("cut", None)

    def reply(self, reply: Reply) -> None:
        """Answers every request with `reply`."""
        self._behavior = ("reply", reply)

    @property
    def address(self) -> str:
        return self._server.address

    def requests(self) -> list[Recorded]:
        """Requests received, without the health check probes."""
        return [r for r in self._server.requests() if not r.path.startswith(HEALTH_PATH)]

    def count(self) -> int:
        return len(self.requests())

    def last(self) -> Recorded:
        requests = self.requests()
        assert requests, f"upstream '{self.name}' received nothing"
        return requests[-1]

    def connections(self) -> int:
        return self._server.connections()

    def clear(self) -> None:
        self._server.clear()

    def stop(self) -> None:
        self._server.stop()

    def restart(self) -> None:
        """Starts listening again on the same port after `stop()`."""
        self._server = MockServer(self._handle, self._port)


class Collector:
    """An OTLP/HTTP collector that keeps the spans posted to `/v1/traces` as JSON."""

    def __init__(self) -> None:
        self._server = MockServer(lambda request: Reply(200, b"{}", [("Content-Type", "application/json")]))

    @property
    def endpoint(self) -> str:
        return f"http://{self._server.address}"

    def spans(self) -> list[dict[str, Any]]:
        found = []
        for request in self._server.requests():
            if request.path != "/v1/traces":
                continue
            for resource in json.loads(request.body).get("resourceSpans", []):
                for scope in resource.get("scopeSpans", []):
                    for span in scope.get("spans", []):
                        span["resource"] = {a["key"]: a["value"] for a in resource.get("resource", {}).get("attributes", [])}
                        found.append(span)
        return found

    def wait_for(self, count: int, timeout: float = 8.0) -> list[dict[str, Any]]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            spans = self.spans()
            if len(spans) >= count:
                return spans
            time.sleep(0.1)
        return self.spans()

    def stop(self) -> None:
        self._server.stop()


def attributes(span: dict[str, Any]) -> dict[str, Any]:
    """Span attributes as plain values."""
    return {a["key"]: next(iter(a["value"].values()), None) for a in span.get("attributes", [])}
