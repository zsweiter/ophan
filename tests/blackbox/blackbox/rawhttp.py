"""A raw HTTP/1.1 client. It writes requests byte by byte, so tests can also send requests a
real client would refuse to build."""

from __future__ import annotations

import json
import socket
from dataclasses import dataclass, field
from typing import Any, BinaryIO

TIMEOUT = 10.0

Headers = list[tuple[str, str]]


def find_header(headers: Headers, name: str) -> str | None:
    name = name.lower()
    return next((v for k, v in headers if k.lower() == name), None)


@dataclass
class Response:
    status: int
    headers: Headers
    body: bytes

    def header(self, name: str) -> str | None:
        return find_header(self.headers, name)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except ValueError as e:
            raise AssertionError(f"body is not JSON ({e}): {self.text[:400]}") from None


@dataclass
class Request:
    method: str
    path: str
    headers: Headers = field(default_factory=lambda: [("Host", "localhost")])
    body: bytes = b""
    close: bool = True

    @classmethod
    def get(cls, path: str) -> Request:
        return cls("GET", path)

    @classmethod
    def post(cls, path: str, body: bytes | str) -> Request:
        return cls("POST", path).with_body(body)

    def host(self, host: str) -> Request:
        self.headers = [(k, v) for k, v in self.headers if k.lower() != "host"]
        self.headers.append(("Host", host))
        return self

    def header(self, name: str, value: str) -> Request:
        self.headers.append((name, value))
        return self

    def with_body(self, body: bytes | str) -> Request:
        self.body = body.encode() if isinstance(body, str) else body
        return self

    def keep_alive(self) -> Request:
        self.close = False
        return self

    def to_bytes(self) -> bytes:
        out = f"{self.method} {self.path} HTTP/1.1\r\n".encode()
        for name, value in self.headers:
            out += f"{name}: {value}\r\n".encode()
        framed = find_header(self.headers, "transfer-encoding") or find_header(self.headers, "content-length")
        if self.body and not framed:
            out += f"Content-Length: {len(self.body)}\r\n".encode()
        if self.close:
            out += b"Connection: close\r\n"
        return out + b"\r\n" + self.body

    def send(self, port: int) -> Response:
        with Conn.open(port) as conn:
            return conn.send(self)


class Conn:
    """One client connection, for several requests in a row."""

    def __init__(self, sock: socket.socket):
        sock.settimeout(TIMEOUT)
        self.sock = sock
        self.reader = sock.makefile("rb")

    @classmethod
    def open(cls, port: int) -> Conn:
        return cls(socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT))

    @classmethod
    def open_unix(cls, path: str) -> Conn:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        sock.connect(path)
        return cls(sock)

    def __enter__(self) -> Conn:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self.reader.close()
        self.sock.close()

    def write_raw(self, data: bytes) -> None:
        self.sock.sendall(data)

    def send(self, request: Request) -> Response:
        self.write_raw(request.to_bytes())
        return self.read_response(head=request.method.upper() == "HEAD")

    def read_response(self, head: bool = False) -> Response:
        while True:
            status, headers = read_head(self.reader)
            if not 100 <= status < 200 or status == 101:
                break
        if head or status in (204, 304):
            body = b""
        else:
            body = read_body(self.reader, headers, to_close=True)
        return Response(status, headers, body)

    def read_to_close(self) -> bytes:
        try:
            return self.reader.read()
        except ConnectionResetError:
            return b""


def read_head(reader: BinaryIO) -> tuple[int, Headers]:
    """Status and headers of a message head; for a request head the status is 0."""
    line = reader.readline()
    if not line:
        raise EOFError("connection closed before a response")
    parts = line.split()
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0

    headers: Headers = []
    while True:
        line = reader.readline()
        if not line:
            raise EOFError("connection closed inside the head")
        line = line.rstrip(b"\r\n")
        if not line:
            return status, headers
        name, sep, value = line.decode("latin-1").partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))


def read_body(reader: BinaryIO, headers: Headers, to_close: bool) -> bytes:
    """A body framed by Content-Length or chunked encoding; otherwise until the connection
    closes when `to_close` is set, or nothing."""
    if "chunked" in (find_header(headers, "transfer-encoding") or "").lower():
        body = b""
        while True:
            size = int(reader.readline().split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while reader.readline() not in (b"\r\n", b"\n", b""):
                    pass
                return body
            body += read_exact(reader, size)
            read_exact(reader, 2)

    length = find_header(headers, "content-length")
    if length is not None and length.isdigit():
        return read_exact(reader, int(length))

    return reader.read() if to_close else b""


def read_exact(reader: BinaryIO, size: int) -> bytes:
    data = reader.read(size)
    if len(data) != size:
        raise EOFError(f"expected {size} bytes, got {len(data)}")
    return data


def exchange_raw(port: int, data: bytes) -> bytes:
    """Sends `data` as is and returns everything received until the server closes."""
    with Conn.open(port) as conn:
        conn.write_raw(data)
        return conn.read_to_close()


def first_status(raw: bytes) -> int | None:
    parts = raw.split(b"\r\n", 1)[0].split()
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None


def h2c_get(port: int, path: str, streams: int = 1, authority: str = "localhost") -> list[Response]:
    """Sends `streams` GETs for `path` over one HTTP/2 connection with prior knowledge."""
    import h2.config
    import h2.connection
    import h2.events

    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT) as sock:
        sock.sendall(conn.data_to_send())
        ids = []
        for _ in range(streams):
            stream = conn.get_next_available_stream_id()
            headers = [(":method", "GET"), (":path", path), (":scheme", "http"), (":authority", authority)]
            conn.send_headers(stream, headers, end_stream=True)
            ids.append(stream)
        sock.sendall(conn.data_to_send())

        heads: dict[int, Headers] = {}
        bodies: dict[int, bytes] = {i: b"" for i in ids}
        done: set[int] = set()
        while len(done) < len(ids):
            data = sock.recv(65536)
            if not data:
                raise EOFError(f"connection closed with {len(ids) - len(done)} streams open")
            for event in conn.receive_data(data):
                if isinstance(event, h2.events.ResponseReceived):
                    heads[event.stream_id] = list(event.headers)
                elif isinstance(event, h2.events.DataReceived):
                    bodies[event.stream_id] += event.data
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    done.add(event.stream_id)
                elif isinstance(event, h2.events.StreamReset):
                    raise AssertionError(f"stream {event.stream_id} reset with {event.error_code}")
                elif isinstance(event, h2.events.ConnectionTerminated):
                    raise AssertionError(f"connection terminated: {event.error_code}")
            sock.sendall(conn.data_to_send())

    responses = []
    for i in ids:
        headers = heads[i]
        status = int(next(v for k, v in headers if k == ":status"))
        responses.append(Response(status, [(k, v) for k, v in headers if not k.startswith(":")], bodies[i]))
    return responses
