"""Runs the ophan binary: writes its configuration into a temporary directory, starts it on free
ports, waits until it is ready and stops it with SIGTERM."""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .rawhttp import Request

READY_TIMEOUT = 15.0
STOP_TIMEOUT = 15.0


def free_port() -> int:
    """A port nothing listens on at the moment."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@dataclass
class Setup:
    """Configuration of one ophan instance.

    `gateway` is the body of the gateway file after `name`; `${HTTP}`, `${ADMIN}` and `${DIR}`
    stand for the listener port, the admin port and the temporary directory. Without a
    `listeners` block, one TCP listener on `${HTTP}` is added. `files` are written into the
    temporary directory before ophan starts. `master` is added to the master block; its own
    `logging` or `shutdown` block replaces the default one.
    """

    gateway: str
    files: dict[str, bytes | str] = field(default_factory=dict)
    master: str = ""

    def file(self, path: str, contents: bytes | str) -> Setup:
        self.files[path] = contents
        return self


def _expand(text: str, root: Path, http: int, admin: int) -> str:
    return text.replace("${HTTP}", str(http)).replace("${ADMIN}", str(admin)).replace("${DIR}", str(root))


def _write_gateway(root: Path, gateway: str, http: int, admin: int) -> None:
    listeners = "" if "listeners" in gateway else 'listeners { listener "http" { address = "127.0.0.1:${HTTP}" } }\n'
    text = _expand(f'name = "bb"\n{listeners}{gateway}\n', root, http, admin)
    target = root / "gateways" / "bb.conf"
    staged = target.with_suffix(".tmp")
    staged.write_text(text)
    staged.replace(target)


def _write(setup: Setup, http: int, admin: int) -> tuple[Path, Path]:
    root = Path(tempfile.mkdtemp(prefix="ophan-bb-"))
    (root / "gateways").mkdir()
    for name, contents in setup.files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents.encode() if isinstance(contents, str) else contents)

    _write_gateway(root, setup.gateway, http, admin)

    logging = (
        ""
        if "logging" in setup.master
        else f"""logging {{
        output = "stderr"
        level = "warn"
        access_log {{ output = "{root}/access.log" }}
    }}"""
    )
    shutdown = "" if "shutdown" in setup.master else 'shutdown { drain_delay = "0s"  timeout = "2s" }'
    master = root / "master.conf"
    master.write_text(
        f"""master "blackbox" {{
    workers = 2
    pid = "{root}/ophan.pid"
    {logging}
    admin {{ listen = "127.0.0.1:{admin}" }}
    {shutdown}
    includes = "{root}/gateways/*.conf"
    {_expand(setup.master, root, http, admin)}
}}
"""
    )
    return root, master


def check(binary: Path, setup: Setup) -> subprocess.CompletedProcess[str]:
    """Runs `ophan -t` on the configuration of `setup`."""
    root, master = _write(setup, free_port(), free_port())
    try:
        return subprocess.run(
            [str(binary), "-t", "-c", str(master)],
            env={**os.environ, "CONFIG_PATH": str(root)},
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        shutil.rmtree(root, ignore_errors=True)


class Ophan:
    def __init__(self, binary: Path, setup: Setup, http: int, env: dict[str, str] | None = None):
        self.http = http
        self.admin = free_port()
        self.dir, master = _write(setup, http, self.admin)
        self._stdout = open(self.dir / "stdout.log", "wb")
        self._stderr = open(self.dir / "stderr.log", "wb")
        self.process = subprocess.Popen(
            [str(binary), "-c", str(master)],
            env={**os.environ, "CONFIG_PATH": str(self.dir), **(env or {})},
            stdin=subprocess.DEVNULL,
            stdout=self._stdout,
            stderr=self._stderr,
        )

    def wait_ready(self) -> Ophan:
        """Waits until `/readyz` answers 200."""
        deadline = time.monotonic() + READY_TIMEOUT
        while time.monotonic() < deadline:
            code = self.exited()
            if code is not None:
                raise AssertionError(f"ophan exited with {code} before it was ready:\n{self.stderr_tail(30)}")
            try:
                if Request.get("/readyz").send(self.admin).status == 200:
                    return self
            except (OSError, EOFError):
                pass
            time.sleep(0.05)
        raise AssertionError(f"ophan was not ready after {READY_TIMEOUT}s:\n{self.stderr_tail(30)}")

    def path(self, name: str) -> Path:
        return self.dir / name

    def rewrite(self, gateway: str) -> None:
        """Replaces the gateway file, as a configuration management tool would."""
        _write_gateway(self.dir, gateway, self.http, self.admin)

    def signal(self, sig: signal.Signals) -> None:
        self.process.send_signal(sig)

    def pid(self) -> int | None:
        """The PID in the PID file, which changes after an upgrade."""
        try:
            return int(self.path("ophan.pid").read_text().strip())
        except (OSError, ValueError):
            return None

    def exited(self) -> int | None:
        return self.process.poll()

    def stop(self) -> int:
        """Sends SIGTERM and waits for the process to exit."""
        self.process.send_signal(signal.SIGTERM)
        try:
            return self.process.wait(STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise AssertionError(f"ophan did not exit within {STOP_TIMEOUT}s of SIGTERM") from None

    def kill(self) -> None:
        successor = self.pid()
        if successor and successor != self.process.pid:
            try:
                os.kill(successor, signal.SIGKILL)
            except OSError:
                pass
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        self._stdout.close()
        self._stderr.close()

    def cleanup(self) -> None:
        self.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    def stderr(self) -> str:
        return self.path("stderr.log").read_text(errors="replace")

    def stderr_tail(self, lines: int) -> str:
        return "\n".join(self.stderr().splitlines()[-lines:])

    def access_log(self) -> str:
        """The access log, after giving its writer time to flush."""
        time.sleep(0.3)
        path = self.path("access.log")
        return path.read_text(errors="replace") if path.exists() else ""

    def metrics(self) -> str:
        return Request.get("/metrics").send(self.admin).text

    def metric(self, prefix: str) -> float | None:
        """The value of the first metric line that starts with `prefix`."""
        for line in self.metrics().splitlines():
            if line.startswith(prefix):
                return float(line.rsplit(" ", 1)[-1])
        return None
