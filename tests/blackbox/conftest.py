"""Black-box end-to-end suite: starts the ophan binary with real configuration files and talks
to it over the network, against mock upstreams and a mock OIDC provider.

    make blackbox                                  # release build + every level
    uv run pytest --levels 0-2                     # from tests/blackbox
    uv run pytest -k circuit --ophan=/usr/bin/ophan

`--ophan` takes its value after `=`: pytest reads a separate path as a test file.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from blackbox.harness import Ophan, Setup, check, free_port
from blackbox.mock import Upstream
from blackbox.oidc import Oidc

ROOT = Path(__file__).resolve().parents[2]

LEVELS = {
    0: "startup and configuration",
    1: "proxying",
    2: "routing and rewriting",
    3: "balancing and resiliency",
    4: "policies: authentication, rate limits, CORS, security headers",
    5: "operation: reload, drain, upgrade, logs, metrics, tracing",
    6: "attacks and protocol fuzzing",
    7: "penetration: command injection, memory exhaustion, crash resistance",
}


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("ophan")
    group.addoption(
        "--ophan",
        default=os.environ.get("OPHAN_BIN", str(ROOT / "target/release/ophan")),
        help="ophan binary, as --ophan=PATH (default: $OPHAN_BIN or target/release/ophan)",
    )
    group.addoption("--level", type=int, help="run one level")
    group.addoption("--levels", help="run a range of levels, such as 0-2")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "level(n): the level of a scenario, from startup (0) to features")


def _level_range(config: pytest.Config) -> tuple[int, int] | None:
    if config.getoption("level") is not None:
        level = config.getoption("level")
        return level, level
    if config.getoption("levels"):
        low, sep, high = config.getoption("levels").partition("-")
        high = high if sep else low
        if not low.isdigit() or not high.isdigit():
            raise pytest.UsageError("--levels needs a level or a range such as 0-2")
        return int(low), int(high)
    return None


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    levels = _level_range(config)
    if levels is None:
        return
    selected, deselected = [], []
    for item in items:
        marker = item.get_closest_marker("level")
        level = marker.args[0] if marker else None
        (selected if level is not None and levels[0] <= level <= levels[1] else deselected).append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = selected


def pytest_report_header(config: pytest.Config) -> str:
    return f"ophan: {config.getoption('ophan')}"


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> Iterator[None]:
    report = yield
    if report.when != "teardown" and report.failed:
        for index, ophan in enumerate(item.stash.get(_STARTED, [])):
            report.sections.append((f"ophan #{index} stderr (last 30 lines)", ophan.stderr_tail(30)))
    return report


_STARTED = pytest.StashKey[list]()


@pytest.fixture(scope="session")
def ophan_bin(pytestconfig: pytest.Config) -> Path:
    binary = Path(pytestconfig.getoption("ophan")).resolve()
    if not binary.is_file():
        pytest.exit(f"{binary} does not exist; build it with `cargo build --release -p ophan`", returncode=2)
    return binary


@pytest.fixture
def upstream() -> Iterator[Callable[[str], Upstream]]:
    """Starts a mock upstream: `upstream("api")`."""
    started: list[Upstream] = []

    def start(name: str) -> Upstream:
        server = Upstream(name)
        started.append(server)
        return server

    yield start
    for server in started:
        server.stop()


@pytest.fixture
def oidc() -> Iterator[Oidc]:
    provider = Oidc()
    yield provider
    provider.stop()


@pytest.fixture
def config_check(ophan_bin: Path) -> Callable[[Setup], object]:
    """Runs `ophan -t` on a setup."""
    return lambda setup: check(ophan_bin, setup)


@pytest.fixture
def probe(ophan_bin: Path) -> Callable[..., subprocess.CompletedProcess[str]]:
    """Runs `ophan --probe [name] -c master`: `probe(master, name=None)`."""

    def run(master: Path, name: str | None = None) -> subprocess.CompletedProcess[str]:
        args = [str(ophan_bin), "--probe", *([name] if name else []), "-c", str(master)]
        return subprocess.run(args, capture_output=True, text=True, timeout=10)

    return run


@pytest.fixture
def spawn(request: pytest.FixtureRequest, ophan_bin: Path) -> Iterator[Callable[..., Ophan]]:
    """Starts ophan without waiting: `spawn(setup, http_port=None, env=None)`."""
    started: list[Ophan] = []
    request.node.stash[_STARTED] = started

    def run(setup: Setup | str, http_port: int | None = None, env: dict[str, str] | None = None) -> Ophan:
        if isinstance(setup, str):
            setup = Setup(setup)
        ophan = Ophan(ophan_bin, setup, http_port or free_port(), env)
        started.append(ophan)
        return ophan

    yield run
    for ophan in started:
        ophan.cleanup()


@pytest.fixture
def start(spawn: Callable[..., Ophan]) -> Callable[..., Ophan]:
    """Starts ophan and waits until `/readyz` answers 200: `start(setup, env=None)`."""
    return lambda setup, env=None: spawn(setup, env=env).wait_ready()
