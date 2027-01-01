"""Fixtures for the eval suite.

Mirrors the two guards that make ``tests/conftest.py`` deterministic, scoped
to ``tests/evals/`` (these fixtures override the parent conftest's same-named
ones for this subtree, keeping the eval suite's stricter all-sockets block):

- The environment is pinned per test. ``[tool.pytest_env]`` already applies
  before conftest import when the suite runs from ``mcp_server/``; the fixture
  keeps the pin per test so the catalog built inside a test can never observe
  a developer's real ``.env``.
- Real sockets are blocked. The catalog is collected through an in-memory
  FastMCP client (no sockets), so any outbound connection attempt during an
  eval is a bug — fail loudly instead of reaching hub.prowler.com and making
  the suite slow and flaky.

Prowler MCP test conventions apply here as in ``tests/``: ``__init__.py`` in
every directory, ``asyncio_mode = "auto"`` (no async tests needed so far),
warnings are errors.
"""

import socket

import pytest

from tests.helpers.tokens import FAKE_API_KEY

TEST_API_BASE_URL = "https://api.testing.invalid/api/v1"


@pytest.fixture(autouse=True)
def _pinned_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the runtime environment to deterministic test values."""
    monkeypatch.setenv("PROWLER_API_KEY", FAKE_API_KEY)
    monkeypatch.setenv("API_BASE_URL", TEST_API_BASE_URL)
    monkeypatch.setenv("PROWLER_MCP_TRANSPORT_MODE", "stdio")
    monkeypatch.delenv("PROWLER_APP_API_KEY", raising=False)


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail loudly on any real outbound socket connection during an eval."""

    def _blocked(self: socket.socket, address: object, *_: object) -> None:
        raise RuntimeError(
            f"Blocked a real network connection to {address}. The eval suite "
            "is offline by construction: the tool catalog comes from the "
            "in-memory FastMCP client and tool outputs are mocked."
        )

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
