"""Transport policies for the private NetworkPolicy collection client."""

import json
import socket
import subprocess
from collections.abc import Callable
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
from functools import partial
from threading import Timer
from typing import Iterator

from kubernetes.client import Configuration
from kubernetes.config import kube_config
from kubernetes.config.dateutil import parse_rfc3339
from kubernetes.config.exec_provider import ExecProvider
from urllib3 import HTTPConnectionPool, HTTPResponse, HTTPSConnectionPool
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.util.ssltransport import SSLTransport

from prowler.providers.kubernetes.lib.exec_auth import expiring_token_loader


class BudgetExpired(Exception):
    """The active LIST exceeded its deadline."""


def _stop_read(shutdown: Callable[[], None]) -> None:
    # The response may already have reached EOF and released its connection.
    with suppress(OSError, RuntimeError, ValueError):
        shutdown()


@contextmanager
def bounded_read(shutdown: Callable[[], None], remaining: float) -> Iterator[None]:
    """Interrupt reads even when each socket receive beats the idle timeout."""
    if remaining <= 0:
        raise BudgetExpired
    timer = Timer(remaining, _stop_read, (shutdown,))
    timer.start()
    try:
        yield
    finally:
        timer.cancel()
        timer.join()


class _ListConnection:
    """Keep the wire target private and bound header reads on the leased socket."""

    target: str | None = None
    debuglevel = 0

    def __init__(self, *args, remaining: Callable[[], float], **kwargs) -> None:
        """Consult the current LIST deadline even when the pool reuses a connection."""
        super().__init__(*args, **kwargs)
        self._remaining = remaining

    @contextmanager
    def _bounded_headers(self) -> Iterator[Callable[[int], None]]:
        # Capture the leased socket before http.client can detach it. For
        # TLS through an HTTPS proxy, SSLTransport wraps the proxy socket.
        sock = self.sock.socket if isinstance(self.sock, SSLTransport) else self.sock
        shutdown = sock.shutdown
        with bounded_read(partial(shutdown, socket.SHUT_RD), self._remaining()):
            yield shutdown

    def _tunnel(self) -> None:
        with self._bounded_headers():
            super()._tunnel()
        # http.client can accept EOF as the end of the proxy headers.
        self._remaining()

    def getresponse(self) -> HTTPResponse:
        """Bound the status line and headers before urllib3 returns a response."""
        with self._bounded_headers() as shutdown:
            response = super().getresponse()
            # urllib3 2.8 cannot capture shutdown from SSLTransport. Supply
            # the missing callback so HTTPResponse.shutdown() keeps its
            # normal guard against interrupting an already released connection.
            if response._sock_shutdown is None:
                response._sock_shutdown = shutdown
            return response

    def putrequest(self, method, url, *args, **kwargs):
        """Keep the wire URL intact, including proxy targets and encoded cursors."""
        return super().putrequest(method, self.target or url, *args, **kwargs)


class _HTTPConnection(_ListConnection, HTTPConnection):
    """Collection-only HTTP connection."""


class _HTTPSConnection(_ListConnection, HTTPSConnection):
    """Collection-only HTTPS connection."""


class _ListPool:
    """Keep pagination cursors out of urllib3 logs without changing global loggers."""

    def _make_request(self, conn, method, url, *args, **kwargs):
        # urllib3 logs its complete target after sending a request. Expose only
        # the path to that layer, keeping the actual target on the leased connection.
        conn.target = url
        try:
            return super()._make_request(
                conn, method, url.partition("?")[0], *args, **kwargs
            )
        finally:
            conn.target = None


class ListHTTPPool(_ListPool, HTTPConnectionPool):
    """HTTP pool scoped to one collection."""

    ConnectionCls = _HTTPConnection


class ListHTTPSPool(_ListPool, HTTPSConnectionPool):
    """HTTPS pool scoped to one collection."""

    ConnectionCls = _HTTPSConnection


class CollectionToken:
    """Use a private kubeconfig token and refresh only bounded exec credentials."""

    def __init__(self, loader: kube_config.KubeConfigLoader) -> None:
        """Use the already selected context, without reopening the kubeconfig."""
        user = loader._user
        self.plugin = user["exec"] if "exec" in user else None
        self.cluster = loader._cluster
        self.cwd = loader._get_base_path(self.cluster.path)
        self.expiry = loader.expiry

    def refresh(self, configuration: Configuration, remaining: float) -> None:
        """Capture only a successful, non-interactive ExecCredential response."""
        if self.expiry is None or not kube_config._is_expired(self.expiry):
            return
        # Legacy GCP auth-provider refresh may run cmd-path or make network
        # calls without a timeout. Never invoke that hook or send a stale token.
        if self.plugin is None:
            raise ValueError("Cannot refresh this credential within the LIST deadline")
        if self.plugin.safe_get("interactiveMode") == "Always":
            raise ValueError("Interactive credentials cannot refresh during a LIST")
        provider = ExecProvider(self.plugin, self.cwd, self.cluster)
        spec = {"interactive": False}
        if provider.cluster:
            spec["cluster"] = provider.cluster.value
        provider.env["KUBERNETES_EXEC_INFO"] = json.dumps(
            {"apiVersion": provider.api_version, "kind": "ExecCredential", "spec": spec}
        )
        # SDK 32.0.1 logs stderr inside the loader and keeps using the old
        # token on failure. A timeout must also stop and reap the child.
        try:
            result = subprocess.run(
                provider.args,
                cwd=provider.cwd,
                env=provider.env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=remaining,
                check=True,
            )
        except subprocess.TimeoutExpired:
            raise BudgetExpired from None
        credential = json.loads(result.stdout)
        status = credential["status"]
        token = status["token"]
        if (
            credential["kind"] != "ExecCredential"
            or credential["apiVersion"] != provider.api_version
            or not isinstance(token, str)
            or not token.strip()
            or "\r" in token
            or "\n" in token
        ):
            raise ValueError("Invalid ExecCredential")
        expiry = status.get("expirationTimestamp")
        if expiry is not None:
            expiry = parse_rfc3339(expiry)
            if expiry <= datetime.now(timezone.utc):
                raise ValueError("Expired ExecCredential")
        self.expiry = expiry
        configuration.api_key["authorization"] = f"Bearer {token}"


def collection_refresh(configuration: Configuration) -> CollectionToken | None:
    """Replace expiring kubeconfig hooks only on the collection client copy."""
    loader = expiring_token_loader(configuration)
    if loader is None:
        return None
    user = loader._user
    if "exec" in user and any(
        key in user for key in ("auth-provider", "token", "tokenFile")
    ):
        raise ValueError("Ambiguous kubeconfig credential source")
    # A previous request on a sibling configuration can refresh the shared
    # loader without updating this configuration's copy of the token.
    configuration.api_key["authorization"] = loader.token
    configuration.refresh_api_key_hook = None
    return CollectionToken(loader)
