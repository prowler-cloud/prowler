"""NetworkPolicy collection boundaries with the Kubernetes SDK and no cluster."""

import json
import logging
import socket
import sys
from copy import copy
from io import BytesIO
from threading import Event, Thread
from unittest.mock import Mock

import pytest
from kubernetes import client, config
from kubernetes.config import kube_config
from urllib3 import HTTPResponse, PoolManager
from urllib3.connection import HTTPConnection
from urllib3.util.ssltransport import SSLTransport

from prowler.config.schema.kubernetes import NetworkPolicyCoverageConfig
from prowler.providers.kubernetes.kubernetes_provider import KubernetesProvider
from prowler.providers.kubernetes.services.networking import networking_service
from prowler.providers.kubernetes.services.networking.networking_models import (
    CollectionStatus,
    ErrorCode,
)
from prowler.providers.kubernetes.services.networking.networking_service import (
    Networking,
)
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)


@pytest.fixture
def provider():
    """Use a fresh client with no proxy or local Kubernetes credentials."""
    provider = set_mocked_kubernetes_provider()
    provider.namespaces = ["example"]
    settings = client.Configuration(host="http://cluster.invalid")
    settings.proxy = None
    with client.ApiClient(settings) as api:
        provider.session.api_client = api
        yield provider
        api.rest_client.pool_manager.clear()


def _collect(provider):
    (result,) = Networking(provider).collect(
        NetworkPolicyCoverageConfig(
            enabled=True, namespaces=["example"], require_ingress=True
        )
    )
    return result


def _page(kind, cursor=""):
    return json.dumps(
        {
            "kind": kind + "List",
            "apiVersion": "v1" if kind == "Pod" else "networking.k8s.io/v1",
            "metadata": {"resourceVersion": "1", "continue": cursor},
            "items": [],
        }
    ).encode()


def _exec_config(provider, tmp_path, action):
    """Issue an expired token, then exercise the SDK refresh on the first LIST."""
    marker = tmp_path / "initialized"
    plugin = tmp_path / "test_plugin.py"
    plugin.write_text("""import json
import pathlib
import sys
import time

flag = pathlib.Path(sys.argv[1])
action = sys.argv[2]
refresh = flag.exists()
flag.touch()
if refresh:
    print("synthetic-private-message", file=sys.stderr)
    if action == "error":
        sys.exit(17)
    if action == "delay":
        time.sleep(2)

status = {"token": "fresh" if refresh else "old"}
if refresh and action == "invalid-token":
    status["token"] = "invalid\\ncredential"
if not refresh or action == "expired":
    status["expirationTimestamp"] = "2000-01-01T00:00:00Z"
elif action != "no-expiry":
    status["expirationTimestamp"] = "2099-01-01T00:00:00Z"
print(json.dumps({
    "kind": "ExecCredential",
    "apiVersion": "client.authentication.k8s.io/v1",
    "status": status,
}))
""")
    plugin_config = {
        "apiVersion": "client.authentication.k8s.io/v1",
        "command": sys.executable,
        "args": ["-I", "-S", str(plugin), str(marker), action],
        "interactiveMode": "Always" if action == "interactive" else "Never",
    }
    _load_user(provider, {"exec": plugin_config})
    assert marker.exists()


def _load_user(provider, user):
    config.load_kube_config_from_dict(
        {
            "current-context": "ctx",
            "contexts": [
                {"name": "ctx", "context": {"cluster": "local", "user": "test"}}
            ],
            "clusters": [
                {"name": "local", "cluster": {"server": "http://cluster.invalid"}}
            ],
            "users": [{"name": "test", "user": user}],
        },
        client_configuration=provider.session.api_client.configuration,
    )


def _gcp_user():
    return {
        "auth-provider": {
            "name": "gcp",
            "config": {
                "access-token": "cached",
                "expiry": "2099-01-01T00:00:00Z",
                "cmd-path": "synthetic-helper",
            },
        }
    }


def test_gcp_expiry_between_pages_stops_before_refresh(provider, monkeypatch):
    """A valid first page must not lead to an unbounded SDK command on page two."""
    expired = Event()
    monkeypatch.setattr(kube_config, "_is_expired", lambda _: expired.is_set())
    helper = Mock(side_effect=AssertionError("Unexpected GCP helper"))
    monkeypatch.setattr(kube_config.CommandTokenSource, "token", helper)
    _load_user(provider, _gcp_user())
    settings = provider.session.api_client.configuration
    original_hook = settings.refresh_api_key_hook
    headers = []

    def request(_pool, _method, _url, **kwargs):
        headers.append(kwargs["headers"]["authorization"])
        expired.set()
        return HTTPResponse(
            status=200, body=BytesIO(_page("Pod", "more")), preload_content=False
        )

    monkeypatch.setattr(PoolManager, "request", request)
    result = _collect(provider)

    helper.assert_not_called()
    assert headers == ["Bearer cached"]
    assert result.pods_state.error.code is ErrorCode.CLIENT_ERROR
    assert result.pods_state.error.page == 2
    assert result.policies_state.status is CollectionStatus.NOT_REQUESTED
    assert settings.refresh_api_key_hook is original_hook


@pytest.mark.parametrize(
    "user,token",
    [({"token": "static"}, "static"), (_gcp_user(), "cached")],
    ids=["static", "valid-gcp"],
)
def test_usable_kubeconfig_tokens_work_for_both_lists(
    provider, monkeypatch, user, token
):
    _load_user(provider, user)
    request = Mock(
        side_effect=[
            HTTPResponse(status=200, body=BytesIO(_page(kind)), preload_content=False)
            for kind in ("Pod", "NetworkPolicy")
        ]
    )
    monkeypatch.setattr(PoolManager, "request", request)

    assert _collect(provider).status is CollectionStatus.COMPLETE
    assert [
        call.kwargs["headers"]["authorization"] for call in request.call_args_list
    ] == [
        f"Bearer {token}",
        f"Bearer {token}",
    ]


@pytest.mark.parametrize("action", ["error", "delay", "expired", "invalid-token"])
def test_exec_refresh_stops_before_transport(
    provider, tmp_path, monkeypatch, caplog, capfd, action
):
    _exec_config(provider, tmp_path, action)
    request = Mock(side_effect=AssertionError("Unexpected request"))
    monkeypatch.setattr(PoolManager, "request", request)
    if action == "delay":
        monkeypatch.setattr(networking_service, "_LIST_TIMEOUT", 0.2)

    result = _collect(provider)

    assert "synthetic-private-message" not in caplog.text + capfd.readouterr().err
    request.assert_not_called()
    assert result.status is CollectionStatus.INCOMPLETE
    assert result.policies_state.status is CollectionStatus.NOT_REQUESTED
    expected = (
        ErrorCode.CLIENT_ERROR if action != "delay" else ErrorCode.BUDGET_EXHAUSTED
    )
    assert result.pods_state.error.code is expected


@pytest.mark.parametrize("source", ["interactive", "ambiguous"])
def test_unsafe_refresh_never_runs_helper_or_sends_request(
    provider, tmp_path, monkeypatch, source
):
    if source == "interactive":
        _exec_config(provider, tmp_path, "interactive")
    else:
        user = _gcp_user()
        user["exec"] = {
            "command": "unused",
            "apiVersion": "client.authentication.k8s.io/v1",
        }
        _load_user(provider, user)

    helper = Mock(side_effect=AssertionError("Unexpected credential refresh"))
    request = Mock(side_effect=AssertionError("Unexpected HTTP request"))
    monkeypatch.setattr("subprocess.run", helper)
    monkeypatch.setattr(PoolManager, "request", request)

    result = _collect(provider)

    helper.assert_not_called()
    request.assert_not_called()
    assert result.policies_state.status is CollectionStatus.NOT_REQUESTED
    if source == "interactive":
        assert result.pods_state.error.code is ErrorCode.CLIENT_ERROR
    else:
        assert result.pods_state.status is CollectionStatus.NOT_REQUESTED
        assert result.pods_state.reason == ErrorCode.CLIENT_ERROR.value


@pytest.mark.parametrize("action", ["ok", "no-expiry"])
def test_exec_refresh_reuses_token_for_all_pages(
    provider, tmp_path, monkeypatch, capfd, action
):
    _exec_config(provider, tmp_path, action)
    settings = provider.session.api_client.configuration
    pages = iter([_page("Pod", "more"), _page("Pod"), _page("NetworkPolicy")])
    headers = []

    def request(_pool, _method, _url, **kwargs):
        headers.append(kwargs["headers"]["authorization"])
        return HTTPResponse(
            status=200, body=BytesIO(next(pages)), preload_content=False
        )

    monkeypatch.setattr(PoolManager, "request", request)
    assert _collect(provider).status is CollectionStatus.COMPLETE
    assert headers == ["Bearer fresh"] * 3
    assert settings.api_key["authorization"] == "Bearer old"
    assert "synthetic-private-message" not in capfd.readouterr().err


def test_uses_token_already_refreshed_by_another_sdk_client(
    provider, tmp_path, monkeypatch
):
    """The SDK loader may be shared by shallow copies of the configuration."""
    _exec_config(provider, tmp_path, "ok")
    settings = provider.session.api_client.configuration
    other = copy(settings)
    other.api_key = settings.api_key.copy()
    assert other.get_api_key_with_prefix("authorization") == "Bearer fresh"
    assert settings.api_key["authorization"] == "Bearer old"
    request = Mock(return_value=HTTPResponse(status=403, preload_content=False))
    monkeypatch.setattr(PoolManager, "request", request)

    _collect(provider)

    assert request.call_args.kwargs["headers"]["authorization"] == "Bearer fresh"
    assert settings.api_key["authorization"] == "Bearer old"


@pytest.mark.parametrize(
    "phase", ["headers", "proxy-connect", "body", "tls-in-tls-body"]
)
def test_slow_reads_are_interrupted_at_list_deadline(provider, monkeypatch, phase):
    """Each chunk arrives within the idle timeout, but the full response takes longer."""
    if phase == "proxy-connect":
        settings = provider.session.api_client.configuration
        settings.host = "https://cluster.invalid"
        settings.proxy = "http://proxy.invalid"
        settings.no_proxy = None
    local, peer = socket.socketpair()
    transport = local
    if phase == "tls-in-tls-body":
        # Mirror urllib3's encrypted proxy wrapper, which lacks shutdown().
        transport = Mock(spec=SSLTransport, wraps=local)
        transport.socket = local
    body = phase in ("body", "tls-in-tls-body")
    stop = Event()
    finished = Event()

    def send_response():
        try:
            peer.sendall(b"HTTP/1.1 200 OK\r\n")
            if body:
                peer.sendall(b"Content-Length: 51\r\nConnection: close\r\n\r\n")
            for _ in range(50):
                if stop.wait(0.03):
                    return
                peer.sendall(b"x" if body else b"X-Test: slow\r\n")
            finished.set()
            peer.sendall(b"x" if body else b"Content-Length: 0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            pass

    monkeypatch.setattr(HTTPConnection, "_new_conn", lambda _: transport)
    monkeypatch.setattr(networking_service, "_LIST_TIMEOUT", 0.2)
    with local, peer:
        sender = Thread(target=send_response)
        sender.start()
        try:
            result = _collect(provider)
        finally:
            stop.set()
            sender.join()
        peer.settimeout(1)
        assert peer.recv(4096).startswith(
            b"CONNECT " if phase == "proxy-connect" else b"GET "
        )

    assert not finished.is_set()
    assert result.pods_state.error.code is ErrorCode.BUDGET_EXHAUSTED
    assert result.pods_state.requests == 1
    assert result.policies_state.status is CollectionStatus.NOT_REQUESTED


def test_blocked_read_is_interrupted_at_list_deadline(provider, monkeypatch):
    interrupted = Event()
    response = HTTPResponse(status=200, body=BytesIO(b""), preload_content=False)
    monkeypatch.setattr(response, "shutdown", interrupted.set)

    def blocked_read(_size):
        interrupted.wait(1)
        return b""

    monkeypatch.setattr(response, "read", blocked_read)
    monkeypatch.setattr(PoolManager, "request", Mock(return_value=response))
    monkeypatch.setattr(networking_service, "_LIST_TIMEOUT", 0.1)

    result = _collect(provider)

    assert interrupted.is_set()
    assert response.closed
    assert result.pods_state.error.code is ErrorCode.BUDGET_EXHAUSTED
    assert result.policies_state.status is CollectionStatus.NOT_REQUESTED


def test_pagination_cursors_go_only_to_transport(provider, monkeypatch, caplog, capfd):
    """Keep URL-encoded cursors off the logger and http.client trace."""
    pages = iter(
        [_page("Pod", "sensitive-page+/="), _page("Pod"), _page("NetworkPolicy")]
    )
    peers = []

    def open_pair(_conn):
        local, peer = socket.socketpair()
        peers.append(peer)
        payload = next(pages)
        peer.sendall(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
            + str(len(payload)).encode()
            + b"\r\n\r\n"
            + payload
        )
        return local

    monkeypatch.setattr(HTTPConnection, "_new_conn", open_pair)
    settings = provider.session.api_client.configuration
    try:
        settings.debug = True
        with caplog.at_level(logging.DEBUG, logger="urllib3.connectionpool"):
            assert _collect(provider).status is CollectionStatus.COMPLETE
            logging.getLogger("urllib3.connectionpool").debug("unrelated message")
        peers[1].settimeout(1)
        assert b"continue=sensitive-page%2B%2F%3D" in peers[1].recv(4096)
        captured = capfd.readouterr()
        assert "unrelated message" in caplog.text
        assert "sensitive-page" not in caplog.text + captured.out + captured.err
    finally:
        settings.debug = False
        for peer in peers:
            peer.close()


@pytest.mark.parametrize(
    "enabled,auth,expect_lookup",
    [
        (True, "exec", False),
        (False, "exec", True),
        (True, "static", True),
        (True, "gcp", False),
        (False, "gcp", True),
    ],
)
def test_role_display_does_not_trigger_token_refresh_for_network_policy(
    provider, tmp_path, monkeypatch, enabled, auth, expect_lookup
):
    """Avoid starting an unbounded helper to display optional roles before collection."""
    if auth == "exec":
        _exec_config(provider, tmp_path, "error")
    else:
        _load_user(provider, _gcp_user() if auth == "gcp" else {"token": "static"})
    kube = object.__new__(KubernetesProvider)
    kube._session = provider.session
    kube._identity = provider.identity
    kube._namespaces = provider.namespaces
    kube._audit_config = {
        "network_policy_coverage": {"enabled": enabled, "namespaces": ["example"]}
    }
    roles = Mock(return_value=["example-role"])
    monkeypatch.setattr(kube, "get_context_user_roles", roles)
    display = Mock()
    monkeypatch.setattr(
        "prowler.providers.kubernetes.kubernetes_provider.print_boxes", display
    )

    kube.print_credentials()

    assert roles.called is expect_lookup
    expected = "example-role" if expect_lookup else "Not queried"
    assert expected in " ".join(display.call_args.args[0])
