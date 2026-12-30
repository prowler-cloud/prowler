"""Collector contracts exercised through generated SDK requests and mocked I/O."""

import json
import logging
import ssl
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from io import BytesIO
from unittest.mock import Mock

import pytest
from kubernetes import client
from urllib3 import HTTPResponse, PoolManager, ProxyManager, Retry
from urllib3.exceptions import (
    DecodeError,
    MaxRetryError,
    ProtocolError,
    ReadTimeoutError,
    SSLError,
)

from prowler.config.schema.kubernetes import NetworkPolicyCoverageConfig
from prowler.providers.kubernetes.services.networking import networking_service
from prowler.providers.kubernetes.services.networking.networking_models import (
    CollectionStatus,
    Direction,
    ErrorCode,
    NetworkPolicyRule,
    ResourceKind,
    SelectorOperator,
)
from prowler.providers.kubernetes.services.networking.networking_service import (
    Networking,
)
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)


class _Clock:
    def __init__(self):
        self.elapsed = 0.0
        self.sleeps = []
        self.start = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def monotonic(self):
        return self.elapsed

    def sleep(self, delay):
        self.sleeps.append(delay)
        self.elapsed += delay


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    fake = _Clock()

    class ClockDateTime(datetime):
        @staticmethod
        def now(tz=None):
            return (fake.start + timedelta(seconds=fake.elapsed)).astimezone(tz)

    monkeypatch.setattr(networking_service, "monotonic", fake.monotonic)
    monkeypatch.setattr(networking_service, "sleep", fake.sleep)
    monkeypatch.setattr(networking_service, "uniform", lambda lower, upper: upper)
    monkeypatch.setattr(networking_service, "datetime", ClockDateTime)
    return fake


@pytest.fixture
def provider():
    provider = set_mocked_kubernetes_provider()
    provider.namespaces = ["cov-a", "cov-b", "cov-c", "unselected"]
    provider.audit_config = {}
    provider.fixer_config = {}
    configuration = client.Configuration(host="https://cluster.invalid")
    configuration.proxy = None
    configuration.api_key = {"authorization": "test-token"}
    configuration.api_key_prefix = {"authorization": "Bearer"}
    configuration.retries = Retry(total=5)
    source = client.ApiClient(configuration, cookie="test-cookie")
    source.set_default_header("X-Test-Header", "test-value")
    provider.session.api_client = source
    yield provider
    source.close()
    source.rest_client.pool_manager.clear()


@pytest.fixture
def wire(monkeypatch):
    request = Mock(side_effect=AssertionError("Unexpected HTTP request"))

    def fake_request(pool, method, url, **kwargs):
        return request(pool, method, url, **kwargs)

    monkeypatch.setattr(PoolManager, "request", fake_request)
    return request


def _config(namespaces=("cov-a",), **settings):
    return NetworkPolicyCoverageConfig(
        enabled=True, namespaces=list(namespaces), require_ingress=True, **settings
    )


def _response(payload, *, status=200, headers=None):
    body = (
        payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    )
    return HTTPResponse(
        body=BytesIO(body), status=status, headers=headers, preload_content=False
    )


def _page(kind, items=(), *, version="version", token=""):
    return {
        "kind": f"{kind}List",
        "apiVersion": "v1" if kind == "Pod" else "networking.k8s.io/v1",
        "metadata": {"resourceVersion": version, "continue": token},
        "items": list(items),
    }


def _pod(name, namespace="cov-a", *, uid=None, spec=None, **metadata):
    return {
        "metadata": {
            "name": name,
            "uid": uid or f"uid-{name}",
            "namespace": namespace,
            **metadata,
        },
        "spec": {} if spec is None else spec,
    }


def _policy(name, namespace="cov-a", **spec):
    return {
        "metadata": {"name": name, "uid": f"policy-{name}", "namespace": namespace},
        "spec": {"podSelector": {}, **spec},
    }


class TestCollection:
    def test_col01_collects_pods_then_policies_with_generated_sdk(self, provider, wire):
        wire.side_effect = [
            _response(
                _page(
                    "Pod", [_pod("a"), _pod("b", labels={"app": "web"})], version="pods"
                )
            ),
            _response(
                _page(
                    "NetworkPolicy",
                    [_policy("deny"), _policy("open", ingress=[{}])],
                    version="policies",
                )
            ),
        ]

        (collected,) = Networking(provider).collect(_config(page_size=12))

        assert collected.status is CollectionStatus.COMPLETE
        assert collected.pods_state.resource_version == "pods"
        assert collected.policies_state.resource_version == "policies"
        assert collected.pods_state.count == collected.policies_state.count == 2
        assert collected.pods_state.requests == collected.policies_state.requests == 1
        assert [pod.ref.name for pod in collected.pods] == ["a", "b"]
        assert collected.pods[1].labels == {"app": "web"}
        assert [policy.ref.name for policy in collected.policies] == ["deny", "open"]
        assert wire.call_count == 2
        pod_call, policy_call = wire.call_args_list
        source = provider.session.api_client
        assert pod_call.args[0] is policy_call.args[0]
        assert pod_call.args[0] is not source.rest_client.pool_manager
        assert pod_call.args[1:] == (
            "GET",
            "https://cluster.invalid/api/v1/namespaces/cov-a/pods",
        )
        assert policy_call.args[1:] == (
            "GET",
            "https://cluster.invalid/apis/networking.k8s.io/v1/namespaces/cov-a/networkpolicies",
        )
        for call in wire.call_args_list:
            assert dict(call.kwargs["fields"]) == {"limit": 12, "timeoutSeconds": 10}
            assert call.kwargs["preload_content"] is False
            assert call.kwargs["redirect"] is False
            assert call.kwargs["timeout"].connect_timeout == 3
            assert call.kwargs["timeout"].read_timeout == 15
            assert call.kwargs["headers"]["authorization"] == "Bearer test-token"
            assert call.kwargs["headers"]["Cookie"] == "test-cookie"
            assert call.kwargs["headers"]["X-Test-Header"] == "test-value"

    @pytest.mark.parametrize("pods", [[], [_pod("web")]], ids=["COL-02", "COL-03"])
    def test_empty_policy_list_is_complete_even_for_empty_pod_list(
        self, provider, wire, pods
    ):
        policies = _page("NetworkPolicy")
        del policies["metadata"]["continue"]
        wire.side_effect = [_response(_page("Pod", pods)), _response(policies)]

        (collected,) = Networking(provider).collect(_config())

        assert collected.status is CollectionStatus.COMPLETE
        assert collected.pods_state.count == len(pods)
        assert collected.policies_state.count == 0
        assert len(collected.pods) == len(pods)
        assert collected.policies == ()
        assert wire.call_count == 2

    @pytest.mark.parametrize(
        "items",
        [
            [_pod("web", "cov-b")],
            [{"metadata": {"name": "web", "namespace": "cov-a"}, "spec": {}}],
            [_pod("Invalid")],
            [_pod("web"), _pod("web", uid="other-uid")],
            [_pod("web"), _pod("api", uid="uid-web")],
            [_pod("web") | {"kind": "NetworkPolicy"}],
        ],
        ids=["scope", "uid", "name", "duplicate-name", "duplicate-uid", "kind"],
    )
    def test_col04_rejects_invalid_resource_references(self, provider, wire, items):
        wire.side_effect = [_response(_page("Pod", items))]

        (collected,) = Networking(provider).collect(_config())

        assert collected.status is CollectionStatus.INCOMPLETE
        assert collected.pods_state.error.code is ErrorCode.INVALID_RESPONSE
        assert collected.policies_state.status is CollectionStatus.NOT_REQUESTED
        assert collected.pods == ()
        assert wire.call_count == 1

    @pytest.mark.parametrize(
        "payload",
        [
            b"{invalid JSON",
            b'"\xff"',
            b'{"extra":NaN}',
            [],
            _page("NetworkPolicy"),
            _page("Pod") | {"apiVersion": "v2"},
            _page("Pod") | {"metadata": {}},
            _page("Pod", version=""),
            _page("Pod", token=None),
            {
                "kind": "PodList",
                "apiVersion": "v1",
                "metadata": {"resourceVersion": "version"},
            },
            _page("Pod") | {"items": None},
            _page("Pod") | {"items": {}},
            _page("Pod", items=[None]),
        ],
        ids=[
            "json",
            "utf8",
            "nonfinite",
            "object",
            "kind",
            "api-version",
            "missing-version",
            "empty-version",
            "token",
            "missing-items",
            "null-items",
            "map-items",
            "invalid-item",
        ],
    )
    def test_col05_invalid_pages_leave_other_namespaces_collectable(
        self, provider, wire, payload
    ):
        wire.side_effect = [
            _response(payload),
            _response(_page("Pod")),
            _response(_page("NetworkPolicy")),
        ]

        a, c = Networking(provider).collect(_config(("cov-c", "cov-a")))

        assert a.namespace == "cov-a"
        assert a.pods_state.error.code is ErrorCode.INVALID_RESPONSE
        assert a.policies_state.status is CollectionStatus.NOT_REQUESTED
        assert c.namespace == "cov-c"
        assert c.status is CollectionStatus.COMPLETE
        assert wire.call_count == 3

    def test_col06_normalizes_selectors_directions_and_rule_structure(
        self, provider, wire
    ):
        expressions = [
            {"key": "app", "operator": "In", "values": ["web"]},
            {"key": "tag", "operator": "NotIn", "values": [""]},
            {"key": "present", "operator": "Exists"},
            {"key": "absent", "operator": "DoesNotExist", "values": []},
        ]
        rules = [
            {
                "from": [
                    {
                        "podSelector": {"matchLabels": {"app": "web"}},
                        "namespaceSelector": {},
                    },
                    {"ipBlock": {"cidr": "192.0.2.0/24", "except": ["192.0.2.1/32"]}},
                ],
                "ports": [
                    {},
                    {"port": 80, "endPort": 90},
                    {"protocol": "UDP", "port": "svc-dns"},
                ],
            },
            {},
        ]
        policies = [
            _policy(
                "both",
                podSelector={
                    "matchLabels": {"app": "web"},
                    "matchExpressions": expressions,
                },
                ingress=rules,
                egress=[{"ports": [{}]}],
            ),
            _policy("implicit-ingress", policyTypes=[], egress=[]),
            _policy(
                "explicit-ingress", policyTypes=["Ingress", "Ingress"], egress=[{}]
            ),
            _policy("deny-egress", policyTypes=["Egress"], egress=[]),
        ]
        wire.side_effect = [
            _response(
                _page(
                    "Pod",
                    [_pod("web", spec={"hostNetwork": True}, labels={"flag": ""})],
                )
            ),
            _response(_page("NetworkPolicy", policies)),
        ]

        (collected,) = Networking(provider).collect(_config())

        assert collected.status is CollectionStatus.COMPLETE
        assert collected.pods[0].host_network is True
        assert collected.pods[0].labels == {"flag": ""}
        both, implicit_ingress, explicit_ingress, deny_egress = collected.policies
        assert both.selector.match_labels == (("app", "web"),)
        assert tuple(
            expression.operator for expression in both.selector.match_expressions
        ) == tuple(SelectorOperator)
        assert both.selector.match_expressions[1].values == frozenset({""})
        assert both.policy_types == frozenset({Direction.INGRESS, Direction.EGRESS})
        assert both.ingress == (NetworkPolicyRule(0, 2, 3), NetworkPolicyRule(1, 0, 0))
        assert both.egress == (NetworkPolicyRule(0, 0, 1),)
        assert (
            implicit_ingress.policy_types
            == explicit_ingress.policy_types
            == frozenset({Direction.INGRESS})
        )
        assert implicit_ingress.egress == ()
        assert explicit_ingress.egress == (NetworkPolicyRule(0, 0, 0),)
        assert deny_egress.policy_types == frozenset({Direction.EGRESS})
        assert deny_egress.egress == ()

    @pytest.mark.parametrize(
        "pod",
        [
            _pod("bad", spec={"hostNetwork": "false"}),
            _pod("bad", spec={"hostNetwork": None}),
            _pod("bad", labels={"app": True}),
            _pod("bad", labels=[]),
            _pod("bad") | {"spec": None},
        ],
        ids=[
            "string-host-network",
            "null-host-network",
            "label-value",
            "labels-shape",
            "spec",
        ],
    )
    def test_col06_rejects_malformed_pods(self, provider, wire, pod):
        wire.side_effect = [_response(_page("Pod", [pod]))]

        (collected,) = Networking(provider).collect(_config())

        assert collected.pods_state.error.code is ErrorCode.INVALID_RESPONSE
        assert wire.call_count == 1

    @pytest.mark.parametrize(
        "spec",
        [
            {},
            {"podSelector": None},
            {"podSelector": {"matchLabel": {}}},
            {"podSelector": {"matchExpressions": [{"key": "app", "operator": "In"}]}},
            {"podSelector": {}, "policyTypes": "Ingress"},
            {"podSelector": {}, "policyTypes": ["Other"]},
            {"podSelector": {}, "policyTypes": ["Ingress", "Egress", "Ingress"]},
            {"podSelector": {}, "ingress": None},
            {"podSelector": {}, "ingress": [None]},
            {"podSelector": {}, "ingress": [{"to": []}]},
            {"podSelector": {}, "ingress": [{"from": None}]},
            {"podSelector": {}, "ingress": [{"from": [None]}]},
            {"podSelector": {}, "ingress": [{"from": [{}]}]},
            {"podSelector": {}, "ingress": [{"from": [{"ipBlock": {}}]}]},
            {
                "podSelector": {},
                "ingress": [
                    {"from": [{"ipBlock": {"cidr": "192.0.2.0/24"}, "podSelector": {}}]}
                ],
            },
            {"podSelector": {}, "ingress": [{"ports": None}]},
            {"podSelector": {}, "ingress": [{"ports": [None]}]},
            {"podSelector": {}, "ingress": [{"ports": [{"protocol": "ICMP"}]}]},
            {"podSelector": {}, "ingress": [{"ports": [{"port": True}]}]},
            {"podSelector": {}, "ingress": [{"ports": [{"port": 65536}]}]},
            {"podSelector": {}, "ingress": [{"ports": [{"port": "80"}]}]},
            {
                "podSelector": {},
                "ingress": [{"ports": [{"port": "svc", "endPort": 80}]}],
            },
            {"podSelector": {}, "ingress": [{"ports": [{"port": 90, "endPort": 80}]}]},
        ],
    )
    def test_col06_rejects_malformed_policy_specs(self, provider, wire, spec):
        wire.side_effect = [
            _response(_page("Pod", [_pod("web")])),
            _response(_page("NetworkPolicy", [_policy("bad") | {"spec": spec}])),
        ]

        (collected,) = Networking(provider).collect(_config())

        assert collected.status is CollectionStatus.INCOMPLETE
        assert collected.policies_state.error.code is ErrorCode.INVALID_RESPONSE
        assert collected.pods_state.status is CollectionStatus.COMPLETE
        assert collected.pods == collected.policies == ()
        assert wire.call_count == 2

    def test_col07_copies_session_and_closes_dedicated_client_and_pool(
        self, provider, wire, monkeypatch
    ):
        source = provider.session.api_client
        original_pool = source.rest_client.pool_manager
        configuration = source.configuration
        configuration.proxy = "http://proxy.invalid:3128"
        configuration.no_proxy = ""
        configuration.proxy_headers = {"X-Proxy-Header": "proxy-value"}
        configuration.ssl_ca_cert = "test-ca.pem"
        configuration.cert_file = "test-cert.pem"
        configuration.key_file = "test-key.pem"
        configuration.tls_server_name = "cluster.invalid"

        def refresh(copied):
            copied.api_key["authorization"] = "refreshed-token"
            copied.api_key_prefix["authorization"] = "Refreshed"

        configuration.refresh_api_key_hook = Mock(side_effect=refresh)
        close_client = Mock()
        clear_pool = Mock()
        monkeypatch.setattr(
            client.ApiClient, "close", lambda instance: close_client(instance)
        )
        monkeypatch.setattr(PoolManager, "clear", lambda instance: clear_pool(instance))
        responses = [_response(_page("Pod")), _response(_page("NetworkPolicy"))]
        wire.side_effect = responses

        (collected,) = Networking(provider).collect(_config())

        assert collected.status is CollectionStatus.COMPLETE
        assert all(response.closed for response in responses)
        (audit_client,) = close_client.call_args.args
        assert audit_client is not source
        assert audit_client.configuration is not configuration
        assert audit_client.rest_client.pool_manager is wire.call_args.args[0]
        assert isinstance(wire.call_args.args[0], ProxyManager)
        clear_pool.assert_called_once_with(audit_client.rest_client.pool_manager)
        assert source.rest_client.pool_manager is original_pool
        assert configuration.retries.total == 5
        assert audit_client.configuration.retries is False
        assert configuration.api_key == {"authorization": "test-token"}
        assert configuration.api_key_prefix == {"authorization": "Bearer"}
        assert audit_client.default_headers == source.default_headers
        assert audit_client.default_headers is not source.default_headers
        assert (
            audit_client.configuration.proxy_headers is not configuration.proxy_headers
        )
        assert configuration.refresh_api_key_hook.call_count == 2
        for call in wire.call_args_list:
            assert (
                call.kwargs["headers"]["authorization"] == "Refreshed refreshed-token"
            )
        transport_config = audit_client.rest_client.pool_manager.connection_pool_kw
        assert Retry.from_int(transport_config["retries"]).total is False
        assert transport_config["ca_certs"] == "test-ca.pem"
        assert transport_config["cert_file"] == "test-cert.pem"
        assert transport_config["key_file"] == "test-key.pem"
        assert transport_config["server_hostname"] == "cluster.invalid"
        assert (
            audit_client.rest_client.pool_manager.proxy_headers["X-Proxy-Header"]
            == "proxy-value"
        )

    def test_col07_sanitizes_errors_and_leaves_error_bodies_unread(
        self, provider, wire, monkeypatch, caplog
    ):
        first = _response(_page("Pod", [_pod("web")], token="private-page-token"))
        forbidden = _response(b"private-response-body", status=403)
        read_error_body = Mock(
            side_effect=AssertionError("The error body should be unread")
        )
        monkeypatch.setattr(forbidden, "read", read_error_body)
        auth_failure = client.ApiException(
            status=0, reason="private-auth-error https://cluster.invalid"
        )
        auth_failure.body = "private-auth-body"
        wire.side_effect = [first, forbidden, auth_failure]

        with caplog.at_level(logging.DEBUG):
            a, b = Networking(provider).collect(_config(("cov-a", "cov-b")))

        assert a.pods_state.error.code is ErrorCode.HTTP_403
        assert b.pods_state.error.code is ErrorCode.CLIENT_ERROR
        assert a.pods_state.count == 1
        assert first.closed and forbidden.closed
        read_error_body.assert_not_called()
        assert "namespace=cov-a api=list_namespaced_pod code=HTTP_403" in caplog.text
        assert (
            "namespace=cov-b api=list_namespaced_pod code=CLIENT_ERROR" in caplog.text
        )
        for secret in (
            "private-page-token",
            "private-response-body",
            "private-auth-error",
            "private-auth-body",
            "test-token",
            "cluster.invalid",
        ):
            assert secret not in caplog.text

    def test_col07_cleans_up_on_unexpected_collection_exit(
        self, provider, wire, monkeypatch
    ):
        collector = Networking(provider)
        close_client = Mock()
        clear_pool = Mock()
        monkeypatch.setattr(
            client.ApiClient, "close", lambda instance: close_client(instance)
        )
        monkeypatch.setattr(PoolManager, "clear", lambda instance: clear_pool(instance))
        monkeypatch.setattr(
            collector,
            "_collect_namespace",
            Mock(side_effect=RuntimeError("unexpected exit")),
        )

        with pytest.raises(RuntimeError, match="unexpected exit"):
            collector.collect(_config())

        (audit_client,) = close_client.call_args.args
        clear_pool.assert_called_once_with(audit_client.rest_client.pool_manager)
        wire.assert_not_called()

    def test_col07_auth_refresh_timeout_is_a_permanent_client_error(
        self, provider, wire, clock, caplog
    ):
        refresh = Mock(side_effect=TimeoutError("private-auth-refresh-data"))
        provider.session.api_client.configuration.refresh_api_key_hook = refresh

        (collected,) = Networking(provider).collect(_config())

        assert collected.pods_state.error.code is ErrorCode.CLIENT_ERROR
        assert collected.pods_state.error.attempt == 1
        assert collected.policies_state.status is CollectionStatus.NOT_REQUESTED
        assert refresh.call_count == 1
        assert clock.sleeps == []
        wire.assert_not_called()
        assert "private-auth-refresh-data" not in caplog.text

    def test_col07_client_initialization_failure_is_sanitized(
        self, provider, wire, monkeypatch, caplog
    ):
        monkeypatch.setattr(
            networking_service,
            "_CollectionApiClient",
            Mock(side_effect=ValueError("private-client-configuration")),
        )

        (skipped,) = Networking(provider).collect(_config())

        assert skipped.status is CollectionStatus.NOT_REQUESTED
        assert (
            skipped.pods_state.reason
            == skipped.policies_state.reason
            == ErrorCode.CLIENT_ERROR.value
        )
        assert skipped.pods_state.requests == skipped.policies_state.requests == 0
        wire.assert_not_called()
        assert "code=CLIENT_ERROR" in caplog.text
        assert "private-client-configuration" not in caplog.text


class TestPagination:
    def test_page01_follows_continuation_through_empty_page(self, provider, wire):
        wire.side_effect = [
            _response(_page("Pod", [_pod("first")], token="next-1")),
            _response(_page("Pod", token="next-2")),
            _response(_page("Pod", [_pod("last")])),
            _response(_page("NetworkPolicy", version="different-list-version")),
        ]

        (collected,) = Networking(provider).collect(_config(page_size=1))

        assert collected.status is CollectionStatus.COMPLETE
        assert [pod.ref.name for pod in collected.pods] == ["first", "last"]
        assert collected.pods_state.requests == 3
        assert collected.policies_state.requests == 1
        assert [dict(call.kwargs["fields"]) for call in wire.call_args_list] == [
            {"limit": 1, "timeoutSeconds": 10},
            {"limit": 1, "timeoutSeconds": 10, "continue": "next-1"},
            {"limit": 1, "timeoutSeconds": 10, "continue": "next-2"},
            {"limit": 1, "timeoutSeconds": 10},
        ]

    def test_page02_restarts_only_the_expired_list(self, provider, wire):
        wire.side_effect = [
            _response(_page("Pod", [_pod("web")], version="pods")),
            _response(
                _page(
                    "NetworkPolicy",
                    [_policy("reused"), _policy("old")],
                    version="old",
                    token="cursor",
                )
            ),
            _response({"metadata": {"continue": "replacement"}}, status=410),
            _response(
                _page(
                    "NetworkPolicy", [_policy("reused")], version="new", token="cursor"
                )
            ),
            _response(_page("NetworkPolicy", [_policy("new")], version="new")),
        ]

        (collected,) = Networking(provider).collect(_config(page_size=2))

        assert collected.status is CollectionStatus.COMPLETE
        assert collected.pods_state.requests == 1
        assert collected.pods_state.resource_version == "pods"
        assert collected.policies_state.requests == 4
        assert collected.policies_state.restarts == 1
        assert collected.policies_state.resource_version == "new"
        assert collected.policies_state.count == 2
        assert [policy.ref.name for policy in collected.policies] == ["reused", "new"]
        assert [
            dict(call.kwargs["fields"]).get("continue") for call in wire.call_args_list
        ] == [None, None, "cursor", None, "cursor"]

    def test_page02_repeated_expiry_is_incomplete_with_discarded_count(
        self, provider, wire, clock
    ):
        wire.side_effect = [
            _response(
                _page(
                    "Pod",
                    [_pod("old-a"), _pod("old-b")],
                    version="old",
                    token="old-cursor",
                )
            ),
            _response({}, status=410),
            _response(_page("Pod", [_pod("new")], version="new", token="new-cursor")),
            _response({}, status=410),
        ]

        (collected,) = Networking(provider).collect(_config())

        assert collected.status is CollectionStatus.INCOMPLETE
        assert collected.pods_state.error.code is ErrorCode.TOKEN_EXPIRED
        assert collected.pods_state.error.page == 2
        assert collected.pods_state.requests == 4
        assert collected.pods_state.restarts == 1
        assert collected.pods_state.count == 3
        assert collected.pods_state.resource_version is None
        assert collected.policies_state.status is CollectionStatus.NOT_REQUESTED
        assert collected.pods == ()
        assert wire.call_count == 4
        assert clock.sleeps == []

    def test_page03_honors_retry_after_seconds_and_date_on_same_page(
        self, provider, wire, clock
    ):
        retry_at = format_datetime(clock.start + timedelta(seconds=5), usegmt=True)
        wire.side_effect = [
            _response(_page("Pod", [_pod("a")], token="cursor")),
            _response({}, status=429, headers={"Retry-After": "2"}),
            _response({}, status=503, headers={"retry-after": retry_at}),
            _response(_page("Pod", [_pod("b")])),
            _response(_page("NetworkPolicy")),
        ]

        (collected,) = Networking(provider).collect(_config(page_size=1))

        assert collected.status is CollectionStatus.COMPLETE
        assert collected.pods_state.requests == 4
        assert collected.pods_state.restarts == 0
        assert (
            collected.pods_state.finished_at - collected.pods_state.started_at
            == timedelta(seconds=5)
        )
        assert clock.sleeps == [2, 3]
        for call in wire.call_args_list[1:4]:
            assert dict(call.kwargs["fields"]) == {
                "limit": 1,
                "timeoutSeconds": 10,
                "continue": "cursor",
            }

    def test_page03_invalid_retry_after_uses_backoff(self, provider, wire, clock):
        limited = client.ApiException(status=429)
        limited.headers = {"retry-after": "not-a-date"}
        wire.side_effect = [
            limited,
            _response(_page("Pod", [_pod("web")])),
            _response(_page("NetworkPolicy")),
        ]

        (collected,) = Networking(provider).collect(_config())

        assert collected.status is CollectionStatus.COMPLETE
        assert collected.pods_state.requests == 2
        assert [pod.ref.name for pod in collected.pods] == ["web"]
        assert clock.sleeps == [0.5]
        assert wire.call_count == 3

    @pytest.mark.parametrize("retry_after", ["60", "600"])
    def test_page03_does_not_sleep_when_retry_after_exhausts_budget(
        self, provider, wire, clock, retry_after
    ):
        wire.side_effect = [
            _response({}, status=429, headers={"Retry-After": retry_after})
        ]

        (collected,) = Networking(provider).collect(_config())

        assert collected.pods_state.error.code is ErrorCode.BUDGET_EXHAUSTED
        assert collected.pods_state.requests == 1
        assert collected.policies_state.status is CollectionStatus.NOT_REQUESTED
        assert clock.sleeps == []
        assert wire.call_count == 1

    @pytest.mark.parametrize(
        "failure, code, attempts",
        [
            (504, ErrorCode.HTTP_5XX, 3),
            (
                ReadTimeoutError(None, "/mock", "mock read timed out"),
                ErrorCode.TIMEOUT,
                3,
            ),
            (
                MaxRetryError(
                    None, "/mock", ReadTimeoutError(None, "/mock", "timeout")
                ),
                ErrorCode.TIMEOUT,
                3,
            ),
            (DecodeError("invalid payload"), ErrorCode.INVALID_RESPONSE, 1),
            (
                ProtocolError("mock connection reset", ConnectionResetError()),
                ErrorCode.TRANSIENT_TRANSPORT,
                3,
            ),
            (SSLError("mock certificate failure"), ErrorCode.TLS_ERROR, 1),
            (ssl.SSLError("mock permanent TLS failure"), ErrorCode.TLS_ERROR, 1),
            (
                ValueError("mock permanent client configuration error"),
                ErrorCode.CLIENT_ERROR,
                1,
            ),
            (302, ErrorCode.HTTP_OTHER, 1),
        ],
        ids=[
            "504",
            "timeout",
            "wrapped-timeout",
            "decode-error",
            "connection-reset",
            "urllib3-tls",
            "tls",
            "configuration",
            "redirect",
        ],
    )
    def test_page04_only_transient_failures_retry(
        self, provider, wire, clock, failure, code, attempts
    ):
        wire.side_effect = [
            (
                _response(
                    {}, status=failure, headers={"Location": "https://other.invalid"}
                )
                if isinstance(failure, int)
                else failure
            )
            for _ in range(attempts)
        ]

        (collected,) = Networking(provider).collect(_config())

        assert collected.pods_state.status is CollectionStatus.INCOMPLETE
        assert collected.pods_state.error.code is code
        assert collected.pods_state.error.attempt == attempts
        assert collected.pods_state.requests == attempts
        assert collected.policies_state.status is CollectionStatus.NOT_REQUESTED
        assert wire.call_count == attempts
        assert clock.sleeps == ([0.5, 1.0] if attempts == 3 else [])

    @pytest.mark.parametrize(
        "status, code",
        [
            (404, ErrorCode.HTTP_404),
            (410, ErrorCode.TOKEN_EXPIRED),
            (201, ErrorCode.HTTP_OTHER),
        ],
    )
    def test_page05_first_page_http_errors_never_become_empty_success(
        self, provider, wire, clock, status, code
    ):
        wire.side_effect = [_response(_page("Pod"), status=status)]

        (collected,) = Networking(provider).collect(_config())

        assert collected.status is CollectionStatus.INCOMPLETE
        assert collected.pods_state.error.code is code
        assert collected.pods_state.restarts == 0
        assert collected.pods_state.requests == 1
        assert wire.call_count == 1
        assert clock.sleeps == []

    @pytest.mark.parametrize(
        "second_page",
        [
            _page("Pod", token="cursor"),
            _page("Pod", version="inconsistent"),
            _page("Pod", [_pod("web", uid="new-uid")]),
            _page("Pod", [_pod("other", uid="uid-web")]),
        ],
        ids=[
            "repeated-token",
            "inconsistent-version",
            "duplicate-name",
            "duplicate-uid",
        ],
    )
    def test_page05_rejects_inconsistent_followup_page(
        self, provider, wire, second_page
    ):
        wire.side_effect = [
            _response(_page("Pod", [_pod("web")], token="cursor")),
            _response(second_page),
            _response(_page("Pod")),
            _response(_page("NetworkPolicy")),
        ]

        a, b = Networking(provider).collect(_config(("cov-a", "cov-b")))

        assert a.pods_state.error.code is ErrorCode.INVALID_RESPONSE
        assert a.pods_state.error.page == 2
        assert a.pods_state.count == 1
        assert a.pods == ()
        assert b.status is CollectionStatus.COMPLETE
        assert wire.call_count == 4

    @pytest.mark.parametrize("pod_count", [1, 2], ids=["after-last", "before-next"])
    def test_page06_expiry_during_pod_parsing_discards_page(
        self, provider, wire, clock, monkeypatch, pod_count
    ):
        parse_pod = networking_service._parse_pod

        def slow_parse(item, namespace):
            clock.elapsed += 30
            return parse_pod(item, namespace)

        parser = Mock(side_effect=slow_parse)
        monkeypatch.setattr(networking_service, "_parse_pod", parser)
        pods = [_pod(f"pod-{i}") for i in range(pod_count)]
        wire.side_effect = [_response(_page("Pod", pods))]

        first, second = Networking(provider).collect(
            _config(("cov-a", "cov-b"), collection_timeout_seconds=30)
        )

        parser.assert_called_once()
        assert first.pods_state.status is CollectionStatus.INCOMPLETE
        assert first.pods_state.error.code is ErrorCode.BUDGET_EXHAUSTED
        assert first.pods == ()
        assert first.policies_state.status is CollectionStatus.NOT_REQUESTED
        assert second.status is CollectionStatus.NOT_REQUESTED
        assert wire.call_count == 1

    def test_page06_total_budget_expiry_closes_stream_and_marks_remaining_unrequested(
        self, provider, wire, clock, monkeypatch
    ):
        late = _response(
            _page("Pod", [_pod("large", "cov-b", annotation="x" * 200_000)])
        )
        read = late.read

        def exhaust_budget(size):
            clock.elapsed += 30
            return read(size)

        read_chunk = Mock(side_effect=exhaust_budget)
        monkeypatch.setattr(late, "read", read_chunk)
        wire.side_effect = [
            _response(_page("Pod", [_pod("kept")])),
            _response(_page("NetworkPolicy")),
            _response(_page("Pod", [_pod("discarded", "cov-b")], token="cursor")),
            late,
        ]

        a, b, c = Networking(provider).collect(
            _config(("cov-a", "cov-b", "cov-c"), collection_timeout_seconds=30)
        )

        assert a.status is CollectionStatus.COMPLETE
        assert [pod.ref.name for pod in a.pods] == ["kept"]
        assert b.status is CollectionStatus.INCOMPLETE
        assert b.pods_state.error.code is ErrorCode.BUDGET_EXHAUSTED
        assert b.pods_state.requests == 2
        assert b.pods_state.count == 1
        assert b.pods == ()
        assert b.policies_state.status is CollectionStatus.NOT_REQUESTED
        assert c.status is CollectionStatus.NOT_REQUESTED
        assert (
            c.pods_state.reason
            == c.policies_state.reason
            == ErrorCode.BUDGET_EXHAUSTED.value
        )
        assert c.pods_state.requests == c.policies_state.requests == 0
        read_chunk.assert_called_once_with(64 * 1024)
        assert late.closed
        assert wire.call_count == 4

    def test_page06_per_list_budget_limits_timeouts_and_leaves_next_namespace_available(
        self, provider, wire, clock
    ):
        responses = iter(
            [
                _response(_page("Pod", [_pod("buffered")], token="cursor")),
                _response(_page("Pod")),
                _response(_page("Pod")),
                _response(_page("NetworkPolicy")),
            ]
        )

        def advance_time(pool, method, url, **kwargs):
            clock.elapsed += {1: 59, 2: 1}.get(wire.call_count, 0)
            return next(responses)

        wire.side_effect = advance_time

        a, b = Networking(provider).collect(_config(("cov-a", "cov-b")))

        assert a.pods_state.error.code is ErrorCode.BUDGET_EXHAUSTED
        assert a.pods_state.requests == 2
        assert a.pods_state.count == 1
        assert a.pods_state.finished_at - a.pods_state.started_at == timedelta(
            seconds=60
        )
        assert b.status is CollectionStatus.COMPLETE
        assert wire.call_count == 4
        second_timeout = wire.call_args_list[1].kwargs["timeout"]
        assert second_timeout.connect_timeout == second_timeout.read_timeout == 1


class TestRBAC:
    def test_rbac01_isolates_policy_403_between_complete_namespaces(
        self, provider, wire, caplog
    ):
        wire.side_effect = [
            _response(_page("Pod", [_pod("web", "cov-a")])),
            _response(_page("NetworkPolicy", [_policy("allow", "cov-a")])),
            _response(_page("Pod", [_pod("web", "cov-b")])),
            _response({}, status=403),
            _response(_page("Pod")),
            _response(_page("NetworkPolicy")),
        ]

        a, b, c = Networking(provider).collect(_config(("cov-c", "cov-b", "cov-a")))

        assert (a.namespace, b.namespace, c.namespace) == ("cov-a", "cov-b", "cov-c")
        assert a.status is c.status is CollectionStatus.COMPLETE
        assert a.pods[0].ref.namespace == a.policies[0].ref.namespace == "cov-a"
        assert b.status is CollectionStatus.INCOMPLETE
        assert b.pods_state.status is CollectionStatus.COMPLETE
        assert b.policies_state.error.code is ErrorCode.HTTP_403
        assert b.policies_state.error.resource is ResourceKind.NETWORK_POLICIES
        assert b.policies_state.requests == 1
        assert b.pods == b.policies == c.pods == c.policies == ()
        assert wire.call_count == 6
        assert "verb=list resource=networkpolicies.networking.k8s.io" in caplog.text
        assert (
            "requested_namespaces=3 complete_namespaces=2 incomplete_namespaces=1"
            in caplog.text
        )

    @pytest.mark.parametrize(
        "status, code", [(401, ErrorCode.HTTP_401), (403, ErrorCode.HTTP_403)]
    )
    def test_rbac02_pod_denial_has_no_retry_or_policy_list(
        self, provider, wire, clock, status, code
    ):
        wire.side_effect = [_response({}, status=status)]

        (collected,) = Networking(provider).collect(_config())

        assert collected.pods_state.error.code is code
        assert collected.pods_state.requests == 1
        assert collected.policies_state.status is CollectionStatus.NOT_REQUESTED
        assert collected.policies_state.requests == 0
        assert wire.call_count == 1
        assert wire.call_args.args[2].endswith("/pods")
        assert clock.sleeps == []


class TestPerformance:
    @pytest.mark.parametrize("size", [3, 20, 100])
    def test_perf01_only_sends_the_expected_pages(self, provider, wire, size):
        namespaces = [f"ns-{index:03}" for index in range(size)]
        provider.namespaces = namespaces + ["unselected"]
        responses = []
        for namespace in namespaces:
            for kind, make_resource in (("Pod", _pod), ("NetworkPolicy", _policy)):
                resources = [
                    make_resource(f"item-{index}", namespace) for index in range(3)
                ]
                responses.extend(
                    [
                        _response(_page(kind, resources[:2], token="cursor")),
                        _response(_page(kind, resources[2:])),
                    ]
                )
        wire.side_effect = responses

        results = Networking(provider).collect(
            _config(reversed(namespaces), page_size=2)
        )

        assert [result.namespace for result in results] == namespaces
        assert all(result.status is CollectionStatus.COMPLETE for result in results)
        assert all(
            result.pods_state.requests == result.policies_state.requests == 2
            for result in results
        )
        assert all(
            result.pods_state.count == result.policies_state.count == 3
            for result in results
        )
        assert wire.call_count == size * 4
        for namespace, index in zip(namespaces, range(0, wire.call_count, 4)):
            calls = wire.call_args_list[index : index + 4]
            assert [call.args[2].rsplit("/", 2)[-2:] for call in calls] == [
                [namespace, "pods"]
            ] * 2 + [[namespace, "networkpolicies"]] * 2
            assert [dict(call.kwargs["fields"]).get("continue") for call in calls] == [
                None,
                "cursor",
                None,
                "cursor",
            ]

    def test_perf01_disabled_collection_constructs_no_client_and_calls_no_api(
        self, provider, wire, monkeypatch
    ):
        factory = Mock(
            side_effect=AssertionError("No dedicated client should be created")
        )
        monkeypatch.setattr(networking_service, "_CollectionApiClient", factory)
        collector = Networking(provider)

        assert collector.collect(NetworkPolicyCoverageConfig()) == ()
        (skipped,) = collector.collect(
            NetworkPolicyCoverageConfig(namespaces=["cov-a"])
        )

        assert skipped.status is CollectionStatus.NOT_REQUESTED
        assert skipped.pods_state.reason == skipped.policies_state.reason == "disabled"
        factory.assert_not_called()
        wire.assert_not_called()

    def test_outside_provider_scope_skips_entire_collection(self, provider, wire):
        results = Networking(provider).collect(_config(("cov-a", "out-of-scope")))

        assert [result.namespace for result in results] == ["cov-a", "out-of-scope"]
        assert all(
            result.status is CollectionStatus.NOT_REQUESTED for result in results
        )
        assert all(
            result.pods_state.reason == "outside_provider_scope" for result in results
        )
        wire.assert_not_called()
