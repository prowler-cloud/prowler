"""Run NetworkPolicy checks through the CLI and SDK execution boundaries."""

import json
import sys
from contextlib import closing
from importlib.util import find_spec, module_from_spec
from io import BytesIO
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch
from weakref import WeakValueDictionary

import pytest
from alive_progress import alive_bar
from urllib3 import HTTPResponse, PoolManager

from kubernetes import client
from prowler.lib.check.check import (
    _resolve_check_module,
    execute_checks,
)
from prowler.lib.check.models import Check_Report_Kubernetes
from prowler.lib.outputs.finding import Finding
from prowler.lib.scan.scan import Scan
from prowler.providers.common.models import ProviderOutputOptions
from prowler.providers.common.provider import Provider
from prowler.providers.kubernetes.kubernetes_provider import KubernetesProvider
from prowler.providers.kubernetes.models import KubernetesSession

COVERAGE = "networking_network_policy_coverage_required"
UNRESTRICTED = "networking_network_policy_no_unrestricted_rules"
NETWORKING_CHECKS = (COVERAGE, UNRESTRICTED)
LEGACY = "core_minimize_hostNetwork_containers"


def _check_class(check_id):
    module = _resolve_check_module("kubernetes", "networking", check_id)
    return getattr(module, check_id)


@pytest.fixture
def make_provider(monkeypatch):
    monkeypatch.setattr(Provider, "_global", None)
    # Other checks can keep a provider alive in their module-level clients.
    monkeypatch.setattr(KubernetesProvider, "_instances", WeakValueDictionary())
    clients = []

    def create(
        cluster="cluster-a", *, enabled=True, namespaces=("cov-a",), mutelist=None
    ):
        config = client.Configuration(host=f"https://{cluster}.invalid")
        config.proxy = None
        config.api_key = {"authorization": f"test-{cluster}"}
        api_client = client.ApiClient(config)
        clients.append(api_client)
        session = KubernetesSession(
            api_client,
            {
                "name": "test-context",
                "context": {"user": "test-user", "cluster": cluster},
            },
        )
        audit_config = {}
        if enabled is not None:
            audit_config["network_policy_coverage"] = {
                "enabled": enabled,
                "namespaces": list(namespaces),
                "require_ingress": True,
                "disallow_unrestricted_ingress": True,
            }
        with patch.object(KubernetesProvider, "setup_session", return_value=session):
            return KubernetesProvider(
                namespace=list(namespaces),
                config_content=audit_config,
                mutelist_content=mutelist or {},
            )

    yield create
    for api_client in clients:
        api_client.close()
        api_client.rest_client.pool_manager.clear()


@pytest.fixture(autouse=True)
def wire(monkeypatch):
    request = Mock(side_effect=AssertionError("Unexpected Kubernetes request"))

    def fake_request(pool, method, url, **kwargs):
        return request(pool, method, url, **kwargs)

    monkeypatch.setattr(PoolManager, "request", fake_request)
    return request


@pytest.fixture(autouse=True)
def current_console(monkeypatch):
    # The progress library's default stream may outlive one pytest capture.
    def progress(*args, **kwargs):
        return alive_bar(*args, file=sys.stdout, **kwargs)

    monkeypatch.setattr("prowler.lib.check.check.alive_bar", progress)


@pytest.fixture
def legacy_pods(monkeypatch):
    core_package = "prowler.providers.kubernetes.services.core"
    module_name = f"{core_package}.{LEGACY}.{LEGACY}"
    core_client = SimpleNamespace(pods={})
    legacy_module = sys.modules.get(module_name)
    if legacy_module is None:
        client_module = ModuleType(f"{core_package}.core_client")
        client_module.core_client = core_client
        monkeypatch.setitem(sys.modules, client_module.__name__, client_module)
        spec = find_spec(module_name)
        legacy_module = module_from_spec(spec)
        monkeypatch.setitem(sys.modules, module_name, legacy_module)
        spec.loader.exec_module(legacy_module)
    else:
        monkeypatch.setattr(legacy_module, "core_client", core_client)
    return core_client.pods


def _response(body, status=200):
    return HTTPResponse(
        body=BytesIO(json.dumps(body).encode("utf-8")),
        status=status,
        preload_content=False,
    )


def _list_response(kind, items):
    return _response(
        {
            "kind": f"{kind}List",
            "apiVersion": "v1" if kind == "Pod" else "networking.k8s.io/v1",
            "metadata": {"resourceVersion": "test-version"},
            "items": items,
        }
    )


def _pod(name="web", *, uid="pod-web", namespace="cov-a", labels=None):
    return {
        "metadata": {
            "name": name,
            "uid": uid,
            "namespace": namespace,
            "labels": labels or {},
        },
        "spec": {},
    }


def _sample(*pods, selector=None, namespace="cov-a"):
    policy = {
        "metadata": {"name": "allow", "uid": "policy-allow", "namespace": namespace},
        "spec": {
            "podSelector": selector or {},
            "policyTypes": ["Ingress"],
            "ingress": [{}],
        },
    }
    return [_list_response("Pod", pods), _list_response("NetworkPolicy", [policy])]


def _options(only_logs=False):
    return ProviderOutputOptions(
        SimpleNamespace(only_logs=only_logs, verbose=True), bulk_checks_metadata={}
    )


def _mute(check_id, resource, cluster="cluster-a"):
    return {
        "Accounts": {
            cluster: {
                "Checks": {
                    check_id: {"Regions": ["cov-a"], "Resources": [resource]},
                }
            }
        }
    }


@pytest.mark.parametrize("only_logs", [False, True], ids=["normal", "only-logs"])
@pytest.mark.parametrize(
    "selection",
    [(COVERAGE,), (UNRESTRICTED,), NETWORKING_CHECKS, (UNRESTRICTED, COVERAGE)],
    ids=["coverage", "unrestricted", "both", "reversed"],
)
def test_cli_executes_selected_networking_checks(
    make_provider, wire, capsys, only_logs, selection
):
    provider = make_provider(mutelist=_mute(UNRESTRICTED, "web"))
    wire.side_effect = [response for _ in selection for response in _sample(_pod())]
    output_options = _options(only_logs)

    reports = execute_checks(
        list(selection), provider, None, "config.yaml", output_options
    )

    assert [report.check_metadata.CheckID for report in reports] == list(selection)
    assert wire.call_count == 2 * len(selection)
    assert provider.audit_metadata.completed_checks == len(selection)

    for report in reports:
        assert isinstance(report, Check_Report_Kubernetes)
        check_id = report.check_metadata.CheckID
        status = "PASS" if check_id == COVERAGE else "FAIL"
        assert report.status == status
        assert report.namespace == "cov-a"
        assert report.resource_id == "pod-web"
        assert report.muted is (check_id == UNRESTRICTED)
        finding = Finding.generate_output(provider, report, output_options)
        assert (
            finding.uid
            == f"prowler-kubernetes-{check_id}-cluster-a-namespace: cov-a-web"
        )
        assert finding.resource_uid == "pod-web"
        assert finding.check_id == check_id
        assert finding.muted is report.muted
        assert json.loads(finding.json())["raw"] == report.raw

    printed = capsys.readouterr().out
    assert all(check_id in printed for check_id in selection)
    assert ("Scan completed!" in printed) is not only_logs
    if UNRESTRICTED in selection:
        assert "MUTED (FAIL)" in printed


def _scan(provider, checks=NETWORKING_CHECKS):
    return Scan(provider, checks=list(checks)).scan()


def _uids(batch):
    return [finding.resource_uid for finding in batch[1]]


def test_interleaved_scans_collect_independently(make_provider, wire):
    provider = make_provider()
    wire.side_effect = [
        response
        for uid in ("first", "second", "third", "fourth")
        for response in _sample(_pod(uid=uid))
    ]
    with closing(_scan(provider)) as a, closing(_scan(provider)) as b:
        assert _uids(next(a)) == ["first"]
        assert _uids(next(b)) == ["second"]
        assert _uids(next(a)) == ["third"]
        assert _uids(next(b)) == ["fourth"]
    assert wire.call_count == 8


def test_direct_call_does_not_consume_a_scan(make_provider, wire):
    provider = make_provider()
    wire.side_effect = [
        response
        for uid in ("first", "direct", "resumed")
        for response in _sample(_pod(uid=uid))
    ]
    with closing(_scan(provider)) as scan:
        assert _uids(next(scan)) == ["first"]
        reports = _check_class(UNRESTRICTED)().execute()
        assert [r.resource_id for r in reports] == ["direct"]
        assert _uids(next(scan)) == ["resumed"]
    assert wire.call_count == 6


def test_close_does_not_trigger_another_collection(make_provider, wire):
    provider = make_provider()
    wire.side_effect = _sample(_pod()) + _sample(_pod(uid="new"))
    with closing(_scan(provider)) as scan:
        assert _uids(next(scan)) == ["pod-web"]
    assert wire.call_count == 2
    (batch,) = list(_scan(provider, [UNRESTRICTED]))
    assert _uids(batch) == ["new"]
    assert wire.call_count == 4


@pytest.mark.usefixtures("legacy_pods")
def test_ambiguous_provider_skips_both_scans(make_provider, wire, caplog):
    a = make_provider("a")
    b = make_provider("b")
    wire.side_effect = _sample(_pod(uid="from-b"))
    checks = [LEGACY, *NETWORKING_CHECKS]
    with closing(_scan(a, checks)) as scan_a, closing(_scan(b, checks)) as scan_b:
        next(scan_b)
        next(scan_a)
        assert all(batch == [] for _, batch in [*scan_a, *scan_b])
    wire.assert_not_called()
    assert "multiple Kubernetes providers" in caplog.text


def test_skip_disabled_invalid_and_out_of_scope(make_provider, wire, caplog):
    p = make_provider(enabled=False)
    assert [batch for _, batch in _scan(p)] == [[], []]
    block = p.audit_config["network_policy_coverage"]
    block["enabled"] = "sensitive-invalid-value"
    assert [batch for _, batch in _scan(p)] == [[], []]
    assert "sensitive-invalid-value" not in caplog.text
    block.update(enabled=True, namespaces=["outside"])
    assert [batch for _, batch in _scan(p)] == [[], []]
    wire.assert_not_called()


def test_inactive_direction_does_not_collect(make_provider, wire):
    p = make_provider()
    p.audit_config["network_policy_coverage"]["require_ingress"] = False
    wire.side_effect = _sample(_pod())
    results = list(_scan(p))
    assert [_uids(batch) for batch in results] == [[], ["pod-web"]]
    assert wire.call_count == 2


def test_failed_namespace_does_not_hide_healthy_namespace(make_provider, wire):
    p = make_provider(namespaces=("cov-a", "cov-b"))
    wire.side_effect = [
        response
        for _ in NETWORKING_CHECKS
        for response in [
            _list_response("Pod", [_pod()]),
            _response({"message": "denied"}, 403),
            *_sample(_pod(namespace="cov-b", uid="good"), namespace="cov-b"),
        ]
    ]
    assert [_uids(batch) for batch in _scan(p)] == [["good"], ["good"]]
    assert wire.call_count == 8


def test_previous_provider_is_not_retained_by_client(make_provider, wire):
    import gc
    from weakref import ref

    wire.side_effect = _sample(_pod(uid="one")) + _sample(_pod(uid="two"))
    first = make_provider("one")
    assert _check_class(COVERAGE)().execute()[0].resource_id == "one"
    old = ref(first)
    second = make_provider("two")
    del first
    gc.collect()
    assert old() is None
    (batch,) = list(_scan(second, [COVERAGE]))
    assert _uids(batch) == ["two"]
    assert batch[1][0].account_uid == "two"
    assert wire.call_count == 4


def test_provider_switch_during_collection_discards_findings(
    make_provider, wire, caplog
):
    first = make_provider()
    responses = iter(_sample(_pod()))

    def switch(*args, **kwargs):
        if wire.call_count == 2:
            make_provider("second")
        return next(responses)

    wire.side_effect = switch
    assert list(_scan(first, [COVERAGE])) == [(100, [])]
    assert "scope changed" in caplog.text
    assert wire.call_count == 2


def test_failed_collection_does_not_leak_response_or_affect_next_check(
    make_provider, wire, caplog, monkeypatch
):
    from prowler.providers.kubernetes.services.networking.networking_service import (
        Networking,
    )

    provider = make_provider()
    wire.side_effect = _sample(_pod())
    with closing(_scan(provider)) as scan:
        with monkeypatch.context() as patcher:
            patcher.setattr(
                Networking,
                "collect",
                Mock(side_effect=RuntimeError("sensitive detail")),
            )
            assert _uids(next(scan)) == []
        assert _uids(next(scan)) == ["pod-web"]
    assert "sensitive detail" not in caplog.text
    assert "RuntimeError" in caplog.text
    assert wire.call_count == 2


def test_session_endpoint_change_between_checks_stops_collection(
    make_provider, wire, caplog
):
    provider = make_provider()
    wire.side_effect = _sample(_pod()) + _sample(_pod(uid="wrong-cluster"))
    with closing(_scan(provider)) as scan:
        assert _uids(next(scan)) == ["pod-web"]
        provider.session.api_client.configuration.host = "https://different.invalid"
        assert _uids(next(scan)) == []
    assert wire.call_count == 2
    assert "session" in caplog.text
