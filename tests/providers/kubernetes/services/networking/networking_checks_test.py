"""Validate NetworkPolicy check discovery, reports and output formats."""

import json
import sys
from csv import DictReader
from datetime import datetime, timedelta, timezone
from html import unescape
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from kubernetes.client import ApiClient

from prowler.config.schema.kubernetes import NetworkPolicyCoverageConfig
from prowler.lib.check.check import _resolve_check_module
from prowler.lib.check.models import Check, Check_Report_Kubernetes, CheckMetadata
from prowler.lib.outputs.csv.csv import CSV
from prowler.lib.outputs.finding import Finding
from prowler.lib.outputs.html.html import HTML
from prowler.lib.outputs.ocsf.ocsf import OCSF
from prowler.lib.outputs.outputs import extract_findings_statistics, stdout_report
from prowler.providers.common.provider import Provider
from prowler.providers.kubernetes.services.networking.lib.analyzer import (
    analyze_namespace,
)
from prowler.providers.kubernetes.services.networking.networking_models import (
    CheckKind,
    CollectionError,
    CollectionStatus,
    CoveragePod,
    Direction,
    ErrorCode,
    LabelSelector,
    ListCollectionState,
    NamespaceAuditResult,
    NamespaceCollection,
    NetworkPolicy,
    NetworkPolicyRule,
    ResourceKind,
    ResourceReference,
)
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

COVERAGE_ID = "networking_network_policy_coverage_required"
UNRESTRICTED_ID = "networking_network_policy_no_unrestricted_rules"
CHECK_IDS = (COVERAGE_ID, UNRESTRICTED_ID)
NETWORK_POLICY_DOCS = (
    "https://kubernetes.io/docs/concepts/services-networking/network-policies/"
)
NETWORKING_PACKAGE = "prowler.providers.kubernetes.services.networking"
CHECK_KINDS = {COVERAGE_ID: CheckKind.COVERAGE, UNRESTRICTED_ID: CheckKind.UNRESTRICTED}
INGRESS = Direction.INGRESS
EGRESS = Direction.EGRESS
BOTH_DIRECTIONS = (INGRESS, EGRESS)
OPEN_RULE = NetworkPolicyRule(0, 0, 0)
LIMITED_RULE = NetworkPolicyRule(0, 1, 1)
ALL_CRITERIA = {
    "require_ingress": True,
    "require_egress": True,
    "disallow_unrestricted_ingress": True,
    "disallow_unrestricted_egress": True,
}


def _load_check(check_id):
    module = _resolve_check_module("kubernetes", "networking", check_id)
    return getattr(module, check_id)()


@pytest.fixture(autouse=True)
def block_implicit_provider_and_sdk_calls(monkeypatch):
    request = Mock(side_effect=AssertionError("Unexpected Kubernetes API call"))
    global_provider = Mock(
        side_effect=AssertionError("Unexpected global Provider access")
    )
    monkeypatch.setattr(ApiClient, "call_api", request)
    monkeypatch.setattr(Provider, "get_global_provider", global_provider)
    yield
    request.assert_not_called()
    global_provider.assert_not_called()


@pytest.fixture
def audit_loader(monkeypatch):
    from prowler.providers.kubernetes.services.networking.networking_client import (
        networking_client,
    )

    collect = Mock()
    monkeypatch.setattr(networking_client, "collect_for", collect)
    return collect


@pytest.fixture
def provider():
    kube_provider = set_mocked_kubernetes_provider()
    kube_provider.identity.cluster = "test-cluster"
    kube_provider.identity.context = "test-context"
    return kube_provider


def _run_check(check_id, config, results, audit_loader):
    audit_loader.reset_mock()
    audit_loader.return_value = (config, results)
    reports = _load_check(check_id).execute()
    audit_loader.assert_called_once_with(CHECK_KINDS[check_id])
    return reports


def _config(namespaces=("cov-a",), **criteria):
    return NetworkPolicyCoverageConfig(
        enabled=True, namespaces=list(namespaces), **criteria
    )


def _pod(name="web", *, namespace="cov-a", uid=None, labels=None, host_network=False):
    return CoveragePod(
        ResourceReference(uid or f"pod-{namespace}-{name}", name, namespace),
        labels={} if labels is None else labels,
        host_network=host_network,
    )


def _policy(name, *, directions=(INGRESS,), ingress=(), egress=(), namespace="cov-a"):
    return NetworkPolicy(
        ResourceReference(f"uid-{name}", name, namespace),
        LabelSelector(),
        frozenset(directions),
        ingress=ingress,
        egress=egress,
    )


def _complete_list(count, resource, namespace):
    started = datetime(2026, 1, 1, 9, tzinfo=timezone(timedelta(hours=9)))
    if resource is ResourceKind.NETWORK_POLICIES:
        started += timedelta(seconds=1)
    return ListCollectionState(
        CollectionStatus.COMPLETE,
        count=count,
        resource_version=f"{resource.value.lower()}-version-{namespace}",
        started_at=started,
        finished_at=started + timedelta(seconds=1),
        requests=1,
    )


def _snapshot(pods=(), policies=(), *, namespace="cov-a", excluded_names=frozenset()):
    collection = NamespaceCollection(
        namespace,
        _complete_list(len(pods), ResourceKind.PODS, namespace),
        _complete_list(len(policies), ResourceKind.NETWORK_POLICIES, namespace),
        pods=pods,
        policies=policies,
    )
    return analyze_namespace(collection, excluded_names)


def _raw(report):
    return report.raw["network_policy_coverage"]


def _finding(provider, report):
    options = SimpleNamespace(unix_timestamp=False, bulk_checks_metadata={})
    return Finding.generate_output(provider, report, options)


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_loads_metadata_and_check_without_contacting_cluster(check_id, monkeypatch):
    monkeypatch.delitem(
        sys.modules, f"{NETWORKING_PACKAGE}.{check_id}.{check_id}", raising=False
    )
    check = _load_check(check_id)
    discovered = CheckMetadata.get_bulk("kubernetes")[check_id]

    assert isinstance(check, Check)
    assert CheckMetadata.parse_raw(check.metadata()) == discovered
    assert discovered.CheckID == check_id
    assert discovered.Provider == "kubernetes"
    assert discovered.ServiceName == "networking"
    assert discovered.ResourceType == "Pod"
    assert discovered.ResourceGroup == "container"
    assert discovered.Severity.value == "medium"
    assert discovered.Categories == ["container-security", "trust-boundaries"]
    assert discovered.CheckType == discovered.DependsOn == discovered.RelatedTo == []
    assert discovered.RelatedUrl == discovered.Remediation.Recommendation.Url == ""
    assert discovered.AdditionalURLs == [NETWORK_POLICY_DOCS]


@pytest.mark.parametrize(
    "policies, criteria, coverage, unrestricted",
    [
        ((), ALL_CRITERIA, ("FAIL", "FAIL"), ("PASS", "PASS")),
        (
            (_policy("limited-ingress", ingress=(LIMITED_RULE,)),),
            ALL_CRITERIA,
            ("PASS", "FAIL"),
            ("PASS", "PASS"),
        ),
        (
            (_policy("limited-egress", directions=(EGRESS,), egress=(LIMITED_RULE,)),),
            ALL_CRITERIA,
            ("FAIL", "PASS"),
            ("PASS", "PASS"),
        ),
        (
            (
                _policy(
                    "limited-both",
                    directions=BOTH_DIRECTIONS,
                    ingress=(LIMITED_RULE,),
                    egress=(LIMITED_RULE,),
                ),
            ),
            ALL_CRITERIA,
            ("PASS", "PASS"),
            ("PASS", "PASS"),
        ),
        (
            (_policy("deny-both", directions=BOTH_DIRECTIONS),),
            ALL_CRITERIA,
            ("PASS", "PASS"),
            ("PASS", "PASS"),
        ),
        (
            (
                _policy(
                    "open-ingress",
                    directions=BOTH_DIRECTIONS,
                    ingress=(OPEN_RULE,),
                    egress=(LIMITED_RULE,),
                ),
            ),
            ALL_CRITERIA,
            ("PASS", "PASS"),
            ("FAIL", "PASS"),
        ),
        (
            (_policy("open-egress", directions=(EGRESS,), egress=(OPEN_RULE,)),),
            ALL_CRITERIA,
            ("FAIL", "PASS"),
            ("PASS", "FAIL"),
        ),
        (
            (
                _policy("deny", directions=BOTH_DIRECTIONS),
                _policy("allow", ingress=(OPEN_RULE,)),
            ),
            ALL_CRITERIA,
            ("PASS", "PASS"),
            ("FAIL", "PASS"),
        ),
        (
            (
                _policy("allow-ingress", ingress=(LIMITED_RULE,)),
                _policy("allow-egress", directions=(EGRESS,), egress=(LIMITED_RULE,)),
            ),
            ALL_CRITERIA,
            ("PASS", "PASS"),
            ("PASS", "PASS"),
        ),
        ((), {"require_egress": True}, (None, "FAIL"), None),
        ((), {"disallow_unrestricted_ingress": True}, None, ("PASS", None)),
        (
            (_policy("limited-ingress", ingress=(LIMITED_RULE,)),),
            {"require_ingress": True},
            ("PASS", None),
            None,
        ),
        ((), {}, None, None),
    ],
    ids=[
        "no-policy",
        "limited-ingress",
        "limited-egress",
        "limited-both",
        "default-deny",
        "open-ingress",
        "open-egress",
        "deny-with-allow",
        "additive-directions",
        "egress-required-only",
        "ingress-prohibition-only",
        "ingress-required-only",
        "no-criteria",
    ],
)
def test_direction_verdicts_match_the_design_table(
    audit_loader, policies, criteria, coverage, unrestricted
):
    snapshot = _snapshot((_pod(),), policies)
    config = _config(**criteria)

    for check_id, expected in zip(CHECK_IDS, (coverage, unrestricted)):
        reports = _run_check(check_id, config, (snapshot,), audit_loader)
        if expected is None:
            assert reports == []
            continue
        (report,) = reports
        assert isinstance(report, Check_Report_Kubernetes)
        assert report.check_metadata.CheckID == check_id
        assert report.status == ("FAIL" if "FAIL" in expected else "PASS")
        assert _raw(report)["control"] == CHECK_KINDS[check_id].value.lower()
        assert (
            tuple(
                _raw(report)["directions"][direction.value]["status"]
                for direction in BOTH_DIRECTIONS
            )
            == expected
        )


@pytest.mark.parametrize("require_ingress", [True, False])
def test_policy_absence_keeps_the_two_controls_independent(
    audit_loader, require_ingress
):
    config = _config(
        require_ingress=require_ingress, disallow_unrestricted_ingress=True
    )
    snapshots = (_snapshot((_pod(),)),)
    coverage = _run_check(COVERAGE_ID, config, snapshots, audit_loader)
    (unrestricted,) = _run_check(UNRESTRICTED_ID, config, snapshots, audit_loader)

    if require_ingress:
        assert [report.status for report in coverage] == ["FAIL"]
    else:
        assert coverage == []
    assert unrestricted.status == "PASS"
    assert "Ingress PASS" in unrestricted.status_extended
    assert "0 applicable policies" in unrestricted.status_extended
    assert _raw(unrestricted)["directions"]["Ingress"]["policy_count"] == 0


def _unavailable_list(namespace, resource, status):
    if status is CollectionStatus.COMPLETE:
        return _complete_list(1, resource, namespace)
    if status is CollectionStatus.NOT_REQUESTED:
        return ListCollectionState(status, reason="not selected")
    return ListCollectionState(
        status,
        requests=1,
        error=CollectionError(namespace, resource, ErrorCode.HTTP_403, 1, 1, 403),
    )


@pytest.mark.parametrize(
    "pods_status, policies_status",
    [
        (CollectionStatus.INCOMPLETE, CollectionStatus.NOT_REQUESTED),
        (CollectionStatus.COMPLETE, CollectionStatus.INCOMPLETE),
        (CollectionStatus.NOT_REQUESTED, CollectionStatus.NOT_REQUESTED),
    ],
)
def test_noncomplete_namespaces_produce_no_findings(
    audit_loader, pods_status, policies_status
):
    snapshot = NamespaceAuditResult(
        "cov-a",
        _unavailable_list("cov-a", ResourceKind.PODS, pods_status),
        _unavailable_list("cov-a", ResourceKind.NETWORK_POLICIES, policies_status),
    )

    for check_id in CHECK_IDS:
        assert (
            _run_check(check_id, _config(**ALL_CRITERIA), (snapshot,), audit_loader)
            == []
        )


def test_empty_completed_namespace_produces_no_findings(audit_loader):
    empty = _snapshot(policies=(_policy("allow", ingress=(OPEN_RULE,)),))
    assert empty.status is CollectionStatus.COMPLETE

    for check_id in CHECK_IDS:
        assert (
            _run_check(check_id, _config(**ALL_CRITERIA), (empty,), audit_loader) == []
        )


def test_skips_excluded_pods_and_failed_namespaces(audit_loader):
    config = _config(
        namespaces=("cov-a", "cov-b"),
        exclude_pods={"cov-a": ["excluded"]},
        **ALL_CRITERIA,
    )
    pod = _pod("eligible")
    completed = _snapshot(
        (pod, _pod("host", host_network=True), _pod("excluded")),
        excluded_names=frozenset(config.exclude_pods["cov-a"]),
    )
    failed = NamespaceAuditResult(
        "cov-b",
        _complete_list(1, ResourceKind.PODS, "cov-b"),
        _unavailable_list(
            "cov-b", ResourceKind.NETWORK_POLICIES, CollectionStatus.INCOMPLETE
        ),
    )
    assert completed.host_network_excluded == completed.user_excluded == 1

    for check_id in CHECK_IDS:
        (report,) = _run_check(check_id, config, (failed, completed), audit_loader)
        assert (report.namespace, report.resource_name, report.resource_id) == (
            "cov-a",
            pod.ref.name,
            pod.ref.uid,
        )


@pytest.mark.parametrize(
    "config",
    [NetworkPolicyCoverageConfig(), NetworkPolicyCoverageConfig(**ALL_CRITERIA)],
)
def test_disabled_config_produces_no_findings(audit_loader, config):
    snapshot = _snapshot((_pod(),))

    for check_id in CHECK_IDS:
        assert _run_check(check_id, config, (snapshot,), audit_loader) == []


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_missing_audit_produces_no_findings(audit_loader, check_id):
    audit_loader.return_value = None

    assert _load_check(check_id).execute() == []
    audit_loader.assert_called_once_with(CHECK_KINDS[check_id])


def test_finding_uid_combines_check_cluster_namespace_and_pod_name(
    audit_loader, provider
):
    pods = (_pod("web"), _pod("api"), _pod("web", namespace="cov-b"))
    snapshots = (_snapshot(pods[:2]), _snapshot(pods[2:], namespace="cov-b"))
    config = _config(namespaces=("cov-a", "cov-b"), **ALL_CRITERIA)
    references = {(pod.ref.namespace, pod.ref.name): pod.ref for pod in pods}

    findings = [
        _finding(provider, report)
        for check_id in CHECK_IDS
        for report in _run_check(check_id, config, snapshots, audit_loader)
    ]

    assert len(findings) == len({finding.uid for finding in findings}) == 6
    for finding in findings:
        namespace = finding.region.removeprefix("namespace: ")
        ref = references[namespace, finding.resource_name]
        assert finding.check_id in CHECK_IDS
        assert (
            finding.uid
            == f"prowler-kubernetes-{finding.check_id}-test-cluster-namespace: {namespace}-{ref.name}"
        )
        assert finding.resource_uid == ref.uid
        assert finding.resource_metadata == {
            "uid": ref.uid,
            "name": ref.name,
            "namespace": namespace,
        }


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_same_pod_emits_one_finding_per_check_even_with_repeated_snapshot(
    audit_loader, check_id
):
    snapshot = _snapshot((_pod(),))
    (report,) = _run_check(
        check_id, _config(**ALL_CRITERIA), (snapshot, snapshot), audit_loader
    )

    assert report.check_metadata.CheckID == check_id
    assert set(_raw(report)["directions"]) == {"Ingress", "Egress"}


def test_recreated_pod_keeps_finding_uid_and_updates_resource_uid(
    audit_loader, provider
):
    config = _config(require_ingress=True)
    findings = []
    for uid in ("original-pod-uid", "recreated-pod-uid"):
        (report,) = _run_check(
            COVERAGE_ID, config, (_snapshot((_pod(uid=uid),)),), audit_loader
        )
        findings.append(_finding(provider, report))

    original, recreated = findings
    assert original.uid == recreated.uid
    assert original.resource_uid == "original-pod-uid"
    assert recreated.resource_uid == "recreated-pod-uid"
    assert _raw(recreated)["pod"]["uid"] == "recreated-pod-uid"


def test_status_explains_each_evaluated_direction(audit_loader):
    snapshot = _snapshot((_pod(),), (_policy("deny-ingress"),))
    (report,) = _run_check(
        COVERAGE_ID, _config(**ALL_CRITERIA), (snapshot,), audit_loader
    )

    assert report.status_extended == (
        "Pod 'cov-a/web'. Ingress PASS with 1 applicable policy ('deny-ingress'). "
        "Egress FAIL with 0 applicable policies."
    )


def test_keeps_exact_counts_caps_evidence_and_serializes_both_directions(
    audit_loader,
):
    policies = tuple(
        _policy(
            f"policy-{index:02}",
            directions=BOTH_DIRECTIONS if index == 0 else (INGRESS,),
            egress=(LIMITED_RULE,) if index == 0 else (),
            ingress=(
                (
                    LIMITED_RULE,
                    *(
                        NetworkPolicyRule(rule_index, 0, 0)
                        for rule_index in range(1, 24)
                    ),
                )
                if index == 22
                else ()
            ),
        )
        for index in range(25)
    )
    pod = _pod(labels={"internal": "input-pod-label-value"})
    snapshot = _snapshot((pod,), policies)
    config = _config(require_egress=True, disallow_unrestricted_ingress=True)

    (report,) = _run_check(UNRESTRICTED_ID, config, (snapshot,), audit_loader)

    assert report.status == "FAIL"
    assert report.status_extended == (
        "Pod 'cov-a/web'. Ingress FAIL with 23 explicitly unrestricted rules across "
        "25 applicable policies ('policy-00', 'policy-01', 'policy-22' (UID uid-policy-22) ingress[1], 22 more)."
    )
    assert set(report.raw) == {"network_policy_coverage"}
    raw = _raw(report)
    assert set(raw) == {
        "schema_version",
        "control",
        "pod",
        "audit_criteria",
        "directions",
        "collection",
    }
    assert raw["schema_version"] == 1
    assert raw["control"] == "unrestricted"
    assert (
        raw["pod"]
        == report.resource
        == {"namespace": "cov-a", "name": "web", "uid": pod.ref.uid}
    )
    assert raw["audit_criteria"] == {
        "require_ingress": False,
        "require_egress": True,
        "disallow_unrestricted_ingress": True,
        "disallow_unrestricted_egress": False,
    }
    ingress = raw["directions"]["Ingress"]
    assert ingress["status"] == "FAIL"
    assert ingress["declared_isolated"] is True
    assert (
        ingress["policy_count"],
        ingress["rule_count"],
        ingress["unrestricted_rule_count"],
    ) == (25, 24, 23)
    assert ingress["policies"] == [
        {"name": policy.ref.name, "uid": policy.ref.uid} for policy in policies[:20]
    ]
    assert ingress["unrestricted_rules"] == [
        {
            "policy_name": "policy-22",
            "policy_uid": "uid-policy-22",
            "direction": "Ingress",
            "rule_index": index,
        }
        for index in range(1, 21)
    ]
    assert type(ingress["unrestricted_rules"][0]["direction"]) is str
    assert (
        ingress["policies_truncated"] is ingress["unrestricted_rules_truncated"] is True
    )
    assert raw["directions"]["Egress"] == {
        "status": None,
        "declared_isolated": True,
        "policy_count": 1,
        "rule_count": 1,
        "unrestricted_rule_count": 0,
        "policies": [{"name": "policy-00", "uid": "uid-policy-00"}],
        "unrestricted_rules": [],
        "policies_truncated": False,
        "unrestricted_rules_truncated": False,
    }
    assert raw["collection"] == {
        "pods": {
            "resource_version": "pods-version-cov-a",
            "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:00:01Z",
        },
        "network_policies": {
            "resource_version": "network_policies-version-cov-a",
            "started_at": "2026-01-01T00:00:01Z",
            "finished_at": "2026-01-01T00:00:02Z",
        },
    }
    encoded = json.dumps(report.raw, allow_nan=False)
    assert json.loads(encoded) == report.raw
    assert "input-pod-label-value" not in encoded


def test_coverage_status_displays_at_most_three_policy_names(audit_loader):
    policies = tuple(_policy(f"policy-{index}") for index in range(5))
    snapshot = _snapshot((_pod(),), policies)
    (report,) = _run_check(
        COVERAGE_ID, _config(require_ingress=True), (snapshot,), audit_loader
    )

    assert report.status == "PASS"
    assert report.status_extended == (
        "Pod 'cov-a/web'. Ingress PASS with 5 applicable policies ('policy-0', 'policy-1', 'policy-2', 2 more)."
    )
    ingress = _raw(report)["directions"]["Ingress"]
    assert len(ingress["policies"]) == ingress["policy_count"] == 5
    assert ingress["policies_truncated"] is False


def test_reports_do_not_share_mutable_evidence(audit_loader):
    snapshot = _snapshot((_pod(),), (_policy("allow", ingress=(OPEN_RULE,)),))
    config = _config(**ALL_CRITERIA)
    (coverage,) = _run_check(COVERAGE_ID, config, (snapshot,), audit_loader)
    (unrestricted,) = _run_check(UNRESTRICTED_ID, config, (snapshot,), audit_loader)

    coverage.muted = True
    _raw(coverage)["directions"]["Ingress"]["policies"][0]["name"] = "changed"

    assert unrestricted.muted is False
    assert _raw(unrestricted)["directions"]["Ingress"]["policies"][0]["name"] == "allow"
    assert snapshot.pods[0].ingress.policies[0].name == "allow"


@pytest.fixture
def output_report(audit_loader):
    policy = _policy(
        "open-egress",
        directions=(EGRESS,),
        egress=(LIMITED_RULE, NetworkPolicyRule(1, 0, 0)),
    )
    (report,) = _run_check(
        UNRESTRICTED_ID,
        _config(**ALL_CRITERIA),
        (_snapshot((_pod(),), (policy,)),),
        audit_loader,
    )
    return report


def test_cli_verbose_row(output_report, capsys):
    stdout_report(output_report, color="", verbose=True, status=None, fix=False)
    printed = capsys.readouterr().out

    assert "FAIL" in printed
    assert "cov-a:" in printed
    assert output_report.status_extended in printed
    assert "egress[1]" in printed
    assert "pods-version-cov-a" not in printed


def test_csv_file_preserves_identity_and_direction_evidence(
    output_report, provider, tmp_path
):
    finding = _finding(provider, output_report)
    path = tmp_path / "network-policy.csv"
    CSV([finding], file_path=str(path)).batch_write_data_to_file()

    with path.open(encoding="utf-8", newline="") as csv_file:
        (row,) = DictReader(csv_file, delimiter=";")
    assert row["CHECK_ID"] == UNRESTRICTED_ID
    assert row["FINDING_UID"] == finding.uid
    assert row["RESOURCE_UID"] == "pod-cov-a-web"
    assert row["RESOURCE_NAME"] == "web"
    assert row["REGION"] == "namespace: cov-a"
    assert row["STATUS"] == "FAIL"
    assert row["SEVERITY"] == "medium"
    assert row["STATUS_EXTENDED"] == finding.status_extended
    assert "RAW" not in row
    assert "pods-version-cov-a" not in path.read_text(encoding="utf-8")


def test_ocsf_file_preserves_standard_resource_and_evidence_fields(
    output_report, provider, tmp_path
):
    finding = _finding(provider, output_report)
    path = tmp_path / "network-policy.ocsf.json"
    OCSF([finding], file_path=str(path)).batch_write_data_to_file()

    (event,) = json.loads(path.read_text(encoding="utf-8"))
    (resource,) = event["resources"]
    assert event["metadata"]["event_code"] == UNRESTRICTED_ID
    assert event["status_code"] == "FAIL"
    assert event["severity"] == "Medium"
    assert event["finding_info"]["uid"] == finding.uid
    assert event["finding_info"]["title"] == finding.metadata.CheckTitle
    assert event["message"] == event["status_detail"] == finding.status_extended
    assert (
        resource["type"],
        resource["namespace"],
        resource["name"],
        resource["uid"],
    ) == ("Pod", "cov-a", "web", "pod-cov-a-web")
    assert resource["data"]["metadata"] == {
        "uid": "pod-cov-a-web",
        "name": "web",
        "namespace": "cov-a",
    }
    assert "network_policy_coverage" not in event["unmapped"]
    assert "pods-version-cov-a" not in path.read_text(encoding="utf-8")


def test_html_file_includes_resource_uid_and_explained_status(
    output_report, provider, tmp_path
):
    finding = _finding(provider, output_report)
    path = tmp_path / "network-policy.html"
    HTML([finding], file_path=str(path)).batch_write_data_to_file(
        provider, extract_findings_statistics([finding])
    )
    document = unescape(path.read_text(encoding="utf-8").replace("<wbr />", ""))

    assert "<!DOCTYPE html>" in document
    assert "</html>" in document
    assert f"<td>{UNRESTRICTED_ID}</td>" in document
    assert "<td>namespace: cov-a</td>" in document
    assert "<td>pod-cov-a-web</td>" in document
    assert "<td>FAIL</td>" in document
    assert "<td>medium</td>" in document
    assert finding.status_extended in document
    assert "pods-version-cov-a" not in document


def test_sdk_finding_keeps_complete_structured_evidence(output_report, provider):
    finding = _finding(provider, output_report)

    assert isinstance(finding, Finding)
    assert finding.check_id == UNRESTRICTED_ID
    assert finding.status.value == "FAIL"
    assert finding.region == "namespace: cov-a"
    assert finding.resource_name == "web"
    assert finding.resource_uid == "pod-cov-a-web"
    assert finding.status_extended == output_report.status_extended
    assert finding.raw == output_report.raw
    assert json.loads(finding.json())["raw"] == output_report.raw
    assert _raw(finding)["directions"]["Egress"]["unrestricted_rules"] == [
        {
            "policy_name": "open-egress",
            "policy_uid": "uid-open-egress",
            "direction": "Egress",
            "rule_index": 1,
        }
    ]
