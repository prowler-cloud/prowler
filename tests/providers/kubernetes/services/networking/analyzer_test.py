"""Tests for direction-specific coverage of complete Namespace snapshots."""

from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from prowler.config.schema.kubernetes import NetworkPolicyCoverageConfig
from prowler.providers.kubernetes.services.networking.lib import analyzer
from prowler.providers.kubernetes.services.networking.lib.analyzer import (
    analyze_namespace,
    evaluate_control,
    requested_directions,
)
from prowler.providers.kubernetes.services.networking.lib.selector import (
    parse_label_selector,
)
from prowler.providers.kubernetes.services.networking.networking_models import (
    CheckKind,
    CollectionError,
    CollectionStatus,
    CoveragePod,
    Direction,
    DirectionCoverage,
    ErrorCode,
    LabelSelector,
    ListCollectionState,
    NamespaceCollection,
    NetworkPolicy,
    NetworkPolicyRule,
    ResourceKind,
    ResourceReference,
)
from prowler.providers.kubernetes.services.networking.networking_service import (
    _parse_pod,
    _parse_policy,
)

INGRESS = Direction.INGRESS
EGRESS = Direction.EGRESS
DIRECTIONS = (INGRESS, EGRESS)
OPEN_RULE = NetworkPolicyRule(0, 0, 0)


def _complete_list(count, version):
    timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return ListCollectionState(
        CollectionStatus.COMPLETE,
        count=count,
        resource_version=version,
        started_at=timestamp,
        finished_at=timestamp,
        requests=1,
    )


def _collection(pods=(), policies=(), namespace="cov-a"):
    return NamespaceCollection(
        namespace,
        pods_state=_complete_list(len(pods), "pod-version"),
        policies_state=_complete_list(len(policies), "policy-version"),
        pods=pods,
        policies=policies,
    )


def _pod(name="web", *, namespace="cov-a", uid=None, labels=None):
    return CoveragePod(
        ResourceReference(uid or f"pod-{namespace}-{name}", name, namespace),
        labels={} if labels is None else labels,
    )


def _policy(
    name,
    *,
    namespace="cov-a",
    uid=None,
    selector=None,
    directions=(INGRESS,),
    ingress=(),
    egress=(),
):
    return NetworkPolicy(
        ResourceReference(uid or f"policy-{namespace}-{name}", name, namespace),
        LabelSelector() if selector is None else selector,
        frozenset(directions),
        ingress=ingress,
        egress=egress,
    )


def _policy_from_spec(spec):
    return _parse_policy(
        {
            "metadata": {"uid": "policy-uid", "name": "policy", "namespace": "cov-a"},
            "spec": {"podSelector": {}, **spec},
        },
        "cov-a",
    )


def _counts(coverage):
    return coverage.policy_count, coverage.rule_count, coverage.unrestricted_rule_count


def test_ana01_identical_pod_names_and_labels_keep_namespace_local_coverage():
    labels = {"app": "web"}
    selector = parse_label_selector({"matchLabels": labels})
    a = _pod(labels=labels)
    b = _pod(namespace="cov-b", labels=labels)
    ingress = _policy("allow", selector=selector, ingress=(OPEN_RULE,))
    egress = _policy(
        "allow", namespace="cov-b", selector=selector, directions=(EGRESS,)
    )

    (a_coverage,) = analyze_namespace(_collection((a,), (ingress,)), frozenset()).pods
    (b_coverage,) = analyze_namespace(
        _collection((b,), (egress,), "cov-b"), frozenset()
    ).pods

    assert a_coverage.pod == a.ref
    assert a_coverage.ingress.policies == (ingress.ref,)
    assert a_coverage.egress == DirectionCoverage(EGRESS)
    assert b_coverage.pod == b.ref
    assert b_coverage.ingress == DirectionCoverage(INGRESS)
    assert b_coverage.egress.policies == (egress.ref,)


def test_ana01_excludes_foreign_policy_even_if_input_bypasses_model_validation():
    pod = _pod(labels={"app": "web"})
    foreign = _policy("allow", namespace="cov-b", ingress=(OPEN_RULE,))
    collection = Mock(
        spec=NamespaceCollection,
        namespace=pod.ref.namespace,
        pods_state=_complete_list(1, "pod-version"),
        policies_state=_complete_list(1, "policy-version"),
        status=CollectionStatus.COMPLETE,
        pods=(pod,),
        policies=(foreign,),
    )

    (coverage,) = analyze_namespace(collection, frozenset()).pods

    assert coverage.ingress == DirectionCoverage(INGRESS)
    assert coverage.egress == DirectionCoverage(EGRESS)


@pytest.mark.parametrize(
    "spec, directions, egress_counts",
    [
        ({}, (INGRESS,), (0, 0, 0)),
        ({"egress": []}, (INGRESS,), (0, 0, 0)),
        ({"policyTypes": [], "egress": []}, (INGRESS,), (0, 0, 0)),
        ({"egress": [{}]}, DIRECTIONS, (1, 1, 1)),
        (
            {"policyTypes": [], "egress": [{"ports": [{"port": 443}]}]},
            DIRECTIONS,
            (1, 1, 0),
        ),
    ],
)
def test_ana02_analyzes_collector_normalized_default_policy_types(
    spec, directions, egress_counts
):
    policy = _policy_from_spec(spec)
    (coverage,) = analyze_namespace(_collection((_pod(),), (policy,)), frozenset()).pods

    assert policy.policy_types == frozenset(directions)
    assert _counts(coverage.ingress) == (1, 0, 0)
    assert _counts(coverage.egress) == egress_counts


@pytest.mark.parametrize(
    "directions, ingress_counts, egress_counts",
    [
        ((INGRESS,), (1, 1, 1), (0, 0, 0)),
        ((EGRESS,), (0, 0, 0), (1, 2, 1)),
        (DIRECTIONS, (1, 1, 1), (1, 2, 1)),
    ],
)
def test_ana03_aggregates_only_active_directions(
    directions, ingress_counts, egress_counts
):
    policy = _policy(
        "allow",
        directions=directions,
        ingress=(OPEN_RULE,),
        egress=(NetworkPolicyRule(0, 1, 0), NetworkPolicyRule(1, 0, 0)),
    )
    (coverage,) = analyze_namespace(_collection((_pod(),), (policy,)), frozenset()).pods

    assert _counts(coverage.ingress) == ingress_counts
    assert _counts(coverage.egress) == egress_counts
    assert coverage.ingress.declared_isolated is (INGRESS in directions)
    assert coverage.egress.declared_isolated is (EGRESS in directions)
    assert all(
        rule.direction is INGRESS for rule in coverage.ingress.unrestricted_rules
    )
    assert all(rule.direction is EGRESS for rule in coverage.egress.unrestricted_rules)


@pytest.mark.parametrize("direction", DIRECTIONS)
@pytest.mark.parametrize(
    "rules, unrestricted_indexes",
    [
        ((), ()),
        ((None,), (0,)),
        (((0, 0),), (0,)),
        (((0, 1),), ()),
        (((1, 0),), ()),
        (((1, 0), (0, 1)), ()),
        (((0, 1), None), (1,)),
    ],
    ids=[
        "no-rules",
        "empty-rule",
        "empty-lists",
        "port-only",
        "peer-only",
        "separate-restrictions",
        "one-open-rule",
    ],
)
def test_ana04_requires_both_counts_to_be_zero_in_one_rule(
    direction, rules, unrestricted_indexes
):
    peer_field = "from" if direction is INGRESS else "to"
    field = direction.value.lower()
    wire_rules = [
        (
            {}
            if rule is None
            else {peer_field: [{"podSelector": {}}] * rule[0], "ports": [{}] * rule[1]}
        )
        for rule in rules
    ]
    policy = _policy_from_spec({"policyTypes": [direction.value], field: wire_rules})
    (coverage,) = analyze_namespace(_collection((_pod(),), (policy,)), frozenset()).pods
    selected = getattr(coverage, field)

    assert _counts(selected) == (1, len(rules), len(unrestricted_indexes))
    assert selected.declared_isolated
    assert (
        tuple(rule.rule_index for rule in selected.unrestricted_rules)
        == unrestricted_indexes
    )


def test_ana05_denial_and_multiple_allows_are_combined_in_stable_order():
    only_web = parse_label_selector({"matchLabels": {"app": "web"}})
    deny = _policy("deny", directions=DIRECTIONS)
    allow_later = _policy(
        "allow", uid="allow-z", selector=only_web, ingress=(OPEN_RULE,)
    )
    allow_first = _policy(
        "allow",
        uid="allow-a",
        selector=only_web,
        ingress=(NetworkPolicyRule(0, 1, 1), NetworkPolicyRule(1, 0, 0)),
    )
    policies = (deny, allow_later, allow_first)
    pods = (
        _pod("zebra", labels={"app": "db"}),
        _pod("alpha", uid="pod-z", labels={"app": "web"}),
        _pod("alpha", uid="pod-a", labels={"app": "web"}),
    )
    result = analyze_namespace(_collection(pods, policies), frozenset())
    reversed_result = analyze_namespace(
        _collection(pods[::-1], policies[::-1]), frozenset()
    )

    assert result == reversed_result
    assert [item.pod for item in result.pods] == [pods[2].ref, pods[1].ref, pods[0].ref]
    first, second, third = result.pods
    assert first.ingress == second.ingress
    assert _counts(first.ingress) == (3, 3, 2)
    assert first.ingress.policies == (allow_first.ref, allow_later.ref, deny.ref)
    assert [
        (rule.policy, rule.rule_index) for rule in first.ingress.unrestricted_rules
    ] == [(allow_first.ref, 1), (allow_later.ref, 0)]
    assert _counts(third.ingress) == (1, 0, 0)
    assert _counts(first.egress) == (1, 0, 0)
    assert evaluate_control(first, CheckKind.COVERAGE, DIRECTIONS) == {
        INGRESS: True,
        EGRESS: True,
    }
    assert evaluate_control(first, CheckKind.UNRESTRICTED, DIRECTIONS) == {
        INGRESS: False,
        EGRESS: True,
    }


def test_ana06_cidrs_namespace_selectors_and_tcp_ports_keep_their_rule_constraints():
    policy = _policy_from_spec(
        {
            "ingress": [
                {"from": [{"namespaceSelector": {}}]},
                {"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]},
                {"from": [{"ipBlock": {"cidr": "::/0"}}]},
                {"ports": [{}]},
            ]
        }
    )
    (coverage,) = analyze_namespace(_collection((_pod(),), (policy,)), frozenset()).pods

    assert _counts(coverage.ingress) == (1, 4, 0)
    assert coverage.ingress.unrestricted_rules == ()
    assert evaluate_control(coverage, CheckKind.UNRESTRICTED, (INGRESS,)) == {
        INGRESS: True
    }


def test_ana07_excludes_host_network_and_exact_names_across_all_pod_phases():
    pods = []
    for phase in ("Pending", "Running", "Succeeded", "Failed", "Unknown"):
        pods.append(
            _parse_pod(
                {
                    "metadata": {
                        "uid": f"pod-{phase}",
                        "name": phase.lower(),
                        "namespace": "cov-a",
                    },
                    "spec": {} if phase == "Pending" else {"hostNetwork": False},
                    "status": {"phase": phase},
                },
                "cov-a",
            )
        )
    pods.extend(
        (
            CoveragePod(
                ResourceReference("host-uid", "host", "cov-a"), host_network=True
            ),
            _pod("approved"),
            _pod("approved-extra"),
        )
    )
    result = analyze_namespace(
        _collection(pods), frozenset({"host", "approved", "missing"})
    )

    assert [item.pod.name for item in result.pods] == [
        "approved-extra",
        "failed",
        "pending",
        "running",
        "succeeded",
        "unknown",
    ]
    assert result.host_network_excluded == result.user_excluded == 1
    assert (
        len(result.pods) + result.host_network_excluded + result.user_excluded
        == result.pods_state.count
    )


def test_ana08_caps_both_kinds_of_evidence_independently_by_direction():
    policies = tuple(
        _policy(
            f"allow-{index:02}",
            directions=DIRECTIONS,
            ingress=(OPEN_RULE,),
            egress=(OPEN_RULE,),
        )
        for index in range(25)
    )
    (coverage,) = analyze_namespace(
        _collection((_pod(),), policies[::-1]), frozenset()
    ).pods

    for selected in (coverage.ingress, coverage.egress):
        assert _counts(selected) == (25, 25, 25)
        expected_refs = tuple(policy.ref for policy in policies[:20])
        assert selected.policies == expected_refs
        assert (
            tuple(rule.policy for rule in selected.unrestricted_rules) == expected_refs
        )
        assert all(
            rule.direction is selected.direction for rule in selected.unrestricted_rules
        )
    assert evaluate_control(coverage, CheckKind.COVERAGE, DIRECTIONS) == {
        INGRESS: True,
        EGRESS: True,
    }
    assert evaluate_control(coverage, CheckKind.UNRESTRICTED, DIRECTIONS) == {
        INGRESS: False,
        EGRESS: False,
    }


def test_ana08_unrestricted_evidence_can_reference_a_policy_beyond_the_policy_cap():
    deny = tuple(_policy(f"deny-{index:02}") for index in range(21))
    last = _policy("last-allow", ingress=(OPEN_RULE,))
    (coverage,) = analyze_namespace(
        _collection((_pod(),), (last, *deny)), frozenset()
    ).pods

    assert _counts(coverage.ingress) == (22, 1, 1)
    assert coverage.ingress.policies == tuple(policy.ref for policy in deny[:20])
    assert [rule.policy for rule in coverage.ingress.unrestricted_rules] == [last.ref]
    assert evaluate_control(coverage, CheckKind.UNRESTRICTED, (INGRESS,)) == {
        INGRESS: False
    }


def test_ana08_keeps_rule_indexes_in_order_when_one_policy_exceeds_the_cap():
    rule_count = 23
    policy = _policy(
        "allow",
        ingress=tuple(NetworkPolicyRule(index, 0, 0) for index in range(rule_count)),
    )
    (coverage,) = analyze_namespace(_collection((_pod(),), (policy,)), frozenset()).pods

    assert _counts(coverage.ingress) == (1, rule_count, rule_count)
    assert coverage.ingress.policies == (policy.ref,)
    assert [rule.rule_index for rule in coverage.ingress.unrestricted_rules] == list(
        range(20)
    )


def _state(status, resource):
    if status is CollectionStatus.COMPLETE:
        return _complete_list(1, resource.value)
    if status is CollectionStatus.NOT_REQUESTED:
        return ListCollectionState(status, reason="disabled")
    return ListCollectionState(
        status,
        requests=1,
        count=1,
        error=CollectionError("cov-a", resource, ErrorCode.HTTP_403, 1, 1, 403),
    )


@pytest.mark.parametrize(
    "pods_status, policies_status, result_status",
    [
        (
            CollectionStatus.INCOMPLETE,
            CollectionStatus.COMPLETE,
            CollectionStatus.INCOMPLETE,
        ),
        (
            CollectionStatus.INCOMPLETE,
            CollectionStatus.NOT_REQUESTED,
            CollectionStatus.INCOMPLETE,
        ),
        (
            CollectionStatus.COMPLETE,
            CollectionStatus.INCOMPLETE,
            CollectionStatus.INCOMPLETE,
        ),
        (
            CollectionStatus.NOT_REQUESTED,
            CollectionStatus.NOT_REQUESTED,
            CollectionStatus.NOT_REQUESTED,
        ),
    ],
)
def test_noncomplete_namespace_preserves_states_and_has_no_pod_results(
    pods_status, policies_status, result_status
):
    pods_state = _state(pods_status, ResourceKind.PODS)
    policies_state = _state(policies_status, ResourceKind.NETWORK_POLICIES)
    collection = NamespaceCollection(
        "cov-a",
        pods_state,
        policies_state,
        pods=(_pod(),),
        policies=(_policy("allow", ingress=(OPEN_RULE,)),),
    )

    result = analyze_namespace(collection, frozenset({"web"}))

    assert result.status is result_status
    assert result.pods_state is pods_state
    assert result.policies_state is policies_state
    assert result.pods == ()
    assert result.host_network_excluded == result.user_excluded == 0


def test_complete_namespace_with_no_pods_keeps_its_successful_list_states():
    collection = _collection(policies=(_policy("allow", ingress=(OPEN_RULE,)),))
    result = analyze_namespace(collection, frozenset())

    assert result.status is CollectionStatus.COMPLETE
    assert result.pods == ()
    assert result.pods_state is collection.pods_state
    assert result.policies_state is collection.policies_state
    assert result.policies_state.count == 1


@pytest.mark.parametrize("has_nonmatching_policy", [False, True])
def test_pod_without_applying_policies_has_no_coverage_or_unrestricted_rules(
    has_nonmatching_policy,
):
    other_selector = parse_label_selector({"matchLabels": {"app": "other"}})
    policies = (
        (_policy("other", selector=other_selector, ingress=(OPEN_RULE,)),)
        if has_nonmatching_policy
        else ()
    )
    pod = _pod()
    result = analyze_namespace(_collection((pod,), policies), frozenset())

    (coverage,) = result.pods
    assert result.status is CollectionStatus.COMPLETE
    assert coverage.pod == pod.ref
    assert evaluate_control(coverage, CheckKind.COVERAGE, DIRECTIONS) == {
        INGRESS: False,
        EGRESS: False,
    }
    assert evaluate_control(coverage, CheckKind.UNRESTRICTED, DIRECTIONS) == {
        INGRESS: True,
        EGRESS: True,
    }


@pytest.mark.parametrize(
    "criteria, coverage, unrestricted",
    [
        ({}, (), ()),
        (
            {"require_ingress": True, "disallow_unrestricted_egress": True},
            (INGRESS,),
            (EGRESS,),
        ),
        (
            {"require_egress": True, "disallow_unrestricted_ingress": True},
            (EGRESS,),
            (INGRESS,),
        ),
        (
            {
                "require_ingress": True,
                "require_egress": True,
                "disallow_unrestricted_ingress": True,
                "disallow_unrestricted_egress": True,
            },
            DIRECTIONS,
            DIRECTIONS,
        ),
    ],
)
def test_requested_directions_follow_each_controls_own_criteria(
    criteria, coverage, unrestricted
):
    config = NetworkPolicyCoverageConfig(enabled=True, namespaces=["cov-a"], **criteria)

    assert requested_directions(config, CheckKind.COVERAGE) == coverage
    assert requested_directions(config, CheckKind.UNRESTRICTED) == unrestricted


def test_evaluation_uses_only_configured_directions_and_omits_empty_criteria():
    policy = _policy("allow", ingress=(OPEN_RULE,))
    (coverage,) = analyze_namespace(_collection((_pod(),), (policy,)), frozenset()).pods
    config = NetworkPolicyCoverageConfig(
        require_egress=True, disallow_unrestricted_ingress=True
    )

    assert evaluate_control(coverage, CheckKind.COVERAGE, ()) == {}
    assert evaluate_control(coverage, CheckKind.UNRESTRICTED, ()) == {}
    assert evaluate_control(
        coverage, CheckKind.COVERAGE, requested_directions(config, CheckKind.COVERAGE)
    ) == {EGRESS: False}
    assert evaluate_control(
        coverage,
        CheckKind.UNRESTRICTED,
        requested_directions(config, CheckKind.UNRESTRICTED),
    ) == {INGRESS: False}


def test_nested_caller_input_mutations_do_not_change_snapshot_or_analysis():
    labels = {"app": "web"}
    values = ["web"]
    raw_selector = {
        "matchLabels": {},
        "matchExpressions": [{"key": "app", "operator": "In", "values": values}],
    }
    rules = [OPEN_RULE]
    pods = [_pod(labels=labels)]
    policies = [
        _policy("allow", selector=parse_label_selector(raw_selector), ingress=rules)
    ]
    collection = _collection(pods, policies)
    result = analyze_namespace(collection, frozenset())

    labels.clear()
    values[:] = ["different"]
    raw_selector["matchLabels"]["app"] = "different"
    rules.clear()
    pods.clear()
    policies.clear()

    assert _counts(result.pods[0].ingress) == (1, 1, 1)
    assert analyze_namespace(collection, frozenset()) == result


@pytest.mark.parametrize("policy_count, pod_count", [(20, 250), (100, 1000)])
def test_synthetic_scale_counts_each_policy_summary_and_pod_comparison_once(
    monkeypatch, policy_count, pod_count
):
    selector = parse_label_selector(
        {
            "matchExpressions": [
                {"key": "app", "operator": "NotIn", "values": ["excluded"]}
            ]
        }
    )
    policies = tuple(
        _policy(
            f"policy-{index:03}",
            selector=selector,
            directions=DIRECTIONS,
            ingress=(OPEN_RULE,),
            egress=(NetworkPolicyRule(0, 1, 0),),
        )
        for index in range(policy_count)
    )
    pods = tuple(
        _pod(f"pod-{index:04}", labels={"app": "excluded"} if index % 2 else {})
        for index in range(pod_count)
    )
    summarize = analyzer._summarize_policy
    match = analyzer.matches
    summary_calls = match_calls = 0

    def count_summaries(policy):
        nonlocal summary_calls
        summary_calls += 1
        return summarize(policy)

    def count_matches(selector, labels):
        nonlocal match_calls
        match_calls += 1
        return match(selector, labels)

    monkeypatch.setattr(analyzer, "_summarize_policy", count_summaries)
    monkeypatch.setattr(analyzer, "matches", count_matches)
    result = analyze_namespace(_collection(pods[::-1], policies[::-1]), frozenset())

    assert summary_calls == policy_count
    assert match_calls == policy_count * pod_count
    assert tuple(item.pod for item in result.pods) == tuple(pod.ref for pod in pods)
    for index, coverage in enumerate(result.pods):
        expected_count = 0 if index % 2 else policy_count
        assert _counts(coverage.ingress) == (
            expected_count,
            expected_count,
            expected_count,
        )
        assert _counts(coverage.egress) == (expected_count, expected_count, 0)
        assert len(coverage.ingress.unrestricted_rules) == min(expected_count, 20)
        assert len(coverage.egress.policies) == min(expected_count, 20)
