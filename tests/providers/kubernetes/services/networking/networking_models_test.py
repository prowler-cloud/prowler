from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from prowler.providers.kubernetes.services.networking.networking_models import (
    CollectionError,
    CollectionStatus,
    CoveragePod,
    Direction,
    DirectionCoverage,
    ErrorCode,
    LabelSelector,
    ListCollectionState,
    MatchExpression,
    NamespaceAuditResult,
    NamespaceCollection,
    NetworkPolicy,
    NetworkPolicyRule,
    PodCoverage,
    ResourceKind,
    ResourceReference,
    SelectorOperator,
    UnrestrictedRuleEvidence,
)


def test_empty_selector_and_policy_rules_are_distinct():
    ref = ResourceReference(uid="policy-uid", name="web", namespace="app")
    selector = LabelSelector()
    directions = frozenset({Direction.INGRESS})
    deny = NetworkPolicy(ref=ref, selector=selector, policy_types=directions)
    allow = NetworkPolicy(
        ref=ref,
        selector=selector,
        policy_types=directions,
        ingress=(NetworkPolicyRule(index=0, peer_count=0, port_count=0),),
    )

    assert selector.match_labels == ()
    assert selector.match_expressions == ()
    assert deny.ingress == ()
    assert allow.ingress == (NetworkPolicyRule(index=0, peer_count=0, port_count=0),)


def _complete_list(count: int = 0) -> ListCollectionState:
    timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return ListCollectionState(
        CollectionStatus.COMPLETE,
        count=count,
        resource_version="opaque-version",
        started_at=timestamp,
        finished_at=timestamp,
        requests=1,
    )


def test_complete_empty_namespace_is_distinct_from_not_requested():
    empty = _complete_list()
    skipped = ListCollectionState(CollectionStatus.NOT_REQUESTED, reason="disabled")

    completed = NamespaceCollection("app", pods_state=empty, policies_state=empty)
    not_requested = NamespaceCollection(
        "app", pods_state=skipped, policies_state=skipped
    )
    assert completed.status is CollectionStatus.COMPLETE
    assert completed.pods == completed.policies == ()
    assert completed.pods_state.count == 0
    assert completed.pods_state.resource_version == "opaque-version"
    assert not_requested.status is CollectionStatus.NOT_REQUESTED
    assert not_requested.pods_state.requests == 0
    assert not_requested.pods_state.reason == "disabled"


def test_incomplete_namespace_discards_partial_inputs_and_results():
    ref = ResourceReference("pod-uid", "web", "app")
    error = CollectionError(
        "app", ResourceKind.NETWORK_POLICIES, ErrorCode.HTTP_403, 2, 1, http_status=403
    )
    complete = _complete_list(count=1)
    incomplete = ListCollectionState(
        CollectionStatus.INCOMPLETE, count=2, requests=2, error=error
    )
    policy = NetworkPolicy(
        ref=ResourceReference("policy-uid", "deny", "app"),
        selector=LabelSelector(),
        policy_types=frozenset({Direction.INGRESS}),
    )
    collected = NamespaceCollection(
        "app", complete, incomplete, pods=(CoveragePod(ref),), policies=(policy,)
    )
    audited = NamespaceAuditResult(
        "app",
        complete,
        incomplete,
        pods=(
            PodCoverage(
                ref,
                DirectionCoverage(Direction.INGRESS),
                DirectionCoverage(Direction.EGRESS),
            ),
        ),
        host_network_excluded=1,
        user_excluded=1,
    )

    assert collected.status is audited.status is CollectionStatus.INCOMPLETE
    assert collected.pods == collected.policies == audited.pods == ()
    assert audited.host_network_excluded == audited.user_excluded == 0
    assert collected.policies_state.count == 2
    assert collected.policies_state.resource_version is None
    assert collected.policies_state.error is error


def test_failed_pod_listing_keeps_policy_list_not_requested():
    failed = ListCollectionState(
        CollectionStatus.INCOMPLETE,
        requests=1,
        error=CollectionError("app", ResourceKind.PODS, ErrorCode.TIMEOUT, 1, 1),
    )
    skipped = ListCollectionState(
        CollectionStatus.NOT_REQUESTED, reason="Pod list failed"
    )
    collected = NamespaceCollection("app", failed, skipped)
    assert collected.status is CollectionStatus.INCOMPLETE
    assert collected.policies_state.status is CollectionStatus.NOT_REQUESTED


@pytest.mark.parametrize(
    "model",
    [
        ResourceReference,
        CoveragePod,
        MatchExpression,
        NetworkPolicyRule,
        NetworkPolicy,
        CollectionError,
        ListCollectionState,
        NamespaceCollection,
        UnrestrictedRuleEvidence,
        DirectionCoverage,
        PodCoverage,
        NamespaceAuditResult,
    ],
)
def test_required_model_fields_cannot_be_omitted(model):
    with pytest.raises(TypeError, match="required positional argument"):
        model()


@pytest.mark.parametrize(
    "field, value, exception",
    [
        ("uid", "", ValueError),
        ("uid", 1, TypeError),
        ("name", "Invalid", ValueError),
        ("name", "a..b", ValueError),
        ("name", "a" * 254, ValueError),
        ("namespace", "app.zone", ValueError),
        ("namespace", "a" * 64, ValueError),
        ("namespace", None, TypeError),
    ],
)
def test_resource_reference_validates_opaque_uid_and_dns_names(field, value, exception):
    ref = ResourceReference("opaque:uid", "web.1", "app-1")
    with pytest.raises(exception, match=field):
        replace(ref, **{field: value})


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"ref": "pod-uid"}, "ref"),
        ({"labels": ["app"]}, "labels"),
        ({"labels": {"app": 1}}, "label value"),
        ({"host_network": "false"}, "host_network"),
        ({"host_network": 0}, "host_network"),
    ],
)
def test_pod_rejects_incorrect_field_types(kwargs, message):
    pod = CoveragePod(ResourceReference("pod-uid", "web", "app"))
    with pytest.raises(TypeError, match=message):
        replace(pod, **kwargs)


@pytest.mark.parametrize(
    "operator, values",
    [
        (SelectorOperator.IN, frozenset({"", "api"})),
        (SelectorOperator.NOT_IN, frozenset({"api"})),
        (SelectorOperator.EXISTS, frozenset()),
        (SelectorOperator.DOES_NOT_EXIST, frozenset()),
    ],
)
def test_selector_accepts_each_operator_with_valid_value_count(operator, values):
    expression = MatchExpression("example.org/App_Name", operator, values)
    assert expression.operator is operator
    assert expression.values == values


@pytest.mark.parametrize(
    "operator, values",
    [
        (SelectorOperator.IN, frozenset()),
        (SelectorOperator.NOT_IN, frozenset()),
        (SelectorOperator.EXISTS, frozenset({""})),
        (SelectorOperator.DOES_NOT_EXIST, frozenset({"api"})),
    ],
)
def test_selector_rejects_invalid_value_count(operator, values):
    with pytest.raises(ValueError, match="requires"):
        MatchExpression("app", operator, values)


def test_selector_rejects_unknown_operator_type():
    with pytest.raises(TypeError, match="operator"):
        MatchExpression("app", "In", frozenset({"api"}))


@pytest.mark.parametrize(
    "pair",
    [("BadPrefix.org/app", "api"), ("app/", "api"), ("app", "two words")],
)
def test_selector_rejects_invalid_label_syntax(pair):
    with pytest.raises(ValueError, match="label"):
        LabelSelector(match_labels=(pair,))


def test_inputs_are_copied_and_frozen_at_each_model_boundary():
    labels = {"app": "api", "flag": ""}
    values = {"api"}
    match_labels = [["app", "api"]]
    expressions = [MatchExpression("app", SelectorOperator.IN, values)]
    directions = {Direction.INGRESS}
    rules = [NetworkPolicyRule(0, 0, 0)]

    pod = CoveragePod(ResourceReference("pod-uid", "web", "app"), labels=labels)
    selector = LabelSelector(match_labels, expressions)
    policy = NetworkPolicy(
        ResourceReference("policy-uid", "allow", "app"),
        selector,
        directions,
        ingress=rules,
    )
    pods = [pod]
    policies = [policy]
    collection = NamespaceCollection(
        "app", _complete_list(1), _complete_list(1), pods, policies
    )

    labels.clear()
    values.clear()
    match_labels[0][1] = "changed"
    expressions.clear()
    directions.add(Direction.EGRESS)
    rules.clear()
    pods.clear()
    policies.clear()

    assert pod.labels == {"app": "api", "flag": ""}
    assert not CoveragePod(pod.ref).labels
    assert selector.match_labels == (("app", "api"),)
    assert selector.match_expressions[0].values == frozenset({"api"})
    assert policy.policy_types == frozenset({Direction.INGRESS})
    assert policy.ingress == (NetworkPolicyRule(0, 0, 0),)
    assert collection.pods == (pod,)
    assert collection.policies == (policy,)
    with pytest.raises(TypeError):
        pod.labels["app"] = "changed"
    with pytest.raises(FrozenInstanceError):
        pod.host_network = True


def test_policy_rejects_invalid_rule_and_direction_fields():
    ref = ResourceReference("policy-uid", "allow", "app")
    with pytest.raises(TypeError, match="peer_count"):
        NetworkPolicyRule(0, True, 0)
    with pytest.raises(ValueError, match="port_count"):
        NetworkPolicyRule(0, 0, -1)
    with pytest.raises(ValueError, match="policy_types"):
        NetworkPolicy(ref, LabelSelector(), frozenset())
    with pytest.raises(TypeError, match="selector"):
        NetworkPolicy(ref, None, frozenset({Direction.INGRESS}))
    with pytest.raises(ValueError, match="indexes"):
        NetworkPolicy(
            ref,
            LabelSelector(),
            frozenset({Direction.INGRESS}),
            ingress=(NetworkPolicyRule(1, 0, 0),),
        )


@pytest.mark.parametrize(
    "status, fields, message",
    [
        (CollectionStatus.COMPLETE, {}, "resource version and both timestamps"),
        (CollectionStatus.INCOMPLETE, {}, "requires a collection error"),
        (CollectionStatus.NOT_REQUESTED, {}, "requires a reason"),
        (
            CollectionStatus.NOT_REQUESTED,
            {"reason": "disabled", "requests": 1},
            "request data",
        ),
        (
            CollectionStatus.NOT_REQUESTED,
            {"reason": "disabled", "count": 1},
            "request data",
        ),
    ],
)
def test_invalid_final_state_combinations_are_rejected(status, fields, message):
    with pytest.raises(ValueError, match=message):
        ListCollectionState(status, **fields)


def test_complete_state_rejects_zero_requests():
    with pytest.raises(ValueError, match="requests must be at least 1"):
        replace(_complete_list(), requests=0)


@pytest.mark.parametrize(
    "status, details",
    [
        (CollectionStatus.COMPLETE, {"resource_version": "version", "requests": 1}),
        (
            CollectionStatus.INCOMPLETE,
            {
                "error": CollectionError(
                    "app", ResourceKind.PODS, ErrorCode.TIMEOUT, 1, 1
                )
            },
        ),
    ],
)
def test_state_rejects_reversed_timestamps_after_utc_normalization(status, details):
    started_at = datetime(2026, 1, 1, 0, 30, tzinfo=timezone.utc)
    finished_at = datetime(2026, 1, 1, 9, 0, tzinfo=timezone(timedelta(hours=9)))
    with pytest.raises(ValueError, match="finished_at must be at or after started_at"):
        ListCollectionState(
            status, started_at=started_at, finished_at=finished_at, **details
        )


def test_state_validates_metadata_and_normalizes_utc():
    state = _complete_list()
    offset = timezone(timedelta(hours=9))
    local_time = state.started_at.astimezone(offset)
    normalized = replace(state, started_at=local_time)
    assert normalized.started_at.tzinfo is timezone.utc
    assert normalized.started_at == normalized.finished_at
    with pytest.raises(ValueError, match="timezone-aware"):
        replace(state, started_at=local_time.replace(tzinfo=None))
    with pytest.raises(TypeError, match="count"):
        replace(state, count=False)
    with pytest.raises(TypeError, match="status"):
        replace(state, status="COMPLETE")
    with pytest.raises(ValueError, match="page"):
        CollectionError("app", ResourceKind.PODS, ErrorCode.TIMEOUT, 0, 1)


def test_collection_rejects_mismatched_scope_count_and_error():
    other_pod = CoveragePod(ResourceReference("pod-uid", "web", "other"))
    with pytest.raises(ValueError, match="Namespace in scope"):
        NamespaceCollection(
            "app", _complete_list(1), _complete_list(), pods=(other_pod,)
        )
    with pytest.raises(ValueError, match="complete list counts"):
        NamespaceCollection("app", _complete_list(1), _complete_list())
    failed = ListCollectionState(
        CollectionStatus.INCOMPLETE,
        error=CollectionError(
            "app", ResourceKind.NETWORK_POLICIES, ErrorCode.TIMEOUT, 1, 1
        ),
    )
    with pytest.raises(ValueError, match="Namespace and resource"):
        NamespaceCollection("app", failed, _complete_list())


def test_complete_audit_retains_each_direction_and_the_full_counts():
    pod = ResourceReference("pod-uid", "web", "app")
    policies = [ResourceReference(f"uid-{i}", f"allow-{i}", "app") for i in range(20)]
    evidence = [
        UnrestrictedRuleEvidence(policy, Direction.INGRESS, 0) for policy in policies
    ]
    ingress = DirectionCoverage(Direction.INGRESS, 21, 21, 21, policies, evidence)
    egress = DirectionCoverage(Direction.EGRESS)
    coverage = PodCoverage(pod, ingress, egress)
    audited_pods = [coverage]
    audit = NamespaceAuditResult(
        "app", _complete_list(1), _complete_list(21), pods=audited_pods
    )

    with pytest.raises(ValueError, match="20-item limit"):
        replace(
            ingress,
            policies=[*policies, ResourceReference("extra-uid", "extra", "app")],
        )
    with pytest.raises(ValueError, match="Ingress direction"):
        PodCoverage(pod, egress, ingress)
    policies.clear()
    evidence.clear()
    audited_pods.clear()

    assert audit.status is CollectionStatus.COMPLETE
    assert audit.pods == (coverage,)
    assert coverage.ingress.declared_isolated is True
    assert coverage.egress.declared_isolated is False
    assert coverage.ingress.policy_count == coverage.ingress.rule_count == 21
    assert coverage.ingress.unrestricted_rule_count == 21
    assert isinstance(coverage.ingress.policies, tuple)
    assert isinstance(coverage.ingress.unrestricted_rules, tuple)
    assert (
        len(coverage.ingress.policies) == len(coverage.ingress.unrestricted_rules) == 20
    )
