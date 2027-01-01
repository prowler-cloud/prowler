"""Summarize declared NetworkPolicy coverage from complete Namespace inputs."""

from dataclasses import dataclass, field

from prowler.config.schema.kubernetes import NetworkPolicyCoverageConfig
from prowler.providers.kubernetes.services.networking.lib.selector import matches
from prowler.providers.kubernetes.services.networking.networking_models import (
    CheckKind,
    CollectionStatus,
    CoveragePod,
    Direction,
    DirectionCoverage,
    LabelSelector,
    NamespaceAuditResult,
    NamespaceCollection,
    NetworkPolicy,
    PodCoverage,
    ResourceReference,
    UnrestrictedRuleEvidence,
)

_DIRECTIONS = (Direction.INGRESS, Direction.EGRESS)
_EVIDENCE_LIMIT = 20
_PolicySummary = tuple[LabelSelector, tuple[DirectionCoverage, ...]]


@dataclass(slots=True)
class _DirectionAccumulator:
    """Keep exact counts and the first ordered references for one Pod direction."""

    direction: Direction
    policy_count: int = 0
    rule_count: int = 0
    unrestricted_rule_count: int = 0
    policies: list[ResourceReference] = field(default_factory=list)
    unrestricted_rules: list[UnrestrictedRuleEvidence] = field(default_factory=list)

    def add(self, summary: DirectionCoverage) -> None:
        """Add a selected policy's counts and the evidence that fits."""
        self.policy_count += summary.policy_count
        self.rule_count += summary.rule_count
        self.unrestricted_rule_count += summary.unrestricted_rule_count
        policy_slots = _EVIDENCE_LIMIT - len(self.policies)
        rule_slots = _EVIDENCE_LIMIT - len(self.unrestricted_rules)
        self.policies.extend(summary.policies[:policy_slots])
        self.unrestricted_rules.extend(summary.unrestricted_rules[:rule_slots])

    def to_coverage(self) -> DirectionCoverage:
        """Publish the aggregate in the immutable coverage model."""
        return DirectionCoverage(
            self.direction,
            policy_count=self.policy_count,
            rule_count=self.rule_count,
            unrestricted_rule_count=self.unrestricted_rule_count,
            policies=tuple(self.policies),
            unrestricted_rules=tuple(self.unrestricted_rules),
        )


def _summarize_policy(policy: NetworkPolicy) -> _PolicySummary:
    summaries = []
    for direction, rules in (
        (Direction.INGRESS, policy.ingress),
        (Direction.EGRESS, policy.egress),
    ):
        if direction not in policy.policy_types:
            continue
        unrestricted_count = 0
        evidence = []
        for rule in rules:
            if rule.peer_count or rule.port_count:
                continue
            unrestricted_count += 1
            if len(evidence) < _EVIDENCE_LIMIT:
                evidence.append(
                    UnrestrictedRuleEvidence(policy.ref, direction, rule.index)
                )
        summaries.append(
            DirectionCoverage(
                direction,
                policy_count=1,
                rule_count=len(rules),
                unrestricted_rule_count=unrestricted_count,
                policies=(policy.ref,),
                unrestricted_rules=tuple(evidence),
            )
        )
    return policy.selector, tuple(summaries)


def _analyze_pod(pod: CoveragePod, policies: tuple[_PolicySummary, ...]) -> PodCoverage:
    totals = {direction: _DirectionAccumulator(direction) for direction in _DIRECTIONS}
    for selector, summaries in policies:
        if matches(selector, pod.labels):
            for summary in summaries:
                totals[summary.direction].add(summary)
    return PodCoverage(
        pod.ref,
        ingress=totals[Direction.INGRESS].to_coverage(),
        egress=totals[Direction.EGRESS].to_coverage(),
    )


def _resource_order(resource: CoveragePod | NetworkPolicy) -> tuple[str, str]:
    return resource.ref.name, resource.ref.uid


def analyze_namespace(
    collection: NamespaceCollection, excluded_names: frozenset[str]
) -> NamespaceAuditResult:
    """Return directional evidence for eligible Pods in a complete Namespace."""
    if collection.status is not CollectionStatus.COMPLETE:
        return NamespaceAuditResult(
            collection.namespace, collection.pods_state, collection.policies_state
        )

    eligible_pods = []
    host_network_excluded = user_excluded = 0
    for pod in collection.pods:
        if pod.host_network:
            host_network_excluded += 1
        elif pod.ref.name in excluded_names:
            user_excluded += 1
        else:
            eligible_pods.append(pod)

    coverage = ()
    if eligible_pods:
        scoped_policies = (
            policy
            for policy in collection.policies
            if policy.ref.namespace == collection.namespace
        )
        summaries = tuple(
            _summarize_policy(policy)
            for policy in sorted(scoped_policies, key=_resource_order)
        )
        coverage = tuple(
            _analyze_pod(pod, summaries)
            for pod in sorted(eligible_pods, key=_resource_order)
        )

    return NamespaceAuditResult(
        collection.namespace,
        collection.pods_state,
        collection.policies_state,
        pods=coverage,
        host_network_excluded=host_network_excluded,
        user_excluded=user_excluded,
    )


def evaluate_control(
    coverage: PodCoverage,
    kind: CheckKind,
    configured_directions: tuple[Direction, ...],
) -> dict[Direction, bool]:
    """Evaluate only the requested directions for the selected control."""
    by_direction = {
        Direction.INGRESS: coverage.ingress,
        Direction.EGRESS: coverage.egress,
    }
    if kind is CheckKind.COVERAGE:
        return {
            direction: by_direction[direction].declared_isolated
            for direction in configured_directions
        }
    if kind is CheckKind.UNRESTRICTED:
        return {
            direction: by_direction[direction].unrestricted_rule_count == 0
            for direction in configured_directions
        }
    raise ValueError("Unsupported NetworkPolicy control")


def requested_directions(
    config: NetworkPolicyCoverageConfig, kind: CheckKind
) -> tuple[Direction, ...]:
    """Read the enabled directions for this control from the audit criteria."""
    if kind is CheckKind.COVERAGE:
        enabled = (config.require_ingress, config.require_egress)
    elif kind is CheckKind.UNRESTRICTED:
        enabled = (
            config.disallow_unrestricted_ingress,
            config.disallow_unrestricted_egress,
        )
    else:
        raise ValueError("Unsupported NetworkPolicy control")
    return tuple(
        direction for direction, required in zip(_DIRECTIONS, enabled) if required
    )
