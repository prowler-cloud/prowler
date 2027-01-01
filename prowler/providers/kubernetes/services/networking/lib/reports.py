"""Build Pod findings from analyzed NetworkPolicy declarations."""

from collections.abc import Mapping, Sequence
from datetime import datetime

from prowler.config.schema.kubernetes import NetworkPolicyCoverageConfig
from prowler.lib.check.models import Check_Report_Kubernetes
from prowler.providers.kubernetes.services.networking.lib.analyzer import (
    evaluate_control,
    requested_directions,
)
from prowler.providers.kubernetes.services.networking.networking_models import (
    CheckKind,
    CollectionStatus,
    Direction,
    DirectionCoverage,
    ListCollectionState,
    NamespaceAuditResult,
    PodCoverage,
    UnrestrictedRuleEvidence,
)

_DISPLAYED_POLICIES = 3


def _policy_description(
    coverage: DirectionCoverage, evidence: UnrestrictedRuleEvidence | None
) -> str:
    policies = coverage.policies[:_DISPLAYED_POLICIES]
    if evidence is not None and evidence.policy not in policies:
        policies = (*policies[: _DISPLAYED_POLICIES - 1], evidence.policy)

    policy_word = "policy" if coverage.policy_count == 1 else "policies"
    count = f"{coverage.policy_count} applicable {policy_word}"
    if not policies:
        return count

    names = []
    for policy in policies:
        name = f"'{policy.name}'"
        if evidence is not None and policy == evidence.policy:
            field = evidence.direction.value.lower()
            name += f" (UID {policy.uid}) {field}[{evidence.rule_index}]"
        names.append(name)
    remaining = coverage.policy_count - len(policies)
    if remaining > 0:
        names.append(f"{remaining} more")
    return f"{count} ({', '.join(names)})"


def _format_status(
    coverage: PodCoverage,
    kind: CheckKind,
    directional_verdicts: Mapping[Direction, bool],
) -> str:
    details = [f"Pod '{coverage.pod.namespace}/{coverage.pod.name}'"]
    for direction in (coverage.ingress, coverage.egress):
        verdict = directional_verdicts.get(direction.direction)
        if verdict is None:
            continue
        status = "PASS" if verdict else "FAIL"
        prefix = f"{direction.direction.value} {status}"
        if kind is CheckKind.COVERAGE:
            details.append(f"{prefix} with {_policy_description(direction, None)}")
        else:
            evidence = None
            if not verdict and direction.unrestricted_rules:
                evidence = direction.unrestricted_rules[0]
            count = direction.unrestricted_rule_count
            rule_word = "rule" if count == 1 else "rules"
            details.append(
                f"{prefix} with {count} explicitly unrestricted {rule_word} across "
                f"{_policy_description(direction, evidence)}"
            )
    return ". ".join(details) + "."


def _direction_raw(
    coverage: DirectionCoverage, verdict: bool | None
) -> dict[str, object]:
    status = None
    if verdict is not None:
        status = "PASS" if verdict else "FAIL"
    return {
        "status": status,
        "declared_isolated": coverage.declared_isolated,
        "policy_count": coverage.policy_count,
        "rule_count": coverage.rule_count,
        "unrestricted_rule_count": coverage.unrestricted_rule_count,
        "policies": [
            {"name": policy.name, "uid": policy.uid} for policy in coverage.policies
        ],
        "unrestricted_rules": [
            {
                "policy_name": rule.policy.name,
                "policy_uid": rule.policy.uid,
                "direction": rule.direction.value,
                "rule_index": rule.rule_index,
            }
            for rule in coverage.unrestricted_rules
        ],
        "policies_truncated": coverage.policy_count > len(coverage.policies),
        "unrestricted_rules_truncated": coverage.unrestricted_rule_count
        > len(coverage.unrestricted_rules),
    }


def _format_timestamp(value: datetime | None) -> str | None:
    return value.isoformat().replace("+00:00", "Z") if value is not None else None


def _collection_raw(state: ListCollectionState) -> dict[str, object]:
    return {
        "resource_version": state.resource_version,
        "started_at": _format_timestamp(state.started_at),
        "finished_at": _format_timestamp(state.finished_at),
    }


def _build_raw(
    coverage: PodCoverage,
    kind: CheckKind,
    directional_verdicts: Mapping[Direction, bool],
    config: NetworkPolicyCoverageConfig,
    namespace_result: NamespaceAuditResult,
) -> dict[str, object]:
    return {
        "network_policy_coverage": {
            "schema_version": 1,
            "control": kind.value.lower(),
            "pod": {
                "namespace": coverage.pod.namespace,
                "name": coverage.pod.name,
                "uid": coverage.pod.uid,
            },
            "audit_criteria": {
                "require_ingress": config.require_ingress,
                "require_egress": config.require_egress,
                "disallow_unrestricted_ingress": config.disallow_unrestricted_ingress,
                "disallow_unrestricted_egress": config.disallow_unrestricted_egress,
            },
            "directions": {
                direction.direction.value: _direction_raw(
                    direction, directional_verdicts.get(direction.direction)
                )
                for direction in (coverage.ingress, coverage.egress)
            },
            "collection": {
                "pods": _collection_raw(namespace_result.pods_state),
                "network_policies": _collection_raw(namespace_result.policies_state),
            },
        }
    }


def build_reports(
    metadata: str,
    kind: CheckKind,
    results: Sequence[NamespaceAuditResult],
    config: NetworkPolicyCoverageConfig,
) -> list[Check_Report_Kubernetes]:
    """Build one report per evaluated Pod for this control's requested directions."""
    if not config.enabled:
        return []
    directions = requested_directions(config, kind)
    if not directions:
        return []

    reports = []
    seen_pods: set[tuple[str, str]] = set()
    for result in results:
        if result.status is not CollectionStatus.COMPLETE:
            continue
        for coverage in result.pods:
            identity = (coverage.pod.namespace, coverage.pod.name)
            if identity in seen_pods:
                continue
            seen_pods.add(identity)
            verdicts = evaluate_control(coverage, kind, directions)
            report = Check_Report_Kubernetes(metadata=metadata, resource=coverage.pod)
            report.status = "PASS" if all(verdicts.values()) else "FAIL"
            report.status_extended = _format_status(coverage, kind, verdicts)
            report.raw = _build_raw(coverage, kind, verdicts, config, result)
            reports.append(report)
    return reports
