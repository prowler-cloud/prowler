"""Immutable inputs and results for Kubernetes NetworkPolicy coverage."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import TypeVar

_DNS_LABEL = r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?"
_NAMESPACE_NAME = re.compile(_DNS_LABEL)
_RESOURCE_NAME = re.compile(rf"{_DNS_LABEL}(?:\.{_DNS_LABEL})*")
_LABEL_NAME = re.compile(r"[A-Za-z0-9](?:[-_.A-Za-z0-9]*[A-Za-z0-9])?")
_EVIDENCE_LIMIT = 20

T = TypeVar("T")


class SelectorOperator(str, Enum):
    """Kubernetes label selector expression operators."""

    IN = "In"
    NOT_IN = "NotIn"
    EXISTS = "Exists"
    DOES_NOT_EXIST = "DoesNotExist"


class Direction(str, Enum):
    """NetworkPolicy traffic directions."""

    INGRESS = "Ingress"
    EGRESS = "Egress"


class ResourceKind(str, Enum):
    """The two namespaced resources collected for the audit."""

    PODS = "PODS"
    NETWORK_POLICIES = "NETWORK_POLICIES"


class CheckKind(str, Enum):
    """Controls evaluated against a namespace coverage result."""

    COVERAGE = "COVERAGE"
    UNRESTRICTED = "UNRESTRICTED"


class CollectionStatus(str, Enum):
    """Final completeness of a list or Namespace."""

    NOT_REQUESTED = "NOT_REQUESTED"
    COMPLETE = "COMPLETE"
    INCOMPLETE = "INCOMPLETE"


class ErrorCode(str, Enum):
    """Safe classifications of list failures."""

    HTTP_401 = "HTTP_401"
    HTTP_403 = "HTTP_403"
    HTTP_404 = "HTTP_404"
    HTTP_429 = "HTTP_429"
    HTTP_5XX = "HTTP_5XX"
    HTTP_OTHER = "HTTP_OTHER"
    TOKEN_EXPIRED = "TOKEN_EXPIRED"
    TIMEOUT = "TIMEOUT"
    TRANSIENT_TRANSPORT = "TRANSIENT_TRANSPORT"
    TLS_ERROR = "TLS_ERROR"
    CLIENT_ERROR = "CLIENT_ERROR"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"


def _require_type(value: object, expected: type[T], field_name: str) -> T:
    if not isinstance(value, expected):
        raise TypeError(f"{field_name} must be {expected.__name__}")
    return value


def _validate_int(value: int, field_name: str, minimum: int = 0) -> None:
    if type(value) is not int:
        raise TypeError(f"{field_name} must be an integer")
    if value < minimum:
        raise ValueError(f"{field_name} must be at least {minimum}")


def _validate_dns_name(
    value: str, field_name: str, pattern: re.Pattern[str], max_length: int
) -> None:
    _require_type(value, str, field_name)
    if len(value) > max_length or not pattern.fullmatch(value):
        raise ValueError(
            f"{field_name} must be a DNS name of at most {max_length} characters"
        )


def _validate_namespace(namespace: str) -> None:
    _validate_dns_name(namespace, "namespace", _NAMESPACE_NAME, 63)


def _validate_label_key(key: str) -> None:
    _require_type(key, str, "label key")
    prefix, separator, name = key.rpartition("/")
    if separator:
        _validate_dns_name(prefix, "label key prefix", _RESOURCE_NAME, 253)
    if len(name) > 63 or not _LABEL_NAME.fullmatch(name):
        raise ValueError("label key must have a valid name of at most 63 characters")


def _validate_label_value(value: str) -> None:
    _require_type(value, str, "label value")
    if value and (len(value) > 63 or not _LABEL_NAME.fullmatch(value)):
        raise ValueError(
            "label value must be empty or a valid name of at most 63 characters"
        )


def _as_tuple(items: object, item_type: type[T], field_name: str) -> tuple[T, ...]:
    if not isinstance(items, (list, tuple)):
        raise TypeError(f"{field_name} must be a list or tuple")
    return tuple(_require_type(item, item_type, field_name) for item in items)


def _as_frozenset(items: object, item_type: type[T], field_name: str) -> frozenset[T]:
    if not isinstance(items, (list, tuple, set, frozenset)):
        raise TypeError(f"{field_name} must be a list, tuple or set")
    return frozenset(_require_type(item, item_type, field_name) for item in items)


@dataclass(frozen=True, slots=True)
class ResourceReference:
    """Identity of a stored Pod or NetworkPolicy."""

    uid: str
    name: str
    namespace: str

    def __post_init__(self) -> None:
        """Validate the UID and Kubernetes names."""
        _require_type(self.uid, str, "uid")
        if not self.uid:
            raise ValueError("uid must not be empty")
        _validate_dns_name(self.name, "name", _RESOURCE_NAME, 253)
        _validate_namespace(self.namespace)


@dataclass(frozen=True, slots=True)
class CoveragePod:
    """Pod identity and the fields needed for policy selection."""

    ref: ResourceReference
    labels: Mapping[str, str] = field(default_factory=dict, hash=False)
    host_network: bool = False

    def __post_init__(self) -> None:
        """Validate and freeze the Pod's labels."""
        _require_type(self.ref, ResourceReference, "ref")
        _require_type(self.labels, Mapping, "labels")
        _require_type(self.host_network, bool, "host_network")
        labels = dict(self.labels)
        for key, value in labels.items():
            _validate_label_key(key)
            _validate_label_value(value)
        object.__setattr__(self, "labels", MappingProxyType(labels))


@dataclass(frozen=True, slots=True)
class MatchExpression:
    """Normalized label selector requirement."""

    key: str
    operator: SelectorOperator
    values: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        """Validate the label syntax and the operator's value count."""
        _validate_label_key(self.key)
        _require_type(self.operator, SelectorOperator, "operator")
        values = _as_frozenset(self.values, str, "values")
        expects_values = self.operator in (SelectorOperator.IN, SelectorOperator.NOT_IN)
        if bool(values) != expects_values:
            requirement = "at least one value" if expects_values else "no values"
            raise ValueError(f"{self.operator.value} requires {requirement}")
        for value in values:
            _validate_label_value(value)
        object.__setattr__(self, "values", values)


@dataclass(frozen=True, slots=True)
class LabelSelector:
    """Conjunction of label matches and expressions."""

    match_labels: tuple[tuple[str, str], ...] = ()
    match_expressions: tuple[MatchExpression, ...] = ()

    def __post_init__(self) -> None:
        """Copy the label pairs and expressions into immutable sequences."""
        if not isinstance(self.match_labels, (list, tuple)):
            raise TypeError("match_labels must be a list or tuple of label pairs")
        labels = []
        for pair in self.match_labels:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise TypeError("match_labels must contain key/value pairs")
            key, value = pair
            _validate_label_key(key)
            _validate_label_value(value)
            labels.append((key, value))
        object.__setattr__(self, "match_labels", tuple(labels))
        object.__setattr__(
            self,
            "match_expressions",
            _as_tuple(self.match_expressions, MatchExpression, "match_expressions"),
        )


@dataclass(frozen=True, slots=True)
class NetworkPolicyRule:
    """Position and peer and port counts of a rule in one direction."""

    index: int
    peer_count: int
    port_count: int

    def __post_init__(self) -> None:
        """Validate the index and counts."""
        _validate_int(self.index, "index")
        _validate_int(self.peer_count, "peer_count")
        _validate_int(self.port_count, "port_count")


@dataclass(frozen=True, slots=True)
class NetworkPolicy:
    """Normalized Pod selector and directional rules of a stored policy."""

    ref: ResourceReference
    selector: LabelSelector
    policy_types: frozenset[Direction]
    ingress: tuple[NetworkPolicyRule, ...] = ()
    egress: tuple[NetworkPolicyRule, ...] = ()

    def __post_init__(self) -> None:
        """Validate the policy and preserve the rules in response order."""
        _require_type(self.ref, ResourceReference, "ref")
        _require_type(self.selector, LabelSelector, "selector")
        policy_types = _as_frozenset(self.policy_types, Direction, "policy_types")
        if not policy_types:
            raise ValueError("policy_types must contain at least one direction")
        object.__setattr__(self, "policy_types", policy_types)
        for direction in ("ingress", "egress"):
            rules = _as_tuple(getattr(self, direction), NetworkPolicyRule, direction)
            if any(rule.index != index for index, rule in enumerate(rules)):
                raise ValueError(f"{direction} rule indexes must match their positions")
            object.__setattr__(self, direction, rules)


@dataclass(frozen=True, slots=True)
class CollectionError:
    """Structured diagnostic for a failed list request."""

    namespace: str
    resource: ResourceKind
    code: ErrorCode
    page: int
    attempt: int
    http_status: int | None = None

    def __post_init__(self) -> None:
        """Validate the scope, error kind and request position."""
        _validate_namespace(self.namespace)
        _require_type(self.resource, ResourceKind, "resource")
        _require_type(self.code, ErrorCode, "code")
        _validate_int(self.page, "page", minimum=1)
        _validate_int(self.attempt, "attempt", minimum=1)
        if self.http_status is not None:
            _validate_int(self.http_status, "http_status")


@dataclass(frozen=True, slots=True)
class ListCollectionState:
    """Final list state. Incomplete counts describe discarded items."""

    status: CollectionStatus
    count: int = 0
    resource_version: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    requests: int = 0
    restarts: int = 0
    error: CollectionError | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        """Validate the metadata required by the final status."""
        _require_type(self.status, CollectionStatus, "status")
        _validate_int(self.count, "count")
        _validate_int(self.requests, "requests")
        _validate_int(self.restarts, "restarts")
        if self.resource_version is not None:
            _require_type(self.resource_version, str, "resource_version")
            if not self.resource_version:
                raise ValueError("resource_version must not be empty")
        if self.error is not None:
            _require_type(self.error, CollectionError, "error")
        if self.reason is not None:
            _require_type(self.reason, str, "reason")
        for field_name in ("started_at", "finished_at"):
            timestamp = getattr(self, field_name)
            if timestamp is not None:
                _require_type(timestamp, datetime, field_name)
                if timestamp.utcoffset() is None:
                    raise ValueError(f"{field_name} must be timezone-aware")
                object.__setattr__(self, field_name, timestamp.astimezone(timezone.utc))
        if (
            self.started_at is not None
            and self.finished_at is not None
            and self.finished_at < self.started_at
        ):
            raise ValueError("finished_at must be at or after started_at")

        if self.status is CollectionStatus.COMPLETE:
            if (
                self.resource_version is None
                or self.started_at is None
                or self.finished_at is None
            ):
                raise ValueError(
                    "COMPLETE requires a resource version and both timestamps"
                )
            if self.error is not None:
                raise ValueError("COMPLETE cannot carry a collection error")
            if self.requests == 0:
                raise ValueError("COMPLETE requests must be at least 1")
        elif self.status is CollectionStatus.INCOMPLETE:
            if self.error is None:
                raise ValueError("INCOMPLETE requires a collection error")
            if self.resource_version is not None:
                raise ValueError("INCOMPLETE cannot carry a completed resource version")
        else:
            if not self.reason:
                raise ValueError("NOT_REQUESTED requires a reason")
            if any((self.count, self.requests, self.restarts)) or any(
                value is not None
                for value in (
                    self.resource_version,
                    self.started_at,
                    self.finished_at,
                    self.error,
                )
            ):
                raise ValueError("NOT_REQUESTED cannot carry list request data")


def _validate_namespace_states(
    namespace: str, pods_state: ListCollectionState, policies_state: ListCollectionState
) -> None:
    _validate_namespace(namespace)
    for state, resource, field_name in (
        (pods_state, ResourceKind.PODS, "pods_state"),
        (policies_state, ResourceKind.NETWORK_POLICIES, "policies_state"),
    ):
        _require_type(state, ListCollectionState, field_name)
        if state.error is not None and (
            state.error.namespace != namespace or state.error.resource is not resource
        ):
            raise ValueError(
                f"{field_name} error must match the Namespace and resource"
            )


def _namespace_status(
    pods_state: ListCollectionState, policies_state: ListCollectionState
) -> CollectionStatus:
    if pods_state.status is policies_state.status:
        return pods_state.status
    return CollectionStatus.INCOMPLETE


def _validate_scope(ref: ResourceReference, namespace: str) -> None:
    if ref.namespace != namespace:
        raise ValueError("resource reference must match the Namespace in scope")


@dataclass(frozen=True, slots=True)
class NamespaceCollection:
    """Complete Pod and policy inputs and final list states for one Namespace."""

    namespace: str
    pods_state: ListCollectionState
    policies_state: ListCollectionState
    pods: tuple[CoveragePod, ...] = ()
    policies: tuple[NetworkPolicy, ...] = ()

    def __post_init__(self) -> None:
        """Keep analysis inputs only when both lists are complete."""
        _validate_namespace_states(self.namespace, self.pods_state, self.policies_state)
        pods = _as_tuple(self.pods, CoveragePod, "pods")
        policies = _as_tuple(self.policies, NetworkPolicy, "policies")
        if self.status is CollectionStatus.COMPLETE:
            if (
                len(pods) != self.pods_state.count
                or len(policies) != self.policies_state.count
            ):
                raise ValueError(
                    "the input lengths must match the complete list counts"
                )
            for pod in pods:
                _validate_scope(pod.ref, self.namespace)
            for policy in policies:
                _validate_scope(policy.ref, self.namespace)
        else:
            pods = ()
            policies = ()
        object.__setattr__(self, "pods", pods)
        object.__setattr__(self, "policies", policies)

    @property
    def status(self) -> CollectionStatus:
        """Derive Namespace completeness from the two list states."""
        return _namespace_status(self.pods_state, self.policies_state)


@dataclass(frozen=True, slots=True)
class UnrestrictedRuleEvidence:
    """Reference to an unrestricted rule in an applied policy direction."""

    policy: ResourceReference
    direction: Direction
    rule_index: int

    def __post_init__(self) -> None:
        """Validate the reference and rule position."""
        _require_type(self.policy, ResourceReference, "policy")
        _require_type(self.direction, Direction, "direction")
        _validate_int(self.rule_index, "rule_index")


@dataclass(frozen=True, slots=True)
class DirectionCoverage:
    """Complete counts and bounded policy evidence for one direction."""

    direction: Direction
    policy_count: int = 0
    rule_count: int = 0
    unrestricted_rule_count: int = 0
    policies: tuple[ResourceReference, ...] = ()
    unrestricted_rules: tuple[UnrestrictedRuleEvidence, ...] = ()

    def __post_init__(self) -> None:
        """Validate the counts and freeze the directional evidence."""
        _require_type(self.direction, Direction, "direction")
        _validate_int(self.policy_count, "policy_count")
        _validate_int(self.rule_count, "rule_count")
        _validate_int(self.unrestricted_rule_count, "unrestricted_rule_count")
        if self.rule_count and not self.policy_count:
            raise ValueError("rule_count requires at least one applied policy")
        if self.unrestricted_rule_count > self.rule_count:
            raise ValueError("unrestricted_rule_count cannot exceed rule_count")

        policies = _as_tuple(self.policies, ResourceReference, "policies")
        rules = _as_tuple(
            self.unrestricted_rules, UnrestrictedRuleEvidence, "unrestricted_rules"
        )
        if len(policies) > min(self.policy_count, _EVIDENCE_LIMIT):
            raise ValueError("policies evidence exceeds the count or the 20-item limit")
        if len(rules) > min(self.unrestricted_rule_count, _EVIDENCE_LIMIT):
            raise ValueError(
                "unrestricted_rules evidence exceeds the count or the 20-item limit"
            )
        if any(rule.direction is not self.direction for rule in rules):
            raise ValueError(
                "unrestricted rule evidence must match the coverage direction"
            )
        object.__setattr__(self, "policies", policies)
        object.__setattr__(self, "unrestricted_rules", rules)

    @property
    def declared_isolated(self) -> bool:
        """Return whether any policy applies in this direction."""
        return self.policy_count > 0


@dataclass(frozen=True, slots=True)
class PodCoverage:
    """Declared ingress and egress coverage for one evaluated Pod."""

    pod: ResourceReference
    ingress: DirectionCoverage
    egress: DirectionCoverage

    def __post_init__(self) -> None:
        """Validate the direction and Namespace of the Pod's evidence."""
        _require_type(self.pod, ResourceReference, "pod")
        for direction, coverage in (
            (Direction.INGRESS, self.ingress),
            (Direction.EGRESS, self.egress),
        ):
            _require_type(coverage, DirectionCoverage, direction.value.lower())
            if coverage.direction is not direction:
                raise ValueError(f"coverage must match the {direction.value} direction")
            for policy in coverage.policies:
                _validate_scope(policy, self.pod.namespace)
            for rule in coverage.unrestricted_rules:
                _validate_scope(rule.policy, self.pod.namespace)


@dataclass(frozen=True, slots=True)
class NamespaceAuditResult:
    """Final list states and immutable Pod coverage summaries."""

    namespace: str
    pods_state: ListCollectionState
    policies_state: ListCollectionState
    pods: tuple[PodCoverage, ...] = ()
    host_network_excluded: int = 0
    user_excluded: int = 0

    def __post_init__(self) -> None:
        """Publish results and exclusions only for complete inputs."""
        _validate_namespace_states(self.namespace, self.pods_state, self.policies_state)
        _validate_int(self.host_network_excluded, "host_network_excluded")
        _validate_int(self.user_excluded, "user_excluded")
        pods = _as_tuple(self.pods, PodCoverage, "pods")
        if self.status is CollectionStatus.COMPLETE:
            accounted_pods = len(pods) + self.host_network_excluded + self.user_excluded
            if accounted_pods != self.pods_state.count:
                raise ValueError(
                    "audited and excluded Pods must match the complete Pod count"
                )
            for coverage in pods:
                _validate_scope(coverage.pod, self.namespace)
        else:
            pods = ()
            object.__setattr__(self, "host_network_excluded", 0)
            object.__setattr__(self, "user_excluded", 0)
        object.__setattr__(self, "pods", pods)

    @property
    def status(self) -> CollectionStatus:
        """Derive Namespace completeness from the two list states."""
        return _namespace_status(self.pods_state, self.policies_state)
