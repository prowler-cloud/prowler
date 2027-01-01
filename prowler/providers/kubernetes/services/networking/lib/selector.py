"""Normalize and evaluate Kubernetes label selectors."""

from collections.abc import Mapping

from prowler.providers.kubernetes.services.networking.networking_models import (
    LabelSelector,
    MatchExpression,
    SelectorOperator,
)


def _parse_expression(value: object) -> MatchExpression:
    if not isinstance(value, Mapping) or set(value) - {"key", "operator", "values"}:
        raise ValueError("Invalid matchExpressions entry")

    key = value.get("key")
    operator = value.get("operator")
    if not isinstance(key, str) or not isinstance(operator, str):
        raise ValueError("A match expression requires a string key and operator")

    values = value.get("values", [])
    if not isinstance(values, list) or any(
        not isinstance(item, str) for item in values
    ):
        raise ValueError("Match expression values must be a list of strings")
    return MatchExpression(key, SelectorOperator(operator), frozenset(values))


def parse_label_selector(value: object) -> LabelSelector:
    """Parse a selector object into immutable AND conditions."""
    if not isinstance(value, Mapping) or set(value) - {
        "matchLabels",
        "matchExpressions",
    }:
        raise ValueError("Invalid label selector object")

    labels = value.get("matchLabels", {})
    expressions = value.get("matchExpressions", [])
    if not isinstance(labels, Mapping) or not isinstance(expressions, list):
        raise ValueError("Expected a matchLabels map and a matchExpressions list")

    # Repeated values and identical AND requirements are valid in Kubernetes.
    requirements = tuple(
        dict.fromkeys(_parse_expression(expression) for expression in expressions)
    )
    try:
        selector = LabelSelector(tuple(labels.items()), requirements)
    except TypeError as error:
        raise ValueError("Match labels require string keys and values") from error
    if len({key for key, _ in selector.match_labels}) != len(selector.match_labels):
        raise ValueError("Duplicate matchLabels key")
    return selector


def matches(selector: LabelSelector, labels: Mapping[str, str]) -> bool:
    """Return whether every condition matches the Pod's labels."""
    for key, expected in selector.match_labels:
        if labels.get(key) != expected:
            return False

    for expression in selector.match_expressions:
        key = expression.key
        match expression.operator:
            case SelectorOperator.IN:
                matched = labels.get(key) in expression.values
            case SelectorOperator.NOT_IN:
                matched = labels.get(key) not in expression.values
            case SelectorOperator.EXISTS:
                matched = key in labels
            case SelectorOperator.DOES_NOT_EXIST:
                matched = key not in labels
            case _:
                raise ValueError("Unsupported selector operator")
        if not matched:
            return False
    return True
