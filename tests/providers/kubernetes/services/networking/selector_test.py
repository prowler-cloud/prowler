"""Tests for normalized Kubernetes label selectors and their truth tables."""

from copy import deepcopy
from types import MappingProxyType

import pytest

from prowler.providers.kubernetes.services.networking.lib.selector import (
    matches,
    parse_label_selector,
)
from prowler.providers.kubernetes.services.networking.networking_models import (
    LabelSelector,
)
from prowler.providers.kubernetes.services.networking.networking_service import (
    _parse_selector,
)


def _expression(operator, values, key="app"):
    return {"key": key, "operator": operator, "values": values}


def test_sel01_empty_selector_matches_every_pod():
    selector = parse_label_selector(MappingProxyType({}))

    assert selector == LabelSelector()
    assert matches(selector, {})
    assert matches(selector, {"app": "web"})


@pytest.mark.parametrize(
    "labels, expected",
    [
        ({"app": "web", "flag": ""}, True),
        ({"app": "web", "flag": "", "extra": "value"}, True),
        ({"app": "web"}, False),
        ({"flag": ""}, False),
        ({"app": "web", "flag": "set"}, False),
        ({"app": "other", "flag": ""}, False),
    ],
)
def test_sel02_match_labels_require_all_keys_and_values(labels, expected):
    selector = parse_label_selector({"matchLabels": {"app": "web", "flag": ""}})

    assert matches(selector, labels) is expected


@pytest.mark.parametrize(
    "values, labels, inside",
    [
        (["web", ""], {}, False),
        (["web", ""], {"app": "web"}, True),
        (["web", ""], {"app": "db"}, False),
        (["web", ""], {"app": ""}, True),
        (["web"], {"app": ""}, False),
    ],
)
def test_sel03_in_and_not_in_distinguish_missing_and_empty_values(
    values, labels, inside
):
    in_selector = parse_label_selector(
        {"matchExpressions": [_expression("In", values)]}
    )
    not_in_selector = parse_label_selector(
        {"matchExpressions": [_expression("NotIn", values)]}
    )

    assert matches(in_selector, labels) is inside
    assert matches(not_in_selector, labels) is (not inside)


@pytest.mark.parametrize(
    "labels, present", [({}, False), ({"flag": ""}, True), ({"flag": "set"}, True)]
)
def test_sel04_existence_uses_key_presence(labels, present):
    exists = parse_label_selector(
        {"matchExpressions": [{"key": "flag", "operator": "Exists"}]}
    )
    absent = parse_label_selector(
        {"matchExpressions": [_expression("DoesNotExist", [], key="flag")]}
    )

    assert matches(exists, labels) is present
    assert matches(absent, labels) is (not present)


def test_sel05_all_conditions_are_anded_even_for_the_same_key():
    selector = parse_label_selector(
        {
            "matchLabels": {"app": "web"},
            "matchExpressions": [
                _expression("In", ["web", "api"]),
                _expression("NotIn", ["api"]),
                _expression("NotIn", ["deprecated"], key="track"),
                _expression("Exists", [], key="ready"),
                _expression("DoesNotExist", [], key="disabled"),
            ],
        }
    )

    assert matches(selector, {"app": "web", "ready": ""})
    assert not matches(selector, {"app": "web"})
    assert not matches(selector, {"app": "api", "ready": ""})
    assert not matches(selector, {"app": "web", "ready": "", "track": "deprecated"})
    assert not matches(selector, {"app": "web", "ready": "", "disabled": ""})


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        {"matchLabel": {}},
        {"matchLabels": None},
        {"matchLabels": [["app", "web"], ["app", "db"]]},
        {"matchLabels": {"app": True}},
        {"matchLabels": {"bad key": "web"}},
        {"matchExpressions": None},
        {"matchExpressions": {}},
        {"matchExpressions": [None]},
        {"matchExpressions": [{"operator": "Exists"}]},
        {"matchExpressions": [{"key": "app"}]},
        {"matchExpressions": [_expression(1, [])]},
        {"matchExpressions": [_expression("Unknown", ["web"])]},
        {"matchExpressions": [_expression("In", [])]},
        {"matchExpressions": [_expression("NotIn", [])]},
        {"matchExpressions": [_expression("Exists", [""])]},
        {"matchExpressions": [_expression("DoesNotExist", ["web"])]},
        {"matchExpressions": [_expression("In", "web")]},
        {"matchExpressions": [_expression("In", [42])]},
        {"matchExpressions": [_expression("In", None)]},
        {"matchExpressions": [_expression("In", ["web"], key=1)]},
        {"matchExpressions": [_expression("Exists", []) | {"extra": True}]},
    ],
)
def test_sel06_rejects_malformed_selector_input(value):
    with pytest.raises(ValueError):
        parse_label_selector(value)


def test_parsing_copies_nested_input_without_modifying_it():
    raw = {
        "matchLabels": {"flag": ""},
        "matchExpressions": [_expression("In", ["web"])],
    }
    original = deepcopy(raw)
    selector = parse_label_selector(raw)

    assert raw == original
    raw["matchLabels"]["flag"] = "changed"
    raw["matchExpressions"][0]["values"].append("db")

    assert matches(selector, {"app": "web", "flag": ""})
    assert not matches(selector, {"app": "db", "flag": ""})


@pytest.mark.parametrize(
    "raw",
    [
        {},
        {"matchLabels": {"flag": ""}},
        {
            "matchLabels": {"app": "web"},
            "matchExpressions": [
                _expression("In", ["web", ""]),
                _expression("NotIn", ["db"]),
                {"key": "flag", "operator": "Exists"},
                _expression("DoesNotExist", [], key="absent"),
            ],
        },
    ],
)
def test_standalone_parser_and_collector_normalize_valid_selectors_equally(raw):
    assert parse_label_selector(raw) == _parse_selector(raw)


def test_valid_duplicate_requirements_are_normalized_without_changing_and_logic():
    raw = {
        "matchExpressions": [
            _expression("In", ["web", "web", "worker"]),
            _expression("In", ["worker", "web"]),
            _expression("NotIn", ["worker", "worker"]),
        ]
    }
    selector = parse_label_selector(raw)

    assert selector == _parse_selector(raw)
    assert len(selector.match_expressions) == 2
    assert matches(selector, {"app": "web"})
    assert not matches(selector, {"app": "worker"})
    assert not matches(selector, {})


def test_collector_normalized_duplicates_have_the_same_matching_semantics():
    raw = {"matchExpressions": [_expression("In", ["web", "web"])]}
    normalized = _parse_selector(raw)

    assert normalized == parse_label_selector(
        {"matchExpressions": [_expression("In", ["web"])]}
    )
    assert matches(normalized, {"app": "web"})
    assert not matches(normalized, {})
    assert parse_label_selector(raw) == normalized
