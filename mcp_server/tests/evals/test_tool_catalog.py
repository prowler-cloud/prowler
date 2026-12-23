"""Agreement between the golden dataset and the live mounted server.

This is the drift guard: every expected tool must exist under its namespaced
name, and every expected argument must validate against the FastMCP-generated
input schema (which is built from the tool's pydantic ``Field()`` signature).
Run with the mcp_server environment; skipped where fastmcp is absent.
"""

import pytest

pytest.importorskip("fastmcp", reason="tool catalog needs the fastmcp package")

from evals.candidates.base import ToolCall  # noqa: E402
from evals.catalog import load_catalog  # noqa: E402
from evals.dataset import load_dataset  # noqa: E402
from evals.scoring import validate_args  # noqa: E402

CATALOG = load_catalog()


def test_catalog_covers_all_three_namespaces():
    # Decided per tool with the catalog's own longest-prefix logic: the
    # ``prowler_`` app namespace must not be satisfied by hub/docs tools.
    from evals.catalog import _namespace_of

    present = {_namespace_of(name) for name in CATALOG}
    assert {"prowler_hub_", "prowler_docs_", "prowler_"} <= present


def test_reference_tools_exist_under_their_client_visible_names():
    for name in (
        "prowler_hub_list_checks",
        "prowler_hub_get_check_details",
        "prowler_docs_search",
        "prowler_search_security_findings",
        "prowler_get_compliance_overview",
        "prowler_list_scans",
        "prowler_trigger_scan",
        "prowler_create_mute_rule",
    ):
        assert name in CATALOG, name


def test_every_expected_tool_is_real():
    for case in load_dataset():
        assert case.expected_tool in CATALOG, case.id


def test_every_expected_argument_set_validates_against_the_real_schema():
    for case in load_dataset():
        call = ToolCall(case.expected_tool, case.expected_args)
        valid, error = validate_args(call, CATALOG[case.expected_tool].input_schema)
        assert valid, f"{case.id}: {error}"


def test_schema_rejects_unknown_argument_names():
    schema = CATALOG["prowler_hub_list_checks"].input_schema
    valid, error = validate_args(
        ToolCall("prowler_hub_list_checks", {"nope": []}), schema
    )
    assert not valid and error is not None


def test_schema_rejects_invalid_severity_values():
    schema = CATALOG["prowler_search_security_findings"].input_schema
    valid, _ = validate_args(
        ToolCall("prowler_search_security_findings", {"severity": ["apocalyptic"]}),
        schema,
    )
    assert not valid
