"""Scoring math and schema validation with hand-built schemas.

Kept free of the server so the metrics are checkable anywhere; agreement with
the real catalog is asserted in ``test_tool_catalog.py``.
"""

from evals.candidates.base import ToolCall
from evals.dataset import Case
from evals.scoring import score_case

LIST_CHECKS_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "providers": {"type": "array", "items": {"type": "string"}},
        "severities": {
            "type": "array",
            "items": {"enum": ["low", "medium", "high", "critical"]},
        },
    },
}

CASE = Case(
    id="t",
    question="Which AWS checks are critical?",
    expected_tool="prowler_hub_list_checks",
    expected_args={"providers": ["aws"], "severities": ["critical"]},
    mock_output={"count": 1, "checks": []},
)

SCHEMA_FOR = {"prowler_hub_list_checks": LIST_CHECKS_SCHEMA}


def _schema_for(tool_name):
    return SCHEMA_FOR.get(tool_name)


def test_perfect_call_scores_full_marks():
    score = score_case(
        CASE,
        ToolCall(
            "prowler_hub_list_checks",
            {"providers": ["aws"], "severities": ["critical"]},
        ),
        _schema_for,
    )
    assert score.tool_correct and score.args_valid and score.args_exact
    assert score.args_match == 1.0
    assert score.json_valid is True
    assert score.deterministic == 1.0 and score.final == 1.0


def test_wrong_tool_fails_name_accuracy_but_keeps_args_match_zero():
    score = score_case(
        CASE,
        ToolCall("prowler_hub_get_check_details", {"check_id": "x"}),
        _schema_for,
    )
    assert not score.tool_correct
    assert score.args_match == 0.0
    assert score.deterministic == 0.0


def test_extra_argument_is_schema_invalid():
    score = score_case(
        CASE,
        ToolCall(
            "prowler_hub_list_checks",
            {"providers": ["aws"], "severities": ["critical"], "oops": True},
        ),
        _schema_for,
    )
    assert not score.args_valid
    assert score.error is not None


def test_enum_violation_is_schema_invalid():
    score = score_case(
        CASE,
        ToolCall(
            "prowler_hub_list_checks",
            {"providers": ["aws"], "severities": ["fatal"]},
        ),
        _schema_for,
    )
    assert not score.args_valid


def test_type_violation_is_schema_invalid():
    score = score_case(
        CASE, ToolCall("prowler_hub_list_checks", {"providers": "aws"}), _schema_for
    )
    assert not score.args_valid


def test_partial_arg_match_is_scored_fractionally():
    score = score_case(
        CASE,
        ToolCall("prowler_hub_list_checks", {"providers": ["aws"]}),
        _schema_for,
    )
    assert score.args_match == 0.5
    assert score.args_exact is False
    assert score.deterministic == (1.0 + 1.0 + 0.5) / 3


def test_unknown_tool_is_invalid_not_a_crash():
    score = score_case(CASE, ToolCall("prowler_made_up", {}), _schema_for)
    assert not score.args_valid
    assert "unknown tool" in score.error


def test_judge_score_blends_with_equal_weight_when_present():
    deterministic = score_case(
        CASE, ToolCall("prowler_hub_list_checks", {}), _schema_for
    )
    judged = score_case(
        CASE,
        ToolCall("prowler_hub_list_checks", {}),
        _schema_for,
        judge=lambda *_, **__: 0.0,
    )
    assert judged.judge_score == 0.0
    assert judged.final == deterministic.deterministic / 2


def test_no_mock_output_leaves_json_validity_unscored():
    case = Case(
        id="t2", question="q", expected_tool="prowler_hub_list_checks", expected_args={}
    )
    score = score_case(case, ToolCall("prowler_hub_list_checks", {}), _schema_for)
    assert score.json_valid is None
