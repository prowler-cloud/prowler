"""End-to-end eval run: the heuristic candidate over the golden dataset.

This is the harness's own regression gate. The thresholds are set well under
the router's current scores so that adding harder dataset cases degrades the
metrics visibly before it fails the suite — a threshold at 1.0 would turn
every dataset edit into a test edit.
"""

import pytest

pytest.importorskip("fastmcp", reason="eval run needs the fastmcp package")

from evals.candidates.heuristic import HeuristicCandidate  # noqa: E402
from evals.dataset import load_dataset  # noqa: E402
from evals.runner import run_eval  # noqa: E402

REPORT = run_eval(HeuristicCandidate(), load_dataset())
SUMMARY = REPORT.summary()


def test_tool_name_accuracy_meets_the_floor():
    assert SUMMARY["tool_accuracy"] >= 0.9


def test_every_proposed_call_is_schema_valid():
    assert SUMMARY["args_valid_rate"] == 1.0


def test_argument_precision_meets_the_floor():
    assert SUMMARY["args_exact_rate"] >= 0.85
    assert SUMMARY["args_match_mean"] >= 0.9


def test_mock_outputs_are_valid_json():
    assert SUMMARY["json_valid_rate"] == 1.0


def test_composite_meets_the_floor():
    assert SUMMARY["composite"] >= 0.8


def test_run_is_deterministic():
    again = run_eval(HeuristicCandidate(), load_dataset())
    assert again.summary() == SUMMARY


def test_report_renders_every_case_and_the_aggregates():
    text = REPORT.format_report("heuristic")
    for result in REPORT.results:
        assert result.case_id in text
    for metric in SUMMARY:
        assert metric in text


def test_report_marks_perfect_rows():
    text = REPORT.format_report("heuristic")
    # The 1/1/1.00 marker of a fully correct row, as laid out in format_report.
    assert " 1   1   1.00" in text
