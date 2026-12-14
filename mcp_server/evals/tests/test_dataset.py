"""Golden dataset integrity: shape, uniqueness, and JSON-valid mocks.

Pure stdlib — these tests run without fastmcp, so the dataset stays checkable
even where the server package is not importable.
"""

import json

from evals.dataset import DATASET_PATH, MIN_CASES, dataset_errors, load_dataset

CASES = load_dataset()


def test_dataset_loads_at_least_the_golden_floor():
    assert len(CASES) >= MIN_CASES


def test_dataset_has_no_structural_errors():
    errors = dataset_errors(CASES)
    assert errors == []


def test_case_ids_are_stable_and_unique():
    ids = [case.id for case in CASES]
    assert len(ids) == len(set(ids))


def test_questions_are_unique():
    questions = [case.question for case in CASES]
    assert len(questions) == len(set(questions))


def test_every_expected_tool_is_namespaced():
    for case in CASES:
        assert case.expected_tool.startswith(
            ("prowler_hub_", "prowler_docs_", "prowler_")
        )


def test_every_mock_output_round_trips_as_json():
    mocked = [case for case in CASES if case.mock_output is not None]
    assert mocked, "the dataset should carry output mocks to check JSON validity"
    for case in mocked:
        assert json.loads(json.dumps(case.mock_output)) == case.mock_output


def test_dataset_file_is_the_source_and_stays_valid_json():
    assert DATASET_PATH.is_file()
    assert json.loads(DATASET_PATH.read_text(encoding="utf-8"))["cases"]
