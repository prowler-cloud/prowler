"""Pluggable evaluation runner.

``run_eval`` wires the three pieces together — a candidate, the golden
dataset and the live tool catalog — and is the single entry point both the
pytest suite (``evals/tests/test_runner.py``) and the CLI
(``uv run python -m evals``) use. Candidates are pluggable via
``evals.candidates.CANDIDATE_REGISTRY``; the scoring is not.
"""

from evals.candidates.base import Candidate
from evals.catalog import load_catalog
from evals.dataset import Case, load_dataset
from evals.scoring import CaseScore, RunScore, score_case


def run_eval(
    candidate: Candidate,
    cases: tuple[Case, ...] | None = None,
    judge=None,
) -> RunScore:
    """Evaluate ``candidate`` over the dataset and return the aggregate score.

    Args:
        candidate: Anything implementing the one-method candidate protocol.
        cases: Override the dataset (defaults to the golden dataset on disk).
        judge: Optional LLM judge (``LLMJudge.score_answer``); blended into
            the composite only when provided. Never configured by default.
    """
    if cases is None:
        cases = load_dataset()
    catalog = load_catalog()

    def schema_for(tool_name: str):
        spec = catalog.get(tool_name)
        return spec.input_schema if spec else None

    results: list[CaseScore] = [
        score_case(case, candidate.answer(case.question), schema_for, judge)
        for case in cases
    ]
    return RunScore(results=tuple(results))
