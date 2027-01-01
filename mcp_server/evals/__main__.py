"""Command-line report for the eval harness.

    cd mcp_server
    uv run python -m evals [--mode tool_call|retrieval] [--candidate heuristic|llm_judge]

Prints the per-case table and the aggregate metrics, and exits non-zero when
the dataset is structurally broken or the candidate cannot run at all
(missing API key, unimplemented stub) so a broken wiring is loud, not silent.
"""

import argparse
import os
import sys

from evals.candidates import CANDIDATE_REGISTRY
from evals.candidates.llm_judge import LLMJudgeNotConfigured
from evals.dataset import dataset_errors, load_dataset
from evals.retrieval import dataset_errors as retrieval_dataset_errors
from evals.retrieval import (
    load_offline_catalog,
    load_retrieval_dataset,
    run_retrieval_eval,
)
from evals.runner import run_eval
from tests.helpers.tokens import FAKE_API_KEY

# The CLI runs outside pytest, whose ``[tool.pytest_env]`` normally pins these
# before the server is imported. Without the pin, a missing API key would
# collapse the ``prowler_*`` namespace to zero tools (load_all_tools swallows
# per-tool construction failures) and the eval would score a half-empty
# catalog. The catalog build makes no network calls, so the fake key is safe.
TEST_API_BASE_URL = "https://api.testing.invalid/api/v1"


def _pin_environment() -> None:
    os.environ["API_BASE_URL"] = TEST_API_BASE_URL
    os.environ["PROWLER_API_KEY"] = FAKE_API_KEY
    os.environ["PROWLER_MCP_TRANSPORT_MODE"] = "stdio"
    os.environ.pop("PROWLER_APP_API_KEY", None)


def main() -> int:
    _pin_environment()
    parser = argparse.ArgumentParser(
        prog="evals", description="Run the MCP eval harness."
    )
    parser.add_argument(
        "--mode",
        choices=("tool_call", "retrieval"),
        default="tool_call",
        help="Which eval to report (default: tool_call).",
    )
    parser.add_argument(
        "--candidate",
        choices=sorted(CANDIDATE_REGISTRY),
        default="heuristic",
        help="Candidate to evaluate in tool_call mode (default: heuristic).",
    )
    args = parser.parse_args()

    if args.mode == "retrieval":
        # The offline retrieval run makes no network calls: the keyword
        # channel is local and the semantic one is fed from the dataset.
        # Schema errors from the loader (bad field types, missing `expected`)
        # take the same dataset-error path as structural errors, and the
        # catalog is loaded once and passed to both validation (a ghost ID is
        # a dataset error, not a retrieval miss) and scoring.
        try:
            queries = load_retrieval_dataset()
        except ValueError as error:
            print(f"dataset error: {error}", file=sys.stderr)
            return 2
        catalog = load_offline_catalog()
        if errors := retrieval_dataset_errors(queries, catalog):
            for error in errors:
                print(f"dataset error: {error}", file=sys.stderr)
            return 2
        print(run_retrieval_eval(queries, catalog).format_report())
        return 0

    cases = load_dataset()
    if structural_errors := dataset_errors(cases):
        for error in structural_errors:
            print(f"dataset error: {error}", file=sys.stderr)
        return 2

    candidate = CANDIDATE_REGISTRY[args.candidate]()
    try:
        report = run_eval(candidate, cases).format_report(candidate.name)
    except LLMJudgeNotConfigured as error:
        print(f"cannot run candidate '{args.candidate}': {error}", file=sys.stderr)
        return 2
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
