"""Command-line report for the tool-call eval harness.

    cd mcp_server
    uv run python -m evals [--candidate heuristic|llm_judge]

Prints the per-case table and the aggregate metrics, and exits non-zero when
the candidate cannot run at all (missing API key, unimplemented stub) so a
broken wiring is loud, not silent.
"""

import argparse
import os
import sys

from evals.candidates import CANDIDATE_REGISTRY
from evals.candidates.llm_judge import LLMJudgeNotConfigured
from evals.dataset import dataset_errors, load_dataset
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
        prog="evals", description="Run the MCP tool-call eval."
    )
    parser.add_argument(
        "--candidate",
        choices=sorted(CANDIDATE_REGISTRY),
        default="heuristic",
        help="Candidate to evaluate (default: heuristic).",
    )
    args = parser.parse_args()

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
