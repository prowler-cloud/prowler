"""Pluggable candidates for the tool-call eval harness.

A candidate is the unit under test: anything that, given a natural-language
question, proposes exactly one MCP tool call. The registry maps CLI-friendly
names to candidate factories so a new candidate is one entry away from being
runnable as ``uv run python -m evals --candidate <name>``.
"""

from evals.candidates.base import Candidate, ToolCall
from evals.candidates.heuristic import HeuristicCandidate
from evals.candidates.llm_judge import LLMJudge, LLMJudgeNotConfigured

# Registered by name for `python -m evals --candidate <name>`.
CANDIDATE_REGISTRY: dict[str, type] = {
    "heuristic": HeuristicCandidate,
    "llm_judge": LLMJudge,
}

__all__ = [
    "CANDIDATE_REGISTRY",
    "Candidate",
    "HeuristicCandidate",
    "LLMJudge",
    "LLMJudgeNotConfigured",
    "ToolCall",
]
