"""Deterministic scoring for proposed tool calls.

Three checks, all reproducible without an API key:

1. Tool-name accuracy — did the candidate pick the right function?
2. Argument schema validity — do the proposed arguments validate against the
   tool's real input schema (FastMCP-generated from the pydantic ``Field()``
   signature, fetched from the live server by ``evals.catalog``)?
3. JSON validity — is the case's mocked tool output parseable JSON, so any
   downstream model judgment stands on parseable ground?

The optional judge score (an LLM grading the call) is blended only when a
judge is actually passed in; the deterministic composite is what the suite
asserts on.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import jsonschema

from evals.candidates.base import ToolCall
from evals.dataset import Case

SchemaFor = Callable[[str], "dict[str, Any] | None"]
Judge = Callable[..., float]

# Weight of the LLM judge once one is wired in; the deterministic half keeps
# the majority on purpose - a judge disagreement flags a case, it does not
# overrule the reproducible checks.
JUDGE_WEIGHT = 0.5


def validate_args(
    call: ToolCall, schema: dict[str, Any] | None
) -> tuple[bool, str | None]:
    """Schema-validity of the proposed arguments for the proposed tool.

    Returns:
        (True, None) when the arguments validate, else (False, reason).
        An unknown tool (no schema) is a validity failure, not a crash —
        a candidate that invents tool names fails visibly in the report.
    """
    if schema is None:
        return False, f"unknown tool '{call.tool_name}'"
    try:
        jsonschema.validate(call.arguments, schema)
    except jsonschema.ValidationError as error:
        return False, error.message
    except jsonschema.SchemaError as error:
        return False, f"invalid schema for '{call.tool_name}': {error.message}"
    return True, None


def json_output_valid(mock_output: Any) -> bool | None:
    """JSON validity of the case's mocked tool output; None when it has none."""
    if mock_output is None:
        return None
    try:
        json.loads(json.dumps(mock_output))
    except (TypeError, ValueError):
        return False
    return True


@dataclass(frozen=True)
class CaseScore:
    """One case's metrics plus the two derived composites."""

    case_id: str
    expected_tool: str
    proposed_tool: str
    tool_correct: bool
    args_valid: bool
    args_exact: bool
    args_match: float
    json_valid: bool | None
    error: str | None = None
    judge_score: float | None = None

    @property
    def deterministic(self) -> float:
        """Mean of the reproducible checks for this case."""
        return (
            self._bool(self.tool_correct)
            + self._bool(self.args_valid)
            + self.args_match
        ) / 3

    @property
    def final(self) -> float:
        """Deterministic composite, blended with the judge when one scored."""
        if self.judge_score is None:
            return self.deterministic
        return (1 - JUDGE_WEIGHT) * self.deterministic + JUDGE_WEIGHT * self.judge_score

    @staticmethod
    def _bool(value: bool) -> float:
        return 1.0 if value else 0.0


def score_case(
    case: Case,
    call: ToolCall,
    schema_for: SchemaFor,
    judge: Judge | None = None,
) -> CaseScore:
    """Score one proposed call against one case.

    Args:
        case: The golden case with the expected tool and arguments.
        call: The candidate's proposed call.
        schema_for: Tool name to input schema (from the live catalog).
        judge: Optional ``LLMJudge.score_answer``; called with the deterministic
            facts so the model grades only what the checks cannot see.
    """
    proposed_tool = call.tool_name
    tool_correct = proposed_tool == case.expected_tool
    args_valid, error = validate_args(call, schema_for(proposed_tool))
    args_exact = call.arguments == case.expected_args

    expected = case.expected_args
    matching = sum(
        1 for key, value in expected.items() if call.arguments.get(key) == value
    )
    args_match = matching / len(expected) if expected else 1.0

    judge_score: float | None = None
    if judge is not None:
        judge_score = judge(
            case.question,
            call,
            expected_tool=case.expected_tool,
            expected_args=case.expected_args,
            mock_output=case.mock_output,
        )

    return CaseScore(
        case_id=case.id,
        expected_tool=case.expected_tool,
        proposed_tool=proposed_tool,
        tool_correct=tool_correct,
        args_valid=args_valid,
        args_exact=args_exact,
        args_match=args_match,
        json_valid=json_output_valid(case.mock_output),
        error=error,
        judge_score=judge_score,
    )


@dataclass(frozen=True)
class RunScore:
    """Aggregate metrics over the whole dataset, in dataset order."""

    results: tuple[CaseScore, ...]

    @staticmethod
    def _mean(values: list[float]) -> float:
        return sum(values) / len(values) if values else 0.0

    def _rate(self, pick) -> float:
        return self._mean([1.0 if pick(result) else 0.0 for result in self.results])

    @property
    def tool_accuracy(self) -> float:
        return self._rate(lambda r: r.tool_correct)

    @property
    def args_valid_rate(self) -> float:
        return self._rate(lambda r: r.args_valid)

    @property
    def args_exact_rate(self) -> float:
        return self._rate(lambda r: r.args_exact)

    @property
    def args_match_mean(self) -> float:
        return self._mean([r.args_match for r in self.results])

    @property
    def json_valid_rate(self) -> float:
        """Share of JSON-valid mocks among cases that carry one."""
        checked = [r for r in self.results if r.json_valid is not None]
        return self._mean([1.0 if r.json_valid else 0.0 for r in checked])

    @property
    def composite(self) -> float:
        return self._mean([r.final for r in self.results])

    def summary(self) -> dict[str, float]:
        return {
            "tool_accuracy": self.tool_accuracy,
            "args_valid_rate": self.args_valid_rate,
            "args_exact_rate": self.args_exact_rate,
            "args_match_mean": self.args_match_mean,
            "json_valid_rate": self.json_valid_rate,
            "composite": self.composite,
        }

    def format_report(self, candidate_name: str) -> str:
        """A stable-width report, deterministic down to the float formatting."""
        case_width = max((len(r.case_id) for r in self.results), default=4)
        rule_width = max((len(r.proposed_tool) for r in self.results), default=4)
        width = case_width + rule_width + 20
        lines = [
            f"Tool-call eval - candidate: {candidate_name}",
            "-" * width,
            f"{'case':{case_width}} {'tool':{rule_width}} ok  args  match",
            "-" * width,
        ]
        for result in self.results:
            lines.append(
                f"{result.case_id:{case_width}} {result.proposed_tool:{rule_width}}"
                f" {int(result.tool_correct)}   {int(result.args_valid)}   "
                f"{result.args_match:.2f}"
            )
        lines.append("-" * width)
        for name, value in self.summary().items():
            lines.append(f"{name:20} {value:6.1%}")
        return "\n".join(lines)
