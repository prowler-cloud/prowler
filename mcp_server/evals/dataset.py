"""Golden dataset of security questions mapped to the tool call they should be.

The dataset is the ground truth of the harness: each case pairs a
natural-language security question with the namespaced tool and arguments a
good agent SHOULD invoke. It lives in JSON (stdlib ``json`` — no new
dependency) so it is diffable and editable by hand.

``load_dataset`` only decodes and shapes; schema-level truth (does the
expected tool exist, do the expected arguments validate) lives in
``evals.catalog`` and is asserted by the tests, so the dataset can never
silently drift from the real MCP surface.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DATASET_PATH = Path(__file__).parent / "data" / "golden_tool_calls.json"

MIN_CASES = 20


@dataclass(frozen=True)
class Case:
    """One evaluation case.

    Attributes:
        id: Stable identifier, used as the report row key.
        question: The natural-language security question an agent is asked.
        expected_tool: Namespaced tool that SHOULD be invoked.
        expected_args: Arguments the call SHOULD carry (exact, scored).
        tags: Free-form labels for slicing the report (e.g. ``hub``, ``auth``).
        notes: Why this case exists, for the next person editing the dataset.
        mock_output: Representative tool output, when provided. Scored for
            JSON validity — the mocked output a candidate would receive must
            be parseable JSON before any model judgment is worth anything.
    """

    id: str
    question: str
    expected_tool: str
    expected_args: dict[str, Any]
    tags: tuple[str, ...] = ()
    notes: str = ""
    mock_output: Any = field(default=None)


def load_dataset(path: Path | None = None) -> tuple[Case, ...]:
    """Load the golden dataset in file order (the report preserves this order)."""
    dataset_path = path or DATASET_PATH
    raw = json.loads(dataset_path.read_text(encoding="utf-8"))
    entries = raw["cases"] if isinstance(raw, dict) else raw
    return tuple(
        Case(
            id=entry["id"],
            question=entry["question"],
            expected_tool=entry["expected_tool"],
            expected_args=entry.get("expected_args", {}),
            tags=tuple(entry.get("tags", [])),
            notes=entry.get("notes", ""),
            mock_output=entry.get("mock_output"),
        )
        for entry in entries
    )


def dataset_errors(cases: tuple[Case, ...]) -> list[str]:
    """Structural problems that make the dataset unscorable, in case order.

    Deliberately independent of the server: those checks (tool exists, args
    validate) run against the live catalog in the tests.
    """
    errors: list[str] = []
    seen_ids: set[str] = set()
    seen_questions: set[str] = set()

    if len(cases) < MIN_CASES:
        errors.append(f"dataset has {len(cases)} cases, expected at least {MIN_CASES}")

    for index, case in enumerate(cases):
        prefix = f"case[{index}] ({case.id})"
        if not case.id:
            errors.append(f"{prefix}: missing id")
        if case.id in seen_ids:
            errors.append(f"{prefix}: duplicate id")
        seen_ids.add(case.id)
        if not case.question.strip():
            errors.append(f"{prefix}: empty question")
        if case.question in seen_questions:
            errors.append(f"{prefix}: duplicate question")
        seen_questions.add(case.question)
        if not case.expected_tool.startswith(
            ("prowler_hub_", "prowler_docs_", "prowler_")
        ):
            errors.append(f"{prefix}: tool '{case.expected_tool}' is not namespaced")
        if not isinstance(case.expected_args, dict):
            errors.append(f"{prefix}: expected_args must be an object")
        if case.mock_output is not None and not isinstance(
            case.mock_output, (dict, list)
        ):
            errors.append(
                f"{prefix}: mock_output must be a JSON object or array, "
                f"got {type(case.mock_output).__name__}"
            )
    return errors
