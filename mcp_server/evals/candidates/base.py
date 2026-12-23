"""Candidate contract for the MCP tool-call evaluation harness.

The default candidate is a deterministic keyword router so the whole suite
runs with no API keys. A real agent or LLM can be plugged in by implementing
the same one-method protocol, without touching the scoring code.
"""

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class ToolCall:
    """A single proposed tool invocation.

    Attributes:
        tool_name: Namespaced MCP tool name exactly as clients see it, e.g.
            ``prowler_hub_list_checks``.
        arguments: Proposed arguments. They are validated against the tool's
            real input schema (generated from the tool's pydantic ``Field()``
            signature), so an invalid call is a scored failure, not a crash.
    """

    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)


class Candidate(Protocol):
    """Anything that answers a question with one proposed tool call."""

    name: str

    def answer(self, question: str) -> ToolCall:
        """Propose the tool call that best serves ``question``."""
