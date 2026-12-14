"""Optional LLM candidate/judge hook — a wired-in stub, never called by default.

This module is the seam for the "model in the loop" half of the harness: the
same class can either *propose* tool calls (as a candidate) or *grade* a
proposed call (as a judge whose score is blended with the deterministic
metrics in ``evals.scoring``). Both roles are stubs on purpose:

- No HTTP client, no SDK import, no environment probing happens at import
  time, so importing this module is always offline-safe.
- ``answer()``/``score_answer()`` refuse to run unless an API key is present
  in the environment, and even then raise ``NotImplementedError`` pointing at
  the one line to fill in. Wiring a provider is a follow-up; until then no
  test in this suite reaches the network.

Temperature is pinned to 0.0: a judge must be reproducible, the same property
that makes the deterministic half of the harness usable in CI.
"""

import json
import os
from dataclasses import dataclass
from typing import Any

from evals.candidates.base import ToolCall

API_KEY_ENV = "PROWLER_EVAL_LLM_API_KEY"


class LLMJudgeNotConfigured(Exception):
    """Raised when the LLM hook is used without an API key in the environment."""


@dataclass(frozen=True)
class LLMJudgeConfig:
    """Settings for the LLM hook.

    Attributes:
        model: Provider model identifier to use once a client is wired in.
        temperature: Pinned to 0.0 — judges must be reproducible.
        api_key_env: Environment variable read at call time for the key.
    """

    model: str = "unset-configure-me"
    temperature: float = 0.0
    api_key_env: str = API_KEY_ENV


class LLMJudge:
    """Candidate + judge stub. Requires an API key; never calls an API by default.

    To wire a real provider: set the client up in ``_invoke`` (an SDK call or
    an ``httpx`` request), keep the request temperature at 0.0, and return its
    parsed response. Everything else — key gating, scoring blend, dataset
    plumbing — already works without touching this class again.
    """

    name = "llm_judge"

    def __init__(self, config: LLMJudgeConfig | None = None) -> None:
        self.config = config or LLMJudgeConfig()

    def _require_key(self) -> str:
        key = os.environ.get(self.config.api_key_env)
        if not key:
            msg = (
                f"Set {self.config.api_key_env} to enable the LLM hook "
                f"(model={self.config.model!r}, temperature=0.0). "
                "The deterministic suite does not need it."
            )
            raise LLMJudgeNotConfigured(msg)
        return key

    def _invoke(self, prompt: str) -> str:  # noqa: ARG002 - stub signature
        """Single place a provider call would live. Raises until wired in."""
        raise NotImplementedError(
            "LLMJudge is a stub: implement _invoke() with your provider "
            "(temperature must stay at 0.0). No API is called by default."
        )

    # -- candidate role: propose a tool call ---------------------------------

    def answer(self, question: str) -> ToolCall:
        """Propose the tool call for ``question`` (requires an API key)."""
        self._require_key()
        prompt = (
            "You are choosing ONE Prowler MCP tool call. Reply with JSON: "
            '{"tool_name": "...", "arguments": {...}}\n\n'
            f"Question: {question}"
        )
        proposed = json.loads(self._invoke(prompt))
        return ToolCall(
            tool_name=proposed["tool_name"], arguments=proposed.get("arguments", {})
        )

    # -- judge role: grade a proposed call -----------------------------------

    def score_answer(
        self,
        question: str,
        tool_call: ToolCall,
        expected_tool: str,
        expected_args: dict[str, Any] | None = None,
        mock_output: Any = None,
    ) -> float:
        """Grade a proposed call in [0.0, 1.0] (requires an API key).

        The prompt ships the deterministic facts along with the question so
        the judge focuses on what the deterministic checks cannot see: whether
        the call would actually answer the security question.
        """
        self._require_key()
        prompt = (
            "Score 0.0-1.0 whether this tool call answers the question.\n"
            f"Question: {question}\n"
            f"Proposed: {tool_call.tool_name} {tool_call.arguments}\n"
            f"Expected tool: {expected_tool}\n"
            f"Expected arguments: {expected_args}\n"
            f"Mocked tool output: {mock_output}\n"
            "Reply with a single number."
        )
        return float(self._invoke(prompt))
