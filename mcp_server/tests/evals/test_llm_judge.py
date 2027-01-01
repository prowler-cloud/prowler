"""Guards around the LLM hook: key gating, frozen temperature, stub behavior.

Nothing here reaches the network — the stub raises before any provider call
by construction, which is exactly what makes the suite offline-deterministic.
"""

import dataclasses

import pytest

from evals.candidates.base import ToolCall
from evals.candidates.heuristic import HeuristicCandidate
from evals.candidates.llm_judge import (
    API_KEY_ENV,
    LLMJudge,
    LLMJudgeConfig,
    LLMJudgeNotConfigured,
)


def test_temperature_is_pinned_to_zero():
    config = LLMJudgeConfig()
    assert config.temperature == 0.0
    with pytest.raises(dataclasses.FrozenInstanceError):
        config.temperature = 0.7


def test_answer_without_key_raises_not_configured(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    with pytest.raises(LLMJudgeNotConfigured, match=API_KEY_ENV):
        LLMJudge().answer("Which CIS 4.0 AWS checks cover S3 buckets?")


def test_scoring_without_key_raises_not_configured(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    judge = LLMJudge()
    with pytest.raises(LLMJudgeNotConfigured, match=API_KEY_ENV):
        judge.score_answer(
            "q", ToolCall("prowler_docs_search", {}), "prowler_docs_search"
        )


def test_with_key_the_stub_still_refuses_to_call_anything(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv(API_KEY_ENV, "test-key")
    judge = LLMJudge()
    with pytest.raises(NotImplementedError, match="_invoke"):
        judge.answer("q")
    with pytest.raises(NotImplementedError, match="_invoke"):
        judge.score_answer(
            "q", ToolCall("prowler_docs_search", {}), "prowler_docs_search"
        )


def test_candidates_registry_is_pluggable():
    from evals.candidates import CANDIDATE_REGISTRY

    assert CANDIDATE_REGISTRY["heuristic"] is HeuristicCandidate
    assert CANDIDATE_REGISTRY["llm_judge"] is LLMJudge
