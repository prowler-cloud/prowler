"""Behavioral tests for the offline keyword-routing candidate.

The router is a pure function of the question, so every assertion here is
deterministic. These tests do not need the server — routing correctness per
dataset entry is asserted end-to-end in ``test_runner.py`` against the real
tool catalog.
"""

from evals.candidates.base import ToolCall
from evals.candidates.heuristic import HeuristicCandidate

CANDIDATE = HeuristicCandidate()


def test_same_question_always_yields_the_same_call():
    question = "Show me the critical findings for AWS from the latest scan"
    assert CANDIDATE.answer(question) == CANDIDATE.answer(question)


def test_every_answer_is_a_tool_call_with_dict_arguments():
    from evals.dataset import load_dataset

    for case in load_dataset():
        call = CANDIDATE.answer(case.question)
        assert isinstance(call, ToolCall)
        assert isinstance(call.arguments, dict)


def test_critical_findings_route_to_the_findings_search():
    call = CANDIDATE.answer(
        "Show me the critical findings for AWS from the latest scan"
    )
    assert call == ToolCall(
        "prowler_search_security_findings",
        {"severity": ["critical"], "provider_type": ["aws"]},
    )


def test_failing_requirements_drill_down_to_framework_state():
    question = (
        "Which requirements of cis_1.5_aws are failing for the latest scan of "
        "provider 4d0e2614-6385-4fa7-bf0b-c2e2f75c6877?"
    )
    call = CANDIDATE.answer(question)
    assert call == ToolCall(
        "prowler_get_compliance_framework_state_details",
        {
            "compliance_id": "cis_1.5_aws",
            "provider_id": "4d0e2614-6385-4fa7-bf0b-c2e2f75c6877",
        },
    )


def test_fixer_questions_outrank_check_details():
    question = (
        "Does the AWS check ec2_instance_imdsv2_required have an "
        "auto-remediation fixer?"
    )
    call = CANDIDATE.answer(question)
    assert call.tool_name == "prowler_hub_get_check_fixer"
    assert call.arguments == {
        "check_id": "ec2_instance_imdsv2_required",
        "provider_id": "aws",
    }


def test_remapped_prose_cis_version_becomes_the_framework_id():
    call = CANDIDATE.answer("Which CIS 4.0 AWS checks cover S3 buckets?")
    assert call.arguments["compliances"] == ["cis_4.0_aws"]
    assert call.arguments["services"] == ["s3"]


def test_an_uppercase_check_id_in_a_failed_check_question_still_extracts():
    # Rule matching runs on lowercased text, but the builder receives the
    # original: an uppercase ID must extract (canonical IDs are lowercase)
    # instead of crashing on an empty match list.
    call = CANDIDATE.answer("Did the check S3_BUCKET_PUBLIC_ACCESS fail anywhere?")
    assert call == ToolCall(
        "prowler_search_security_findings",
        {"check_id": ["s3_bucket_public_access"], "status": ["FAIL"]},
    )


def test_unroutable_question_falls_back_to_docs_search():
    call = CANDIDATE.answer("Tell me about the weather on Mars")
    assert call.tool_name == "prowler_docs_search"
    assert call.arguments == {"term": "Tell me about the weather on Mars"}
