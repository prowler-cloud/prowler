from unittest import mock

import botocore
from botocore.exceptions import ClientError
from moto import mock_aws

from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

make_api_call = botocore.client.BaseClient._make_api_call

GUARDRAIL_ID = "test-guardrail-id"
GUARDRAIL_NAME = "test-guardrail"
GUARDRAIL_ARN = f"arn:aws:bedrock:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:guardrail/{GUARDRAIL_ID}"

_UNUSED_OPERATIONS = (
    "GetModelInvocationLoggingConfiguration",
    "ListTagsForResource",
    "ListCustomModels",
    "ListImportedModels",
    "ListModelInvocationJobs",
)

_ALL_HARMFUL_TYPES = ("HATE", "INSULTS", "SEXUAL", "VIOLENCE", "MISCONDUCT")


def _harmful_filters(input_strength="HIGH", output_strength="HIGH"):
    return [
        {
            "type": filter_type,
            "inputStrength": input_strength,
            "outputStrength": output_strength,
        }
        for filter_type in _ALL_HARMFUL_TYPES
    ]


def _prompt_attack_filter(input_strength="HIGH", output_strength="NONE"):
    return {
        "type": "PROMPT_ATTACK",
        "inputStrength": input_strength,
        "outputStrength": output_strength,
    }


def _guardrail_mock(
    content_policy=None,
    blocked_input="Input blocked.",
    blocked_output="Output blocked.",
    version="1",
    list_version=None,
    published_versions=None,
    draft_content_policy=None,
    draft_sensitive_policy=None,
    published_sensitive_policy=None,
    fail_list=False,
    fail_get=False,
    fail_list_versions=False,
    fail_get_published=False,
    empty=False,
):
    effective_list_version = "DRAFT" if list_version is None else list_version
    if published_versions is None:
        if isinstance(version, str) and version.isdigit():
            effective_published_versions = ["DRAFT", version]
        else:
            effective_published_versions = ["DRAFT"]
    else:
        effective_published_versions = published_versions

    def _mock(self, operation_name, kwarg):
        if operation_name in _UNUSED_OPERATIONS:
            return {}
        if operation_name == "ListGuardrails":
            if "guardrailIdentifier" in kwarg:
                if fail_list_versions:
                    raise ClientError(
                        {
                            "Error": {
                                "Code": "AccessDeniedException",
                                "Message": "denied",
                            }
                        },
                        operation_name,
                    )
                return {
                    "guardrails": [
                        {
                            "id": GUARDRAIL_ID,
                            "name": GUARDRAIL_NAME,
                            "arn": GUARDRAIL_ARN,
                            "status": "READY",
                            "version": v,
                        }
                        for v in effective_published_versions
                    ]
                }
            if fail_list:
                raise ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
                    operation_name,
                )
            if empty:
                return {"guardrails": []}
            summary = {
                "id": GUARDRAIL_ID,
                "name": GUARDRAIL_NAME,
                "arn": GUARDRAIL_ARN,
                "status": "READY",
            }
            if effective_list_version is not None:
                summary["version"] = effective_list_version
            return {"guardrails": [summary]}
        if operation_name == "GetGuardrail":
            requested_version = kwarg.get("guardrailVersion")
            if requested_version is not None:
                if fail_get_published:
                    raise ClientError(
                        {
                            "Error": {
                                "Code": "AccessDeniedException",
                                "Message": "denied",
                            }
                        },
                        operation_name,
                    )
                response = {
                    "guardrailId": GUARDRAIL_ID,
                    "guardrailArn": GUARDRAIL_ARN,
                    "name": GUARDRAIL_NAME,
                    "status": "READY",
                    "version": requested_version,
                }
                if content_policy is not None:
                    response["contentPolicy"] = content_policy
                if published_sensitive_policy is not None:
                    response["sensitiveInformationPolicy"] = published_sensitive_policy
                if blocked_input is not None:
                    response["blockedInputMessaging"] = blocked_input
                if blocked_output is not None:
                    response["blockedOutputsMessaging"] = blocked_output
                return response

            if fail_get:
                raise ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
                    operation_name,
                )
            response = {
                "guardrailId": GUARDRAIL_ID,
                "guardrailArn": GUARDRAIL_ARN,
                "name": GUARDRAIL_NAME,
                "status": "READY",
            }
            if version is not None:
                response["version"] = (
                    "DRAFT"
                    if isinstance(version, str) and version.isdigit()
                    else version
                )
            effective_draft_policy = (
                content_policy if draft_content_policy is None else draft_content_policy
            )
            if effective_draft_policy is not None:
                response["contentPolicy"] = effective_draft_policy
            if draft_sensitive_policy is not None:
                response["sensitiveInformationPolicy"] = draft_sensitive_policy
            if blocked_input is not None:
                response["blockedInputMessaging"] = blocked_input
            if blocked_output is not None:
                response["blockedOutputsMessaging"] = blocked_output
            return response
        return make_api_call(self, operation_name, kwarg)

    return _mock


def _run_check(mock_fn):
    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
    with mock.patch("botocore.client.BaseClient._make_api_call", new=mock_fn):
        from prowler.providers.aws.services.bedrock.bedrock_service import Bedrock

        bedrock = Bedrock(aws_provider)

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(
            "prowler.providers.aws.services.bedrock.bedrock_guardrail_content_and_prompt_attack_filters_enabled.bedrock_guardrail_content_and_prompt_attack_filters_enabled.bedrock_client",
            new=bedrock,
        ),
    ):
        from prowler.providers.aws.services.bedrock.bedrock_guardrail_content_and_prompt_attack_filters_enabled.bedrock_guardrail_content_and_prompt_attack_filters_enabled import (
            bedrock_guardrail_content_and_prompt_attack_filters_enabled,
        )

        return bedrock_guardrail_content_and_prompt_attack_filters_enabled().execute()


class Test_bedrock_guardrail_content_and_prompt_attack_filters_enabled:
    @mock_aws
    def test_empty_inventory_returns_no_findings(self):
        assert _run_check(_guardrail_mock(empty=True)) == []

    @mock_aws
    def test_pass_all_harmful_and_prompt_attack_high(self):
        mock_fn = _guardrail_mock(
            content_policy={"filters": _harmful_filters() + [_prompt_attack_filter()]}
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert GUARDRAIL_NAME in result[0].status_extended
        assert AWS_REGION_US_EAST_1 in result[0].status_extended

    @mock_aws
    def test_pass_low_and_medium_strengths_accepted(self):
        mock_fn = _guardrail_mock(
            content_policy={
                "filters": _harmful_filters("LOW", "MEDIUM")
                + [_prompt_attack_filter("LOW", "NONE")]
            }
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "PASS"

    @mock_aws
    def test_fail_no_content_policy(self):
        result = _run_check(_guardrail_mock(content_policy=None))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "no content policy filters" in result[0].status_extended

    @mock_aws
    def test_fail_empty_filters(self):
        result = _run_check(_guardrail_mock(content_policy={"filters": []}))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "no content policy filters" in result[0].status_extended

    @mock_aws
    def test_fail_only_prompt_attack_no_harmful_filters(self):
        mock_fn = _guardrail_mock(content_policy={"filters": [_prompt_attack_filter()]})
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "harmful-content filters are missing" in result[0].status_extended

    @mock_aws
    def test_fail_partial_harmful_categories(self):
        mock_fn = _guardrail_mock(
            content_policy={
                "filters": [
                    {
                        "type": "HATE",
                        "inputStrength": "HIGH",
                        "outputStrength": "HIGH",
                    },
                    _prompt_attack_filter(),
                ]
            }
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            "harmful-content filters are missing: INSULTS, MISCONDUCT, SEXUAL, VIOLENCE"
            in result[0].status_extended
        )

    @mock_aws
    def test_pass_explicit_enabled_and_block_actions(self):
        filters = [
            {
                **f,
                "inputEnabled": True,
                "outputEnabled": True,
                "inputAction": "BLOCK",
                "outputAction": "BLOCK",
            }
            for f in _harmful_filters()
        ]
        pa = {
            **_prompt_attack_filter(),
            "inputEnabled": True,
            "inputAction": "BLOCK",
        }
        result = _run_check(_guardrail_mock(content_policy={"filters": filters + [pa]}))

        assert len(result) == 1
        assert result[0].status == "PASS"

    @mock_aws
    def test_fail_harmful_filter_input_and_output_disabled(self):
        filters = _harmful_filters()
        filters[0]["inputEnabled"] = False
        filters[1]["outputEnabled"] = False
        result = _run_check(
            _guardrail_mock(
                content_policy={"filters": filters + [_prompt_attack_filter()]}
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "HATE input evaluation is disabled" in result[0].status_extended
        assert "INSULTS output evaluation is disabled" in result[0].status_extended

    @mock_aws
    def test_fail_prompt_attack_input_disabled(self):
        pa = {**_prompt_attack_filter(), "inputEnabled": False}
        result = _run_check(
            _guardrail_mock(content_policy={"filters": _harmful_filters() + [pa]})
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "PROMPT_ATTACK input evaluation is disabled" in result[0].status_extended

    @mock_aws
    def test_fail_harmful_filter_detection_only_actions(self):
        filters = _harmful_filters()
        filters[0]["inputAction"] = "NONE"
        filters[2]["outputAction"] = "NONE"
        result = _run_check(
            _guardrail_mock(
                content_policy={"filters": filters + [_prompt_attack_filter()]}
            )
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "HATE input action is NONE (detection-only)" in result[0].status_extended
        assert (
            "SEXUAL output action is NONE (detection-only)" in result[0].status_extended
        )

    @mock_aws
    def test_fail_prompt_attack_detection_only_action(self):
        pa = {**_prompt_attack_filter(), "inputAction": "NONE"}
        result = _run_check(
            _guardrail_mock(content_policy={"filters": _harmful_filters() + [pa]})
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            "PROMPT_ATTACK input action is NONE (detection-only)"
            in result[0].status_extended
        )

    @mock_aws
    def test_fail_harmful_filter_input_strength_none(self):
        filters = _harmful_filters()
        filters[0]["inputStrength"] = "NONE"
        mock_fn = _guardrail_mock(
            content_policy={"filters": filters + [_prompt_attack_filter()]}
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "HATE input strength is NONE" in result[0].status_extended

    @mock_aws
    def test_fail_harmful_filter_output_strength_none(self):
        filters = _harmful_filters()
        filters[2]["outputStrength"] = "NONE"
        mock_fn = _guardrail_mock(
            content_policy={"filters": filters + [_prompt_attack_filter()]}
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "SEXUAL output strength is NONE" in result[0].status_extended

    @mock_aws
    def test_fail_missing_prompt_attack_filter(self):
        mock_fn = _guardrail_mock(content_policy={"filters": _harmful_filters()})
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "PROMPT_ATTACK filter is missing" in result[0].status_extended

    @mock_aws
    def test_fail_prompt_attack_input_strength_none(self):
        mock_fn = _guardrail_mock(
            content_policy={
                "filters": _harmful_filters() + [_prompt_attack_filter("NONE", "NONE")]
            }
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "PROMPT_ATTACK input strength is NONE" in result[0].status_extended

    @mock_aws
    def test_fail_blank_blocked_input_messaging(self):
        mock_fn = _guardrail_mock(
            content_policy={"filters": _harmful_filters() + [_prompt_attack_filter()]},
            blocked_input="   ",
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "blockedInputMessaging is empty or missing" in result[0].status_extended

    @mock_aws
    def test_fail_missing_blocked_outputs_messaging(self):
        mock_fn = _guardrail_mock(
            content_policy={"filters": _harmful_filters() + [_prompt_attack_filter()]},
            blocked_output=None,
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            "blockedOutputsMessaging is empty or missing" in result[0].status_extended
        )

    @mock_aws
    def test_skip_when_get_guardrail_fails(self):
        assert (
            _run_check(_guardrail_mock(fail_get=True, published_versions=["DRAFT"]))
            == []
        )

    @mock_aws
    def test_skip_when_list_guardrails_fails(self):
        assert _run_check(_guardrail_mock(fail_list=True)) == []

    @mock_aws
    def test_collector_fetches_numbered_version_for_pass(self):
        captured_list_kwargs = []
        captured_get_kwargs = []
        base_mock = _guardrail_mock(
            content_policy={"filters": _harmful_filters() + [_prompt_attack_filter()]},
            draft_content_policy={"filters": []},
            version="DRAFT",
            list_version="DRAFT",
            published_versions=["DRAFT", "1", "2", "10"],
        )

        def _spy_mock(self, operation_name, kwarg):
            if operation_name == "ListGuardrails":
                captured_list_kwargs.append(dict(kwarg))
            if operation_name == "GetGuardrail":
                captured_get_kwargs.append(dict(kwarg))
            return base_mock(self, operation_name, kwarg)

        result = _run_check(_spy_mock)

        assert captured_list_kwargs == [{}, {"guardrailIdentifier": GUARDRAIL_ARN}]
        assert captured_get_kwargs == [
            {"guardrailIdentifier": GUARDRAIL_ID},
            {"guardrailIdentifier": GUARDRAIL_ARN, "guardrailVersion": "10"},
        ]
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "version 10" in result[0].status_extended

    @mock_aws
    def test_published_lookup_does_not_overwrite_draft_policies(self):
        draft_pii = {"piiEntities": [{"type": "EMAIL", "action": "NONE"}]}
        published_pii = {"piiEntities": [{"type": "EMAIL", "action": "BLOCK"}]}
        mock_fn = _guardrail_mock(
            content_policy={"filters": _harmful_filters() + [_prompt_attack_filter()]},
            draft_content_policy={"filters": []},
            draft_sensitive_policy=draft_pii,
            published_sensitive_policy=published_pii,
            version="DRAFT",
            list_version="DRAFT",
            published_versions=["DRAFT", "1", "2"],
        )
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        with mock.patch("botocore.client.BaseClient._make_api_call", new=mock_fn):
            from prowler.providers.aws.services.bedrock.bedrock_service import Bedrock

            bedrock = Bedrock(aws_provider)

        guardrail = bedrock.guardrails[GUARDRAIL_ARN]
        assert guardrail.version == "DRAFT"
        assert guardrail.content_filters == []
        assert len(guardrail.sensitive_information_entries) == 1
        assert guardrail.sensitive_information_entries[0].action == "NONE"
        assert guardrail.published_version == "2"
        assert guardrail.published_detail_retrieved is True
        assert len(guardrail.published_content_filters) == 6

    @mock_aws
    def test_skip_when_published_version_lookup_fails(self):
        assert (
            _run_check(
                _guardrail_mock(
                    content_policy={
                        "filters": _harmful_filters() + [_prompt_attack_filter()]
                    },
                    fail_list_versions=True,
                )
            )
            == []
        )

    @mock_aws
    def test_skip_when_get_published_version_fails(self):
        assert (
            _run_check(
                _guardrail_mock(
                    content_policy={
                        "filters": _harmful_filters() + [_prompt_attack_filter()]
                    },
                    published_versions=["DRAFT", "1"],
                    fail_get_published=True,
                )
            )
            == []
        )

    @mock_aws
    def test_fail_when_only_draft_version_passes(self):
        mock_fn = _guardrail_mock(
            content_policy={"filters": _harmful_filters() + [_prompt_attack_filter()]},
            version="DRAFT",
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "version DRAFT" in result[0].status_extended
        assert "unverified" in result[0].status_extended

    @mock_aws
    def test_fail_when_version_unknown(self):
        mock_fn = _guardrail_mock(
            content_policy={"filters": _harmful_filters() + [_prompt_attack_filter()]},
            version=None,
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "version unknown" in result[0].status_extended
        assert "unverified" in result[0].status_extended

    @mock_aws
    def test_blocked_messaging_verbatim_text_not_in_finding_metadata(self):
        secret_in = "Internal policy text IN-12345"
        secret_out = "Internal policy text OUT-67890"
        mock_fn = _guardrail_mock(
            content_policy={"filters": _harmful_filters() + [_prompt_attack_filter()]},
            blocked_input=secret_in,
            blocked_output=secret_out,
        )
        result = _run_check(mock_fn)

        assert len(result) == 1
        assert result[0].status == "PASS"
        serialized = str(result[0].resource)
        assert secret_in not in serialized
        assert secret_out not in serialized
        assert result[0].resource.get("has_blocked_input_messaging") is True
        assert result[0].resource.get("has_blocked_outputs_messaging") is True
