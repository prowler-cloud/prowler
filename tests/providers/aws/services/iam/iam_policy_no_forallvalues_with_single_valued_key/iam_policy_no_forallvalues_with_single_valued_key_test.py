from json import dumps
from unittest import mock

import botocore
from boto3 import client
from botocore.exceptions import ClientError
from moto import mock_aws

from prowler.providers.aws.services.iam.iam_service import IAM
from tests.providers.aws.utils import AWS_REGION_US_EAST_1, set_mocked_aws_provider

CHECK_MODULE = "prowler.providers.aws.services.iam.iam_policy_no_forallvalues_with_single_valued_key.iam_policy_no_forallvalues_with_single_valued_key"

PLAIN_OPERATOR = {"StringEquals": {"aws:ResourceTag/Environment": "dev"}}
FORALLVALUES_ON_TAG_VALUE = {
    "ForAllValues:StringEquals": {"aws:ResourceTag/Environment": "dev"}
}

orig = botocore.client.BaseClient._make_api_call


def mock_make_api_call_get_policy_version_denied(self, operation_name, api_params):
    """Fail GetPolicyVersion, so the service leaves the policy without a document."""
    if operation_name == "GetPolicyVersion":
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "Access denied"}},
            operation_name,
        )
    return orig(self, operation_name, api_params)


def _allow_statement(condition: dict, sid: str = None) -> dict:
    """Build an Allow statement that stops EC2 instances under the given condition."""
    statement = {
        "Effect": "Allow",
        "Action": ["ec2:StopInstances", "ec2:TerminateInstances"],
        "Resource": "*",
        "Condition": condition,
    }
    if sid:
        statement["Sid"] = sid
    return statement


def _policy_document(statements: list) -> str:
    """Serialize the statements as an IAM policy document."""
    return dumps({"Version": "2012-10-17", "Statement": statements})


def _create_policy(iam_client, name: str, statements: list) -> str:
    """Create a customer managed policy in the mocked account and return its ARN."""
    return iam_client.create_policy(
        PolicyName=name, PolicyDocument=_policy_document(statements)
    )["Policy"]["Arn"]


def _execute_check(aws_provider) -> list:
    """Run the check against the IAM resources of the mocked account."""
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(f"{CHECK_MODULE}.iam_client", new=IAM(aws_provider)),
    ):
        from prowler.providers.aws.services.iam.iam_policy_no_forallvalues_with_single_valued_key.iam_policy_no_forallvalues_with_single_valued_key import (
            iam_policy_no_forallvalues_with_single_valued_key,
        )

        return iam_policy_no_forallvalues_with_single_valued_key().execute()


class Test_iam_policy_no_forallvalues_with_single_valued_key:
    @mock_aws
    def test_no_policies(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

        assert _execute_check(aws_provider) == []

    @mock_aws
    def test_policy_with_plain_operator(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_name = "stop-dev-instances"
        arn = _create_policy(
            iam_client, policy_name, [_allow_statement(PLAIN_OPERATOR)]
        )

        result = _execute_check(aws_provider)

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Custom Policy {policy_name} does not apply ForAllValues to single-valued condition keys without a Null check."
        )
        assert result[0].resource_id == policy_name
        assert result[0].resource_arn == arn
        assert result[0].region == AWS_REGION_US_EAST_1

    @mock_aws
    def test_policy_with_forallvalues_on_tag_value_key(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_name = "stop-dev-instances"
        arn = _create_policy(
            iam_client, policy_name, [_allow_statement(FORALLVALUES_ON_TAG_VALUE)]
        )

        result = _execute_check(aws_provider)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Custom Policy {policy_name} applies ForAllValues to single-valued condition keys without a Null check, so the condition is also met when the key is missing from the request: ForAllValues:StringEquals on aws:ResourceTag/Environment in statement #1."
        )
        assert result[0].resource_id == policy_name
        assert result[0].resource_arn == arn
        assert result[0].region == AWS_REGION_US_EAST_1

    @mock_aws
    def test_policy_reports_every_statement_and_key(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_name = "several-fail-open-conditions"
        _create_policy(
            iam_client,
            policy_name,
            [
                _allow_statement(PLAIN_OPERATOR),
                _allow_statement(FORALLVALUES_ON_TAG_VALUE, sid="StopDevInstances"),
                _allow_statement(
                    {
                        "ForAllValues:StringEquals": {
                            "aws:SourceVpce": "vpce-1a2b3c4d"
                        },
                        "ForAllValues:Bool": {"aws:MultiFactorAuthPresent": "true"},
                    }
                ),
            ],
        )

        result = _execute_check(aws_provider)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Custom Policy {policy_name} applies ForAllValues to single-valued condition keys without a Null check, so the condition is also met when the key is missing from the request: ForAllValues:StringEquals on aws:ResourceTag/Environment in statement StopDevInstances, ForAllValues:StringEquals on aws:SourceVpce in statement #3, ForAllValues:Bool on aws:MultiFactorAuthPresent in statement #3."
        )

    @mock_aws
    def test_policy_with_null_guard(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_name = "stop-dev-instances-guarded"
        _create_policy(
            iam_client,
            policy_name,
            [
                _allow_statement(
                    {
                        **FORALLVALUES_ON_TAG_VALUE,
                        "Null": {"aws:ResourceTag/Environment": "false"},
                    }
                )
            ],
        )

        result = _execute_check(aws_provider)

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Custom Policy {policy_name} does not apply ForAllValues to single-valued condition keys without a Null check."
        )

    @mock_aws
    def test_policy_with_forallvalues_on_multivalued_key(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_name = "tag-with-allowed-keys"
        _create_policy(
            iam_client,
            policy_name,
            [
                {
                    "Effect": "Allow",
                    "Action": "ec2:CreateTags",
                    "Resource": "*",
                    "Condition": {
                        "ForAllValues:StringEquals": {
                            "aws:TagKeys": ["Environment", "CostCenter"]
                        },
                        "Null": {"aws:TagKeys": "false"},
                    },
                }
            ],
        )

        result = _execute_check(aws_provider)

        assert len(result) == 1
        assert result[0].status == "PASS"

    @mock_aws
    def test_multiple_policies(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        compliant_arn = _create_policy(
            iam_client, "compliant", [_allow_statement(PLAIN_OPERATOR)]
        )
        non_compliant_arn = _create_policy(
            iam_client, "non-compliant", [_allow_statement(FORALLVALUES_ON_TAG_VALUE)]
        )

        result = _execute_check(aws_provider)

        assert len(result) == 2
        assert {report.resource_arn: report.status for report in result} == {
            compliant_arn: "PASS",
            non_compliant_arn: "FAIL",
        }

    @mock_aws
    def test_unattached_policy_skipped_when_scan_unused_services_disabled(self):
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1], scan_unused_services=False
        )
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        _create_policy(
            iam_client, "unattached", [_allow_statement(FORALLVALUES_ON_TAG_VALUE)]
        )

        assert _execute_check(aws_provider) == []

    @mock_aws
    def test_attached_policy_fails_when_scan_unused_services_disabled(self):
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1], scan_unused_services=False
        )
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        arn = _create_policy(
            iam_client, "attached", [_allow_statement(FORALLVALUES_ON_TAG_VALUE)]
        )
        iam_client.create_user(UserName="test-user")
        iam_client.attach_user_policy(UserName="test-user", PolicyArn=arn)

        result = _execute_check(aws_provider)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == arn

    @mock_aws(config={"iam": {"load_aws_managed_policies": True}})
    def test_aws_managed_policy_not_evaluated(self):
        # Created before the provider, whose setup starts IAM without the AWS managed policies
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        iam_client.create_user(UserName="test-user")
        iam_client.attach_user_policy(
            UserName="test-user", PolicyArn="arn:aws:iam::aws:policy/ReadOnlyAccess"
        )
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

        assert _execute_check(aws_provider) == []

    @mock_aws
    def test_inline_policy_not_evaluated(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        iam_client.create_user(UserName="test-user")
        iam_client.put_user_policy(
            UserName="test-user",
            PolicyName="inline-stop-dev-instances",
            PolicyDocument=_policy_document(
                [_allow_statement(FORALLVALUES_ON_TAG_VALUE)]
            ),
        )

        assert _execute_check(aws_provider) == []

    @mock.patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_make_api_call_get_policy_version_denied,
    )
    @mock_aws
    def test_policy_document_not_retrieved(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        iam_client = client("iam", region_name=AWS_REGION_US_EAST_1)
        _create_policy(
            iam_client, "unreadable", [_allow_statement(FORALLVALUES_ON_TAG_VALUE)]
        )

        assert _execute_check(aws_provider) == []
