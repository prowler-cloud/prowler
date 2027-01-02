from importlib import import_module
from unittest import mock

import botocore
import pytest
from moto import mock_aws

from prowler.providers.aws.services.organizations.organizations_service import (
    Organizations,
)
from tests.providers.aws.utils import AWS_REGION_EU_WEST_1, set_mocked_aws_provider

ORG_ID = "o-1234567890"
AI, SCP, TAG = "AISERVICES_OPT_OUT_POLICY", "SERVICE_CONTROL_POLICY", "TAG_POLICY"
CHECKS = {
    AI: "organizations_opt_out_ai_services_policy",
    SCP: "organizations_scp_check_deny_regions",
    TAG: "organizations_tags_policies_enabled_and_attached",
}
CONTENT = {
    AI: '{"services": {"default": {"opt_out_policy": {"@@assign": "optOut", "@@operators_allowed_for_child_policies": ["@@none"]}}}}',
    SCP: '{"Statement": {"Effect": "Deny", "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1"]}}}}',
    TAG: '{"tags": {}}',
}


def client_error(code):
    return botocore.exceptions.ClientError({"Error": {"Code": code, "Message": ""}}, "")


ERRORS = [
    client_error("AccessDeniedException"),
    client_error("ThrottlingException"),
    client_error("ValidationException"),
    botocore.exceptions.EndpointConnectionError(endpoint_url="https://test"),
]
ERROR_IDS = ["access_denied", "throttling", "validation", "transport"]


def run(policy_type, failing=None, error=None, failing_policy="p-1"):
    """Run the check of ``policy_type`` with ``failing`` raising ``error``.

    Each policy type has the compliant policy p-1. ListPolicies fails on its
    second page; the other operations fail only for ``failing_policy``.
    """

    def api_call(_, operation, kwargs):
        if operation == "DescribeOrganization":
            return {
                "Organization": {
                    "Id": ORG_ID,
                    "Arn": f"arn:aws:organizations::123456789012:organization/{ORG_ID}",
                    "MasterAccountId": "123456789012",
                }
            }
        if operation == "ListPolicies":
            if kwargs.get("NextToken"):
                raise error
            page = {
                "Policies": [
                    {
                        "Id": policy_id,
                        "Arn": f"arn:aws:organizations::123456789012:policy/{policy_id}",
                        "Type": kwargs["Filter"],
                        "AwsManaged": False,
                    }
                    for policy_id in dict.fromkeys(["p-1", failing_policy])
                ]
            }
            if failing == operation:
                page["NextToken"] = "next"
            return page
        if operation == failing and kwargs.get("PolicyId") == failing_policy:
            raise error
        if operation == "DescribePolicy":
            return {"Policy": {"Content": CONTENT[policy_type]}}
        if operation == "ListTargetsForPolicy":
            return {"Targets": [{"TargetId": "r-1", "Type": "ROOT"}]}
        return {}

    provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
    provider._audit_config = {"organizations_enabled_regions": [AWS_REGION_EU_WEST_1]}
    name = CHECKS[policy_type]
    module = f"prowler.providers.aws.services.organizations.{name}.{name}"
    with (
        mock_aws(),
        mock.patch("botocore.client.BaseClient._make_api_call", new=api_call),
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=provider,
        ),
    ):
        service = Organizations(provider)
        check_module = import_module(module)
        with mock.patch.object(check_module, "organizations_client", new=service):
            return service, getattr(check_module, name)().execute()


class Test_Organizations_Unreadable_Policies:
    @pytest.mark.parametrize("policy_type", CHECKS)
    def test_complete_inventory(self, policy_type):
        _, result = run(policy_type)
        assert [finding.status for finding in result] == ["PASS"]

    @pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
    @pytest.mark.parametrize("policy_type", CHECKS)
    def test_list_policies_failure(self, policy_type, error):
        service, result = run(policy_type, "ListPolicies", error)
        assert service.organization.policies is None
        assert result == []

    @pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
    @pytest.mark.parametrize("policy_type", [AI, SCP])
    def test_describe_policy_failure(self, policy_type, error):
        service, result = run(policy_type, "DescribePolicy", error)
        assert service.organization.policies[policy_type][0].content is None
        assert result == []

    @pytest.mark.parametrize("error", ERRORS, ids=ERROR_IDS)
    @pytest.mark.parametrize("policy_type", [AI, TAG])
    def test_list_targets_failure(self, policy_type, error):
        _, result = run(policy_type, "ListTargetsForPolicy", error)
        assert result == []

    @pytest.mark.parametrize(
        "policy_type, failing",
        [
            (AI, "DescribePolicy"),
            (SCP, "DescribePolicy"),
            (TAG, "ListTargetsForPolicy"),
        ],
    )
    def test_readable_compliant_policy_still_passes(self, policy_type, failing):
        _, result = run(policy_type, failing, ERRORS[1], failing_policy="p-2")
        assert [finding.status for finding in result] == ["PASS"]
