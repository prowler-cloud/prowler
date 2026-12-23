from datetime import datetime
from unittest.mock import patch

import botocore
from botocore.exceptions import ClientError

from prowler.providers.aws.services.fms.fms_service import FMS
from tests.providers.aws.utils import (
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

POLICY_ARN = "arn:aws:fms:us-east-1:123456789012:policy/MyFMSManagedPolicy"
POLICY_ID = "12345678-1234-1234-1234-123456789012"
POLICY_NAME = "MyFMSManagedPolicy"
RESOURCE_TYPE = "AWS::EC2::Instance"
SERVICE_TYPE = "WAF"
REMEDIATION_ENABLED = True
DELETE_UNUSED_MANAGED_RESOURCES = True

EU_POLICY_ARN = "arn:aws:fms:eu-west-1:123456789012:policy/MyEuFMSManagedPolicy"
EU_POLICY_ID = "87654321-4321-4321-4321-210987654321"
EU_POLICY_NAME = "MyEuFMSManagedPolicy"

# Mocking Calls
make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call(self, operation_name, kwargs):
    """We have to mock every AWS API call using Boto3"""
    if operation_name == "ListPolicies":
        # FMS policies are regional: only us-east-1 and eu-west-1 hold one
        if self.meta.region_name == "eu-west-1":
            return {
                "PolicyList": [
                    {
                        "DeleteUnusedFMManagedResources": DELETE_UNUSED_MANAGED_RESOURCES,
                        "PolicyArn": EU_POLICY_ARN,
                        "PolicyId": EU_POLICY_ID,
                        "PolicyName": EU_POLICY_NAME,
                        "RemediationEnabled": REMEDIATION_ENABLED,
                        "ResourceType": RESOURCE_TYPE,
                        "SecurityServiceType": SERVICE_TYPE,
                    }
                ]
            }
        if self.meta.region_name == "us-east-1":
            return {
                "PolicyList": [
                    {
                        "DeleteUnusedFMManagedResources": DELETE_UNUSED_MANAGED_RESOURCES,
                        "PolicyArn": POLICY_ARN,
                        "PolicyId": POLICY_ID,
                        "PolicyName": POLICY_NAME,
                        "RemediationEnabled": REMEDIATION_ENABLED,
                        "ResourceType": RESOURCE_TYPE,
                        "SecurityServiceType": SERVICE_TYPE,
                    }
                ]
            }
        return {"PolicyList": []}
    if operation_name == "ListComplianceStatus":
        # Compliance data is regional: only accept the matching region/policy pair
        if (
            self.meta.region_name == "eu-west-1"
            and kwargs.get("PolicyId") == EU_POLICY_ID
        ):
            return {
                "PolicyComplianceStatusList": [
                    {
                        "EvaluationResults": [
                            {
                                "ComplianceStatus": "NON_COMPLIANT",
                                "EvaluationLimitExceeded": False,
                                "ViolatorCount": 3,
                            }
                        ],
                        "IssueInfoMap": {"string": "test"},
                        "LastUpdated": datetime(2024, 1, 1),
                        "MemberAccount": "123456789012",
                        "PolicyId": EU_POLICY_ID,
                        "PolicyName": EU_POLICY_NAME,
                        "PolicyOwner": "123456789011",
                    }
                ]
            }
        if self.meta.region_name == "us-east-1" and kwargs.get("PolicyId") == POLICY_ID:
            return {
                "PolicyComplianceStatusList": [
                    {
                        "EvaluationResults": [
                            {
                                "ComplianceStatus": "COMPLIANT",
                                "EvaluationLimitExceeded": False,
                                "ViolatorCount": 10,
                            }
                        ],
                        "IssueInfoMap": {"string": "test"},
                        "LastUpdated": datetime(2024, 1, 1),
                        "MemberAccount": "123456789012",
                        "PolicyId": POLICY_ID,
                        "PolicyName": POLICY_NAME,
                        "PolicyOwner": "123456789011",
                    }
                ]
            }
        raise AssertionError(
            f"Unexpected compliance request for region {self.meta.region_name} and PolicyId {kwargs.get('PolicyId')}"
        )

    return make_api_call(self, operation_name, kwargs)


def mock_make_api_call_us_policy_eu_access_denied(self, operation_name, kwargs):
    """us-east-1 holds a policy while eu-west-1 denies ListPolicies outright."""
    if operation_name == "ListPolicies" and self.meta.region_name == "eu-west-1":
        raise ClientError(
            {
                "Error": {
                    "Code": "AccessDeniedException",
                    "Message": "User is not authorized to perform fms:ListPolicies.",
                }
            },
            "ListPolicies",
        )
    return mock_make_api_call(self, operation_name, kwargs)


def mock_make_api_call_us_empty_eu_no_admin(self, operation_name, kwargs):
    """us-east-1 lists no policies while eu-west-1 reports no FMS admin."""
    if operation_name == "ListPolicies":
        if self.meta.region_name == "eu-west-1":
            raise ClientError(
                {
                    "Error": {
                        "Code": "AccessDeniedException",
                        "Message": "No default admin could be found for account 123456789012.",
                    }
                },
                "ListPolicies",
            )
        if self.meta.region_name == "us-east-1":
            return {"PolicyList": []}
    return mock_make_api_call(self, operation_name, kwargs)


def mock_make_api_call_no_admin_anywhere(self, operation_name, kwargs):
    """No audited region has an FMS admin."""
    if operation_name == "ListPolicies":
        raise ClientError(
            {
                "Error": {
                    "Code": "AccessDeniedException",
                    "Message": "No default admin could be found for account 123456789012.",
                }
            },
            "ListPolicies",
        )
    return mock_make_api_call(self, operation_name, kwargs)


def mock_make_api_call_access_denied_everywhere(self, operation_name, kwargs):
    """Every audited region denies ListPolicies outright."""
    if operation_name == "ListPolicies":
        raise ClientError(
            {
                "Error": {
                    "Code": "AccessDeniedException",
                    "Message": "User is not authorized to perform fms:ListPolicies.",
                }
            },
            "ListPolicies",
        )
    return mock_make_api_call(self, operation_name, kwargs)


def mock_make_api_call_list_policies_generic_error(self, operation_name, kwargs):
    """ListPolicies fails with a non-ClientError in every region."""
    if operation_name == "ListPolicies":
        raise RuntimeError("ListPolicies failed")
    return mock_make_api_call(self, operation_name, kwargs)


def mock_make_api_call_compliance_generic_error(self, operation_name, kwargs):
    """ListComplianceStatus fails with a non-ClientError."""
    if operation_name == "ListComplianceStatus":
        raise RuntimeError("ListComplianceStatus failed")
    return mock_make_api_call(self, operation_name, kwargs)


# Patch every AWS call using Boto3
@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call)
class Test_FMS_Service:
    def test_get_client(self):
        aws_provider = set_mocked_aws_provider()
        fms = FMS(aws_provider)
        assert fms.client.__class__.__name__ == "FMS"

    def test__get_service__(self):
        aws_provider = set_mocked_aws_provider()
        fms = FMS(aws_provider)
        assert fms.service == "fms"

    def test_list_policies(self):
        aws_provider = set_mocked_aws_provider()
        fms = FMS(aws_provider)
        assert len(fms.fms_policies) == 1
        assert fms.fms_admin_account is True
        assert fms.fms_policies[0].arn == POLICY_ARN
        assert fms.fms_policies[0].id == POLICY_ID
        assert fms.fms_policies[0].name == POLICY_NAME
        assert fms.fms_policies[0].resource_type == RESOURCE_TYPE
        assert fms.fms_policies[0].service_type == SERVICE_TYPE
        assert fms.fms_policies[0].remediation_enabled == REMEDIATION_ENABLED
        assert (
            fms.fms_policies[0].delete_unused_managed_resources
            == DELETE_UNUSED_MANAGED_RESOURCES
        )
        assert fms.fms_policies[0].region == AWS_REGION_US_EAST_1

    def test_list_policies_multi_region(self):
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        fms = FMS(aws_provider)
        assert len(fms.fms_policies) == 2
        assert fms.fms_admin_account is True
        policies_by_region = {policy.region: policy for policy in fms.fms_policies}
        assert policies_by_region[AWS_REGION_US_EAST_1].arn == POLICY_ARN
        assert policies_by_region[AWS_REGION_EU_WEST_1].arn == EU_POLICY_ARN
        assert policies_by_region[AWS_REGION_EU_WEST_1].id == EU_POLICY_ID
        assert policies_by_region[AWS_REGION_EU_WEST_1].name == EU_POLICY_NAME

    def test_list_compliance_status(self):
        aws_provider = set_mocked_aws_provider()
        fms = FMS(aws_provider)
        assert len(fms.fms_policies) == 1
        assert fms.fms_policies[0].compliance_status[0].status == "COMPLIANT"
        assert fms.fms_policies[0].compliance_status[0].account_id == "123456789012"
        assert fms.fms_policies[0].compliance_status[0].policy_id == POLICY_ID

    def test_list_compliance_status_multi_region(self):
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
        )
        fms = FMS(aws_provider)
        assert len(fms.fms_policies) == 2
        policies_by_region = {policy.region: policy for policy in fms.fms_policies}
        assert (
            policies_by_region[AWS_REGION_US_EAST_1].compliance_status[0].status
            == "COMPLIANT"
        )
        assert (
            policies_by_region[AWS_REGION_EU_WEST_1].compliance_status[0].status
            == "NON_COMPLIANT"
        )
        assert (
            policies_by_region[AWS_REGION_EU_WEST_1].compliance_status[0].policy_id
            == EU_POLICY_ID
        )

    def test_list_policies_denied_region_keeps_collected_policies(self):
        with patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_make_api_call_us_policy_eu_access_denied,
        ):
            aws_provider = set_mocked_aws_provider(
                [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
            )
            fms = FMS(aws_provider)
            # The eu-west-1 denial must not hide the us-east-1 policy
            assert len(fms.fms_policies) == 1
            assert fms.fms_admin_account is True
            assert fms.fms_policies[0].region == AWS_REGION_US_EAST_1
            assert fms.fms_policies[0].compliance_status[0].status == "COMPLIANT"

    def test_list_policies_empty_region_with_admin_keeps_admin(self):
        with patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_make_api_call_us_empty_eu_no_admin,
        ):
            aws_provider = set_mocked_aws_provider(
                [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
            )
            fms = FMS(aws_provider)
            # us-east-1 confirmed admin access with an empty list, so the
            # eu-west-1 no-admin result must not clear the admin flag
            assert len(fms.fms_policies) == 0
            assert fms.fms_admin_account is True

    def test_list_policies_no_admin_anywhere(self):
        with patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_make_api_call_no_admin_anywhere,
        ):
            aws_provider = set_mocked_aws_provider(
                [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
            )
            fms = FMS(aws_provider)
            assert len(fms.fms_policies) == 0
            assert fms.fms_admin_account is False

    def test_list_policies_access_denied_everywhere(self):
        with patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_make_api_call_access_denied_everywhere,
        ):
            aws_provider = set_mocked_aws_provider(
                [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
            )
            fms = FMS(aws_provider)
            assert len(fms.fms_policies) == 0
            assert fms.fms_admin_account is None

    def test_list_policies_generic_error_keeps_default_admin(self):
        with patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_make_api_call_list_policies_generic_error,
        ):
            aws_provider = set_mocked_aws_provider(
                [AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1]
            )
            fms = FMS(aws_provider)
            assert len(fms.fms_policies) == 0
            assert fms.fms_admin_account is True

    def test_list_compliance_status_generic_error_keeps_policy(self):
        with patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_make_api_call_compliance_generic_error,
        ):
            aws_provider = set_mocked_aws_provider()
            fms = FMS(aws_provider)
            assert len(fms.fms_policies) == 1
            assert fms.fms_policies[0].compliance_status == []
