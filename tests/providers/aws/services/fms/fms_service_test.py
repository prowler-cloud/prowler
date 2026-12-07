from datetime import datetime
from unittest.mock import patch

import botocore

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
        if kwargs.get("PolicyId") == EU_POLICY_ID:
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

    return make_api_call(self, operation_name, kwargs)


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
