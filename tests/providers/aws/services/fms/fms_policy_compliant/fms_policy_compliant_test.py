from unittest import mock

import botocore
from moto import mock_aws

from prowler.providers.aws.services.fms.fms_service import (
    FMS,
    Policy,
    PolicyAccountComplianceStatus,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

make_api_call = botocore.client.BaseClient._make_api_call


def mock_compliance_status(pages):
    """Stub the FMS calls, not supported by moto, from the statuses of each policy.

    Args:
        pages: Compliance status of each page by policy ID. None raises an error.
    """

    def mock_make_api_call(self, operation_name, kwarg):
        if operation_name == "ListPolicies":
            return {
                "PolicyList": [
                    {
                        "PolicyArn": f"arn:aws:fms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:policy/{policy_id}",
                        "PolicyId": policy_id,
                        "PolicyName": policy_id,
                        "ResourceType": "AWS::EC2::Instance",
                        "SecurityServiceType": "WAF",
                        "RemediationEnabled": True,
                        "DeleteUnusedFMManagedResources": True,
                    }
                    for policy_id in pages
                ]
            }
        if operation_name == "ListComplianceStatus":
            page = int(kwarg.get("NextToken", 0))
            policy_pages = pages[kwarg["PolicyId"]]
            if policy_pages[page] is None:
                raise botocore.exceptions.ClientError(
                    {"Error": {"Code": "ThrottlingException", "Message": "Rate"}},
                    operation_name,
                )
            response = {
                "PolicyComplianceStatusList": [
                    {
                        "PolicyId": kwarg["PolicyId"],
                        "MemberAccount": AWS_ACCOUNT_NUMBER,
                        "EvaluationResults": [{"ComplianceStatus": policy_pages[page]}],
                    }
                ]
            }
            if page + 1 < len(policy_pages):
                response["NextToken"] = str(page + 1)
            return response
        return make_api_call(self, operation_name, kwarg)

    return mock_make_api_call


def execute_check(pages):
    """Run the check on the FMS service with the given compliance status pages."""
    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_compliance_status(pages),
        ),
    ):
        # The other tests need the client created on import to be a mock
        with mock.patch(
            "prowler.providers.aws.services.fms.fms_service.FMS", new=mock.MagicMock
        ):
            from prowler.providers.aws.services.fms.fms_policy_compliant.fms_policy_compliant import (
                fms_policy_compliant,
            )

        with mock.patch(
            "prowler.providers.aws.services.fms.fms_policy_compliant.fms_policy_compliant.fms_client",
            new=FMS(aws_provider),
        ):
            return fms_policy_compliant().execute()


class Test_fms_policy_compliant:
    def test_fms_not_admin(self):
        fms_client = mock.MagicMock
        fms_client.region = AWS_REGION_US_EAST_1
        fms_client.fms_admin_account = False
        with mock.patch(
            "prowler.providers.aws.services.fms.fms_service.FMS",
            new=fms_client,
        ):
            # Test Check
            from prowler.providers.aws.services.fms.fms_policy_compliant.fms_policy_compliant import (
                fms_policy_compliant,
            )

            check = fms_policy_compliant()
            result = check.execute()

            assert len(result) == 0

    def test_access_denied(self):
        fms_client = mock.MagicMock
        fms_client.region = AWS_REGION_US_EAST_1
        fms_client.fms_admin_account = None
        with mock.patch(
            "prowler.providers.aws.services.fms.fms_service.FMS",
            new=fms_client,
        ):
            # Test Check
            from prowler.providers.aws.services.fms.fms_policy_compliant.fms_policy_compliant import (
                fms_policy_compliant,
            )

            check = fms_policy_compliant()
            result = check.execute()

            assert len(result) == 0

    def test_fms_admin_with_non_compliant_policies(self):
        fms_client = mock.MagicMock
        fms_client.audited_account = AWS_ACCOUNT_NUMBER
        fms_client.audited_account_arn = f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:root"
        fms_client.region = AWS_REGION_US_EAST_1
        fms_client.audited_partition = "aws"
        fms_client.fms_admin_account = True
        fms_client.fms_policies = [
            Policy(
                arn=f"arn:aws:fms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:policy",
                id=AWS_ACCOUNT_NUMBER,
                name="test",
                resource_type="AWS::EC2::Instance",
                service_type="WAF",
                remediation_enabled=True,
                delete_unused_managed_resources=True,
                compliance_status=[
                    PolicyAccountComplianceStatus(
                        account_id=AWS_ACCOUNT_NUMBER,
                        policy_id=AWS_ACCOUNT_NUMBER,
                        status="NON_COMPLIANT",
                    )
                ],
            )
        ]
        fms_client.policy_arn_template = f"arn:{fms_client.audited_partition}:fms:{fms_client.region}:{fms_client.audited_account}:policy"
        fms_client.__get_policy_arn_template__ = mock.MagicMock(
            return_value=fms_client.policy_arn_template
        )
        with mock.patch(
            "prowler.providers.aws.services.fms.fms_service.FMS",
            new=fms_client,
        ):
            # Test Check
            from prowler.providers.aws.services.fms.fms_policy_compliant.fms_policy_compliant import (
                fms_policy_compliant,
            )

            check = fms_policy_compliant()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"FMS with non-compliant policy {fms_client.fms_policies[0].name} for account {fms_client.fms_policies[0].compliance_status[0].account_id}."
            )
            assert result[0].resource_id == AWS_ACCOUNT_NUMBER
            assert (
                result[0].resource_arn
                == f"arn:aws:fms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:policy"
            )
            assert result[0].region == AWS_REGION_US_EAST_1
            assert result[0].resource == fms_client.fms_policies[0]

    def test_fms_admin_with_compliant_policies(self):
        fms_client = mock.MagicMock
        fms_client.audited_account = AWS_ACCOUNT_NUMBER
        fms_client.audited_account_arn = f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:root"
        fms_client.region = AWS_REGION_US_EAST_1
        fms_client.audited_partition = "aws"
        fms_client.fms_admin_account = True
        fms_client.fms_policies = [
            Policy(
                arn="arn:aws:fms:us-east-1:12345678901",
                id="12345678901",
                name="test",
                resource_type="AWS::EC2::Instance",
                service_type="WAF",
                remediation_enabled=True,
                delete_unused_managed_resources=True,
                compliance_status=[
                    PolicyAccountComplianceStatus(
                        account_id="12345678901",
                        policy_id="12345678901",
                        status="COMPLIANT",
                    )
                ],
            )
        ]
        fms_client.policy_arn_template = f"arn:{fms_client.audited_partition}:fms:{fms_client.region}:{fms_client.audited_account}:policy"
        fms_client.__get_policy_arn_template__ = mock.MagicMock(
            return_value=fms_client.policy_arn_template
        )
        with mock.patch(
            "prowler.providers.aws.services.fms.fms_service.FMS",
            new=fms_client,
        ):
            # Test Check
            from prowler.providers.aws.services.fms.fms_policy_compliant.fms_policy_compliant import (
                fms_policy_compliant,
            )

            check = fms_policy_compliant()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended == "FMS enabled with all compliant accounts."
            )
            assert result[0].resource_id == AWS_ACCOUNT_NUMBER
            assert (
                result[0].resource_arn
                == f"arn:aws:fms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:policy"
            )
            assert result[0].region == AWS_REGION_US_EAST_1
            assert result[0].resource == {}

    def test_fms_admin_with_non_and_compliant_policies(self):
        fms_client = mock.MagicMock
        fms_client.audited_account = AWS_ACCOUNT_NUMBER
        fms_client.audited_account_arn = f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:root"
        fms_client.audited_partition = "aws"
        fms_client.region = AWS_REGION_US_EAST_1
        fms_client.fms_admin_account = True
        fms_client.fms_policies = [
            Policy(
                arn=f"arn:aws:fms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:policy",
                id="12345678901",
                name="test",
                resource_type="AWS::EC2::Instance",
                service_type="WAF",
                remediation_enabled=True,
                delete_unused_managed_resources=True,
                compliance_status=[
                    PolicyAccountComplianceStatus(
                        account_id="12345678901",
                        policy_id="12345678901",
                        status="COMPLIANT",
                    ),
                    PolicyAccountComplianceStatus(
                        account_id="12345678901",
                        policy_id="12345678901",
                        status="NON_COMPLIANT",
                    ),
                ],
            )
        ]
        fms_client.policy_arn_template = f"arn:{fms_client.audited_partition}:fms:{fms_client.region}:{fms_client.audited_account}:policy"
        fms_client.__get_policy_arn_template__ = mock.MagicMock(
            return_value=fms_client.policy_arn_template
        )
        with mock.patch(
            "prowler.providers.aws.services.fms.fms_service.FMS",
            new=fms_client,
        ):
            # Test Check
            from prowler.providers.aws.services.fms.fms_policy_compliant.fms_policy_compliant import (
                fms_policy_compliant,
            )

            check = fms_policy_compliant()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"FMS with non-compliant policy {fms_client.fms_policies[0].name} for account {fms_client.fms_policies[0].compliance_status[0].account_id}."
            )
            assert result[0].resource_id == "12345678901"
            assert (
                result[0].resource_arn
                == f"arn:aws:fms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:policy"
            )
            assert result[0].region == AWS_REGION_US_EAST_1
            assert result[0].resource == fms_client.fms_policies[0]

    def test_fms_admin_without_policies(self):
        fms_client = mock.MagicMock
        fms_client.audited_account = AWS_ACCOUNT_NUMBER
        fms_client.audited_account_arn = f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:root"
        fms_client.region = AWS_REGION_US_EAST_1
        fms_client.audited_partition = "aws"
        fms_client.fms_admin_account = True
        fms_client.fms_policies = []
        fms_client.policy_arn_template = f"arn:{fms_client.audited_partition}:fms:{fms_client.region}:{fms_client.audited_account}:policy"
        fms_client.__get_policy_arn_template__ = mock.MagicMock(
            return_value=fms_client.policy_arn_template
        )
        with mock.patch(
            "prowler.providers.aws.services.fms.fms_service.FMS",
            new=fms_client,
        ):
            # Test Check
            from prowler.providers.aws.services.fms.fms_policy_compliant.fms_policy_compliant import (
                fms_policy_compliant,
            )

            check = fms_policy_compliant()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"FMS without any compliant policy for account {AWS_ACCOUNT_NUMBER}."
            )
            assert result[0].resource_id == AWS_ACCOUNT_NUMBER
            assert (
                result[0].resource_arn
                == f"arn:aws:fms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:policy"
            )
            assert result[0].region == AWS_REGION_US_EAST_1
            assert result[0].resource == {}

    def test_fms_admin_with_policy_with_null_status(self):
        fms_client = mock.MagicMock
        fms_client.audited_account = AWS_ACCOUNT_NUMBER
        fms_client.audited_account_arn = f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:root"
        fms_client.audited_partition = "aws"
        fms_client.region = AWS_REGION_US_EAST_1
        fms_client.fms_admin_account = True
        fms_client.fms_policies = [
            Policy(
                arn="arn:aws:fms:us-east-1:12345678901",
                id="12345678901",
                name="test",
                resource_type="AWS::EC2::Instance",
                service_type="WAF",
                remediation_enabled=True,
                delete_unused_managed_resources=True,
                compliance_status=[
                    PolicyAccountComplianceStatus(
                        account_id="12345678901",
                        policy_id="12345678901",
                        status="",
                    ),
                ],
            )
        ]
        fms_client.policy_arn_template = f"arn:{fms_client.audited_partition}:fms:{fms_client.region}:{fms_client.audited_account}:policy"
        fms_client.__get_policy_arn_template__ = mock.MagicMock(
            return_value=fms_client.policy_arn_template
        )
        with mock.patch(
            "prowler.providers.aws.services.fms.fms_service.FMS",
            new=fms_client,
        ):
            # Test Check
            from prowler.providers.aws.services.fms.fms_policy_compliant.fms_policy_compliant import (
                fms_policy_compliant,
            )

            check = fms_policy_compliant()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"FMS with non-compliant policy {fms_client.fms_policies[0].name} for account {fms_client.fms_policies[0].compliance_status[0].account_id}."
            )
            assert result[0].resource_id == "12345678901"
            assert result[0].resource_arn == "arn:aws:fms:us-east-1:12345678901"
            assert result[0].region == AWS_REGION_US_EAST_1
            assert result[0].resource == fms_client.fms_policies[0]

    @mock_aws
    def test_fms_admin_with_unread_compliance_status(self):
        result = execute_check({"unread": [None], "compliant": ["COMPLIANT"]})
        assert result == []

    @mock_aws
    def test_fms_admin_with_unread_and_non_compliant_policies(self):
        result = execute_check({"unread": [None], "failed": ["NON_COMPLIANT"]})
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"FMS with non-compliant policy failed for account {AWS_ACCOUNT_NUMBER}."
        )
        assert result[0].resource_id == "failed"

    @mock_aws
    def test_fms_admin_with_non_compliant_status_before_unread_page(self):
        result = execute_check({"partial": ["NON_COMPLIANT", None]})
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_id == "partial"

    @mock_aws
    def test_fms_admin_with_compliant_status_before_unread_page(self):
        assert execute_check({"partial": ["COMPLIANT", None]}) == []
