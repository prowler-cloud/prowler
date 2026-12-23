from unittest import mock

from boto3 import client
from moto import mock_aws

from prowler.providers.aws.services.organizations.organizations_service import (
    Organization,
    Organizations,
    Policy,
)
from tests.providers.aws.utils import (
    AWS_REGION_EU_CENTRAL_1,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)


def scp_restrict_regions_with_deny():
    return '{"Version":"2012-10-17","Statement":{"Effect":"Deny","NotAction":"s3:*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["eu-central-1","eu-west-1"]}}}}'


def scp_restrict_regions_with_allow():
    return '{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":["eu-central-1","eu-west-1"]}}}}'


def scp_restrict_regions_without_statement():
    return '{"Version":"2012-10-17"}'


def attach_policy_to_root(conn, policy_id):
    root_id = conn.list_roots()["Roots"][0]["Id"]
    conn.attach_policy(PolicyId=policy_id, TargetId=root_id)


def detach_full_aws_access_from_root(conn):
    # An allow-list SCP only restricts regions once the unconditional
    # FullAWSAccess Allow no longer applies to the same target.
    root_id = conn.list_roots()["Roots"][0]["Id"]
    for policy in conn.list_policies(Filter="SERVICE_CONTROL_POLICY")["Policies"]:
        if policy["Name"] == "FullAWSAccess":
            conn.detach_policy(PolicyId=policy["Id"], TargetId=root_id)


def make_scp_policy(policy_id, statement, targets, targets_complete=True):
    return Policy(
        id=policy_id,
        arn=f"arn:aws:organizations::123456789012:policy/o-1234567890/{policy_id}",
        type="SERVICE_CONTROL_POLICY",
        aws_managed=False,
        content={"Statement": statement},
        targets=targets,
        targets_complete=targets_complete,
    )


def deny_regions_statement(regions):
    return {
        "Effect": "Deny",
        "NotAction": "s3:*",
        "Resource": "*",
        "Condition": {"StringNotEquals": {"aws:RequestedRegion": regions}},
    }


def allow_regions_statement(regions):
    return {
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:RequestedRegion": regions}},
    }


def run_scp_check(policies, configured_regions):
    organizations_client = mock.MagicMock()
    organizations_client.region = AWS_REGION_EU_WEST_1
    organizations_client.audited_partition = "aws"
    organizations_client.audited_account = "123456789012"
    organizations_client.audit_config = {
        "organizations_enabled_regions": configured_regions
    }
    organizations_client.organization = Organization(
        id="o-1234567890",
        arn="arn:aws:organizations::123456789012:organization/o-1234567890",
        status="ACTIVE",
        master_id="123456789012",
        policies={"SERVICE_CONTROL_POLICY": policies},
        delegated_administrators=None,
    )

    aws_provider = set_mocked_aws_provider(
        [AWS_REGION_EU_WEST_1], create_default_organization=False
    )
    with mock.patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=aws_provider,
    ):
        with mock.patch(
            "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
            new=organizations_client,
        ):
            from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                organizations_scp_check_deny_regions,
            )

            return organizations_scp_check_deny_regions().execute()


class Test_organizations_scp_check_deny_regions:
    @mock_aws
    def test_no_organization(self):
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_EU_WEST_1], create_default_organization=False
        )
        aws_provider._audit_config = {
            "organizations_enabled_regions": [AWS_REGION_EU_WEST_1]
        }
        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                # Test Check
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert (
                    result[0].status_extended
                    == "AWS Organizations is not in-use for this AWS Account."
                )
                assert result[0].resource_id == "unknown"
                assert (
                    result[0].resource_arn
                    == "arn:aws:organizations::123456789012:unknown"
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_organization_without_scp_deny_regions(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        aws_provider._audit_config = {
            "organizations_enabled_regions": [AWS_REGION_EU_WEST_1]
        }

        # Create Organization
        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        org_id = response["Organization"]["Id"]

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                # Test Check
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert result[0].resource_id == response["Organization"]["Id"]
                # Using this because there is no way to get the ARN of the organization
                assert (
                    "arn:aws:organizations::123456789012:organization/o-"
                    in result[0].resource_arn
                )
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policies but don't restrict AWS Regions."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_organization_with_scp_deny_regions_valid(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        # Create Organization
        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        # Create Policy
        response_policy = conn.create_policy(
            Content=scp_restrict_regions_with_deny(),
            Description="Test",
            Name="Test",
            Type="SERVICE_CONTROL_POLICY",
        )
        org_id = response["Organization"]["Id"]
        policy_id = response_policy["Policy"]["PolicySummary"]["Id"]
        attach_policy_to_root(conn, policy_id)

        # Set config variable
        aws_provider._audit_config = {"organizations_enabled_regions": ["eu-central-1"]}

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                # Test Check
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "PASS"
                assert result[0].resource_id == response["Organization"]["Id"]
                assert result[0].resource_arn == response["Organization"]["Arn"]
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policy {policy_id} restricting all configured regions found."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_organization_with_scp_deny_regions_not_valid(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        # Create Organization
        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        # Create Policy
        response_policy = conn.create_policy(
            Content=scp_restrict_regions_with_deny(),
            Description="Test",
            Name="Test",
            Type="SERVICE_CONTROL_POLICY",
        )
        org_id = response["Organization"]["Id"]
        policy_id = response_policy["Policy"]["PolicySummary"]["Id"]
        attach_policy_to_root(conn, policy_id)

        # Set config variable
        aws_provider._audit_config = {"organizations_enabled_regions": ["us-east-1"]}

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                # Test Check
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert result[0].resource_id == response["Organization"]["Id"]
                assert (
                    "arn:aws:organizations::123456789012:organization/o-"
                    in result[0].resource_arn
                )
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policies {policy_id} restricting some AWS Regions, but not all the configured ones, please check config."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_organization_with_scp_deny_all_regions_valid(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        aws_provider._audit_config = {
            "organizations_enabled_regions": [
                AWS_REGION_EU_WEST_1,
                AWS_REGION_EU_CENTRAL_1,
            ]
        }
        # Create Organization
        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        # Create Policy
        response_policy = conn.create_policy(
            Content=scp_restrict_regions_with_deny(),
            Description="Test",
            Name="Test",
            Type="SERVICE_CONTROL_POLICY",
        )
        org_id = response["Organization"]["Id"]
        policy_id = response_policy["Policy"]["PolicySummary"]["Id"]
        attach_policy_to_root(conn, policy_id)

        # Set config variable
        aws_provider._audit_config = {"organizations_enabled_regions": ["eu-central-1"]}

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                # Test Check
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "PASS"
                assert result[0].resource_id == response["Organization"]["Id"]
                assert result[0].resource_arn == response["Organization"]["Arn"]
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policy {policy_id} restricting all configured regions found."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_access_denied(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        aws_provider._audit_config = {
            "organizations_enabled_regions": [
                AWS_REGION_EU_WEST_1,
                AWS_REGION_EU_CENTRAL_1,
            ]
        }

        # Create Organization
        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        response["Organization"]["Arn"]

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ) as organizations_client:
                # Test Check
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                organizations_client.organization.policies = None

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 0

    @mock_aws
    def test_organizations_scp_check_deny_regions_without_statement(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        # Create Organization
        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        # Delete the default FullAWSAccess policy created by Moto
        policies = conn.list_policies(Filter="SERVICE_CONTROL_POLICY")["Policies"]
        for policy in policies:
            if policy["Name"] == "FullAWSAccess":
                policy_id = policy["Id"]
                # Detach from all roots
                roots = conn.list_roots()["Roots"]
                for root in roots:
                    conn.detach_policy(PolicyId=policy_id, TargetId=root["Id"])
                # Detach from all OUs
                ous = conn.list_organizational_units_for_parent(
                    ParentId=roots[0]["Id"]
                )["OrganizationalUnits"]
                for ou in ous:
                    conn.detach_policy(PolicyId=policy_id, TargetId=ou["Id"])
                # Detach from all accounts
                accounts = conn.list_accounts()["Accounts"]
                for account in accounts:
                    conn.detach_policy(PolicyId=policy_id, TargetId=account["Id"])
                # Now delete
                conn.delete_policy(PolicyId=policy_id)
                break
        # Create Policy
        response_policy = conn.create_policy(
            Content=scp_restrict_regions_without_statement(),
            Description="Test",
            Name="Test",
            Type="SERVICE_CONTROL_POLICY",
        )
        org_id = response["Organization"]["Id"]
        policy_id = response_policy["Policy"]["PolicySummary"]["Id"]

        # Set config variable
        aws_provider._audit_config = {"organizations_enabled_regions": ["us-east-1"]}

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                # Test Check
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert result[0].resource_id == response["Organization"]["Id"]
                assert (
                    "arn:aws:organizations::123456789012:organization/o-"
                    in result[0].resource_arn
                )
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policies but don't restrict AWS Regions."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_organization_with_scp_allow_regions_valid(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        response_policy = conn.create_policy(
            Content=scp_restrict_regions_with_allow(),
            Description="Test",
            Name="Test",
            Type="SERVICE_CONTROL_POLICY",
        )
        org_id = response["Organization"]["Id"]
        policy_id = response_policy["Policy"]["PolicySummary"]["Id"]
        attach_policy_to_root(conn, policy_id)
        detach_full_aws_access_from_root(conn)

        aws_provider._audit_config = {"organizations_enabled_regions": ["eu-central-1"]}

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "PASS"
                assert result[0].resource_id == response["Organization"]["Id"]
                assert result[0].resource_arn == response["Organization"]["Arn"]
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policy {policy_id} restricting all configured regions found."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_organization_with_scp_allow_regions_not_valid(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        response_policy = conn.create_policy(
            Content=scp_restrict_regions_with_allow(),
            Description="Test",
            Name="Test",
            Type="SERVICE_CONTROL_POLICY",
        )
        org_id = response["Organization"]["Id"]
        policy_id = response_policy["Policy"]["PolicySummary"]["Id"]
        attach_policy_to_root(conn, policy_id)

        aws_provider._audit_config = {"organizations_enabled_regions": ["us-east-1"]}

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert result[0].resource_id == response["Organization"]["Id"]
                assert (
                    "arn:aws:organizations::123456789012:organization/o-"
                    in result[0].resource_arn
                )
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policies {policy_id} restricting some AWS Regions, but not all the configured ones, please check config."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_organization_with_scp_allow_all_regions_valid(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        response_policy = conn.create_policy(
            Content=scp_restrict_regions_with_allow(),
            Description="Test",
            Name="Test",
            Type="SERVICE_CONTROL_POLICY",
        )
        org_id = response["Organization"]["Id"]
        policy_id = response_policy["Policy"]["PolicySummary"]["Id"]
        attach_policy_to_root(conn, policy_id)
        detach_full_aws_access_from_root(conn)

        aws_provider._audit_config = {
            "organizations_enabled_regions": [
                AWS_REGION_EU_WEST_1,
                AWS_REGION_EU_CENTRAL_1,
            ]
        }

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "PASS"
                assert result[0].resource_id == response["Organization"]["Id"]
                assert result[0].resource_arn == response["Organization"]["Arn"]
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policy {policy_id} restricting all configured regions found."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_organization_with_unattached_scp_deny_regions(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        response_policy = conn.create_policy(
            Content=scp_restrict_regions_with_deny(),
            Description="Test",
            Name="Test",
            Type="SERVICE_CONTROL_POLICY",
        )
        org_id = response["Organization"]["Id"]
        policy_id = response_policy["Policy"]["PolicySummary"]["Id"]
        # The policy is deliberately not attached to any target, so it
        # restricts nothing and must not produce a PASS.

        aws_provider._audit_config = {"organizations_enabled_regions": ["eu-central-1"]}

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert result[0].resource_id == response["Organization"]["Id"]
                assert result[0].resource_arn == response["Organization"]["Arn"]
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policy {policy_id} restricting all configured regions, but it is not attached to any target, so it does not restrict any account."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1

    @mock_aws
    def test_organization_with_unattached_scp_allow_regions(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        conn = client("organizations", region_name=AWS_REGION_EU_WEST_1)
        response = conn.describe_organization()
        response_policy = conn.create_policy(
            Content=scp_restrict_regions_with_allow(),
            Description="Test",
            Name="Test",
            Type="SERVICE_CONTROL_POLICY",
        )
        org_id = response["Organization"]["Id"]
        policy_id = response_policy["Policy"]["PolicySummary"]["Id"]

        aws_provider._audit_config = {"organizations_enabled_regions": ["eu-central-1"]}

        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=Organizations(aws_provider),
            ):
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                check = organizations_scp_check_deny_regions()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert result[0].resource_id == response["Organization"]["Id"]
                assert (
                    result[0].status_extended
                    == f"AWS Organization {org_id} has SCP policy {policy_id} restricting all configured regions, but it is not attached to any target, so it does not restrict any account."
                )
                assert result[0].region == AWS_REGION_EU_WEST_1


class Test_statement_region_restriction:
    """Direct coverage of the statement classifier branches."""

    def _classify(self, statement, regions=None):
        # Importing the check constructs the organizations_client
        # singleton from the global provider, so patch a mocked
        # provider in first. Without it these tests only pass when an
        # earlier test has already imported the module.
        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_EU_WEST_1], create_default_organization=False
        )
        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                _statement_region_restriction,
            )

        return _statement_region_restriction(
            statement, regions or [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1]
        )

    def test_malformed_statements_do_not_restrict(self):
        assert self._classify("not-a-statement") is None
        assert self._classify({"Effect": "Audit"}) is None
        assert self._classify({"Effect": "Deny", "Condition": "nope"}) is None
        assert (
            self._classify({"Effect": "Deny", "Condition": {"StringNotEquals": "nope"}})
            is None
        )
        assert (
            self._classify(
                {"Effect": "Allow", "Condition": {"StringEquals": {"aws:Tag": "x"}}}
            )
            is None
        )

    def test_scalar_region_value(self):
        statement = {
            "Effect": "Deny",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": "eu-west-1"}},
        }
        assert self._classify(statement, [AWS_REGION_EU_WEST_1]) == "all"
        assert self._classify(statement) == "some"

    def test_list_region_value(self):
        statement = {
            "Effect": "Allow",
            "Condition": {
                "StringEquals": {"aws:RequestedRegion": ["eu-west-1", "eu-central-1"]}
            },
        }
        assert self._classify(statement) == "all"
        statement["Condition"]["StringEquals"]["aws:RequestedRegion"] = ["eu-west-1"]
        assert self._classify(statement) == "some"

    def test_unknown_targets_do_not_report_detachment(self):
        """targets=None means listing failed, not attached nowhere."""
        organizations_client = mock.MagicMock()
        organizations_client.region = AWS_REGION_EU_WEST_1
        organizations_client.audited_partition = "aws"
        organizations_client.audited_account = "123456789012"
        organizations_client.audit_config = {
            "organizations_enabled_regions": [AWS_REGION_EU_WEST_1]
        }
        organizations_client.organization = Organization(
            id="o-1234567890",
            arn="arn:aws:organizations::123456789012:organization/o-1234567890",
            status="ACTIVE",
            master_id="123456789012",
            policies={
                "SERVICE_CONTROL_POLICY": [
                    Policy(
                        id="p-1234567890",
                        arn="arn:aws:organizations::123456789012:policy/o-1234567890/p-1234567890",
                        type="SERVICE_CONTROL_POLICY",
                        aws_managed=False,
                        content={
                            "Statement": {
                                "Effect": "Deny",
                                "NotAction": "s3:*",
                                "Resource": "*",
                                "Condition": {
                                    "StringNotEquals": {
                                        "aws:RequestedRegion": [AWS_REGION_EU_WEST_1]
                                    }
                                },
                            }
                        },
                        targets=None,
                    )
                ]
            },
            delegated_administrators=None,
        )

        aws_provider = set_mocked_aws_provider(
            [AWS_REGION_EU_WEST_1], create_default_organization=False
        )
        with mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ):
            with mock.patch(
                "prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions.organizations_client",
                new=organizations_client,
            ):
                from prowler.providers.aws.services.organizations.organizations_scp_check_deny_regions.organizations_scp_check_deny_regions import (
                    organizations_scp_check_deny_regions,
                )

                result = organizations_scp_check_deny_regions().execute()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "AWS Organization o-1234567890 has SCP policy p-1234567890 "
            "restricting all configured regions, but its attached targets "
            "could not be listed, so whether it restricts any account "
            "could not be verified."
        )


class Test_scp_check_reporting:
    """Reporting precedence for unknown, partial and Allow restrictions."""

    def test_unknown_targets_partial_restriction(self):
        """A partial restriction with targets=None is not 'no restriction'."""
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-partial",
                    deny_regions_statement([AWS_REGION_EU_WEST_1]),
                    targets=None,
                )
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "AWS Organization o-1234567890 has SCP policy p-partial "
            "restricting some AWS Regions, but its attached targets "
            "could not be listed, so whether it restricts any account "
            "could not be verified."
        )

    def test_unknown_full_restriction_not_hidden_by_attached_partial(self):
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-partial",
                    deny_regions_statement([AWS_REGION_EU_WEST_1]),
                    targets=[{"TargetId": "r-1234"}],
                ),
                make_scp_policy(
                    "p-full",
                    deny_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1]
                    ),
                    targets=None,
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "AWS Organization o-1234567890 has SCP policy p-full "
            "restricting all configured regions, but its attached targets "
            "could not be listed, so whether it restricts any account "
            "could not be verified."
        )

    def test_allow_restriction_defeated_by_unconditional_allow_same_target(self):
        """FullAWSAccess on the same target keeps other regions reachable."""
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                ),
                make_scp_policy(
                    "p-full-access",
                    {"Effect": "Allow", "Action": "*", "Resource": "*"},
                    targets=[{"TargetId": "r-1234"}],
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "AWS Organization o-1234567890 has SCP policy p-allow "
            "restricting all configured regions, but an unconditional "
            "Allow SCP also applies to the same target, so other AWS "
            "Regions remain reachable."
        )

    def test_allow_restriction_passes_when_unconditional_allow_elsewhere(self):
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                ),
                make_scp_policy(
                    "p-full-access",
                    {"Effect": "Allow", "Action": "*", "Resource": "*"},
                    targets=[{"TargetId": "ou-5678"}],
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1],
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == (
            "AWS Organization o-1234567890 has SCP policy p-allow "
            "restricting all configured regions found."
        )

    def test_allow_restriction_unverified_when_unconditional_allow_unknown(self):
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                ),
                make_scp_policy(
                    "p-full-access",
                    {"Effect": "Allow", "Action": "*", "Resource": "*"},
                    targets=None,
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "AWS Organization o-1234567890 has SCP policy p-allow "
            "restricting all configured regions, but the attached targets "
            "of an unconditional Allow SCP could not be listed, so "
            "whether other AWS Regions remain reachable could not be "
            "verified."
        )

    def test_no_configured_regions_does_not_pass(self):
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-deny",
                    deny_regions_statement([AWS_REGION_EU_WEST_1]),
                    targets=[{"TargetId": "r-1234"}],
                )
            ],
            [],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "AWS Organization o-1234567890 has SCP policies, but no AWS "
            "Regions are configured in organizations_enabled_regions, so "
            "whether operations are restricted to configured regions "
            "could not be verified."
        )

    def test_global_service_allow_on_permitted_endpoint_does_not_defeat(self):
        """iam:* uses the us-east-1 endpoint, already configured here."""
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                ),
                make_scp_policy(
                    "p-iam",
                    {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                    targets=[{"TargetId": "r-1234"}],
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1],
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_global_service_allow_on_unconfigured_endpoint_defeats(self):
        """iam:* still reaches us-east-1 when it is not configured."""
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                ),
                make_scp_policy(
                    "p-iam",
                    {"Effect": "Allow", "Action": ["iam:*"], "Resource": "*"},
                    targets=[{"TargetId": "r-1234"}],
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "unconditional Allow SCP also applies" in result[0].status_extended

    def test_regional_service_allow_same_target_defeats(self):
        """A scoped but regional Allow, ec2:*, opens other regions."""
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                ),
                make_scp_policy(
                    "p-ec2",
                    {"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
                    targets=[{"TargetId": "r-1234"}],
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "unconditional Allow SCP also applies" in result[0].status_extended

    def test_wildcard_service_allow_same_target_defeats(self):
        """Action *:* is FullAWSAccess scope and must still defeat."""
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                ),
                make_scp_policy(
                    "p-full-access",
                    {"Effect": "Allow", "Action": "*:*", "Resource": "*"},
                    targets=[{"TargetId": "r-1234"}],
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_US_EAST_1],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "unconditional Allow SCP also applies" in result[0].status_extended

    def test_allow_unverified_when_unconditional_allow_targets_partial(self):
        """A later-page failure may hide the restricted target.

        The unconditional Allow inventory is partial, so absence of
        r-1234 from the known targets does not prove it is uncovered.
        """
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                ),
                make_scp_policy(
                    "p-full-access",
                    {"Effect": "Allow", "Action": "*", "Resource": "*"},
                    targets=[{"TargetId": "ou-5678"}],
                    targets_complete=False,
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "AWS Organization o-1234567890 has SCP policy p-allow "
            "restricting all configured regions, but the attached targets "
            "of an unconditional Allow SCP could not be fully listed, so "
            "whether other AWS Regions remain reachable could not be "
            "verified."
        )

    def test_allow_not_definitely_defeated_when_its_targets_partial(self):
        """Known targets are defeated, unseen ones may not be.

        The region Allow inventory is partial, so concluding every
        target is defeated would overstate what was verified.
        """
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                    targets_complete=False,
                ),
                make_scp_policy(
                    "p-full-access",
                    {"Effect": "Allow", "Action": "*", "Resource": "*"},
                    targets=[{"TargetId": "r-1234"}],
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "AWS Organization o-1234567890 has SCP policy p-allow "
            "restricting all configured regions, but its attached targets "
            "could not be fully listed, so whether every target also "
            "carries an unconditional Allow SCP could not be verified."
        )

    def test_allow_passes_with_known_target_despite_partial_own_targets(self):
        """A known uncovered target passes even if more may exist."""
        result = run_scp_check(
            [
                make_scp_policy(
                    "p-allow",
                    allow_regions_statement(
                        [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1]
                    ),
                    targets=[{"TargetId": "r-1234"}],
                    targets_complete=False,
                ),
                make_scp_policy(
                    "p-full-access",
                    {"Effect": "Allow", "Action": "*", "Resource": "*"},
                    targets=[{"TargetId": "ou-5678"}],
                ),
            ],
            [AWS_REGION_EU_WEST_1, AWS_REGION_EU_CENTRAL_1],
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
