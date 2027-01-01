from unittest import mock

import botocore
import pytest
from boto3 import client
from botocore.exceptions import ClientError
from moto import mock_aws

from tests.providers.aws.utils import (
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    mocked_api_response,
    set_mocked_aws_provider,
)

make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call(self, operation_name, kwarg):
    if operation_name == "DescribeLaunchTemplateVersions":
        return {
            "LaunchTemplateVersions": [
                {
                    "VersionNumber": 1,
                    "LaunchTemplateData": {
                        "MetadataOptions": {
                            "HttpEndpoint": "enabled",
                            "HttpTokens": "required",
                        }
                    },
                }
            ]
        }
    return make_api_call(self, operation_name, kwarg)


def mock_make_api_call_empty(self, operation_name, kwarg):
    if operation_name == "DescribeLaunchTemplateVersions":
        return {
            "LaunchTemplateVersions": [
                {
                    "VersionNumber": 1,
                    "LaunchTemplateData": {
                        "MetadataOptions": {
                            "HttpEndpoint": "",
                            "HttpTokens": "required",
                        }
                    },
                }
            ]
        }
    return make_api_call(self, operation_name, kwarg)


def mock_make_api_call_not_required(self, operation_name, kwarg):
    if operation_name == "DescribeLaunchTemplateVersions":
        return {
            "LaunchTemplateVersions": [
                {
                    "VersionNumber": 1,
                    "LaunchTemplateData": {
                        "MetadataOptions": {
                            "HttpEndpoint": "enabled",
                            "HttpTokens": "optional",
                        }
                    },
                }
            ]
        }
    return make_api_call(self, operation_name, kwarg)


TEMPLATE_NAME = "test-imdsv2"


def create_launch_template(versions, default_version=1, region=AWS_REGION_US_EAST_1):
    """Create a launch template with one version for each set of metadata options."""
    ec2_client = client("ec2", region_name=region)
    versions = [
        {
            "InstanceType": "t3.micro",
            **({"MetadataOptions": options} if options else {}),
        }
        for options in versions
    ]
    template_id = ec2_client.create_launch_template(
        LaunchTemplateName=TEMPLATE_NAME, LaunchTemplateData=versions[0]
    )["LaunchTemplate"]["LaunchTemplateId"]
    for version in versions[1:]:
        ec2_client.create_launch_template_version(
            LaunchTemplateId=template_id, LaunchTemplateData=version
        )
    ec2_client.modify_launch_template(
        LaunchTemplateId=template_id, DefaultVersion=str(default_version)
    )


def get_ec2(account_defaults):
    """Build the EC2 service with the IMDS account default of each region.

    Args:
        account_defaults: AccountLevel by region, or None when reading it is denied.
    """

    # moto does not support GetInstanceMetadataDefaults
    def mock_get_instance_metadata_defaults(self, operation_name, kwarg):
        if operation_name == "GetInstanceMetadataDefaults":
            account_default = account_defaults[self.meta.region_name]
            if account_default is None:
                raise ClientError(
                    {"Error": {"Code": "UnauthorizedOperation", "Message": ""}},
                    operation_name,
                )
            return mocked_api_response(
                "ec2", operation_name, {"AccountLevel": account_default}
            )
        return make_api_call(self, operation_name, kwarg)

    from prowler.providers.aws.services.ec2.ec2_service import EC2

    with mock.patch(
        "botocore.client.BaseClient._make_api_call",
        new=mock_get_instance_metadata_defaults,
    ):
        return EC2(set_mocked_aws_provider(list(account_defaults)))


def execute_check(ec2):
    """Run the check against the given EC2 service."""
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=ec2.provider,
        ),
        mock.patch(
            "prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required.ec2_client",
            new=ec2,
        ),
    ):
        from prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required import (
            ec2_launch_template_imdsv2_required,
        )

        return ec2_launch_template_imdsv2_required().execute()


class Test_ec2_launch_template_imdsv2_required:
    @mock_aws
    def test_no_launch_templates(self):
        ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
        ec2_client.launch_templates = []

        from prowler.providers.aws.services.ec2.ec2_service import EC2

        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            ),
            mock.patch(
                "prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required.ec2_client",
                new=EC2(aws_provider),
            ),
        ):
            # Test Check
            from prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required import (
                ec2_launch_template_imdsv2_required,
            )

            check = ec2_launch_template_imdsv2_required()
            result = check.execute()

            assert len(result) == 0

    @mock_aws
    def test_launch_template_imdsv2_required(self):
        with mock.patch(
            "botocore.client.BaseClient._make_api_call", new=mock_make_api_call
        ):
            launch_template_name = "test-imdsv2-required"
            ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
            ec2_client.create_launch_template(
                LaunchTemplateName=launch_template_name,
                VersionDescription="Launch Template with IMDSv2 required",
                LaunchTemplateData={
                    "InstanceType": "t1.micro",
                    "MetadataOptions": {
                        "HttpEndpoint": "enabled",
                        "HttpTokens": "required",
                    },
                },
            )

            launch_template_id = ec2_client.describe_launch_templates(
                LaunchTemplateNames=[launch_template_name]
            )["LaunchTemplates"][0]["LaunchTemplateId"]

            from prowler.providers.aws.services.ec2.ec2_service import EC2

            aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

            with (
                mock.patch(
                    "prowler.providers.common.provider.Provider.get_global_provider",
                    return_value=aws_provider,
                ),
                mock.patch(
                    "prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required.ec2_client",
                    new=EC2(aws_provider),
                ),
            ):
                # Test Check
                from prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required import (
                    ec2_launch_template_imdsv2_required,
                )

                check = ec2_launch_template_imdsv2_required()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "PASS"
                assert (
                    result[0].status_extended
                    == f"EC2 Launch Template {launch_template_name} requires IMDSv2 in its default version 1."
                )
                assert result[0].resource_id == launch_template_id
                assert result[0].region == AWS_REGION_US_EAST_1
                assert (
                    result[0].resource_arn
                    == f"arn:aws:ec2:{AWS_REGION_US_EAST_1}:123456789012:launch-template/{launch_template_id}"
                )
                assert result[0].resource_tags == []

    @mock_aws
    def test_launch_template_imdsv2_required_empty(self):
        with mock.patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_make_api_call_empty,
        ):
            ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
            launch_template_name = "test-imdsv2-required-empty"
            ec2_client.create_launch_template(
                LaunchTemplateName=launch_template_name,
                VersionDescription="Launch Template with IMDSv2 required",
                LaunchTemplateData={
                    "InstanceType": "t1.micro",
                    "MetadataOptions": {
                        "HttpEndpoint": "",
                        "HttpTokens": "required",
                    },
                },
            )

            launch_template_id = ec2_client.describe_launch_templates(
                LaunchTemplateNames=[launch_template_name]
            )["LaunchTemplates"][0]["LaunchTemplateId"]

            from prowler.providers.aws.services.ec2.ec2_service import EC2

            aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

            with (
                mock.patch(
                    "prowler.providers.common.provider.Provider.get_global_provider",
                    return_value=aws_provider,
                ),
                mock.patch(
                    "prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required.ec2_client",
                    new=EC2(aws_provider),
                ),
            ):
                # Test Check
                from prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required import (
                    ec2_launch_template_imdsv2_required,
                )

                check = ec2_launch_template_imdsv2_required()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "PASS"
                assert (
                    result[0].status_extended
                    == f"EC2 Launch Template {launch_template_name} requires IMDSv2 in its default version 1."
                )
                assert result[0].resource_id == launch_template_id
                assert result[0].region == AWS_REGION_US_EAST_1
                assert (
                    result[0].resource_arn
                    == f"arn:aws:ec2:{AWS_REGION_US_EAST_1}:123456789012:launch-template/{launch_template_id}"
                )
                assert result[0].resource_tags == []

    @mock_aws
    def test_launch_template_imdsv2_not_required(self):
        with mock.patch(
            "botocore.client.BaseClient._make_api_call",
            new=mock_make_api_call_not_required,
        ):
            ec2_client = client("ec2", region_name=AWS_REGION_US_EAST_1)
            launch_template_name = "test-imdsv2-not-required"
            ec2_client.create_launch_template(
                LaunchTemplateName=launch_template_name,
                VersionDescription="Launch Template without IMDSv2 required",
                LaunchTemplateData={
                    "InstanceType": "t1.micro",
                    "MetadataOptions": {
                        "HttpEndpoint": "enabled",
                        "HttpTokens": "optional",
                    },
                },
            )

            launch_template_id = ec2_client.describe_launch_templates(
                LaunchTemplateNames=[launch_template_name]
            )["LaunchTemplates"][0]["LaunchTemplateId"]

            from prowler.providers.aws.services.ec2.ec2_service import EC2

            aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

            with (
                mock.patch(
                    "prowler.providers.common.provider.Provider.get_global_provider",
                    return_value=aws_provider,
                ),
                mock.patch(
                    "prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required.ec2_client",
                    new=EC2(aws_provider),
                ),
            ):
                # Test Check
                from prowler.providers.aws.services.ec2.ec2_launch_template_imdsv2_required.ec2_launch_template_imdsv2_required import (
                    ec2_launch_template_imdsv2_required,
                )

                check = ec2_launch_template_imdsv2_required()
                result = check.execute()

                assert len(result) == 1
                assert result[0].status == "FAIL"
                assert (
                    result[0].status_extended
                    == f"EC2 Launch Template {launch_template_name} does not require IMDSv2 in its default version 1."
                )
                assert result[0].resource_id == launch_template_id
                assert result[0].region == AWS_REGION_US_EAST_1
                assert (
                    result[0].resource_arn
                    == f"arn:aws:ec2:{AWS_REGION_US_EAST_1}:123456789012:launch-template/{launch_template_id}"
                )
                assert result[0].resource_tags == []

    @pytest.mark.parametrize(
        "metadata_options, account_default, expected_status, expected_text",
        [
            pytest.param(
                {"HttpEndpoint": "disabled"},
                None,
                "PASS",
                "has metadata service disabled in its default version 1.",
                id="endpoint_disabled",
            ),
            pytest.param(
                {"HttpTokens": "optional"},
                {"HttpEndpoint": "disabled"},
                "PASS",
                f"does not set HttpEndpoint in its default version 1, but the account default in {AWS_REGION_US_EAST_1} disables the metadata service.",
                id="endpoint_disabled_by_account_default",
            ),
            pytest.param(
                {"HttpTokens": "required"},
                None,
                "PASS",
                "requires IMDSv2 in its default version 1.",
                id="tokens_required_without_endpoint",
            ),
            pytest.param(
                {"HttpTokens": "optional"},
                {},
                "FAIL",
                "does not require IMDSv2 in its default version 1.",
                id="tokens_optional_without_endpoint",
            ),
            pytest.param(
                {"HttpEndpoint": "enabled", "HttpTokens": "optional"},
                {"HttpEndpoint": "disabled", "HttpTokens": "required"},
                "FAIL",
                "does not require IMDSv2 in its default version 1.",
                id="template_overrides_account_default",
            ),
            pytest.param(
                {"HttpEndpoint": "enabled"},
                {"HttpTokens": "required"},
                "PASS",
                f"does not set HttpTokens in its default version 1, but the account default in {AWS_REGION_US_EAST_1} requires IMDSv2.",
                id="tokens_required_by_account_default",
            ),
            pytest.param(
                {},
                {"HttpTokens": "optional"},
                "FAIL",
                "does not require IMDSv2 in its default version 1.",
                id="tokens_optional_by_account_default",
            ),
            pytest.param(
                {},
                {},
                "FAIL",
                "does not require IMDSv2 in its default version 1.",
                id="nothing_set",
            ),
        ],
    )
    @mock_aws
    def test_default_version_metadata_options(
        self, metadata_options, account_default, expected_status, expected_text
    ):
        create_launch_template([metadata_options])

        result = execute_check(get_ec2({AWS_REGION_US_EAST_1: account_default}))

        assert len(result) == 1
        assert result[0].status == expected_status
        assert (
            result[0].status_extended
            == f"EC2 Launch Template {TEMPLATE_NAME} {expected_text}"
        )

    @pytest.mark.parametrize(
        "metadata_options",
        [{}, {"HttpEndpoint": "enabled"}, {"HttpTokens": "optional"}],
    )
    @mock_aws
    def test_account_default_unread(self, metadata_options):
        create_launch_template([metadata_options])

        assert execute_check(get_ec2({AWS_REGION_US_EAST_1: None})) == []

    @pytest.mark.parametrize(
        "default_version, expected_status, expected_text",
        [
            (1, "FAIL", "does not require IMDSv2 in its default version 1."),
            (2, "PASS", "requires IMDSv2 in its default version 2."),
        ],
    )
    @mock_aws
    def test_only_default_version_is_evaluated(
        self, default_version, expected_status, expected_text
    ):
        create_launch_template(
            [
                {"HttpEndpoint": "enabled", "HttpTokens": "optional"},
                {"HttpEndpoint": "enabled", "HttpTokens": "required"},
            ],
            default_version=default_version,
        )

        result = execute_check(get_ec2({AWS_REGION_US_EAST_1: {}}))

        assert len(result) == 1
        assert result[0].status == expected_status
        assert (
            result[0].status_extended
            == f"EC2 Launch Template {TEMPLATE_NAME} {expected_text}"
        )

    @mock_aws
    def test_account_default_of_each_region(self):
        create_launch_template([{}], region=AWS_REGION_EU_WEST_1)
        create_launch_template([{}], region=AWS_REGION_US_EAST_1)

        result = execute_check(
            get_ec2(
                {
                    AWS_REGION_EU_WEST_1: {"HttpTokens": "required"},
                    AWS_REGION_US_EAST_1: {"HttpTokens": "optional"},
                }
            )
        )

        assert {finding.region: finding.status for finding in result} == {
            AWS_REGION_EU_WEST_1: "PASS",
            AWS_REGION_US_EAST_1: "FAIL",
        }

    @pytest.mark.parametrize("versions", [None, []])
    @mock_aws
    def test_versions_unread(self, versions):
        create_launch_template([{"HttpTokens": "optional"}])
        ec2 = get_ec2({AWS_REGION_US_EAST_1: {}})
        ec2.launch_templates[0].versions = versions

        assert execute_check(ec2) == []

    @mock_aws
    def test_default_version_unread(self):
        create_launch_template(
            [{"HttpTokens": "optional"}, {"HttpTokens": "optional"}],
            default_version=2,
        )
        ec2 = get_ec2({AWS_REGION_US_EAST_1: {}})
        # Reading the versions failed after the first one
        ec2.launch_templates[0].versions.pop()

        assert execute_check(ec2) == []
