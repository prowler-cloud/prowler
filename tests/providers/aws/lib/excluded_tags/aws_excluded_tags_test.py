from types import SimpleNamespace
from unittest import mock

from boto3 import client
from botocore.exceptions import ClientError
from moto import mock_aws

from prowler.lib.scan_filters.excluded_tags import ExcludedTag
from prowler.providers.aws.lib.excluded_tags.excluded_tags import (
    AwsExcludedResources,
    build_filter,
    get_tag_filter,
)
from tests.providers.aws.utils import (
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)


def create_tagged_bucket(name: str, tags: dict, region: str = AWS_REGION_US_EAST_1):
    s3 = client("s3", region_name=region)
    if region == AWS_REGION_US_EAST_1:
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(
            Bucket=name, CreateBucketConfiguration={"LocationConstraint": region}
        )
    if tags:
        s3.put_bucket_tagging(
            Bucket=name,
            Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in tags.items()]},
        )
    return f"arn:aws:s3:::{name}"


class TestGetTagFilter:
    def test_key_and_value(self):
        assert get_tag_filter(ExcludedTag("env", "dev")) == {
            "Key": "env",
            "Values": ["dev"],
        }

    def test_key_only(self):
        assert get_tag_filter(ExcludedTag("env")) == {"Key": "env"}


class TestAwsExcludedResources:
    def test_is_excluded(self):
        excluded = AwsExcludedResources([], {"arn:aws:s3:::sandbox"})
        assert excluded.is_excluded(
            SimpleNamespace(resource_arn="arn:aws:s3:::sandbox")
        )
        assert not excluded.is_excluded(
            SimpleNamespace(resource_arn="arn:aws:s3:::sandbox-logs")
        )
        assert not excluded.is_excluded(SimpleNamespace(resource_arn=""))
        assert excluded.resource_count == 1


class TestBuildFilter:
    @mock_aws
    def test_tagged_resources_are_excluded(self):
        sandbox = create_tagged_bucket("sandbox", {"env": "sandbox"})
        ignored = create_tagged_bucket(
            "ignored", {"prowler-ignore": "yes"}, AWS_REGION_EU_WEST_1
        )
        prod = create_tagged_bucket("prod", {"env": "prod"})
        untagged = create_tagged_bucket("untagged", {})

        provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1])
        excluded = build_filter(
            provider, [ExcludedTag("env", "sandbox"), ExcludedTag("prowler-ignore")]
        )

        assert excluded.resource_arns == {sandbox, ignored}
        assert excluded.is_excluded(SimpleNamespace(resource_arn=sandbox))
        assert excluded.is_excluded(SimpleNamespace(resource_arn=ignored))
        assert not excluded.is_excluded(SimpleNamespace(resource_arn=prod))
        assert not excluded.is_excluded(SimpleNamespace(resource_arn=untagged))

    @mock_aws
    def test_no_match(self):
        create_tagged_bucket("prod", {"env": "prod"})
        provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

        excluded = build_filter(provider, [ExcludedTag("env", "sandbox")])

        assert excluded.resource_count == 0

    def test_access_denied_in_one_region_continues_with_the_others(self):
        denied = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
            "GetResources",
        )
        denied_client = mock.MagicMock(region=AWS_REGION_US_EAST_1)
        denied_client.get_paginator.return_value.paginate.side_effect = denied
        allowed_client = mock.MagicMock(region=AWS_REGION_EU_WEST_1)
        allowed_client.get_paginator.return_value.paginate.return_value = [
            {"ResourceTagMappingList": [{"ResourceARN": "arn:aws:s3:::sandbox"}]}
        ]
        provider = mock.MagicMock()
        provider.generate_regional_clients.return_value = {
            AWS_REGION_US_EAST_1: denied_client,
            AWS_REGION_EU_WEST_1: allowed_client,
        }

        with mock.patch(
            "prowler.providers.aws.lib.excluded_tags.excluded_tags.logger"
        ) as logger:
            excluded = build_filter(
                provider, [ExcludedTag("env", "sandbox"), ExcludedTag("team")]
            )

        assert excluded.resource_arns == {"arn:aws:s3:::sandbox"}
        # The denied region is not retried for the second tag
        assert denied_client.get_paginator.call_count == 1
        assert allowed_client.get_paginator.call_count == 2
        logger.warning.assert_called_once()
        assert AWS_REGION_US_EAST_1 in logger.warning.call_args.args[0]

    def test_access_denied_everywhere(self):
        denied = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
            "GetResources",
        )
        regional_clients = {}
        for region in (AWS_REGION_US_EAST_1, AWS_REGION_EU_WEST_1):
            regional_client = mock.MagicMock(region=region)
            regional_client.get_paginator.return_value.paginate.side_effect = denied
            regional_clients[region] = regional_client
        provider = mock.MagicMock()
        provider.generate_regional_clients.return_value = regional_clients

        excluded = build_filter(provider, [ExcludedTag("env", "sandbox")])

        assert excluded.resource_count == 0
        calls = [c.get_paginator.call_count for c in regional_clients.values()]
        assert calls == [1, 1]
        # Findings are still excluded by their own tags
        assert excluded.is_excluded(
            SimpleNamespace(
                resource_arn="arn:aws:s3:::sandbox",
                resource_tags=[{"Key": "env", "Value": "sandbox"}],
            )
        )
