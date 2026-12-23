from unittest import mock

import pytest

from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_service import (
    AgentCoreBrowser,
)
from prowler.providers.aws.services.s3.s3_service import Bucket
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

CHECK_MODULE = "prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_browser_recording_encrypted.bedrockagentcore_browser_recording_encrypted"
REGION = AWS_REGION_US_EAST_1


def _browser(name="browser", enabled=True, destination="recordings", retrieved=True):
    return AgentCoreBrowser(
        id=name,
        name=name,
        arn=f"arn:aws:bedrock-agentcore:{REGION}:{AWS_ACCOUNT_NUMBER}:browser/{name}",
        region=REGION,
        recording_enabled=enabled,
        recording_bucket=destination,
        detail_retrieved=retrieved,
    )


def _bucket(algorithm="aws:kms", key="alias/recordings", name="recordings"):
    return Bucket(
        name=name,
        arn=f"arn:aws:s3:::{name}",
        region=REGION,
        encryption=algorithm,
        kms_key_id=key,
    )


def _run(browsers=(), buckets=()):
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_aws_provider([REGION]),
        ),
        mock.patch(f"{CHECK_MODULE}.bedrockagentcore_client") as agentcore,
        mock.patch(f"{CHECK_MODULE}.s3_client") as s3,
    ):
        from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_browser_recording_encrypted.bedrockagentcore_browser_recording_encrypted import (
            bedrockagentcore_browser_recording_encrypted,
        )

        agentcore.browsers = {browser.arn: browser for browser in browsers}
        s3.audited_partition = "aws"
        s3.buckets = {bucket.arn: bucket for bucket in buckets}
        return bedrockagentcore_browser_recording_encrypted().execute()


@pytest.mark.parametrize("algorithm", ["aws:kms", "aws:kms:dsse"])
def test_explicit_recording_key(algorithm):
    """Report the browser, even when two browsers share a recording destination."""
    browsers = [_browser("first"), _browser("second")]
    results = _run(browsers, [_bucket(algorithm), _bucket("AES256", None, "other")])
    assert [r.resource_arn for r in results] == [b.arn for b in browsers]
    for report, browser in zip(results, browsers):
        assert report.status == "PASS"
        assert report.resource_id == browser.id
        assert report.region == REGION
        assert report.status_extended == (
            f"Bedrock AgentCore browser {browser.name} records to an S3 bucket "
            "with an explicit KMS key configured for default encryption."
        )


@pytest.mark.parametrize("algorithm", ["AES256", "aws:kms", "aws:kms:dsse"])
def test_no_explicit_recording_key(algorithm):
    """A KMS algorithm alone does not identify a configured key."""
    result = _run([_browser()], [_bucket(algorithm, None), _bucket(name="other")])
    assert len(result) == 1
    assert result[0].status == "FAIL"
    assert result[0].status_extended == (
        "Bedrock AgentCore browser browser records to an S3 bucket "
        "without an explicit KMS key configured for default encryption."
    )


def test_disabled_unknown_and_unreadable_browsers():
    """Skip disabled recordings and incomplete inventory."""
    assert _run() == []
    assert (
        _run(
            [
                _browser("off", enabled=False),
                _browser("unknown", enabled=None),
                _browser("unreadable", retrieved=False),
                _browser("missing", destination=None),
                _browser("external", destination="another-account"),
            ],
            [_bucket()],
        )
        == []
    )


@pytest.mark.parametrize("algorithm", [None, "unknown"])
def test_indeterminate_bucket_encryption(algorithm):
    """Do not interpret a failed lookup or unknown algorithm as a verdict."""
    assert _run([_browser()], [_bucket(algorithm, None)]) == []
