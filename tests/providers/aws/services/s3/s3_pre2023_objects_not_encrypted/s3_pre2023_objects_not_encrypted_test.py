from datetime import datetime, timedelta, timezone
from unittest import mock

import botocore
import pytest
from boto3 import client
from botocore.exceptions import ClientError, EndpointConnectionError
from moto import mock_aws

from tests.providers.aws.utils import AWS_REGION_US_EAST_1, set_mocked_aws_provider

CHECK_MODULE = "prowler.providers.aws.services.s3.s3_pre2023_objects_not_encrypted.s3_pre2023_objects_not_encrypted"
BUCKET_NAME = "test-bucket"
CUTOFF = datetime(2023, 1, 5, tzinfo=timezone.utc)
OLD = CUTOFF - timedelta(seconds=1)

orig = botocore.client.BaseClient._make_api_call


def client_error(code, operation):
    return ClientError({"Error": {"Code": code, "Message": "mocked"}}, operation)


def create_bucket():
    s3 = client("s3", region_name=AWS_REGION_US_EAST_1)
    s3.create_bucket(Bucket=BUCKET_NAME)
    return s3


def run_check(objects=None, errors=None, page_size=1000, **config):
    """Run the service and the check, returning the findings and the headed keys.

    Args:
        objects: List of (key, last_modified, encryption) in the bucket.
        errors: Exceptions to raise, indexed by operation name or object key. The
            "page-2" index raises when the second page is requested.
        page_size: Number of objects per ListObjectsV2 page.
        config: audit_config values.
    """
    objects = objects or []
    errors = errors or {}
    headed_keys = []

    def mock_make_api_call(self, operation_name, kwargs):
        if operation_name in errors:
            raise errors[operation_name]
        if operation_name == "ListObjectsV2":
            start = int(kwargs.get("ContinuationToken", 0))
            if start and "page-2" in errors:
                raise errors["page-2"]
            end = start + page_size
            page = {
                "Contents": [
                    {"Key": key, "LastModified": last_modified}
                    for key, last_modified, _ in objects[start:end]
                ],
                "IsTruncated": end < len(objects),
            }
            if page["IsTruncated"]:
                page["NextContinuationToken"] = str(end)
            return page
        if operation_name == "HeadObject":
            headed_keys.append(kwargs["Key"])
            if kwargs["Key"] in errors:
                raise errors[kwargs["Key"]]
            encryption = {key: enc for key, _, enc in objects}[kwargs["Key"]]
            return {"ServerSideEncryption": encryption} if encryption else {}
        return orig(self, operation_name, kwargs)

    from prowler.providers.aws.services.s3.s3_service import S3

    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1], audit_config=config)
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call),
    ):
        s3_service = S3(aws_provider)
        # Importing the check for the first time builds another S3 service
        service_headed_keys = list(headed_keys)
        with mock.patch(f"{CHECK_MODULE}.s3_client", new=s3_service):
            from prowler.providers.aws.services.s3.s3_pre2023_objects_not_encrypted.s3_pre2023_objects_not_encrypted import (
                s3_pre2023_objects_not_encrypted,
            )

            return s3_pre2023_objects_not_encrypted().execute(), service_headed_keys


def run_enabled(*args, **kwargs):
    return run_check(*args, s3_pre2023_objects_not_encrypted_enabled=True, **kwargs)


class Test_s3_pre2023_objects_not_encrypted:
    @pytest.mark.parametrize(
        "config", [{}, {"s3_pre2023_objects_not_encrypted_enabled": False}]
    )
    @mock_aws
    def test_disabled(self, config):
        create_bucket()
        findings, headed_keys = run_check([("old", OLD, None)], **config)
        assert findings == []
        assert headed_keys == []

    @mock_aws
    def test_no_buckets(self):
        findings, _ = run_enabled()
        assert findings == []

    @mock_aws
    def test_empty_bucket(self):
        create_bucket()
        findings, _ = run_enabled()
        assert len(findings) == 1
        assert findings[0].status == "PASS"

    @mock_aws
    def test_old_unencrypted_object(self):
        create_bucket()
        findings, headed_keys = run_enabled(
            [("a-old", OLD, "AES256"), ("b-old", OLD, None), ("c-old", OLD, None)]
        )
        assert len(findings) == 1
        assert findings[0].status == "FAIL"
        assert (
            findings[0].status_extended
            == f"S3 Bucket {BUCKET_NAME} has at least one unencrypted object last modified before January 5, 2023: b-old."
        )
        assert findings[0].resource_id == BUCKET_NAME
        assert findings[0].resource_arn == f"arn:aws:s3:::{BUCKET_NAME}"
        assert findings[0].region == AWS_REGION_US_EAST_1
        # The scan stops at the first unencrypted object
        assert headed_keys == ["a-old", "b-old"]

    @mock_aws
    def test_old_encrypted_objects(self):
        create_bucket()
        findings, _ = run_enabled([("a", OLD, "AES256"), ("b", OLD, "aws:kms")])
        assert len(findings) == 1
        assert findings[0].status == "PASS"
        assert (
            findings[0].status_extended
            == f"S3 Bucket {BUCKET_NAME} has no unencrypted current objects last modified before January 5, 2023."
        )

    @mock_aws
    def test_objects_from_cutoff_are_not_headed(self):
        create_bucket()
        findings, headed_keys = run_enabled([("at-cutoff", CUTOFF, None)])
        assert findings[0].status == "PASS"
        assert headed_keys == []

    @mock_aws
    def test_old_unencrypted_object_in_second_page(self):
        create_bucket()
        findings, _ = run_enabled(
            [("a", CUTOFF, "AES256"), ("b", OLD, None)], page_size=1
        )
        assert findings[0].status == "FAIL"
        assert (
            findings[0].status_extended
            == f"S3 Bucket {BUCKET_NAME} has at least one unencrypted object last modified before January 5, 2023: b."
        )

    @mock_aws
    def test_exactly_the_limit_is_a_complete_scan(self):
        create_bucket()
        findings, _ = run_enabled(
            [("a", OLD, "AES256"), ("b", OLD, "AES256")], s3_pre2023_max_objects=2
        )
        assert findings[0].status == "PASS"

    # An unencrypted object is left unscanned in every case, both when it is in the
    # same page and when it is in the next one.
    @pytest.mark.parametrize("page_size", [1, 2, 1000])
    @mock_aws
    def test_limit_reached_is_manual(self, page_size):
        create_bucket()
        findings, headed_keys = run_enabled(
            [("a", OLD, "AES256"), ("b", CUTOFF, "AES256"), ("c", OLD, None)],
            page_size=page_size,
            s3_pre2023_max_objects=2,
        )
        assert len(findings) == 1
        assert findings[0].status == "MANUAL"
        assert "in the first 2 objects" in findings[0].status_extended
        assert "s3_pre2023_max_objects" in findings[0].status_extended
        assert headed_keys == ["a"]

    @mock_aws
    def test_default_limit_is_manual(self):
        create_bucket()
        findings, _ = run_enabled([(str(i), CUTOFF, "AES256") for i in range(1001)])
        assert findings[0].status == "MANUAL"
        assert "in the first 1000 objects" in findings[0].status_extended

    # bool is a subclass of int, so True must not be read as a limit of 1
    @mock_aws
    def test_boolean_limit_uses_the_default(self):
        create_bucket()
        findings, _ = run_enabled(
            [(str(i), CUTOFF, "AES256") for i in range(1001)],
            s3_pre2023_max_objects=True,
        )
        assert findings[0].status == "MANUAL"
        assert "in the first 1000 objects" in findings[0].status_extended

    @mock_aws
    def test_unencrypted_object_before_the_limit_fails(self):
        create_bucket()
        findings, _ = run_enabled(
            [("a", OLD, None), ("b", OLD, None)], s3_pre2023_max_objects=1
        )
        assert findings[0].status == "FAIL"

    @pytest.mark.parametrize(
        "errors",
        [
            {"ListObjectsV2": client_error("AccessDenied", "ListObjectsV2")},
            {"page-2": client_error("AccessDenied", "ListObjectsV2")},
            {"b": client_error("403", "HeadObject")},
        ],
        ids=["list", "list-second-page", "head"],
    )
    @mock_aws
    def test_access_denied_is_manual(self, errors):
        create_bucket()
        findings, _ = run_enabled(
            [("a", OLD, "AES256"), ("b", OLD, "AES256")], errors=errors, page_size=1
        )
        assert len(findings) == 1
        assert findings[0].status == "MANUAL"
        assert (
            findings[0].status_extended
            == f"Access Denied when scanning objects in S3 Bucket {BUCKET_NAME}. Verify that the scanning credentials are allowed to call s3:ListBucket and s3:GetObject."
        )

    @pytest.mark.parametrize(
        "errors",
        [
            {"ListObjectsV2": client_error("InternalError", "ListObjectsV2")},
            {"page-2": client_error("SlowDown", "ListObjectsV2")},
            # SSE-C object headed without the customer key
            {"b": client_error("400", "HeadObject")},
            # Object deleted after being listed
            {"b": client_error("404", "HeadObject")},
            # Errors that are not a ClientError
            {"ListObjectsV2": EndpointConnectionError(endpoint_url="mocked")},
            {"page-2": EndpointConnectionError(endpoint_url="mocked")},
            {"b": EndpointConnectionError(endpoint_url="mocked")},
        ],
        ids=[
            "list",
            "list-second-page",
            "head-sse-c",
            "head-not-found",
            "list-connection",
            "list-second-page-connection",
            "head-connection",
        ],
    )
    @mock_aws
    def test_any_other_error_is_manual(self, errors):
        create_bucket()
        findings, _ = run_enabled(
            [("a", OLD, "AES256"), ("b", OLD, "AES256")], errors=errors, page_size=1
        )
        assert len(findings) == 1
        assert findings[0].status == "MANUAL"
        assert (
            f"Could not scan all objects in S3 Bucket {BUCKET_NAME}: "
            in findings[0].status_extended
        )

    @mock_aws
    def test_bucket_not_scanned_is_manual(self):
        create_bucket()
        with mock.patch(
            "prowler.providers.aws.services.s3.s3_service.S3._get_pre2023_unencrypted_object",
            new=lambda self, bucket: None,
        ):
            findings, _ = run_enabled()
        assert len(findings) == 1
        assert findings[0].status == "MANUAL"
        assert "the bucket was not scanned" in findings[0].status_extended
