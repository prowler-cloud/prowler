from unittest import mock

import pytest

from prowler.providers.aws.services.kms.kms_service import Key
from prowler.providers.aws.services.sagemaker.sagemaker_service import CompilationJob
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

compilation_job_name = "test-compilation-job"
compilation_job_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:compilation-job/{compilation_job_name}"

customer_key_id = "1234abcd-12ab-34cd-56ef-1234567890ab"
customer_key_arn = (
    f"arn:aws:kms:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:key/{customer_key_id}"
)
customer_alias = "alias/model-artifacts"
customer_alias_arn = (
    f"arn:aws:kms:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:{customer_alias}"
)

aws_managed_key_id = "0987dcba-09fe-87dc-65ba-ab0987654321"
aws_managed_key_arn = (
    f"arn:aws:kms:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:key/{aws_managed_key_id}"
)
aws_managed_alias = "alias/aws/sagemaker"

other_account = "111122223333"
cross_account_key_arn = (
    f"arn:aws:kms:{AWS_REGION_EU_WEST_1}:{other_account}:key/{customer_key_id}"
)

CHECK_MODULE = "prowler.providers.aws.services.sagemaker.sagemaker_compilation_job_output_encrypted_with_cmk.sagemaker_compilation_job_output_encrypted_with_cmk"


def kms_keys():
    return [
        Key(
            id=customer_key_id,
            arn=customer_key_arn,
            region=AWS_REGION_EU_WEST_1,
            manager="CUSTOMER",
            aliases=[customer_alias],
        ),
        Key(
            id=aws_managed_key_id,
            arn=aws_managed_key_arn,
            region=AWS_REGION_EU_WEST_1,
            manager="AWS",
            aliases=[aws_managed_alias],
        ),
    ]


def compilation_job(output_kms_key_id=None, describe_succeeded=True):
    return CompilationJob(
        name=compilation_job_name,
        arn=compilation_job_arn,
        region=AWS_REGION_EU_WEST_1,
        describe_succeeded=describe_succeeded,
        output_kms_key_id=output_kms_key_id,
    )


def run_check(compilation_jobs, keys=None):
    sagemaker_client = mock.MagicMock()
    sagemaker_client.audited_account = AWS_ACCOUNT_NUMBER
    sagemaker_client.compilation_jobs = {job.arn: job for job in compilation_jobs}

    kms_client = mock.MagicMock()
    kms_client.keys = kms_keys() if keys is None else keys

    aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(f"{CHECK_MODULE}.sagemaker_client", sagemaker_client),
        mock.patch(f"{CHECK_MODULE}.kms_client", kms_client),
    ):
        from prowler.providers.aws.services.sagemaker.sagemaker_compilation_job_output_encrypted_with_cmk.sagemaker_compilation_job_output_encrypted_with_cmk import (
            sagemaker_compilation_job_output_encrypted_with_cmk,
        )

        return sagemaker_compilation_job_output_encrypted_with_cmk().execute()


def assert_single_finding(result, status, status_extended):
    assert len(result) == 1
    assert result[0].status == status
    assert result[0].status_extended == status_extended
    assert result[0].resource_id == compilation_job_name
    assert result[0].resource_arn == compilation_job_arn
    assert result[0].region == AWS_REGION_EU_WEST_1


class Test_sagemaker_compilation_job_output_encrypted_with_cmk:
    def test_no_compilation_jobs(self):
        assert run_check([]) == []

    def test_undescribed_compilation_job_is_not_reported(self):
        assert run_check([compilation_job(describe_succeeded=False)]) == []

    def test_output_without_kms_key(self):
        assert_single_finding(
            run_check([compilation_job()]),
            "FAIL",
            f"SageMaker compilation job {compilation_job_name} output is not encrypted with a customer-managed KMS key.",
        )

    @pytest.mark.parametrize(
        "key_reference",
        [customer_key_id, customer_key_arn, customer_alias, customer_alias_arn],
        ids=["key-id", "key-arn", "alias-name", "alias-arn"],
    )
    def test_output_with_customer_managed_key(self, key_reference):
        assert_single_finding(
            run_check([compilation_job(key_reference)]),
            "PASS",
            f"SageMaker compilation job {compilation_job_name} output is encrypted with customer-managed KMS key {key_reference}.",
        )

    @pytest.mark.parametrize(
        "key_reference",
        [aws_managed_key_id, aws_managed_key_arn],
        ids=["key-id", "key-arn"],
    )
    def test_output_with_aws_managed_key_resolved_through_kms(self, key_reference):
        assert_single_finding(
            run_check([compilation_job(key_reference)]),
            "FAIL",
            f"SageMaker compilation job {compilation_job_name} output is encrypted with AWS managed KMS key {key_reference}, not a customer-managed key.",
        )

    @pytest.mark.parametrize(
        "key_reference",
        [
            "alias/aws/s3",
            aws_managed_alias,
            f"arn:aws:kms:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:alias/aws/s3",
        ],
        ids=["unlisted-alias-name", "listed-alias-name", "alias-arn"],
    )
    def test_output_with_aws_managed_alias(self, key_reference):
        # The alias/aws/ prefix is reserved for AWS managed keys, so these fail
        # even when the alias was not collected from KMS.
        assert_single_finding(
            run_check([compilation_job(key_reference)], keys=[]),
            "FAIL",
            f"SageMaker compilation job {compilation_job_name} output is encrypted with AWS managed KMS key {key_reference}, not a customer-managed key.",
        )

    def test_output_with_key_in_another_account(self):
        assert_single_finding(
            run_check([compilation_job(cross_account_key_arn)], keys=[]),
            "PASS",
            f"SageMaker compilation job {compilation_job_name} output is encrypted with customer-managed KMS key {cross_account_key_arn} from account {other_account}.",
        )

    @pytest.mark.parametrize(
        "keys",
        [
            [],
            [
                Key(
                    id=customer_key_id,
                    arn=customer_key_arn,
                    region=AWS_REGION_EU_WEST_1,
                    manager=None,
                )
            ],
            [
                Key(
                    id=customer_key_id,
                    arn=f"arn:aws:kms:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:key/{customer_key_id}",
                    region=AWS_REGION_US_EAST_1,
                    manager="CUSTOMER",
                )
            ],
        ],
        ids=["key-not-collected", "key-manager-unknown", "key-in-other-region"],
    )
    def test_output_with_unconfirmed_key_is_not_a_pass(self, keys):
        assert_single_finding(
            run_check([compilation_job(customer_key_id)], keys=keys),
            "FAIL",
            f"SageMaker compilation job {compilation_job_name} output uses KMS key {customer_key_id}, which could not be confirmed as a customer-managed key.",
        )

    def test_resource_tags(self):
        job = compilation_job(customer_key_arn)
        job.tags = [{"Key": "team", "Value": "ml"}]
        result = run_check([job])
        assert result[0].resource_tags == [{"Key": "team", "Value": "ml"}]
