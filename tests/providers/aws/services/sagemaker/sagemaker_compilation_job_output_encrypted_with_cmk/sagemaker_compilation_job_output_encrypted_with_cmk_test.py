from unittest import mock

from prowler.providers.aws.services.sagemaker.sagemaker_service import CompilationJob
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    set_mocked_aws_provider,
)

compilation_job_name = "test-compilation-job"
compilation_job_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:compilation-job/{compilation_job_name}"
kms_key_arn = f"arn:aws:kms:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:key/1234abcd-12ab-34cd-56ef-1234567890ab"

CHECK_MODULE = "prowler.providers.aws.services.sagemaker.sagemaker_compilation_job_output_encrypted_with_cmk.sagemaker_compilation_job_output_encrypted_with_cmk"


def run_check(compilation_jobs):
    sagemaker_client = mock.MagicMock
    sagemaker_client.compilation_jobs = {job.arn: job for job in compilation_jobs}

    aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(f"{CHECK_MODULE}.sagemaker_client", sagemaker_client),
    ):
        from prowler.providers.aws.services.sagemaker.sagemaker_compilation_job_output_encrypted_with_cmk.sagemaker_compilation_job_output_encrypted_with_cmk import (
            sagemaker_compilation_job_output_encrypted_with_cmk,
        )

        return sagemaker_compilation_job_output_encrypted_with_cmk().execute()


class Test_sagemaker_compilation_job_output_encrypted_with_cmk:
    def test_no_compilation_jobs(self):
        assert run_check([]) == []

    def test_output_with_kms_key(self):
        result = run_check(
            [
                CompilationJob(
                    name=compilation_job_name,
                    arn=compilation_job_arn,
                    region=AWS_REGION_EU_WEST_1,
                    describe_succeeded=True,
                    output_kms_key_id=kms_key_arn,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"SageMaker compilation job {compilation_job_name} output is encrypted with KMS key {kms_key_arn}."
        )
        assert result[0].resource_id == compilation_job_name
        assert result[0].resource_arn == compilation_job_arn
        assert result[0].region == AWS_REGION_EU_WEST_1

    def test_output_without_kms_key(self):
        result = run_check(
            [
                CompilationJob(
                    name=compilation_job_name,
                    arn=compilation_job_arn,
                    region=AWS_REGION_EU_WEST_1,
                    describe_succeeded=True,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"SageMaker compilation job {compilation_job_name} output is not encrypted with a customer-managed KMS key."
        )
        assert result[0].resource_id == compilation_job_name
        assert result[0].resource_arn == compilation_job_arn

    def test_undescribed_compilation_job_is_not_reported(self):
        result = run_check(
            [
                CompilationJob(
                    name=compilation_job_name,
                    arn=compilation_job_arn,
                    region=AWS_REGION_EU_WEST_1,
                )
            ]
        )

        assert result == []
