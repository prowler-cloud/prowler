from datetime import datetime
from unittest import mock

from prowler.providers.aws.services.sagemaker.sagemaker_service import (
    ModelPackageGroup,
    ModelRegistry,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    set_mocked_aws_provider,
)

CHECK_MODULE = "prowler.providers.aws.services.sagemaker.sagemaker_model_package_manual_approval_required.sagemaker_model_package_manual_approval_required"

group_name = "test-model-package-group"
group_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:model-package-group/{group_name}"
package_name = "test-model-package"
package_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:model-package/{package_name}/1"
registry_arn = (
    f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:model-registry"
)
created_at = datetime(2026, 1, 1, 10, 0, 0)
approved_at = datetime(2026, 1, 2, 9, 30, 0)
pipeline_principal = f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:role/ml-pipeline"
approver_principal = f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:role/ml-approver"


def make_group(**kwargs):
    defaults = {
        "name": group_name,
        "arn": group_arn,
        "region": AWS_REGION_EU_WEST_1,
        "latest_model_package_name": package_name,
        "latest_model_package_arn": package_arn,
        "latest_model_package_version": 1,
        "latest_model_creation_time": created_at,
        "latest_model_created_by": pipeline_principal,
        "latest_model_last_modified_by": pipeline_principal,
    }
    defaults.update(kwargs)
    return ModelPackageGroup(**defaults)


def run_check(model_package_groups):
    sagemaker_client = mock.MagicMock()
    sagemaker_client.sagemaker_model_registries = [
        ModelRegistry(
            name="SageMaker Model Registry",
            arn=registry_arn,
            region=AWS_REGION_EU_WEST_1,
            has_groups=bool(model_package_groups),
            model_package_groups=model_package_groups,
        )
    ]

    aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(f"{CHECK_MODULE}.sagemaker_client", sagemaker_client),
    ):
        from prowler.providers.aws.services.sagemaker.sagemaker_model_package_manual_approval_required.sagemaker_model_package_manual_approval_required import (
            sagemaker_model_package_manual_approval_required,
        )

        return sagemaker_model_package_manual_approval_required().execute()


class Test_sagemaker_model_package_manual_approval_required:
    def test_no_model_package_groups(self):
        assert run_check([]) == []

    def test_group_without_model_packages_is_not_reported(self):
        group = make_group(
            latest_model_package_name=None,
            latest_model_package_arn=None,
            latest_model_package_version=None,
            latest_model_creation_time=None,
        )

        assert run_check([group]) == []

    def test_list_failure_reports_manual(self):
        result = run_check([make_group(list_failed=True)])

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert (
            result[0].status_extended
            == f"Model package versions for SageMaker Model Package Group {group_name} could not be listed; verify the approval workflow manually."
        )
        assert result[0].resource_id == group_name
        assert result[0].resource_arn == group_arn
        assert result[0].region == AWS_REGION_EU_WEST_1

    def test_pending_manual_approval_passes(self):
        result = run_check(
            [
                make_group(
                    latest_model_approval_status="PendingManualApproval",
                    latest_model_last_modified_time=created_at,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"SageMaker model package version 1 in group {group_name} is pending manual approval."
        )

    def test_approved_at_registration_fails(self):
        result = run_check(
            [
                make_group(
                    latest_model_approval_status="Approved",
                    latest_model_last_modified_time=created_at,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"SageMaker model package version 1 in group {group_name} was approved at registration without a pending manual-approval stage."
        )

    def test_approved_after_registration_passes(self):
        result = run_check(
            [
                make_group(
                    latest_model_approval_status="Approved",
                    latest_model_last_modified_time=approved_at,
                    latest_model_last_modified_by=approver_principal,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"SageMaker model package version 1 in group {group_name} was approved after registration by an explicit decision."
        )

    def test_approved_with_later_timestamp_but_same_principal_fails(self):
        result = run_check(
            [
                make_group(
                    latest_model_approval_status="Approved",
                    latest_model_last_modified_time=approved_at,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_approved_with_approval_description_passes(self):
        result = run_check(
            [
                make_group(
                    latest_model_approval_status="Approved",
                    latest_model_approval_description="Reviewed by the ML platform team",
                    latest_model_last_modified_time=created_at,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_approved_with_unreadable_history_reports_manual(self):
        result = run_check(
            [
                make_group(
                    latest_model_approval_status="Approved",
                    describe_failed=True,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert (
            result[0].status_extended
            == f"SageMaker model package version 1 in group {group_name} is approved, but its approval history could not be read; verify it manually."
        )

    def test_approved_without_evidence_fields_reports_manual(self):
        result = run_check(
            [
                make_group(
                    latest_model_approval_status="Approved",
                    latest_model_creation_time=None,
                    latest_model_created_by=None,
                    latest_model_last_modified_by=None,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"

    def test_rejected_passes(self):
        result = run_check(
            [
                make_group(
                    latest_model_approval_status="Rejected",
                    latest_model_last_modified_time=approved_at,
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"SageMaker model package version 1 in group {group_name} was rejected and is not approved for deployment."
        )

    def test_missing_approval_status_reports_manual(self):
        result = run_check([make_group()])

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert (
            result[0].status_extended
            == f"SageMaker model package version 1 in group {group_name} has no readable approval status; verify it manually."
        )

    def test_unknown_approval_status_reports_manual(self):
        result = run_check(
            [make_group(latest_model_approval_status="SomeFutureStatus")]
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert (
            "unrecognized approval status SomeFutureStatus" in result[0].status_extended
        )

    def test_each_group_is_evaluated_independently(self):
        second_group_name = "second-model-package-group"
        second_group_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:model-package-group/{second_group_name}"

        result = run_check(
            [
                make_group(
                    latest_model_approval_status="PendingManualApproval",
                ),
                make_group(
                    name=second_group_name,
                    arn=second_group_arn,
                    latest_model_approval_status="Approved",
                    latest_model_last_modified_time=created_at,
                ),
            ]
        )

        assert len(result) == 2
        assert result[0].resource_id == group_name
        assert result[0].status == "PASS"
        assert result[1].resource_id == second_group_name
        assert result[1].status == "FAIL"
