from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.sagemaker.sagemaker_client import sagemaker_client


def _has_explicit_decision(model_package_group) -> bool:
    """Return True when the newest model package version shows a decision.

    The SageMaker API exposes no approval history. A recorded approval
    description is direct evidence of one, and so is a last modifier that
    differs from the registering principal: an approval issued as part of
    registration keeps the creator as the modifier, while a later decision
    comes from the approver. Timestamps alone are not used because package
    status transitions also update LastModifiedTime.

    Args:
        model_package_group: ModelPackageGroup with the latest version fields.

    Returns:
        True when a separate approval decision can be evidenced.
    """
    if model_package_group.latest_model_approval_description:
        return True
    created_by = model_package_group.latest_model_created_by
    last_modified_by = model_package_group.latest_model_last_modified_by
    return bool(created_by and last_modified_by and created_by != last_modified_by)


class sagemaker_model_package_manual_approval_required(Check):
    """SageMaker model package groups require manual approval of their latest version.

    PASS when the newest version is pending manual approval, was approved
    after registration, or was rejected.
    FAIL when the newest version was approved at registration, with no
    pending manual-approval stage.
    MANUAL when the approval state of the newest version could not be read.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check logic.

        Returns:
            One report per Model Package Group whose latest version has an
            approval state to evaluate.
        """
        findings = []
        for registry in sagemaker_client.sagemaker_model_registries:
            for model_package_group in registry.model_package_groups:
                if model_package_group.list_failed:
                    report = Check_Report_AWS(
                        metadata=self.metadata(), resource=model_package_group
                    )
                    report.status = "MANUAL"
                    report.status_extended = f"Model package versions for SageMaker Model Package Group {model_package_group.name} could not be listed; verify the approval workflow manually."
                    findings.append(report)
                    continue

                if not (
                    model_package_group.latest_model_package_name
                    or model_package_group.latest_model_package_arn
                ):
                    # The group has no model package versions to evaluate.
                    continue

                report = Check_Report_AWS(
                    metadata=self.metadata(), resource=model_package_group
                )
                version = model_package_group.latest_model_package_version
                version_label = (
                    f"version {version}" if version is not None else "latest version"
                )
                approval_status = model_package_group.latest_model_approval_status

                if approval_status is None:
                    report.status = "MANUAL"
                    report.status_extended = f"SageMaker model package {version_label} in group {model_package_group.name} has no readable approval status; verify it manually."
                elif approval_status == "PendingManualApproval":
                    report.status = "PASS"
                    report.status_extended = f"SageMaker model package {version_label} in group {model_package_group.name} is pending manual approval."
                elif approval_status == "Approved":
                    if model_package_group.describe_failed or not (
                        model_package_group.latest_model_approval_description
                        or (
                            model_package_group.latest_model_created_by
                            and model_package_group.latest_model_last_modified_by
                        )
                    ):
                        report.status = "MANUAL"
                        report.status_extended = f"SageMaker model package {version_label} in group {model_package_group.name} is approved, but its approval history could not be read; verify it manually."
                    elif _has_explicit_decision(model_package_group):
                        report.status = "PASS"
                        report.status_extended = f"SageMaker model package {version_label} in group {model_package_group.name} was approved after registration by an explicit decision."
                    else:
                        report.status = "FAIL"
                        report.status_extended = f"SageMaker model package {version_label} in group {model_package_group.name} was approved at registration without a pending manual-approval stage."
                elif approval_status == "Rejected":
                    report.status = "PASS"
                    report.status_extended = f"SageMaker model package {version_label} in group {model_package_group.name} was rejected and is not approved for deployment."
                else:
                    report.status = "MANUAL"
                    report.status_extended = f"SageMaker model package {version_label} in group {model_package_group.name} has an unrecognized approval status {approval_status}; verify it manually."
                findings.append(report)
        return findings
