from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.ssm.ssm_client import ssm_client


class ssm_account_document_block_public_sharing_enabled(Check):
    """Check whether the account blocks new public sharing of SSM documents."""

    def execute(self) -> list[Check_Report_AWS]:
        """Return one finding per evaluated AWS Region."""
        findings = []
        for setting in ssm_client.get_document_public_sharing_settings():
            report = Check_Report_AWS(metadata=self.metadata(), resource=setting)
            if setting.setting_value == "Disable":
                report.status = "PASS"
                block_state = "enabled"
            else:
                report.status = "FAIL"
                block_state = "disabled"

            report.status_extended = f"SSM document block public sharing is {block_state} in {setting.region}."
            findings.append(report)

        return findings
