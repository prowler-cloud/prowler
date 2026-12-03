from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.acmpca.acmpca_client import acmpca_client
from prowler.providers.aws.services.acmpca.acmpca_service import (
    ACMPCA_INACTIVE_STATUSES,
)


class acmpca_certificate_authority_revocation_enabled(Check):
    """Verify that every AWS Private CA has certificate revocation enabled.

    A Private CA PASSES when it publishes revocation status through a
    certificate revocation list (CRL), the Online Certificate Status
    Protocol (OCSP), or both. CAs in short-lived certificate mode PASS
    because their certificates are valid for at most seven days, which
    limits exposure without a revocation mechanism. Deleted, expired and
    failed CAs are skipped because they cannot issue certificates.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check against AWS Private CAs.

        Returns:
            A list of reports with the revocation status of each CA that can
            issue certificates.
        """

        findings = []
        for ca in acmpca_client.certificate_authorities.values():
            if ca.status in ACMPCA_INACTIVE_STATUSES:
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=ca)
            mechanisms = []
            if ca.crl_enabled:
                mechanisms.append("CRL")
            if ca.ocsp_enabled:
                mechanisms.append("OCSP")

            if mechanisms:
                report.status = "PASS"
                report.status_extended = (
                    f"AWS Private CA {ca.id} has certificate revocation enabled "
                    f"using {' and '.join(mechanisms)}."
                )
            elif ca.usage_mode == "SHORT_LIVED_CERTIFICATE":
                report.status = "PASS"
                report.status_extended = (
                    f"AWS Private CA {ca.id} has no revocation mechanism enabled, "
                    "but it issues short-lived certificates that are valid for "
                    "at most seven days."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"AWS Private CA {ca.id} has no certificate revocation "
                    "mechanism (CRL or OCSP) enabled."
                )
            findings.append(report)

        return findings
