"""GCP Certificate Manager check: fail when the CA chain contains a P-256 CA.

Why: browsers/OS trust programs will reject publicly trusted chains with an
ECDSA P-256 CA from 2027-03-15 (Windows roots 2027-02-23, Apple issuance
2027-01-15). Leaf-key checks cannot detect this; the CA chain must be
evaluated.

The Certificate Manager API exposes ``pemCertificate`` as the PEM-encoded
certificate chain (leaf first, followed by intermediates) for both managed
and self-managed certificates. Certificates with an ``issuanceConfig``
(private PKI) are out of scope. Private keys are never requested.
"""

from prowler.lib.check.models import Check, Check_Report_GCP
from prowler.lib.crypto.certificate_chain import evaluate_chain
from prowler.providers.gcp.services.certificatemanager.certificatemanager_client import (
    certificatemanager_client,
)


class certificatemanager_certificates_with_p256_ca_chain(Check):
    def execute(self):
        findings = []
        for certificate in certificatemanager_client.certificates:
            report = Check_Report_GCP(
                metadata=self.metadata(), resource=certificate, resource_id=certificate.name
            )
            if getattr(certificate, "issuance_config", ""):
                report.status = "MANUAL"
                report.status_extended = (
                    f"Certificate Manager certificate {certificate.name} uses "
                    "a private PKI issuance config and is out of scope for "
                    "the public P-256 CA distrust."
                )
                findings.append(report)
                continue

            pem_chain = getattr(certificate, "pem_certificate", "")
            verdict = evaluate_chain(pem_chain, "")
            report.status = verdict.status
            report.status_extended = (
                f"Certificate Manager certificate {certificate.name}: "
                f"{verdict.reason}"
            )
            if not report.status_extended.endswith("."):
                report.status_extended += "."
            findings.append(report)
        return findings
