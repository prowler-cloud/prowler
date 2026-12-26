"""AWS ACM check: fail when the CA chain contains a P-256 CA.

Why: browsers/OS trust programs will reject publicly trusted chains with an
ECDSA P-256 CA from 2027-03-15 (Windows roots 2027-02-23, Apple issuance
2027-01-15). The existing secure-key-algorithms check only inspects the
leaf key, so P-256 CA chains currently pass undetected.

Requires the ACM service client to expose, per certificate:
``certificate_pem`` and ``certificate_chain_pem`` from ``GetCertificate``,
plus ``type`` (AMAZON_ISSUED / IMPORTED / PRIVATE) to exclude ACM Private
CA certificates. New IAM permission: ``acm:GetCertificate`` (added to the
shipped additions policy and scan-role templates).
"""

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.lib.crypto.certificate_chain import evaluate_chain
from prowler.providers.aws.services.acm.acm_client import acm_client


class acm_certificates_with_p256_ca_chain(Check):
    """Check ACM certificates for a P-256 CA in their presented chain.

    ACM Private CA certificates (type ``PRIVATE``) are not publicly
    trusted and are reported MANUAL as out of scope. IMPORTED
    certificates are evaluated on the chain they present: ACM exposes no
    field that distinguishes a publicly issued import from one issued by
    an external private PKI (``CertificateAuthorityArn`` is only set for
    ACM Private CA), and the issuer name is not a reliable trust signal,
    so imports cannot be excluded deterministically.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the P-256 CA chain check over ACM certificates.

        Returns:
            One finding per in-use certificate (or every certificate when
            unused services are scanned): FAIL if the chain contains a
            P-256 CA, PASS if the chain verifies to a non-P-256 root,
            MANUAL for private-CA certificates or unverifiable chains.
        """
        findings = []
        for certificate in acm_client.certificates.values():
            if not (certificate.in_use or acm_client.provider.scan_unused_services):
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=certificate)
            if getattr(certificate, "type", "") == "PRIVATE":
                # ACM Private CA certificates are not publicly trusted and
                # are outside the browser distrust scope.
                report.status = "MANUAL"
                report.status_extended = (
                    f"ACM Certificate {certificate.id} for {certificate.name} "
                    "is issued by a private CA and is out of scope for the "
                    "public P-256 CA distrust."
                )
                findings.append(report)
                continue

            verdict = evaluate_chain(
                getattr(certificate, "certificate_pem", ""),
                getattr(certificate, "certificate_chain_pem", ""),
            )
            report.status = verdict.status
            report.status_extended = (
                f"ACM Certificate {certificate.id} for {certificate.name}: "
                f"{verdict.reason}"
            )
            if not report.status_extended.endswith("."):
                report.status_extended += "."
            findings.append(report)
        return findings
