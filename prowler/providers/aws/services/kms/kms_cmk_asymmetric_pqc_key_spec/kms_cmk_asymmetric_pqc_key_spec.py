from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.kms.kms_client import kms_client

PQC_KMS_KEY_SPECS_DEFAULT = [
    "ML_DSA_44",
    "ML_DSA_65",
    "ML_DSA_87",
    "ML_KEM_512",
    "ML_KEM_768",
    "ML_KEM_1024",
]


class kms_cmk_asymmetric_pqc_key_spec(Check):
    """Verify that enabled customer-managed asymmetric KMS keys use a post-quantum key spec.

    An enabled customer-managed key PASSES when its key spec belongs to the
    configured allowlist (ML-DSA and ML-KEM by default). Symmetric keys, HMAC
    keys, AWS managed keys, keys that are not enabled, and keys whose spec
    could not be read are skipped.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check against customer-managed KMS keys.

        Returns:
            A list of reports for enabled customer-managed asymmetric keys.
        """
        findings = []
        configured_specs = kms_client.audit_config.get("kms_pqc_key_specs")
        pqc_key_specs = (
            configured_specs
            if isinstance(configured_specs, list)
            else PQC_KMS_KEY_SPECS_DEFAULT
        )
        for key in kms_client.keys:
            if (
                key.manager != "CUSTOMER"
                or key.state != "Enabled"
                or not key.spec
                or key.spec == "SYMMETRIC_DEFAULT"
                or key.spec.startswith("HMAC_")
            ):
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=key)
            usage = key.key_usage or "<none>"
            if key.spec in pqc_key_specs:
                report.status = "PASS"
                report.status_extended = (
                    f"KMS CMK {key.id} uses post-quantum key spec {key.spec} "
                    f"for {usage}."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"KMS CMK {key.id} uses key spec {key.spec} for {usage}, "
                    "which is not post-quantum (ML-DSA or ML-KEM)."
                )
            findings.append(report)

        return findings
