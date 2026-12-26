from types import SimpleNamespace

from prowler.lib.outputs.compliance.generic.generic_table import (
    get_generic_compliance_table,
)


def _print_table(framework_key: str, compliance: SimpleNamespace) -> None:
    check_id = "s3_bucket_public_access"
    findings = [
        SimpleNamespace(
            check_metadata=SimpleNamespace(CheckID=check_id),
            status=status,
            muted=False,
        )
        for status in ("PASS", "FAIL")
    ]
    get_generic_compliance_table(
        findings,
        {check_id: SimpleNamespace(Compliance=[compliance])},
        framework_key,
        "output",
        "/tmp",
        compliance_overview=False,
    )


def _compliance(framework: str, version: str) -> SimpleNamespace:
    return SimpleNamespace(
        Framework=framework,
        Version=version,
        Provider="AWS",
        Requirements=[SimpleNamespace(Id="1", ConfigRequirements=None)],
    )


class TestGenericComplianceTable:
    def test_framework_without_version_in_its_file_name(self, capsys):
        _print_table(
            "aws_ai_security_framework_aws",
            _compliance("AWS-AI-Security-Framework", "1.0"),
        )

        output = capsys.readouterr().out
        assert "AWS_AI_SECURITY_FRAMEWORK_AWS" in output
        assert "50.0% (1) FAIL" in output
        assert "50.0% (1) PASS" in output

    def test_framework_with_version_in_its_file_name(self, capsys):
        _print_table("pci_4.0_aws", _compliance("PCI", "4.0"))

        assert "50.0% (1) FAIL" in capsys.readouterr().out

    def test_other_version_of_the_framework_is_ignored(self, capsys):
        _print_table("pci_4.0_aws", _compliance("PCI", "3.2.1"))

        assert capsys.readouterr().out == ""
