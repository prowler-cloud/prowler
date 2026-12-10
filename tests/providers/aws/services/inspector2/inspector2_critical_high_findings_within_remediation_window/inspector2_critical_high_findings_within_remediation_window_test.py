from datetime import datetime, timedelta, timezone
from unittest import mock

from prowler.providers.aws.services.inspector2.inspector2_service import (
    Finding,
    Inspector,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    set_mocked_aws_provider,
)

INSPECTOR_ARN = (
    f"arn:aws:inspector2:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:inspector2"
)
FINDING_ARN = f"arn:aws:inspector2:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:finding/0e436649379db5f327e3cf5bb4421d76"
CHECK_MODULE = "prowler.providers.aws.services.inspector2.inspector2_critical_high_findings_within_remediation_window.inspector2_critical_high_findings_within_remediation_window"


def build_inspector(window_findings=None, status="ENABLED"):
    return Inspector(
        id="Inspector2",
        arn=INSPECTOR_ARN,
        region=AWS_REGION_EU_WEST_1,
        status=status,
        ec2_status="ENABLED",
        ecr_status="ENABLED",
        lambda_status="ENABLED",
        lambda_code_status="ENABLED",
        oldest_remediation_window_findings=window_findings,
    )


def build_finding(age_days, severity="CRITICAL"):
    return Finding(
        arn=FINDING_ARN,
        type="PACKAGE_VULNERABILITY",
        severity=severity,
        first_observed_at=datetime.now(timezone.utc)
        - timedelta(days=age_days, hours=1),
        vulnerability_id="CVE-2022-40897",
        resource_ids=["i-0123456789abcdef0"],
    )


def execute_check(inspectors, audit_config=None):
    inspector2_client = mock.MagicMock()
    inspector2_client.inspectors = inspectors
    inspector2_client.audit_config = audit_config or {}
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_aws_provider([AWS_REGION_EU_WEST_1]),
        ),
        mock.patch(f"{CHECK_MODULE}.inspector2_client", new=inspector2_client),
    ):
        from prowler.providers.aws.services.inspector2.inspector2_critical_high_findings_within_remediation_window.inspector2_critical_high_findings_within_remediation_window import (
            inspector2_critical_high_findings_within_remediation_window,
        )

        return inspector2_critical_high_findings_within_remediation_window().execute()


class Test_inspector2_critical_high_findings_within_remediation_window:
    def test_no_resources(self):
        assert execute_check([]) == []

    def test_inspector_disabled(self):
        assert (
            execute_check([build_inspector(window_findings=[], status="DISABLED")])
            == []
        )

    def test_no_critical_or_high_findings(self):
        result = execute_check([build_inspector(window_findings=[])])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Inspector2 has no active CRITICAL, HIGH findings in region {AWS_REGION_EU_WEST_1} first observed more than 14 days ago."
        )
        assert result[0].resource_id == "Inspector2"
        assert result[0].resource_arn == INSPECTOR_ARN
        assert result[0].region == AWS_REGION_EU_WEST_1

    def test_recent_critical_finding(self):
        result = execute_check([build_inspector(window_findings=[build_finding(3)])])

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_finding_just_over_window(self):
        result = execute_check(
            [build_inspector(window_findings=[build_finding(14, "HIGH")])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_stale_critical_finding(self):
        result = execute_check([build_inspector(window_findings=[build_finding(45)])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Inspector2 has active CRITICAL, HIGH findings in region {AWS_REGION_EU_WEST_1} not remediated within 14 days, the oldest (CRITICAL) first observed 45 days ago."
        )

    def test_custom_window_and_severities(self):
        result = execute_check(
            [build_inspector(window_findings=[build_finding(20)])],
            audit_config={
                "inspector2_remediation_window_days": 30,
                "inspector2_remediation_window_severities": ["CRITICAL"],
            },
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Inspector2 has no active CRITICAL findings in region {AWS_REGION_EU_WEST_1} first observed more than 30 days ago."
        )

    def test_finding_without_first_observed_date(self):
        finding = build_finding(45)
        finding.first_observed_at = None
        result = execute_check([build_inspector(window_findings=[finding])])

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_findings_not_retrieved(self):
        result = execute_check([build_inspector(window_findings=None)])

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert (
            result[0].status_extended
            == f"Inspector2 findings could not be retrieved in region {AWS_REGION_EU_WEST_1}; verify the inspector2:ListFindings permission."
        )
