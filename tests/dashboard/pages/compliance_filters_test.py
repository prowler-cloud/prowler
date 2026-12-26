import pandas as pd
import pytest

from dashboard.pages import compliance

AWS_CIS = "CIS_4.0 - AWS - Level_1"
AZURE_CIS = "CIS_4.0 - AZURE - Level_1"


def _row(provider, scope, profile="Level 1"):
    return {
        "PROVIDER": provider,
        "DESCRIPTION": "CIS",
        **scope,
        "ASSESSMENTDATE": "2026-01-15 10:00:00",
        "REQUIREMENTS_ID": "1.1",
        "REQUIREMENTS_DESCRIPTION": "Requirement",
        "REQUIREMENTS_ATTRIBUTES_SECTION": "1 IAM",
        "REQUIREMENTS_ATTRIBUTES_PROFILE": profile,
        "STATUS": "FAIL",
        "STATUSEXTENDED": "Extended",
        "RESOURCEID": "resource",
        "CHECKID": "check",
        "MUTED": "False",
    }


@pytest.fixture
def write_compliance_files(tmp_path, monkeypatch):
    def _write(files):
        paths = []
        for name, rows in files.items():
            path = tmp_path / name
            pd.DataFrame(rows).to_csv(path, sep=";", index=False)
            paths.append(str(path))
        monkeypatch.setattr(compliance, "csv_files", paths)

    return _write


@pytest.fixture
def display_data():
    return getattr(compliance.display_data, "__wrapped__", compliance.display_data)


class TestDisplayDataFilters:
    @pytest.fixture(autouse=True)
    def compliance_files(self, write_compliance_files):
        write_compliance_files(
            {
                "output_cis_4.0_aws.csv": [
                    _row("aws", {"ACCOUNTID": "123456789012", "REGION": "eu-west-1"}),
                    _row("aws", {"ACCOUNTID": "210987654321", "REGION": "us-east-1"}),
                ],
                "output_cis_4.0_azure.csv": [
                    _row("azure", {"SUBSCRIPTIONID": "sub-1", "LOCATION": "westeurope"})
                ],
            }
        )

    def test_account_of_previous_compliance_is_reset(self, display_data):
        result = display_data(AZURE_CIS, ["123456789012"], ["All"], None)

        assert len(result) == 9
        assert result[3] == ["All"]
        assert result[4] == ["sub-1", "All"]
        assert result[7] == "2026-01-15"

    def test_region_of_previous_account_is_reset(self, display_data):
        result = display_data(AWS_CIS, ["210987654321"], ["eu-west-1"], None)

        assert result[3] == ["210987654321"]
        assert result[5] == ["All"]
        assert result[6] == ["us-east-1", "All"]

    def test_available_selection_is_kept(self, display_data):
        result = display_data(
            AWS_CIS, ["All", "123456789012", "sub-1"], ["eu-west-1"], None
        )

        assert result[3] == ["123456789012"]
        assert result[4] == ["123456789012", "All"]
        assert result[5] == ["eu-west-1"]


class TestDisplayDataWithoutRows:
    def test_every_output_is_returned(self, write_compliance_files, display_data):
        write_compliance_files(
            {
                "output_cis_4.0_aws.csv": [
                    _row(
                        "aws",
                        {"ACCOUNTID": "123456789012", "REGION": "eu-west-1"},
                        profile="Level 2",
                    )
                ]
            }
        )

        result = display_data(AWS_CIS, ["All"], ["All"], None)

        assert len(result) == 9
        assert "No data found for this compliance" in str(result[0])
        assert result[8] == []
