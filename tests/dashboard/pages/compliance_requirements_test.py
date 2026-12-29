from unittest.mock import patch

import pandas as pd
import pytest
from dash import html

from dashboard.compliance import ens_rd2022_aws
from dashboard.pages import compliance

ENS = "ENS_RD2022 - AWS"
ACCOUNT_A = "123456789012"
ACCOUNT_B = "210987654321"


def _row(requirement, account=ACCOUNT_A, region="eu-west-1", date="2026-01-15 10:00"):
    return {
        "ACCOUNTID": account,
        "REGION": region,
        "ASSESSMENTDATE": f"{date}:00",
        "REQUIREMENTS_ID": requirement,
        "REQUIREMENTS_DESCRIPTION": f"Description of {requirement}",
        "REQUIREMENTS_ATTRIBUTES_CATEGORIA": "operacional",
        "STATUS": "FAIL",
        "STATUSEXTENDED": "Not compliant",
        "RESOURCEID": "resource",
        "CHECKID": "check",
        "MUTED": "False",
    }


def _manual_row(requirement, date="2026-01-15 10:00"):
    return {
        **_row(requirement, account="", region="", date=date),
        "STATUS": "MANUAL",
        "STATUSEXTENDED": "Manual check",
        "RESOURCEID": "manual_check",
        "CHECKID": "manual",
    }


@pytest.fixture
def render(tmp_path, monkeypatch):
    """Run the dashboard callback and return its outputs and the table's data."""

    def _render(rows, accounts=("All",), regions=("All",)):
        path = tmp_path / "output_ens_rd2022_aws.csv"
        pd.DataFrame(rows).to_csv(path, sep=";", index=False)
        monkeypatch.setattr(compliance, "csv_files", [str(path)])
        display_data = getattr(
            compliance.display_data, "__wrapped__", compliance.display_data
        )
        with (
            patch.object(
                ens_rd2022_aws, "get_table", return_value=html.Div()
            ) as get_table,
            patch.object(compliance, "get_pie", wraps=compliance.get_pie) as pie,
        ):
            outputs = display_data(ENS, list(accounts), list(regions), None)
        counts = pie.call_args.args[0].set_index("STATUS")["counts"].to_dict()
        return outputs, get_table.call_args.args[0], counts

    return _render


class TestRequirementsInTheTable:
    def test_finding_is_shown_in_each_of_its_requirements(self, render):
        _, table, counts = render([_row("req1"), _row("req2")])

        assert list(table["REQUIREMENTS_ID"]) == ["req1", "req2"]
        assert counts == {"FAIL": 1}

    def test_every_manual_requirement_is_shown(self, render):
        _, table, _ = render([_row("req1"), _manual_row("req2"), _manual_row("req3")])

        assert list(table["REQUIREMENTS_ID"]) == ["req1", "req2", "req3"]


class TestManualRequirementsWithFilters:
    @pytest.mark.parametrize(
        "accounts, regions",
        [
            ([ACCOUNT_A], ["All"]),
            (["All"], ["eu-west-1"]),
            ([ACCOUNT_A], ["eu-west-1"]),
        ],
    )
    def test_manual_requirements_are_kept(self, render, accounts, regions):
        outputs, table, _ = render(
            [
                _row("req1"),
                _row("req2", account=ACCOUNT_B, region="us-east-1"),
                _manual_row("req3"),
            ],
            accounts,
            regions,
        )

        assert list(table["REQUIREMENTS_ID"]) == ["req1", "req3"]
        assert "nan" not in outputs[4] + outputs[6]

    def test_manual_requirements_of_another_scan_are_dropped(self, render):
        """A later scan of another account must not change the selected date."""
        later = "2026-01-16 10:00"
        outputs, table, _ = render(
            [
                _row("req1"),
                _manual_row("req2"),
                _row("req1", account=ACCOUNT_B, date=later),
                _manual_row("req2", date=later),
            ],
            [ACCOUNT_A],
        )

        assert outputs[7] == "2026-01-15"
        assert outputs[8] == ["2026-01-15"]
        assert list(table["REQUIREMENTS_ID"]) == ["req1", "req2"]

    def test_findings_without_region_are_not_kept(self, render):
        _, table, _ = render(
            [_row("req1"), _row("req2", region="")], ["All"], ["eu-west-1"]
        )

        assert list(table["REQUIREMENTS_ID"]) == ["req1"]
