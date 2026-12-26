from types import SimpleNamespace

import pandas as pd
import pytest

from dashboard.pages import overview


def _finding(provider, account_uid, account_name, service):
    return {
        "TIMESTAMP": pd.Timestamp("2026-01-15"),
        "ASSESSMENT_TIME": "2026-01-15",
        "ACCOUNT_UID": account_uid,
        "ACCOUNT_NAME": account_name,
        "FINDING_UID": f"{provider}-{service}",
        "PROVIDER": provider,
        "CHECK_ID": f"{provider}_check",
        "CHECK_TITLE": f"{provider} title",
        "STATUS": "FAIL",
        "STATUS_EXTENDED": "Extended",
        "MUTED": "False",
        "SEVERITY": "high",
        "SERVICE_NAME": service,
        "REGION": "global",
        "RESOURCE_UID": f"{provider}-resource",
        "RESOURCE_NAME": f"{provider}-resource",
        "RESOURCE_TAGS": "",
        "RISK": "Risk",
        "DESCRIPTION": "Description",
        "REMEDIATION_RECOMMENDATION_TEXT": "Recommendation",
        "REMEDIATION_RECOMMENDATION_URL": "https://example.com",
        "CATEGORIES": "category",
        "COMPLIANCE": "",
    }


@pytest.fixture
def filter_data(monkeypatch):
    findings = pd.DataFrame(
        [
            _finding("aws", "123456789012", "production", "iam"),
            _finding("azure", "tenant-1", "subscription-1", "storage"),
            _finding("oraclecloud", "ocid1.tenancy", "tenancy", "kms"),
            _finding("github", "acme", "acme", "repository"),
            _finding("cloudflare", "account-1", "zones", "dns"),
        ]
    )
    monkeypatch.setattr(overview, "data", findings)
    monkeypatch.setattr(overview, "csv_files", [])
    monkeypatch.setattr(overview, "ctx", SimpleNamespace(triggered_id=None))
    monkeypatch.setattr(overview, "callback_context", SimpleNamespace(triggered=[]))
    callback = getattr(overview.filter_data, "__wrapped__", overview.filter_data)

    def _filter(accounts=("All",), services=("All",), providers=("All",)):
        result = callback(
            list(accounts),
            ["All"],
            "2026-01-15",
            0,
            0,
            ["All"],
            list(services),
            list(providers),
            100,
            ["All"],
            ["All"],
            None,
            *[0] * 12,
        )
        return SimpleNamespace(
            table=str(result[3]),
            accounts=result[6],
            providers=result[22],
            services=result[23],
        )

    return _filter


class TestOverviewProviders:
    def test_findings_of_every_provider_are_listed(self, filter_data):
        result = filter_data()

        for provider in ("aws", "azure", "oraclecloud", "github", "cloudflare"):
            assert f"{provider}-resource" in result.table
            assert provider in result.providers

    def test_accounts_are_labeled_with_their_provider(self, filter_data):
        result = filter_data()

        assert set(result.accounts) == {
            "All",
            "123456789012 - AWS",
            "subscription-1 - AZURE",
            "ocid1.tenancy - OCI",
            "acme - GITHUB",
            "account-1 - CLOUDFLARE",
        }
        for account in (
            "123456789012 - AWS",
            "tenant-1 - AZURE",
            "ocid1.tenancy - OCI",
            "acme - GITHUB",
            "account-1 - CLOUDFLARE",
        ):
            assert account in result.table

    def test_services_are_labeled_with_their_provider(self, filter_data):
        assert {"repository - GITHUB", "dns - CLOUDFLARE", "kms - OCI"} <= set(
            filter_data().services
        )

    @pytest.mark.parametrize(
        "filters",
        [
            {"accounts": ["acme - GITHUB"]},
            {"services": ["repository - GITHUB"]},
            {"providers": ["github"]},
        ],
    )
    def test_findings_can_be_filtered(self, filter_data, filters):
        result = filter_data(**filters)

        assert "github-resource" in result.table
        assert "cloudflare-resource" not in result.table
        assert "aws-resource" not in result.table
