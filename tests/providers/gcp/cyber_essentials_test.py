from prowler.lib.check.checks_loader import load_checks_to_execute
from prowler.lib.check.compliance_models import get_bulk_compliance_frameworks_universal


def test_cyber_essentials_selects_only_gcp_checks():
    frameworks = get_bulk_compliance_frameworks_universal("gcp")
    selected = load_checks_to_execute(
        provider="gcp",
        compliance_frameworks=["cyber_essentials_3.3"],
        universal_frameworks=frameworks,
    )

    assert selected == {
        "bigquery_dataset_public_access",
        "cloudfunction_function_not_publicly_accessible",
        "cloudsql_instance_public_access",
        "cloudstorage_bucket_public_access",
        "compute_firewall_rdp_access_from_the_internet_allowed",
        "compute_firewall_ssh_access_from_the_internet_allowed",
        "compute_project_os_login_2fa_enabled",
        "compute_project_os_login_enabled",
        "kms_key_not_publicly_accessible",
        "secretmanager_secret_not_publicly_accessible",
    }
