from unittest import mock

import pytest

from prowler.providers.gcp.services.cloudsql.cloudsql_service import Instance
from tests.providers.gcp.gcp_fixtures import (
    GCP_EU1_LOCATION,
    GCP_PROJECT_ID,
    set_mocked_gcp_provider,
)

CHECK_MODULE = (
    "prowler.providers.gcp.services.cloudsql."
    "cloudsql_instance_iam_database_authentication_enabled."
    "cloudsql_instance_iam_database_authentication_enabled"
)


@pytest.fixture
def run_check():
    """Run the check with mocked Cloud SQL instances."""
    cloudsql_client = mock.MagicMock()
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_gcp_provider(),
        ),
        mock.patch(f"{CHECK_MODULE}.cloudsql_client", new=cloudsql_client),
    ):
        from prowler.providers.gcp.services.cloudsql.cloudsql_instance_iam_database_authentication_enabled.cloudsql_instance_iam_database_authentication_enabled import (
            cloudsql_instance_iam_database_authentication_enabled,
        )

        def execute(instances: list[Instance]):
            cloudsql_client.instances = instances
            return cloudsql_instance_iam_database_authentication_enabled().execute()

        yield execute


def make_instance(
    version: str, flags: list, instance_type: str = "CLOUD_SQL_INSTANCE"
) -> Instance:
    """Build a Cloud SQL instance for the given engine and flags."""
    return Instance(
        name="instance1",
        version=version,
        ip_addresses=[],
        region=GCP_EU1_LOCATION,
        public_ip=False,
        require_ssl=True,
        ssl_mode="ENCRYPTED_ONLY",
        automated_backups=True,
        authorized_networks=[],
        flags=flags,
        instance_type=instance_type,
        project_id=GCP_PROJECT_ID,
    )


@pytest.mark.parametrize(
    ("version", "flag_name", "other_flag_name"),
    [
        ("POSTGRES_15", "cloudsql.iam_authentication", "cloudsql_iam_authentication"),
        ("MYSQL_8_0", "cloudsql_iam_authentication", "cloudsql.iam_authentication"),
    ],
)
@pytest.mark.parametrize(
    ("value", "expected_status"), [("on", "PASS"), ("off", "FAIL"), (None, "FAIL")]
)
def test_iam_database_authentication(
    run_check, version, flag_name, other_flag_name, value, expected_status
):
    flags = [{"name": other_flag_name, "value": "on"}]
    if value is not None:
        flags.append({"name": flag_name, "value": value})

    (finding,) = run_check([make_instance(version, flags)])

    assert finding.status == expected_status
    expected_phrase = "has" if expected_status == "PASS" else "does not have"
    assert finding.status_extended == (
        f"Cloud SQL instance instance1 {expected_phrase} '{flag_name}' set to 'on'."
    )
    assert finding.resource_id == "instance1"
    assert finding.location == GCP_EU1_LOCATION
    assert finding.project_id == GCP_PROJECT_ID


def test_no_applicable_instances(run_check):
    assert run_check([]) == []
    assert (
        run_check(
            [
                make_instance("SQLSERVER_2019_STANDARD", []),
                make_instance("MYSQL_5_6", []),
                make_instance("MYSQL_8_0", [], "ON_PREMISES_INSTANCE"),
            ]
        )
        == []
    )
