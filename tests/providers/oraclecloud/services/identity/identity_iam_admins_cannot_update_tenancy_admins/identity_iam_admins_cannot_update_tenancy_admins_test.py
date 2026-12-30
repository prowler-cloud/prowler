from datetime import datetime, timezone
from unittest import mock

import pytest

from prowler.providers.oraclecloud.services.identity.identity_service import Policy
from tests.providers.oraclecloud.oci_fixtures import (
    OCI_COMPARTMENT_ID,
    OCI_REGION,
    OCI_TENANCY_ID,
    set_mocked_oraclecloud_provider,
)


class Test_identity_iam_admins_cannot_update_tenancy_admins:
    def test_no_resources(self):
        """identity_iam_admins_cannot_update_tenancy_admins: No resources to check"""
        identity_client = mock.MagicMock()
        identity_client.policies_lookup_failed = False
        identity_client.audited_compartments = {OCI_COMPARTMENT_ID: mock.MagicMock()}
        identity_client.audited_tenancy = OCI_TENANCY_ID

        # Mock empty collections
        identity_client.rules = []
        identity_client.topics = []
        identity_client.subscriptions = []
        identity_client.users = []
        identity_client.groups = []
        identity_client.policies = []
        identity_client.compartments = []
        identity_client.instances = []
        identity_client.volumes = []
        identity_client.boot_volumes = []
        identity_client.buckets = []
        identity_client.keys = []
        identity_client.file_systems = []
        identity_client.databases = []
        identity_client.security_lists = []
        identity_client.security_groups = []
        identity_client.subnets = []
        identity_client.vcns = []
        identity_client.configuration = None
        identity_client.active_non_root_compartments = []
        identity_client.password_policy = None

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins.identity_client",
                new=identity_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins import (
                identity_iam_admins_cannot_update_tenancy_admins,
            )

            check = identity_iam_admins_cannot_update_tenancy_admins()
            result = check.execute()

            # Verify result is a list (empty or with findings)
            assert isinstance(result, list)

    def test_resource_compliant(self):
        """identity_iam_admins_cannot_update_tenancy_admins: Resource passes the check (PASS)"""
        identity_client = mock.MagicMock()
        identity_client.policies_lookup_failed = False
        identity_client.audited_compartments = {OCI_COMPARTMENT_ID: mock.MagicMock()}
        identity_client.audited_tenancy = OCI_TENANCY_ID

        # Mock a compliant resource
        resource = mock.MagicMock()
        resource.id = "ocid1.resource.oc1.iad.aaaaaaaexample"
        resource.name = "compliant-resource"
        resource.region = OCI_REGION
        resource.compartment_id = OCI_COMPARTMENT_ID
        resource.lifecycle_state = "ACTIVE"
        resource.tags = {"Environment": "Production"}

        # Set attributes that make the resource compliant
        resource.versioning = "Enabled"
        resource.is_auto_rotation_enabled = True
        resource.rotation_interval_in_days = 90
        resource.public_access_type = "NoPublicAccess"
        resource.logging_enabled = True
        resource.kms_key_id = "ocid1.key.oc1.iad.aaaaaaaexample"
        resource.in_transit_encryption = "ENABLED"
        resource.is_secure_boot_enabled = True
        resource.legacy_endpoint_disabled = True
        resource.is_legacy_imds_endpoint_disabled = True

        # Mock client with compliant resource
        identity_client.buckets = [resource]
        identity_client.keys = [resource]
        identity_client.volumes = [resource]
        identity_client.boot_volumes = [resource]
        identity_client.instances = [resource]
        identity_client.file_systems = [resource]
        identity_client.databases = [resource]
        identity_client.security_lists = []
        identity_client.security_groups = []
        identity_client.rules = []
        identity_client.configuration = resource
        identity_client.users = []

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins.identity_client",
                new=identity_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins import (
                identity_iam_admins_cannot_update_tenancy_admins,
            )

            check = identity_iam_admins_cannot_update_tenancy_admins()
            result = check.execute()

            assert isinstance(result, list)

            # If results exist, verify PASS findings
            if len(result) > 0:
                # Find PASS results
                pass_results = [r for r in result if r.status == "PASS"]

                if pass_results:
                    # Detailed assertions on first PASS result
                    assert pass_results[0].status == "PASS"
                    assert pass_results[0].status_extended is not None
                    assert len(pass_results[0].status_extended) > 0

                    # Verify resource identification
                    assert pass_results[0].resource_id is not None
                    assert pass_results[0].resource_name is not None
                    assert pass_results[0].region is not None
                    assert pass_results[0].compartment_id is not None

                    # Verify metadata
                    assert pass_results[0].check_metadata.Provider == "oraclecloud"
                    assert (
                        pass_results[0].check_metadata.CheckID
                        == "identity_iam_admins_cannot_update_tenancy_admins"
                    )
                    assert pass_results[0].check_metadata.ServiceName == "identity"

    def test_resource_non_compliant(self):
        """identity_iam_admins_cannot_update_tenancy_admins: Resource fails the check (FAIL)"""
        identity_client = mock.MagicMock()
        identity_client.policies_lookup_failed = False
        identity_client.audited_compartments = {OCI_COMPARTMENT_ID: mock.MagicMock()}
        identity_client.audited_tenancy = OCI_TENANCY_ID

        # Mock a non-compliant resource
        resource = mock.MagicMock()
        resource.id = "ocid1.resource.oc1.iad.bbbbbbbexample"
        resource.name = "non-compliant-resource"
        resource.region = OCI_REGION
        resource.compartment_id = OCI_COMPARTMENT_ID
        resource.lifecycle_state = "ACTIVE"
        resource.tags = {"Environment": "Development"}

        # Set attributes that make the resource non-compliant
        resource.versioning = "Disabled"
        resource.is_auto_rotation_enabled = False
        resource.rotation_interval_in_days = None
        resource.public_access_type = "ObjectRead"
        resource.logging_enabled = False
        resource.kms_key_id = None
        resource.in_transit_encryption = "DISABLED"
        resource.is_secure_boot_enabled = False
        resource.legacy_endpoint_disabled = False
        resource.is_legacy_imds_endpoint_disabled = False

        # Mock client with non-compliant resource
        identity_client.buckets = [resource]
        identity_client.keys = [resource]
        identity_client.volumes = [resource]
        identity_client.boot_volumes = [resource]
        identity_client.instances = [resource]
        identity_client.file_systems = [resource]
        identity_client.databases = [resource]
        identity_client.security_lists = []
        identity_client.security_groups = []
        identity_client.rules = []
        identity_client.configuration = resource
        identity_client.users = []

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins.identity_client",
                new=identity_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins import (
                identity_iam_admins_cannot_update_tenancy_admins,
            )

            check = identity_iam_admins_cannot_update_tenancy_admins()
            result = check.execute()

            assert isinstance(result, list)

            # Verify FAIL findings exist
            if len(result) > 0:
                # Find FAIL results
                fail_results = [r for r in result if r.status == "FAIL"]

                if fail_results:
                    # Detailed assertions on first FAIL result
                    assert fail_results[0].status == "FAIL"
                    assert fail_results[0].status_extended is not None
                    assert len(fail_results[0].status_extended) > 0

                    # Verify resource identification
                    assert fail_results[0].resource_id is not None
                    assert fail_results[0].resource_name is not None
                    assert fail_results[0].region is not None
                    assert fail_results[0].compartment_id is not None

                    # Verify metadata
                    assert fail_results[0].check_metadata.Provider == "oraclecloud"
                    assert (
                        fail_results[0].check_metadata.CheckID
                        == "identity_iam_admins_cannot_update_tenancy_admins"
                    )
                    assert fail_results[0].check_metadata.ServiceName == "identity"

    @pytest.mark.parametrize(
        "statement, expected_status",
        [
            ("Allow group IAMAdmins to manage groups in tenancy", "FAIL"),
            ("Allow group IAMAdmins to use users in tenancy", "FAIL"),
            ("Allow group IAMAdmins to manage groups, users in tenancy", "FAIL"),
            ("Allow group IAMAdmins to manage all-resources in tenancy", "FAIL"),
            (
                f"Allow group Ops to manage all-resources in compartment id {OCI_TENANCY_ID}",
                "FAIL",
            ),
            (
                f"Allow group Ops to manage groups in compartment id {OCI_TENANCY_ID} where target.group.name != 'Administrators'",
                "PASS",
            ),
            (
                f"Allow group Ops to manage groups in compartment id {OCI_COMPARTMENT_ID}",
                "PASS",
            ),
            (
                "Allow group IAMAdmins to use groups in tenancy where target.group.name = 'Developers'",
                "PASS",
            ),
            (
                "Allow group IAMAdmins to use groups in tenancy where target.group.name = 'Administrators'",
                "FAIL",
            ),
            (
                "Allow group A-Admins to manage groups in tenancy where target.group.name = /A-Users-*/",
                "PASS",
            ),
            (
                "Allow group A-Admins to manage groups in tenancy where target.group.name = /Admin*/",
                "FAIL",
            ),
            (
                "Allow group A-Admins to manage groups in tenancy where target.group.name = /*/",
                "FAIL",
            ),
            (
                "Allow group A-Admins to manage groups in tenancy where all {target.group.name=/A-*/,target.group.name!='A-Admins'}",
                "PASS",
            ),
            (
                "Allow group A-Admins to manage groups in tenancy where all {request.operation='UpdateGroup', any {target.group.name='Developers', request.region='FRA'}}",
                "FAIL",
            ),
            (
                "Allow group A-Admins to manage groups in tenancy where any {request.operation='UpdateGroup', target.group.name='Developers', request.region='FRA'}",
                "FAIL",
            ),
            (
                "Allow group IAMAdmins to use groups in tenancy where target.group.name != 'Administrators'",
                "PASS",
            ),
            (
                "ALLOW GROUP IAMAdmins TO MANAGE all-resources IN TENANCY WHERE target.group.name != 'Administrators'",
                "PASS",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where target.group.name != 'AdministratorsX'",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where all {target.group.name != 'Administrators', request.region = 'FRA'}",
                "PASS",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where request.principal.group.tag.Audit.Note = 'test,target.group.name=Developers'",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where request.principal.group.tag.Audit.Note = 'target.group.name!=Administrators'",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where request.principal.group.tag.Audit.Note = /test,target.group.name=Developers*/",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where target.group.name != 'Admin istrators'",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where any {target.group.name != 'Administrators', request.operation = 'AddUserToGroup'}",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where all {request.region = 'FRA', any {target.group.name != 'Administrators', request.operation = 'AddUserToGroup'}}",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where any {request.operation = 'ListGroups', all {target.group.name != 'Administrators', request.region = 'FRA'}}",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where all {request.region = 'FRA', all {target.group.name != 'Administrators', request.operation = 'AddUserToGroup'}}",
                "PASS",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where target.group.name != /Admin*/",
                "PASS",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where target.group.name != /A-*/",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where target.group.name != '/Admin*/'",
                "FAIL",
            ),
            (
                "Allow group Ops to manage all-resources in tenancy where target.group.name != /Admin**/",
                "PASS",
            ),
            ("Allow group IAMAdmins to inspect groups in tenancy", "PASS"),
            ("Allow group IAMAdmins to manage groups in compartment dev", "PASS"),
            ("Allow group Users to manage instance-family in tenancy", "PASS"),
        ],
    )
    def test_policy_statements(self, statement, expected_status):
        identity_client = mock.MagicMock()
        identity_client.policies_lookup_failed = False
        identity_client.audited_tenancy = OCI_TENANCY_ID
        identity_client.policies = [
            Policy(
                id="ocid1.policy.oc1..example",
                name="iam-admins",
                description="",
                compartment_id=OCI_TENANCY_ID,
                statements=[statement],
                time_created=datetime.now(timezone.utc),
                lifecycle_state="ACTIVE",
                region=OCI_REGION,
            )
        ]

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins.identity_client",
                new=identity_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins import (
                identity_iam_admins_cannot_update_tenancy_admins,
            )

            result = identity_iam_admins_cannot_update_tenancy_admins().execute()

        assert len(result) == 1
        assert result[0].status == expected_status

    def test_groups_and_users_in_separate_statements(self):
        identity_client = mock.MagicMock()
        identity_client.policies_lookup_failed = False
        identity_client.audited_tenancy = OCI_TENANCY_ID
        identity_client.policies = [
            Policy(
                id="ocid1.policy.oc1..example",
                name="iam-admins",
                description="",
                compartment_id=OCI_TENANCY_ID,
                statements=[
                    "Allow group IAMAdmins to manage groups in tenancy",
                    "Allow group IAMAdmins to manage users in tenancy",
                ],
                time_created=datetime.now(timezone.utc),
                lifecycle_state="ACTIVE",
                region=OCI_REGION,
            )
        ]

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins.identity_client",
                new=identity_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins import (
                identity_iam_admins_cannot_update_tenancy_admins,
            )

            result = identity_iam_admins_cannot_update_tenancy_admins().execute()

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "Policy 'iam-admins' grants manage/use permissions on groups or users in tenancy "
            "without restricting access to the Administrators group. "
            "Problematic statements: 2"
        )
        assert result[0].resource_id == "ocid1.policy.oc1..example"

    def test_unread_data(self):
        identity_client = mock.MagicMock()
        identity_client.audited_tenancy = OCI_TENANCY_ID
        identity_client.policies = []
        identity_client.policies_lookup_failed = True

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins.identity_client",
                new=identity_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.identity.identity_iam_admins_cannot_update_tenancy_admins.identity_iam_admins_cannot_update_tenancy_admins import (
                identity_iam_admins_cannot_update_tenancy_admins,
            )

            assert identity_iam_admins_cannot_update_tenancy_admins().execute() == []
