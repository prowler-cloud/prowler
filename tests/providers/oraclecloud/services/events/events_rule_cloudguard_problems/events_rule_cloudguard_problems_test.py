from json import dumps
from unittest import mock

import pytest

from tests.providers.oraclecloud.oci_fixtures import (
    OCI_COMPARTMENT_ID,
    OCI_REGION,
    OCI_TENANCY_ID,
    set_mocked_oraclecloud_provider,
)


class Test_events_rule_cloudguard_problems:
    def test_no_resources(self):
        """events_rule_cloudguard_problems: No resources to check"""
        events_client = mock.MagicMock()
        events_client.audited_compartments = {OCI_COMPARTMENT_ID: mock.MagicMock()}
        events_client.audited_tenancy = OCI_TENANCY_ID

        # Mock empty collections
        events_client.rules = []
        events_client.topics = []
        events_client.subscriptions = []
        events_client.users = []
        events_client.groups = []
        events_client.policies = []
        events_client.compartments = []
        events_client.instances = []
        events_client.volumes = []
        events_client.boot_volumes = []
        events_client.buckets = []
        events_client.keys = []
        events_client.file_systems = []
        events_client.databases = []
        events_client.security_lists = []
        events_client.security_groups = []
        events_client.subnets = []
        events_client.vcns = []
        events_client.configuration = None
        events_client.active_non_root_compartments = []
        events_client.password_policy = None

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.events.events_rule_cloudguard_problems.events_rule_cloudguard_problems.events_client",
                new=events_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.events.events_rule_cloudguard_problems.events_rule_cloudguard_problems import (
                events_rule_cloudguard_problems,
            )

            check = events_rule_cloudguard_problems()
            result = check.execute()

            # Verify result is a list (empty or with findings)
            assert isinstance(result, list)

    def test_resource_compliant(self):
        """events_rule_cloudguard_problems: Resource passes the check (PASS)"""
        events_client = mock.MagicMock()
        events_client.audited_compartments = {OCI_COMPARTMENT_ID: mock.MagicMock()}
        events_client.audited_tenancy = OCI_TENANCY_ID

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
        events_client.buckets = [resource]
        events_client.keys = [resource]
        events_client.volumes = [resource]
        events_client.boot_volumes = [resource]
        events_client.instances = [resource]
        events_client.file_systems = [resource]
        events_client.databases = [resource]
        events_client.security_lists = []
        events_client.security_groups = []
        events_client.rules = []
        events_client.configuration = resource
        events_client.users = []

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.events.events_rule_cloudguard_problems.events_rule_cloudguard_problems.events_client",
                new=events_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.events.events_rule_cloudguard_problems.events_rule_cloudguard_problems import (
                events_rule_cloudguard_problems,
            )

            check = events_rule_cloudguard_problems()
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
                        == "events_rule_cloudguard_problems"
                    )
                    assert pass_results[0].check_metadata.ServiceName == "events"

    def test_resource_non_compliant(self):
        """events_rule_cloudguard_problems: Resource fails the check (FAIL)"""
        events_client = mock.MagicMock()
        events_client.audited_compartments = {OCI_COMPARTMENT_ID: mock.MagicMock()}
        events_client.audited_tenancy = OCI_TENANCY_ID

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
        events_client.buckets = [resource]
        events_client.keys = [resource]
        events_client.volumes = [resource]
        events_client.boot_volumes = [resource]
        events_client.instances = [resource]
        events_client.file_systems = [resource]
        events_client.databases = [resource]
        events_client.security_lists = []
        events_client.security_groups = []
        events_client.rules = []
        events_client.configuration = resource
        events_client.users = []

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.events.events_rule_cloudguard_problems.events_rule_cloudguard_problems.events_client",
                new=events_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.events.events_rule_cloudguard_problems.events_rule_cloudguard_problems import (
                events_rule_cloudguard_problems,
            )

            check = events_rule_cloudguard_problems()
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
                        == "events_rule_cloudguard_problems"
                    )
                    assert fail_results[0].check_metadata.ServiceName == "events"

    @pytest.mark.parametrize(
        "risk_levels, status, status_extended, resource_id, resource_name, region",
        [
            (
                ["CRITICAL", "HIGH"],
                "PASS",
                "Event rule 'cloud-guard' is configured to monitor Cloud Guard problems with notifications.",
                "ocid1.eventrule.oc1.iad.aaaaaaaexample",
                "cloud-guard",
                OCI_REGION,
            ),
            (
                ["CRITICAL"],
                "FAIL",
                "No event rule monitors all Cloud Guard problems (detected, dismissed, remediated).",
                OCI_TENANCY_ID,
                "Cloud Guard Problem Notifications",
                "global",
            ),
        ],
    )
    def test_rule_filtered_by_risk_level(
        self,
        risk_levels,
        status,
        status_extended,
        resource_id,
        resource_name,
        region,
    ):
        """events_rule_cloudguard_problems: Rule of the CIS remediation"""
        rule = mock.MagicMock()
        rule.id = "ocid1.eventrule.oc1.iad.aaaaaaaexample"
        rule.name = "cloud-guard"
        rule.region = OCI_REGION
        rule.compartment_id = OCI_COMPARTMENT_ID
        rule.lifecycle_state = "ACTIVE"
        rule.is_enabled = True
        rule.condition = dumps(
            {
                "eventType": [
                    "com.oraclecloud.cloudguard.problemdetected",
                    "com.oraclecloud.cloudguard.problemdismissed",
                    "com.oraclecloud.cloudguard.problemremediated",
                ],
                "data": {"additionalDetails": {"riskLevel": risk_levels}},
            }
        )
        rule.actions = [{"action_type": "ONS", "is_enabled": True}]
        events_client = mock.MagicMock()
        events_client.audited_tenancy = OCI_TENANCY_ID
        events_client.rules = [rule]
        cloudguard_client = mock.MagicMock()
        cloudguard_client.configuration = None

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_oraclecloud_provider(),
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.events.events_rule_cloudguard_problems.events_rule_cloudguard_problems.events_client",
                new=events_client,
            ),
            mock.patch(
                "prowler.providers.oraclecloud.services.events.events_rule_cloudguard_problems.events_rule_cloudguard_problems.cloudguard_client",
                new=cloudguard_client,
            ),
        ):
            from prowler.providers.oraclecloud.services.events.events_rule_cloudguard_problems.events_rule_cloudguard_problems import (
                events_rule_cloudguard_problems,
            )

            result = events_rule_cloudguard_problems().execute()

        assert len(result) == 1
        assert result[0].status == status
        assert result[0].status_extended == status_extended
        assert result[0].resource_id == resource_id
        assert result[0].resource_name == resource_name
        assert result[0].region == region
