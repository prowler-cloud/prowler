from importlib import import_module
from unittest.mock import MagicMock, patch

import pytest

from tests.providers.gcp.gcp_fixtures import (
    GCP_EU1_LOCATION,
    GCP_PROJECT_ID,
    set_mocked_gcp_provider,
)

LOGGING_PATH = "prowler.providers.gcp.services.logging"

CHECKS = [
    (
        "logging_log_metric_filter_and_alert_for_audit_configuration_changes_enabled",
        'protoPayload.methodName="SetIamPolicy" AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*',
    ),
    (
        "logging_log_metric_filter_and_alert_for_bucket_permission_changes_enabled",
        'resource.type="gcs_bucket" AND protoPayload.methodName="storage.setIamPermissions"',
    ),
    (
        "logging_log_metric_filter_and_alert_for_compute_configuration_changes_enabled",
        'protoPayload.serviceName="compute.googleapis.com"',
    ),
    (
        "logging_log_metric_filter_and_alert_for_custom_role_changes_enabled",
        'resource.type="iam_role" AND (protoPayload.methodName="google.iam.admin.v1.CreateRole" OR protoPayload.methodName="google.iam.admin.v1.DeleteRole" OR protoPayload.methodName="google.iam.admin.v1.UpdateRole")',
    ),
    (
        "logging_log_metric_filter_and_alert_for_project_ownership_changes_enabled",
        '(protoPayload.serviceName="cloudresourcemanager.googleapis.com") AND (ProjectOwnership OR projectOwnerInvitee) OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner") OR (protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")',
    ),
    (
        "logging_log_metric_filter_and_alert_for_sql_instance_configuration_changes_enabled",
        'protoPayload.methodName="cloudsql.instances.update"',
    ),
    (
        "logging_log_metric_filter_and_alert_for_vpc_firewall_rule_changes_enabled",
        'resource.type="gce_firewall_rule" AND (protoPayload.methodName:"compute.firewalls.patch" OR protoPayload.methodName:"compute.firewalls.insert" OR protoPayload.methodName:"compute.firewalls.delete")',
    ),
    (
        "logging_log_metric_filter_and_alert_for_vpc_network_changes_enabled",
        'resource.type="gce_network" AND (protoPayload.methodName:"compute.networks.insert" OR protoPayload.methodName:"compute.networks.patch" OR protoPayload.methodName:"compute.networks.delete" OR protoPayload.methodName:"compute.networks.removePeering" OR protoPayload.methodName:"compute.networks.addPeering")',
    ),
    (
        "logging_log_metric_filter_and_alert_for_vpc_network_route_changes_enabled",
        'resource.type="gce_route" AND (protoPayload.methodName:"compute.routes.delete" OR protoPayload.methodName:"compute.routes.insert")',
    ),
]


@pytest.mark.parametrize("check_name, metric_filter", CHECKS)
@pytest.mark.parametrize("policies_enabled", [[False], [False, True], [True, False]])
def test_log_metric_filter_needs_an_enabled_alert_policy(
    check_name, metric_filter, policies_enabled
):
    with patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=set_mocked_gcp_provider(),
    ):
        from prowler.providers.gcp.services.logging.logging_service import Metric
        from prowler.providers.gcp.services.monitoring.monitoring_service import (
            AlertPolicy,
        )

        module = import_module(f"{LOGGING_PATH}.{check_name}.{check_name}")

    logging_client = MagicMock()
    logging_client.metrics = [
        Metric(
            name="metric_name",
            type="metric_type",
            filter=metric_filter,
            project_id=GCP_PROJECT_ID,
        )
    ]
    logging_client.sinks = []
    logging_client.project_ids = [GCP_PROJECT_ID]
    logging_client.region = GCP_EU1_LOCATION

    monitoring_client = MagicMock()
    monitoring_client.alert_policies = [
        AlertPolicy(
            name=f"projects/{GCP_PROJECT_ID}/alertPolicies/{index}",
            display_name=f"alert_policy_{index}",
            enabled=enabled,
            filters=['metric.type = "logging.googleapis.com/user/metric_name"'],
            project_id=GCP_PROJECT_ID,
        )
        for index, enabled in enumerate(policies_enabled)
    ]

    with (
        patch.object(module, "logging_client", new=logging_client),
        patch.object(module, "monitoring_client", new=monitoring_client),
    ):
        result = getattr(module, check_name)().execute()

    assert len(result) == 1
    if True in policies_enabled:
        policy = f"alert_policy_{policies_enabled.index(True)}"
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Log metric filter metric_name found with alert policy {policy} associated in project {GCP_PROJECT_ID}."
        )
    else:
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Log metric filter metric_name found but no alerts associated in project {GCP_PROJECT_ID}."
        )
