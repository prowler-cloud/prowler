import csv
import gc
import json
import sys
import uuid
from collections.abc import MutableMapping
from contextlib import contextmanager
from datetime import UTC, datetime
from io import StringIO
from unittest.mock import MagicMock, patch

import pytest
from api.db_router import MainRouter
from api.db_utils import rls_transaction
from api.exceptions import ProviderConnectionError, ProviderDeletedException
from api.models import (
    AttackSurfaceOverview,
    Finding,
    MuteRule,
    Provider,
    Resource,
    ResourceFindingMapping,
    ResourceScanSummary,
    ResourceTag,
    ResourceTagMapping,
    Scan,
    ScanCategorySummary,
    ScanSummary,
    StateChoices,
    StatusChoices,
)
from django.db import IntegrityError, OperationalError, transaction
from prowler.lib.check.models import Severity
from prowler.lib.outputs.finding import Status
from tasks.jobs.scan import (
    _ATTACK_SURFACE_MAPPING_CACHE,
    ComplianceRowScopeError,
    _aggregate_findings_by_region,
    _bulk_update_resource_failed_findings_counts,
    _copy_compliance_requirement_rows,
    _create_compliance_summaries,
    _create_finding_delta,
    _get_attack_surface_mapping_from_provider,
    _normalized_compliance_key,
    _persist_compliance_requirement_rows,
    _process_finding_micro_batch,
    _store_resources,
    aggregate_attack_surface,
    aggregate_category_counts,
    aggregate_findings,
    create_compliance_requirements,
    perform_prowler_scan,
    reset_ephemeral_resource_findings_count,
    update_provider_compliance_scores,
)
from tasks.utils import CustomEncoder


@contextmanager
def noop_rls_transaction(*args, **kwargs):
    yield


@contextmanager
def atomic_rls_transaction(*args, **kwargs):
    with transaction.atomic():
        yield


class FakeFinding:
    def __init__(self, **attrs):
        self.metadata = attrs.pop("metadata", {})
        for key, value in attrs.items():
            setattr(self, key, value)

        self.resource_tags = getattr(self, "resource_tags", {})
        self.resource_metadata = getattr(self, "resource_metadata", {})
        self.resource_details = getattr(self, "resource_details", {})
        self.compliance = getattr(self, "compliance", {})
        self.raw = getattr(self, "raw", {})
        self.partition = getattr(self, "partition", "")
        self.muted = getattr(self, "muted", False)

    def get_metadata(self):
        return self.metadata


class CacheMissAfterPreResolve(MutableMapping):
    def __init__(self, missing_uid):
        self._cache = {}
        self.missing_uid = missing_uid

    def __contains__(self, key):
        if key == self.missing_uid:
            return True
        return key in self._cache

    def __getitem__(self, key):
        return self._cache[key]

    def __setitem__(self, key, value):
        self._cache[key] = value

    def __delitem__(self, key):
        del self._cache[key]

    def __iter__(self):
        return iter(self._cache)

    def __len__(self):
        return len(self._cache)


@pytest.mark.django_db
class TestPerformScan:
    def test_perform_prowler_scan_success(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ) as mock_prowler_compliance_overview_template,
            patch(
                "api.compliance.PROWLER_CHECKS", new_callable=dict
            ) as mock_prowler_checks,
        ):
            # Set up the mock PROWLER_CHECKS
            mock_prowler_checks["aws"] = {
                "check1": {"compliance1"},
                "check2": {"compliance1", "compliance2"},
            }

            # Set up the mock PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE
            mock_prowler_compliance_overview_template["aws"] = {
                "compliance1": {
                    "framework": "Framework 1",
                    "version": "1.0",
                    "provider": "aws",
                    "description": "Description of compliance1",
                    "requirements": {
                        "requirement1": {
                            "name": "Requirement 1",
                            "description": "Description of requirement 1",
                            "attributes": [],
                            "checks": {"check1": None, "check2": None},
                            "checks_status": {
                                "pass": 0,
                                "fail": 0,
                                "total": 2,
                            },
                            "status": "PASS",
                        }
                    },
                    "requirements_status": {
                        "passed": 1,
                        "failed": 0,
                        "manual": 0,
                    },
                    "total_requirements": 1,
                }
            }

            # Ensure the database is empty
            assert Finding.objects.count() == 0
            assert Resource.objects.count() == 0

            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            # Ensure the provider type is 'aws' to match our mocks
            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)
            checks_to_execute = ["check1", "check2"]

            # Mock the findings returned by the prowler scan
            finding = MagicMock()
            finding.uid = "this_is_a_test_finding_id"
            finding.status = StatusChoices.PASS
            finding.status_extended = "test status extended"
            finding.severity = Severity.medium
            finding.check_id = "check1"
            finding.get_metadata.return_value = {"key": "value"}
            finding.resource_uid = "resource_uid"
            finding.resource_name = "resource_name"
            finding.region = "region"
            finding.service_name = "service_name"
            finding.resource_type = "resource_type"
            finding.resource_tags = {"tag1": "value1", "tag2": "value2"}
            finding.muted = False
            finding.raw = {}
            finding.resource_metadata = {"test": "metadata"}
            finding.resource_details = {"details": "test"}
            finding.partition = "partition"
            finding.muted = True
            finding.compliance = {"compliance1": "PASS"}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(100, [finding])]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider.get_regions()
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["region"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test
            perform_prowler_scan(tenant_id, scan_id, provider_id, checks_to_execute)

        # Refresh instances from the database
        scan.refresh_from_db()
        scan_finding = Finding.objects.get(scan=scan)
        scan_resource = Resource.objects.get(provider=provider)

        # Assertions
        assert scan.tenant == tenant
        assert scan.provider == provider
        assert scan.state == StateChoices.COMPLETED
        assert scan.completed_at is not None
        assert scan.duration is not None
        assert scan.started_at is not None
        assert scan.unique_resource_count == 1
        assert scan.progress == 100

        assert scan_finding.uid == finding.uid
        assert scan_finding.status == finding.status
        assert scan_finding.status_extended == finding.status_extended
        assert scan_finding.severity == finding.severity
        assert scan_finding.check_id == finding.check_id
        assert scan_finding.raw_result == finding.raw
        assert scan_finding.muted
        assert scan_finding.compliance == finding.compliance
        assert scan_finding.muted_reason == "Muted by mutelist"

        assert scan_resource.tenant == tenant
        assert scan_resource.uid == finding.resource_uid
        assert scan_resource.region == finding.region
        assert scan_resource.service == finding.service_name
        assert scan_resource.type == finding.resource_type
        assert scan_resource.name == finding.resource_name
        assert scan_resource.metadata == json.dumps(
            finding.resource_metadata, cls=CustomEncoder
        )
        assert scan_resource.details == f"{finding.resource_details}"
        assert scan_resource.partition == finding.partition

        # Assert that the resource tags have been created and associated
        tags = scan_resource.tags.all()
        assert tags.count() == 2
        tag_keys = {tag.key for tag in tags}
        tag_values = {tag.value for tag in tags}
        assert tag_keys == set(finding.resource_tags.keys())
        assert tag_values == set(finding.resource_tags.values())

        # Assert that failed_findings_count is 0 (finding is PASS and muted)
        assert scan_resource.failed_findings_count == 0

    def test_perform_prowler_scan_stores_summaries_while_running(
        self, tenants_fixture, scans_fixture, aws_provider
    ):
        tenant_id = str(tenants_fixture[0].id)
        scan = scans_fixture[0]

        def build_finding(index):
            finding = MagicMock()
            finding.uid = f"finding-{index}"
            finding.status = StatusChoices.FAIL
            finding.status_extended = "test status extended"
            finding.severity = Severity.high
            finding.check_id = "check1"
            finding.get_metadata.return_value = {"categories": ["encryption"]}
            finding.resource_uid = f"resource-{index}"
            finding.resource_name = f"resource-{index}"
            finding.region = "eu-west-1"
            finding.service_name = "s3"
            finding.resource_type = "bucket"
            finding.resource_tags = {}
            finding.muted = False
            finding.raw = {}
            finding.resource_metadata = {}
            finding.resource_details = ""
            finding.partition = "aws"
            finding.compliance = {}
            return finding

        stored_mid_scan = {}

        def scan_batches():
            yield 0.5, [build_finding(1)]
            stored_mid_scan["resources"] = ResourceScanSummary.objects.filter(
                scan_id=scan.id
            ).count()
            stored_mid_scan["categories"] = list(
                ScanCategorySummary.objects.filter(scan_id=scan.id).values_list(
                    "category", "total_findings"
                )
            )
            yield 1, [build_finding(2)]

        with (
            patch("api.db_utils.rls_transaction"),
            patch("tasks.jobs.scan.initialize_prowler_provider") as mock_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            mock_provider.return_value.get_regions.return_value = ["eu-west-1"]
            mock_prowler_scan_class.return_value.scan.return_value = scan_batches()
            perform_prowler_scan(tenant_id, str(scan.id), str(aws_provider.id), [])

        assert stored_mid_scan == {
            "resources": 1,
            "categories": [("encryption", 1)],
        }
        assert ResourceScanSummary.objects.filter(scan_id=scan.id).count() == 2
        assert list(
            ScanCategorySummary.objects.filter(scan_id=scan.id).values_list(
                "category", "total_findings", "failed_findings"
            )
        ) == [("encryption", 2, 2)]

    @staticmethod
    def _build_summary_finding(index):
        finding = MagicMock()
        finding.uid = f"finding-{index}"
        finding.status = StatusChoices.FAIL
        finding.status_extended = "test status extended"
        finding.severity = Severity.high
        finding.check_id = "check1"
        finding.get_metadata.return_value = {"categories": ["encryption"]}
        finding.resource_uid = f"resource-{index}"
        finding.resource_name = f"resource-{index}"
        finding.region = "eu-west-1"
        finding.service_name = "s3"
        finding.resource_type = "bucket"
        finding.resource_tags = {}
        finding.muted = False
        finding.raw = {}
        finding.resource_metadata = {}
        finding.resource_details = ""
        finding.partition = "aws"
        finding.compliance = {}
        return finding

    def test_perform_prowler_scan_stores_final_summaries_before_completed(
        self, tenants_fixture, scans_fixture, aws_provider
    ):
        tenant_id = str(tenants_fixture[0].id)
        scan = scans_fixture[0]

        def scan_batches():
            yield 0.5, [self._build_summary_finding(1)]
            # Below the progress throttle, so only the final write stores it
            yield 0.505, [self._build_summary_finding(2)]

        stored_at_completion = {}

        def save_scan_instance(scan_instance, provider_id, update_fields):
            if scan_instance.state == StateChoices.COMPLETED:
                stored_at_completion["resources"] = ResourceScanSummary.objects.filter(
                    scan_id=scan.id
                ).count()
                stored_at_completion["categories"] = list(
                    ScanCategorySummary.objects.filter(scan_id=scan.id).values_list(
                        "category", "total_findings"
                    )
                )
            scan_instance.save(update_fields=update_fields)

        with (
            patch("api.db_utils.rls_transaction"),
            patch("tasks.jobs.scan.initialize_prowler_provider") as mock_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan._save_scan_instance", side_effect=save_scan_instance
            ),
            patch("tasks.jobs.scan.PROGRESS_THROTTLE_SECONDS", float("inf")),
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            mock_provider.return_value.get_regions.return_value = ["eu-west-1"]
            mock_prowler_scan_class.return_value.scan.return_value = scan_batches()
            perform_prowler_scan(tenant_id, str(scan.id), str(aws_provider.id), [])

        assert stored_at_completion == {
            "resources": 2,
            "categories": [("encryption", 2)],
        }

    def test_perform_prowler_scan_failure_drops_running_summaries(
        self, tenants_fixture, scans_fixture, aws_provider
    ):
        tenant_id = str(tenants_fixture[0].id)
        scan = scans_fixture[0]

        stored_mid_scan = {}

        def scan_batches():
            yield 0.5, [self._build_summary_finding(1)]
            stored_mid_scan["resources"] = ResourceScanSummary.objects.filter(
                scan_id=scan.id
            ).count()
            yield 0.505, [self._build_summary_finding(2)]
            raise RuntimeError("provider API went away")

        with (
            patch("api.db_utils.rls_transaction"),
            patch("tasks.jobs.scan.PROGRESS_THROTTLE_SECONDS", float("inf")),
            patch("tasks.jobs.scan.initialize_prowler_provider") as mock_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            mock_provider.return_value.get_regions.return_value = ["eu-west-1"]
            mock_prowler_scan_class.return_value.scan.return_value = scan_batches()
            with pytest.raises(RuntimeError):
                perform_prowler_scan(tenant_id, str(scan.id), str(aws_provider.id), [])

        scan.refresh_from_db()
        assert scan.state == StateChoices.FAILED
        assert stored_mid_scan == {"resources": 1}
        assert Finding.objects.filter(scan_id=scan.id).count() == 2
        assert not ResourceScanSummary.objects.filter(scan_id=scan.id).exists()
        assert not ScanCategorySummary.objects.filter(scan_id=scan.id).exists()

    def test_perform_prowler_scan_failure_after_final_summaries_drops_them(
        self, tenants_fixture, scans_fixture, aws_provider
    ):
        tenant_id = str(tenants_fixture[0].id)
        scan = scans_fixture[0]
        finding = self._build_summary_finding(1)
        finding.get_metadata.return_value = {"categories": []}

        with (
            patch("api.db_utils.rls_transaction"),
            patch("tasks.jobs.scan.initialize_prowler_provider") as mock_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch("tasks.jobs.scan._store_running_scan_summaries"),
            patch(
                "tasks.jobs.scan._bulk_update_resource_failed_findings_counts",
                side_effect=RuntimeError("database went away"),
            ),
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            mock_provider.return_value.get_regions.return_value = ["eu-west-1"]
            mock_prowler_scan_class.return_value.scan.return_value = [(1, [finding])]
            with pytest.raises(RuntimeError):
                perform_prowler_scan(tenant_id, str(scan.id), str(aws_provider.id), [])

        scan.refresh_from_db()
        assert scan.state == StateChoices.FAILED
        assert not ResourceScanSummary.objects.filter(scan_id=scan.id).exists()

    @patch("tasks.jobs.scan.ProwlerScan")
    @patch(
        "tasks.jobs.scan.initialize_prowler_provider",
        side_effect=Exception("Connection error"),
    )
    @patch("api.db_utils.rls_transaction")
    def test_perform_prowler_scan_no_connection(
        self,
        mock_rls_transaction,
        mock_initialize_prowler_provider,
        mock_prowler_scan_class,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = aws_provider

        tenant_id = str(tenant.id)
        scan_id = str(scan.id)
        provider_id = str(provider.id)
        checks_to_execute = ["check1", "check2"]

        with pytest.raises(ProviderConnectionError):
            perform_prowler_scan(tenant_id, scan_id, provider_id, checks_to_execute)

        scan.refresh_from_db()
        assert scan.state == StateChoices.FAILED

        provider.refresh_from_db()
        assert provider.connected is False
        assert isinstance(provider.connection_last_checked_at, datetime)

    def test_perform_prowler_scan_provider_deleted_during_progress_update(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = aws_provider

        tenant_id = str(tenant.id)
        scan_id = str(scan.id)
        provider_id = str(provider.id)

        def scan_results():
            Provider.objects.filter(pk=provider_id).delete()
            yield 50, []

        with (
            patch(
                "tasks.jobs.scan.initialize_prowler_provider",
                return_value=MagicMock(),
            ),
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch("tasks.jobs.scan.logger.error") as mock_logger_error,
        ):
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = scan_results()
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            with pytest.raises(ProviderDeletedException):
                perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        mock_logger_error.assert_not_called()
        assert not Scan.objects.filter(pk=scan_id).exists()

    def test_perform_prowler_scan_sets_final_progress_when_progress_updates_are_throttled(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = aws_provider

        tenant_id = str(tenant.id)
        scan_id = str(scan.id)
        provider_id = str(provider.id)

        with (
            patch(
                "tasks.jobs.scan.initialize_prowler_provider",
                return_value=MagicMock(),
            ),
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch("tasks.jobs.scan.PROGRESS_THROTTLE_DELTA", 200),
            patch("tasks.jobs.scan.PROGRESS_THROTTLE_SECONDS", 3600),
        ):
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(99, []), (100, [])]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        scan.refresh_from_db()
        assert scan.state == StateChoices.COMPLETED
        assert scan.progress == 100

    @pytest.mark.parametrize(
        "last_status, new_status, expected_delta",
        [
            (None, None, Finding.DeltaChoices.NEW),
            (None, StatusChoices.PASS, Finding.DeltaChoices.NEW),
            (StatusChoices.PASS, StatusChoices.PASS, None),
            (StatusChoices.PASS, StatusChoices.FAIL, Finding.DeltaChoices.CHANGED),
            (StatusChoices.FAIL, StatusChoices.PASS, Finding.DeltaChoices.CHANGED),
        ],
    )
    def test_create_finding_delta(self, last_status, new_status, expected_delta):
        assert _create_finding_delta(last_status, new_status) == expected_delta

    @patch("api.models.ResourceTag.objects.get_or_create")
    @patch("api.models.Resource.objects.get_or_create")
    @patch("api.db_utils.rls_transaction")
    def test_store_resources_new_resource(
        self,
        mock_rls_transaction,
        mock_get_or_create_resource,
        mock_get_or_create_tag,
    ):
        tenant_id = uuid.uuid4()
        provider_instance = MagicMock()
        provider_instance.id = "provider123"

        finding = MagicMock()
        finding.resource_uid = "resource_uid_123"
        finding.resource_name = "resource_name"
        finding.region = "us-west-1"
        finding.service_name = "service_name"
        finding.resource_type = "resource_type"
        finding.resource_tags = {"tag1": "value1", "tag2": "value2"}

        resource_instance = MagicMock()
        resource_instance.uid = finding.resource_uid
        resource_instance.region = finding.region

        mock_get_or_create_resource.return_value = (resource_instance, True)

        tag_instance = MagicMock()
        mock_get_or_create_tag.return_value = (tag_instance, True)

        resource, resource_uid_tuple = _store_resources(
            finding, str(tenant_id), provider_instance
        )

        mock_get_or_create_resource.assert_called_once_with(
            tenant_id=str(tenant_id),
            provider=provider_instance,
            uid=finding.resource_uid,
            defaults={
                "name": finding.resource_name,
                "region": finding.region,
                "service": finding.service_name,
                "type": finding.resource_type,
            },
        )

        assert resource == resource_instance
        assert resource_uid_tuple == (resource_instance.uid, resource_instance.region)
        resource_instance.upsert_or_delete_tags.assert_called_once()

    @patch("api.models.ResourceTag.objects.get_or_create")
    @patch("api.models.Resource.objects.get_or_create")
    @patch("api.db_utils.rls_transaction")
    def test_store_resources_existing_resource(
        self,
        mock_rls_transaction,
        mock_get_or_create_resource,
        mock_get_or_create_tag,
    ):
        tenant_id = uuid.uuid4()
        provider_instance = MagicMock()
        provider_instance.id = "provider456"

        finding = MagicMock()
        finding.resource_uid = "resource_uid_123"
        finding.resource_name = "resource_name"
        finding.region = "us-west-2"
        finding.service_name = "new_service"
        finding.resource_type = "new_type"
        finding.resource_tags = {"tag1": "value1", "tag2": "value2"}

        resource_instance = MagicMock()
        resource_instance.uid = finding.resource_uid
        resource_instance.name = "old_name"
        resource_instance.region = "us-west-1"
        resource_instance.service = "old_service"
        resource_instance.type = "old_type"

        mock_get_or_create_resource.return_value = (resource_instance, False)

        tag_instance = MagicMock()
        mock_get_or_create_tag.return_value = (tag_instance, True)

        resource, resource_uid_tuple = _store_resources(
            finding, str(tenant_id), provider_instance
        )

        mock_get_or_create_resource.assert_called_once_with(
            tenant_id=str(tenant_id),
            provider=provider_instance,
            uid=finding.resource_uid,
            defaults={
                "name": finding.resource_name,
                "region": finding.region,
                "service": finding.service_name,
                "type": finding.resource_type,
            },
        )

        # Check that resource fields were updated
        assert resource_instance.name == finding.resource_name
        assert resource_instance.region == finding.region
        assert resource_instance.service == finding.service_name
        assert resource_instance.type == finding.resource_type
        resource_instance.save.assert_called_once()

        assert resource == resource_instance
        assert resource_uid_tuple == (resource_instance.uid, resource_instance.region)
        resource_instance.upsert_or_delete_tags.assert_called_once()

    @patch("api.models.ResourceTag.objects.get_or_create")
    @patch("api.models.Resource.objects.get_or_create")
    @patch("api.db_utils.rls_transaction")
    def test_store_resources_with_tags(
        self,
        mock_rls_transaction,
        mock_get_or_create_resource,
        mock_get_or_create_tag,
    ):
        tenant_id = uuid.uuid4()
        provider_instance = MagicMock()
        provider_instance.id = "provider456"

        finding = MagicMock()
        finding.resource_uid = "resource_uid_123"
        finding.resource_name = "resource_name"
        finding.region = "us-west-1"
        finding.service_name = "service_name"
        finding.resource_type = "resource_type"
        finding.resource_tags = {"tag1": "value1", "tag2": "value2"}

        resource_instance = MagicMock()
        resource_instance.uid = finding.resource_uid
        resource_instance.region = finding.region

        mock_get_or_create_resource.return_value = (resource_instance, True)
        tag_instance_1 = MagicMock()
        tag_instance_2 = MagicMock()
        mock_get_or_create_tag.side_effect = [
            (tag_instance_1, True),
            (tag_instance_2, True),
        ]

        resource, resource_uid_tuple = _store_resources(
            finding, str(tenant_id), provider_instance
        )

        mock_get_or_create_tag.assert_any_call(
            tenant_id=str(tenant_id), key="tag1", value="value1"
        )
        mock_get_or_create_tag.assert_any_call(
            tenant_id=str(tenant_id), key="tag2", value="value2"
        )
        resource_instance.upsert_or_delete_tags.assert_called_once()
        tags_passed = resource_instance.upsert_or_delete_tags.call_args[1]["tags"]
        assert tag_instance_1 in tags_passed
        assert tag_instance_2 in tags_passed

        assert resource == resource_instance
        assert resource_uid_tuple == (resource_instance.uid, resource_instance.region)

    def test_perform_prowler_scan_with_failed_findings(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        """Test that failed findings increment the failed_findings_count"""
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            # Ensure the database is empty
            assert Finding.objects.count() == 0
            assert Resource.objects.count() == 0

            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            # Ensure the provider type is 'aws'
            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Mock a FAIL finding that is not muted
            fail_finding = MagicMock()
            fail_finding.uid = "fail_finding_uid"
            fail_finding.status = StatusChoices.FAIL
            fail_finding.status_extended = "test fail status"
            fail_finding.severity = Severity.high
            fail_finding.check_id = "fail_check"
            fail_finding.get_metadata.return_value = {"key": "value"}
            fail_finding.resource_uid = "resource_uid_fail"
            fail_finding.resource_name = "fail_resource"
            fail_finding.region = "us-east-1"
            fail_finding.service_name = "ec2"
            fail_finding.resource_type = "instance"
            fail_finding.resource_tags = {"env": "test"}
            fail_finding.muted = False
            fail_finding.raw = {}
            fail_finding.resource_metadata = {"test": "metadata"}
            fail_finding.resource_details = {"details": "test"}
            fail_finding.partition = "aws"
            fail_finding.compliance = {"compliance1": "FAIL"}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(100, [fail_finding])]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["us-east-1"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        # Refresh instances from the database
        scan.refresh_from_db()
        scan_resource = Resource.objects.get(provider=provider)

        # Assert that failed_findings_count is 1 (one FAIL finding not muted)
        assert scan_resource.failed_findings_count == 1

    def test_perform_prowler_scan_multiple_findings_same_resource(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        """Test that multiple FAIL findings on the same resource increment the counter correctly"""
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Create multiple findings for the same resource
            # Two FAIL findings (not muted) and one PASS finding
            resource_uid = "shared_resource_uid"

            fail_finding_1 = MagicMock()
            fail_finding_1.uid = "fail_finding_1"
            fail_finding_1.status = StatusChoices.FAIL
            fail_finding_1.status_extended = "fail 1"
            fail_finding_1.severity = Severity.high
            fail_finding_1.check_id = "fail_check_1"
            fail_finding_1.get_metadata.return_value = {"key": "value1"}
            fail_finding_1.resource_uid = resource_uid
            fail_finding_1.resource_name = "shared_resource"
            fail_finding_1.region = "us-east-1"
            fail_finding_1.service_name = "ec2"
            fail_finding_1.resource_type = "instance"
            fail_finding_1.resource_tags = {}
            fail_finding_1.muted = False
            fail_finding_1.raw = {}
            fail_finding_1.resource_metadata = {}
            fail_finding_1.resource_details = {}
            fail_finding_1.partition = "aws"
            fail_finding_1.compliance = {}

            fail_finding_2 = MagicMock()
            fail_finding_2.uid = "fail_finding_2"
            fail_finding_2.status = StatusChoices.FAIL
            fail_finding_2.status_extended = "fail 2"
            fail_finding_2.severity = Severity.medium
            fail_finding_2.check_id = "fail_check_2"
            fail_finding_2.get_metadata.return_value = {"key": "value2"}
            fail_finding_2.resource_uid = resource_uid
            fail_finding_2.resource_name = "shared_resource"
            fail_finding_2.region = "us-east-1"
            fail_finding_2.service_name = "ec2"
            fail_finding_2.resource_type = "instance"
            fail_finding_2.resource_tags = {}
            fail_finding_2.muted = False
            fail_finding_2.raw = {}
            fail_finding_2.resource_metadata = {}
            fail_finding_2.resource_details = {}
            fail_finding_2.partition = "aws"
            fail_finding_2.compliance = {}

            pass_finding = MagicMock()
            pass_finding.uid = "pass_finding"
            pass_finding.status = StatusChoices.PASS
            pass_finding.status_extended = "pass"
            pass_finding.severity = Severity.low
            pass_finding.check_id = "pass_check"
            pass_finding.get_metadata.return_value = {"key": "value3"}
            pass_finding.resource_uid = resource_uid
            pass_finding.resource_name = "shared_resource"
            pass_finding.region = "us-east-1"
            pass_finding.service_name = "ec2"
            pass_finding.resource_type = "instance"
            pass_finding.resource_tags = {}
            pass_finding.muted = False
            pass_finding.raw = {}
            pass_finding.resource_metadata = {}
            pass_finding.resource_details = {}
            pass_finding.partition = "aws"
            pass_finding.compliance = {}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [
                (100, [fail_finding_1, fail_finding_2, pass_finding])
            ]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["us-east-1"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        # Refresh instances from the database
        scan_resource = Resource.objects.get(provider=provider, uid=resource_uid)

        # Assert that failed_findings_count is 2 (two FAIL findings, one PASS)
        assert scan_resource.failed_findings_count == 2

    def test_perform_prowler_scan_with_muted_findings(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        """Test that muted FAIL findings do not increment the failed_findings_count"""
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Mock a FAIL finding that is muted
            muted_fail_finding = MagicMock()
            muted_fail_finding.uid = "muted_fail_finding"
            muted_fail_finding.status = StatusChoices.FAIL
            muted_fail_finding.status_extended = "muted fail"
            muted_fail_finding.severity = Severity.high
            muted_fail_finding.check_id = "muted_fail_check"
            muted_fail_finding.get_metadata.return_value = {"key": "value"}
            muted_fail_finding.resource_uid = "muted_resource_uid"
            muted_fail_finding.resource_name = "muted_resource"
            muted_fail_finding.region = "us-east-1"
            muted_fail_finding.service_name = "ec2"
            muted_fail_finding.resource_type = "instance"
            muted_fail_finding.resource_tags = {}
            muted_fail_finding.muted = True
            muted_fail_finding.raw = {}
            muted_fail_finding.resource_metadata = {}
            muted_fail_finding.resource_details = {}
            muted_fail_finding.partition = "aws"
            muted_fail_finding.compliance = {}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(100, [muted_fail_finding])]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["us-east-1"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        # Refresh instances from the database
        scan_resource = Resource.objects.get(provider=provider)

        # Assert that failed_findings_count is 0 (FAIL finding is muted)
        assert scan_resource.failed_findings_count == 0

    def test_perform_prowler_scan_reset_failed_findings_count(
        self,
        tenants_fixture,
        aws_provider,
        resources_fixture,
    ):
        """Test that failed_findings_count is reset to 0 at the beginning of each scan"""
        # Use existing resource from fixture and set initial failed_findings_count
        tenant = tenants_fixture[0]
        provider = aws_provider
        resource = resources_fixture[0]

        # Set a non-zero failed_findings_count initially
        resource.failed_findings_count = 5
        resource.save()

        # Create a new scan
        scan = Scan.objects.create(
            name="Reset Test Scan",
            provider=provider,
            trigger=Scan.TriggerChoices.MANUAL,
            state=StateChoices.AVAILABLE,
            tenant_id=tenant.id,
        )

        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Mock a PASS finding for the existing resource
            pass_finding = MagicMock()
            pass_finding.uid = "reset_test_finding"
            pass_finding.status = StatusChoices.PASS
            pass_finding.status_extended = "reset test pass"
            pass_finding.severity = Severity.low
            pass_finding.check_id = "reset_test_check"
            pass_finding.get_metadata.return_value = {"key": "value"}
            pass_finding.resource_uid = resource.uid
            pass_finding.resource_name = resource.name
            pass_finding.region = resource.region
            pass_finding.service_name = resource.service
            pass_finding.resource_type = resource.type
            pass_finding.resource_tags = {}
            pass_finding.muted = False
            pass_finding.raw = {}
            pass_finding.resource_metadata = {}
            pass_finding.resource_details = {}
            pass_finding.partition = "aws"
            pass_finding.compliance = {}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(100, [pass_finding])]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = [resource.region]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        # Refresh resource from the database
        resource.refresh_from_db()

        # Assert that failed_findings_count was reset to 0 during the scan
        assert resource.failed_findings_count == 0

    def test_failed_findings_count_update_retries_deadlock_in_stable_order(
        self, resources_fixture, monkeypatch
    ):
        resource1, resource2, _ = resources_fixture
        tenant_id = str(resource1.tenant_id)
        resource1.failed_findings_count = 2
        resource2.failed_findings_count = 3
        resources_to_update = [resource2, resource1]
        expected_order = [
            str(resource.id)
            for resource in sorted(resources_to_update, key=lambda item: str(item.id))
        ]
        original_bulk_update = Resource.objects.bulk_update
        bulk_update_calls = []

        def flaky_bulk_update(objects, fields, batch_size=None):
            bulk_update_calls.append([str(obj.id) for obj in objects])
            if len(bulk_update_calls) == 1:
                raise OperationalError("deadlock detected")
            return original_bulk_update(objects, fields, batch_size=batch_size)

        monkeypatch.setattr("tasks.jobs.scan.SCAN_DB_BATCH_SIZE", 10)
        monkeypatch.setattr(Resource.objects, "bulk_update", flaky_bulk_update)

        _bulk_update_resource_failed_findings_counts(
            tenant_id=tenant_id,
            scan_id="scan-id",
            resources_to_update=resources_to_update,
        )

        resource1.refresh_from_db()
        resource2.refresh_from_db()
        assert resource1.failed_findings_count == 2
        assert resource2.failed_findings_count == 3
        assert bulk_update_calls == [expected_order, expected_order]

    def test_failed_findings_count_update_does_not_retry_integrity_error(
        self, resources_fixture, monkeypatch
    ):
        resource, *_ = resources_fixture
        resource.failed_findings_count = 2
        bulk_update_calls = []
        sleep_calls = []

        def failing_bulk_update(objects, fields, batch_size=None):
            bulk_update_calls.append([str(obj.id) for obj in objects])
            raise IntegrityError("constraint violation")

        monkeypatch.setattr(Resource.objects, "bulk_update", failing_bulk_update)
        monkeypatch.setattr("tasks.jobs.scan.time.sleep", sleep_calls.append)

        with pytest.raises(IntegrityError, match="constraint violation"):
            _bulk_update_resource_failed_findings_counts(
                tenant_id=str(resource.tenant_id),
                scan_id="scan-id",
                resources_to_update=[resource],
            )

        assert len(bulk_update_calls) == 1
        assert sleep_calls == []

    def test_failed_findings_count_update_adds_jitter_to_retry_backoff(
        self, resources_fixture, monkeypatch
    ):
        from tasks.jobs import scan as scan_jobs

        resource, *_ = resources_fixture
        resource.failed_findings_count = 2
        bulk_update_calls = []
        sleep_calls = []
        original_bulk_update = Resource.objects.bulk_update

        def flaky_bulk_update(objects, fields, batch_size=None):
            bulk_update_calls.append([str(obj.id) for obj in objects])
            if len(bulk_update_calls) == 1:
                raise OperationalError("deadlock detected")
            return original_bulk_update(objects, fields, batch_size=batch_size)

        monkeypatch.setattr(Resource.objects, "bulk_update", flaky_bulk_update)
        monkeypatch.setattr(scan_jobs, "random", MagicMock())
        scan_jobs.random.uniform.return_value = 0.037
        monkeypatch.setattr("tasks.jobs.scan.time.sleep", sleep_calls.append)

        _bulk_update_resource_failed_findings_counts(
            tenant_id=str(resource.tenant_id),
            scan_id="scan-id",
            resources_to_update=[resource],
        )

        scan_jobs.random.uniform.assert_called_once_with(0, 0.1)
        assert sleep_calls == [0.137]

    def test_perform_prowler_scan_with_active_mute_rules(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        """Test active MuteRule mutes findings with correct reason"""
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Create active MuteRule with specific finding UIDs
            mute_rule_reason = "Accepted risk - production exception"
            finding_uid_1 = "finding_to_mute_1"
            finding_uid_2 = "finding_to_mute_2"

            MuteRule.objects.create(
                tenant_id=tenant_id,
                name="Production Exception Rule",
                reason=mute_rule_reason,
                enabled=True,
                finding_uids=[finding_uid_1, finding_uid_2],
            )

            # Mock findings: one FAIL and one PASS, both should be muted
            muted_fail_finding = MagicMock()
            muted_fail_finding.uid = finding_uid_1
            muted_fail_finding.status = StatusChoices.FAIL
            muted_fail_finding.status_extended = "muted fail"
            muted_fail_finding.severity = Severity.high
            muted_fail_finding.check_id = "muted_fail_check"
            muted_fail_finding.get_metadata.return_value = {"key": "value"}
            muted_fail_finding.resource_uid = "resource_uid_1"
            muted_fail_finding.resource_name = "resource_1"
            muted_fail_finding.region = "us-east-1"
            muted_fail_finding.service_name = "ec2"
            muted_fail_finding.resource_type = "instance"
            muted_fail_finding.resource_tags = {}
            muted_fail_finding.muted = False
            muted_fail_finding.raw = {}
            muted_fail_finding.resource_metadata = {}
            muted_fail_finding.resource_details = {}
            muted_fail_finding.partition = "aws"
            muted_fail_finding.compliance = {}

            muted_pass_finding = MagicMock()
            muted_pass_finding.uid = finding_uid_2
            muted_pass_finding.status = StatusChoices.PASS
            muted_pass_finding.status_extended = "muted pass"
            muted_pass_finding.severity = Severity.medium
            muted_pass_finding.check_id = "muted_pass_check"
            muted_pass_finding.get_metadata.return_value = {"key": "value"}
            muted_pass_finding.resource_uid = "resource_uid_2"
            muted_pass_finding.resource_name = "resource_2"
            muted_pass_finding.region = "us-east-1"
            muted_pass_finding.service_name = "s3"
            muted_pass_finding.resource_type = "bucket"
            muted_pass_finding.resource_tags = {}
            muted_pass_finding.muted = False
            muted_pass_finding.raw = {}
            muted_pass_finding.resource_metadata = {}
            muted_pass_finding.resource_details = {}
            muted_pass_finding.partition = "aws"
            muted_pass_finding.compliance = {}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [
                (100, [muted_fail_finding, muted_pass_finding])
            ]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["us-east-1"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        # Verify findings are muted with correct reason
        fail_finding_db = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding_uid_1
        )
        pass_finding_db = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding_uid_2
        )

        assert fail_finding_db.muted
        assert fail_finding_db.muted_reason == mute_rule_reason
        assert fail_finding_db.muted_at is not None

        assert pass_finding_db.muted
        assert pass_finding_db.muted_reason == mute_rule_reason
        assert pass_finding_db.muted_at is not None

        # Verify failed_findings_count is 0 for muted FAIL finding
        resource_1 = Resource.objects.get(
            tenant_id=tenant.id, provider_id=provider.id, uid="resource_uid_1"
        )
        assert resource_1.failed_findings_count == 0

    def test_perform_prowler_scan_with_inactive_mute_rules(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        """Test inactive MuteRule does not mute findings"""
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Create inactive MuteRule
            finding_uid = "finding_inactive_rule"
            MuteRule.objects.create(
                tenant_id=tenant_id,
                name="Inactive Rule",
                reason="Should not apply",
                enabled=False,
                finding_uids=[finding_uid],
            )

            # Mock FAIL finding
            fail_finding = MagicMock()
            fail_finding.uid = finding_uid
            fail_finding.status = StatusChoices.FAIL
            fail_finding.status_extended = "test fail"
            fail_finding.severity = Severity.high
            fail_finding.check_id = "fail_check"
            fail_finding.get_metadata.return_value = {"key": "value"}
            fail_finding.resource_uid = "resource_uid_inactive"
            fail_finding.resource_name = "resource_inactive"
            fail_finding.region = "us-east-1"
            fail_finding.service_name = "ec2"
            fail_finding.resource_type = "instance"
            fail_finding.resource_tags = {}
            fail_finding.muted = False
            fail_finding.raw = {}
            fail_finding.resource_metadata = {}
            fail_finding.resource_details = {}
            fail_finding.partition = "aws"
            fail_finding.compliance = {}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(100, [fail_finding])]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["us-east-1"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        # Verify finding is NOT muted
        finding_db = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding_uid
        )
        assert not finding_db.muted
        assert finding_db.muted_reason is None
        assert finding_db.muted_at is None

        # Verify failed_findings_count increments for FAIL finding
        resource = Resource.objects.get(
            tenant_id=tenant.id, provider_id=provider.id, uid="resource_uid_inactive"
        )
        assert resource.failed_findings_count == 1

    def test_perform_prowler_scan_mutelist_overrides_mute_rules(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        """Test mutelist processor takes precedence over MuteRule"""
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Create active MuteRule
            finding_uid = "finding_both_rules"
            MuteRule.objects.create(
                tenant_id=tenant_id,
                name="Manual Mute Rule",
                reason="Muted by manual rule",
                enabled=True,
                finding_uids=[finding_uid],
            )

            # Mock finding with mutelist processor muted=True
            muted_finding = MagicMock()
            muted_finding.uid = finding_uid
            muted_finding.status = StatusChoices.FAIL
            muted_finding.status_extended = "test"
            muted_finding.severity = Severity.high
            muted_finding.check_id = "test_check"
            muted_finding.get_metadata.return_value = {"key": "value"}
            muted_finding.resource_uid = "resource_both"
            muted_finding.resource_name = "resource_both"
            muted_finding.region = "us-east-1"
            muted_finding.service_name = "ec2"
            muted_finding.resource_type = "instance"
            muted_finding.resource_tags = {}
            muted_finding.muted = True
            muted_finding.raw = {}
            muted_finding.resource_metadata = {}
            muted_finding.resource_details = {}
            muted_finding.partition = "aws"
            muted_finding.compliance = {}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(100, [muted_finding])]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["us-east-1"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        # Verify mutelist reason takes precedence
        finding_db = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding_uid
        )
        assert finding_db.muted
        assert finding_db.muted_reason == "Muted by mutelist"
        assert finding_db.muted_at is not None

        # Verify failed_findings_count is 0
        resource = Resource.objects.get(
            tenant_id=tenant.id, provider_id=provider.id, uid="resource_both"
        )
        assert resource.failed_findings_count == 0

    def test_perform_prowler_scan_mute_rules_multiple_findings(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        """Test MuteRule with multiple finding UIDs mutes all findings"""
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Create MuteRule with multiple finding UIDs
            mute_rule_reason = "Bulk exception for dev environment"
            finding_uids = [
                "bulk_finding_1",
                "bulk_finding_2",
                "bulk_finding_3",
                "bulk_finding_4",
            ]
            MuteRule.objects.create(
                tenant_id=tenant_id,
                name="Bulk Mute Rule",
                reason=mute_rule_reason,
                enabled=True,
                finding_uids=finding_uids,
            )

            # Mock multiple findings with mixed statuses
            findings = []
            for i, uid in enumerate(finding_uids):
                finding = MagicMock()
                finding.uid = uid
                finding.status = (
                    StatusChoices.FAIL if i % 2 == 0 else StatusChoices.PASS
                )
                finding.status_extended = f"test {i}"
                finding.severity = Severity.medium
                finding.check_id = f"check_{i}"
                finding.get_metadata.return_value = {"key": f"value_{i}"}
                finding.resource_uid = f"resource_bulk_{i}"
                finding.resource_name = f"resource_{i}"
                finding.region = "us-west-2"
                finding.service_name = "lambda"
                finding.resource_type = "function"
                finding.resource_tags = {}
                finding.muted = False
                finding.raw = {}
                finding.resource_metadata = {}
                finding.resource_details = {}
                finding.partition = "aws"
                finding.compliance = {}
                findings.append(finding)

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(100, findings)]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["us-west-2"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        # Verify all findings are muted with same reason
        for uid in finding_uids:
            finding_db = Finding.objects.get(
                tenant_id=tenant.id, scan_id=scan.id, uid=uid
            )
            assert finding_db.muted
            assert finding_db.muted_reason == mute_rule_reason
            assert finding_db.muted_at is not None

        # Verify all resources have failed_findings_count = 0
        for i in range(len(finding_uids)):
            resource = Resource.objects.get(
                tenant_id=tenant.id,
                provider_id=provider.id,
                uid=f"resource_bulk_{i}",
            )
            assert resource.failed_findings_count == 0

    def test_perform_prowler_scan_mute_rules_error_handling(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        """Test scan continues when MuteRule loading fails"""
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
            patch("api.models.MuteRule.objects.filter") as mock_mute_rule_filter,
        ):
            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Mock MuteRule.objects.filter to raise exception
            mock_mute_rule_filter.side_effect = Exception("Database error")

            # Mock finding
            finding = MagicMock()
            finding.uid = "finding_error_handling"
            finding.status = StatusChoices.FAIL
            finding.status_extended = "test"
            finding.severity = Severity.high
            finding.check_id = "test_check"
            finding.get_metadata.return_value = {"key": "value"}
            finding.resource_uid = "resource_error"
            finding.resource_name = "resource_error"
            finding.region = "us-east-1"
            finding.service_name = "ec2"
            finding.resource_type = "instance"
            finding.resource_tags = {}
            finding.muted = False
            finding.raw = {}
            finding.resource_metadata = {}
            finding.resource_details = {}
            finding.partition = "aws"
            finding.compliance = {}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(100, [finding])]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["us-east-1"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Call the function under test - should not raise
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])

        # Verify scan completed successfully
        scan.refresh_from_db()
        assert scan.state == StateChoices.COMPLETED

        # Verify finding is not muted (mute_rules_cache was empty dict)
        finding_db = Finding.objects.get(
            tenant_id=tenant.id,
            scan_id=scan.id,
            uid="finding_error_handling",
        )
        assert not finding_db.muted
        assert finding_db.muted_reason is None

        # Verify failed_findings_count increments
        resource = Resource.objects.get(
            tenant_id=tenant.id, provider_id=provider.id, uid="resource_error"
        )
        assert resource.failed_findings_count == 1

    def test_perform_prowler_scan_muted_at_timestamp(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        """Test muted_at timestamp is set correctly for muted findings"""
        with (
            patch("api.db_utils.rls_transaction"),
            patch(
                "tasks.jobs.scan.initialize_prowler_provider"
            ) as mock_initialize_prowler_provider,
            patch("tasks.jobs.scan.ProwlerScan") as mock_prowler_scan_class,
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE",
                new_callable=dict,
            ),
            patch("api.compliance.PROWLER_CHECKS", new_callable=dict),
        ):
            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            provider.provider = Provider.ProviderChoices.AWS
            provider.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)
            provider_id = str(provider.id)

            # Create active MuteRule
            finding_uid = "finding_timestamp_test"
            MuteRule.objects.create(
                tenant_id=tenant_id,
                name="Timestamp Test Rule",
                reason="Testing timestamp",
                enabled=True,
                finding_uids=[finding_uid],
            )

            # Mock finding
            finding = MagicMock()
            finding.uid = finding_uid
            finding.status = StatusChoices.FAIL
            finding.status_extended = "test"
            finding.severity = Severity.high
            finding.check_id = "test_check"
            finding.get_metadata.return_value = {"key": "value"}
            finding.resource_uid = "resource_timestamp"
            finding.resource_name = "resource_timestamp"
            finding.region = "us-east-1"
            finding.service_name = "ec2"
            finding.resource_type = "instance"
            finding.resource_tags = {}
            finding.muted = False
            finding.raw = {}
            finding.resource_metadata = {}
            finding.resource_details = {}
            finding.partition = "aws"
            finding.compliance = {}

            # Mock the ProwlerScan instance
            mock_prowler_scan_instance = MagicMock()
            mock_prowler_scan_instance.scan.return_value = [(100, [finding])]
            mock_prowler_scan_class.return_value = mock_prowler_scan_instance

            # Mock prowler_provider
            mock_prowler_provider_instance = MagicMock()
            mock_prowler_provider_instance.get_regions.return_value = ["us-east-1"]
            mock_initialize_prowler_provider.return_value = (
                mock_prowler_provider_instance
            )

            # Capture time before and after scan
            before_scan = datetime.now(UTC)
            perform_prowler_scan(tenant_id, scan_id, provider_id, [])
            after_scan = datetime.now(UTC)

        # Verify muted_at is within the scan time window
        finding_db = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding_uid
        )
        assert finding_db.muted
        assert finding_db.muted_at is not None
        assert before_scan <= finding_db.muted_at <= after_scan


# TODO Add tests for aggregations


@pytest.mark.django_db
class TestProcessFindingMicroBatch:
    def _process_one_finding_micro_batch(
        self,
        tenant,
        scan,
        provider,
        finding,
        resource_cache=None,
        resource_failed_findings_cache=None,
    ):
        resource_cache = resource_cache if resource_cache is not None else {}
        resource_failed_findings_cache = (
            resource_failed_findings_cache
            if resource_failed_findings_cache is not None
            else {}
        )
        caches = {
            "resource_cache": resource_cache,
            "tag_cache": {},
            "last_status_cache": {},
            "resource_failed_findings_cache": resource_failed_findings_cache,
            "unique_resources": set(),
            "scan_resource_cache": set(),
            "mute_rules_cache": {},
            "scan_categories_cache": {},
            "scan_resource_groups_cache": {},
            "group_resources_cache": {},
        }

        with (
            patch("tasks.jobs.scan.rls_transaction", new=noop_rls_transaction),
            patch("api.db_utils.rls_transaction", new=noop_rls_transaction),
        ):
            _process_finding_micro_batch(
                str(tenant.id),
                [finding],
                scan,
                provider,
                caches["resource_cache"],
                caches["tag_cache"],
                caches["last_status_cache"],
                caches["resource_failed_findings_cache"],
                caches["unique_resources"],
                caches["scan_resource_cache"],
                caches["mute_rules_cache"],
                caches["scan_categories_cache"],
                caches["scan_resource_groups_cache"],
                caches["group_resources_cache"],
            )

        return caches

    def test_process_finding_micro_batch_fallback_creates_resource_after_cache_miss(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider
        resource_uid = "arn:aws:accessanalyzer:us-east-1:123456789012:analyzer/unknown"

        finding = FakeFinding(
            uid="finding-cache-miss-create",
            status=StatusChoices.FAIL,
            status_extended="missing analyzer",
            severity=Severity.medium,
            check_id="accessanalyzer_enabled",
            resource_uid=resource_uid,
            resource_name="analyzer/unknown",
            region="us-east-1",
            service_name="accessanalyzer",
            resource_type="analyzer",
            resource_tags={},
            resource_metadata={},
            resource_details={},
            partition="aws",
            raw={},
            compliance={},
            metadata={"resourcegroup": "identity"},
            muted=False,
        )

        caches = self._process_one_finding_micro_batch(
            tenant,
            scan,
            provider,
            finding,
            resource_cache=CacheMissAfterPreResolve(resource_uid),
        )

        resource = Resource.objects.get(
            tenant_id=tenant.id, provider_id=provider.id, uid=resource_uid
        )
        created_finding = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        )

        assert created_finding.scan_id == scan.id
        assert resource.provider_id == provider.id
        assert resource.region == finding.region
        assert resource.service == finding.service_name
        assert resource.type == finding.resource_type
        assert resource.name == finding.resource_name
        assert resource.groups == ["identity"]
        assert resource.findings.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        ).exists()
        assert caches["resource_cache"][resource_uid].id == resource.id
        assert caches["resource_failed_findings_cache"][resource_uid] == 1

    def test_process_finding_micro_batch_fallback_recovers_existing_resource_after_cache_miss(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider
        resource_uid = "arn:aws:guardduty:us-east-1:123456789012:detector/unknown"
        existing_resource = Resource.objects.create(
            tenant_id=tenant.id,
            provider=provider,
            uid=resource_uid,
            name="detector/unknown",
            region="us-east-1",
            service="guardduty",
            type="detector",
        )

        finding = FakeFinding(
            uid="finding-cache-miss-existing",
            status=StatusChoices.FAIL,
            status_extended="missing detector",
            severity=Severity.high,
            check_id="guardduty_enabled",
            resource_uid=resource_uid,
            resource_name=existing_resource.name,
            region=existing_resource.region,
            service_name=existing_resource.service,
            resource_type=existing_resource.type,
            resource_tags={},
            resource_metadata={},
            resource_details={},
            partition="aws",
            raw={},
            compliance={},
            metadata={},
            muted=False,
        )

        caches = self._process_one_finding_micro_batch(
            tenant,
            scan,
            provider,
            finding,
            resource_cache=CacheMissAfterPreResolve(resource_uid),
        )

        assert (
            Resource.objects.filter(
                tenant_id=tenant.id, provider_id=provider.id, uid=resource_uid
            ).count()
            == 1
        )
        created_finding = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        )
        existing_resource.refresh_from_db()

        assert created_finding.scan_id == scan.id
        assert existing_resource.findings.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        ).exists()
        assert caches["resource_cache"][resource_uid].id == existing_resource.id
        assert caches["resource_failed_findings_cache"][resource_uid] == 1

    def test_process_finding_micro_batch_fallback_recovers_after_create_race(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider
        resource_uid = "arn:aws:securityhub:us-east-1:123456789012:hub/unknown"
        raced_resource = Resource.objects.create(
            tenant_id=tenant.id,
            provider=provider,
            uid=resource_uid,
            name="hub/unknown",
            region="us-east-1",
            service="securityhub",
            type="hub",
        )

        finding = FakeFinding(
            uid="finding-cache-miss-failure",
            status=StatusChoices.FAIL,
            status_extended="missing hub",
            severity=Severity.high,
            check_id="securityhub_enabled",
            resource_uid=resource_uid,
            resource_name="hub/unknown",
            region="us-east-1",
            service_name="securityhub",
            resource_type="hub",
            resource_tags={},
            resource_metadata={},
            resource_details={},
            partition="aws",
            raw={},
            compliance={},
            metadata={},
            muted=False,
        )

        resource_filter_result = MagicMock()
        resource_filter_result.first.side_effect = [None, raced_resource]

        with (
            patch.object(
                Resource.objects,
                "filter",
                return_value=resource_filter_result,
            ),
            patch.object(
                Resource.objects,
                "create",
                side_effect=IntegrityError("duplicate resource"),
            ),
        ):
            caches = self._process_one_finding_micro_batch(
                tenant,
                scan,
                provider,
                finding,
                resource_cache=CacheMissAfterPreResolve(resource_uid),
            )

        assert (
            Resource.objects.filter(
                tenant_id=tenant.id, provider_id=provider.id, uid=resource_uid
            ).count()
            == 1
        )
        created_finding = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        )
        raced_resource.refresh_from_db()

        assert created_finding.scan_id == scan.id
        assert raced_resource.findings.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        ).exists()
        assert caches["resource_cache"][resource_uid].id == raced_resource.id
        assert caches["resource_failed_findings_cache"][resource_uid] == 1

    def test_process_finding_micro_batch_cache_miss_retry_drops_rolled_back_resource(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider
        resource_uid = "generic-resource-cache-miss-retry"
        cached_resource = Resource.objects.create(
            tenant_id=tenant.id,
            provider=provider,
            uid="generic-cached-resource-retry",
            name="old-cached-resource",
            region="us-west-2",
            service="old-service",
            type="old-type",
        )
        finding = FakeFinding(
            uid="finding-cache-miss-retry-clean-resource-cache",
            status=StatusChoices.FAIL,
            status_extended="missing resource",
            severity=Severity.high,
            check_id="generic_resource_check",
            resource_uid=resource_uid,
            resource_name="generic-resource",
            region="us-east-1",
            service_name="generic-service",
            resource_type="generic-type",
            resource_tags={"team": "platform"},
            resource_metadata={"owner": "security"},
            resource_details={"id": "generic-resource"},
            partition="aws",
            raw={},
            compliance={},
            metadata={"categories": ["security"], "resourcegroup": "identity"},
            muted=False,
        )
        cached_resource_finding = FakeFinding(
            uid="finding-cache-miss-retry-restores-dirty-resource",
            status=StatusChoices.FAIL,
            status_extended="cached resource changed",
            severity=Severity.high,
            check_id="generic_cached_resource_check",
            resource_uid=cached_resource.uid,
            resource_name="new-cached-resource",
            region="eu-west-1",
            service_name="new-service",
            resource_type="new-type",
            resource_tags={},
            resource_metadata={"owner": "platform"},
            resource_details={"id": "cached-resource"},
            partition="aws",
            raw={},
            compliance={},
            metadata={"categories": ["security"], "resourcegroup": "identity"},
            muted=False,
        )
        resource_cache = CacheMissAfterPreResolve(resource_uid)
        resource_cache[cached_resource.uid] = cached_resource
        tag_cache = {}
        resource_failed_findings_cache = {cached_resource.uid: 0}
        scan_resource_cache: set[tuple[str, str, str, str]] = set()
        scan_categories_cache: dict[tuple[str, str], dict[str, int]] = {}
        scan_resource_groups_cache: dict[tuple[str, str], dict[str, int]] = {}
        group_resources_cache: dict[str, set] = {}
        original_bulk_create = ResourceFindingMapping.objects.bulk_create
        original_tag_mapping_bulk_create = ResourceTagMapping.objects.bulk_create
        mapping_bulk_create_calls = []
        tag_mapping_bulk_create_calls = []

        def fail_once_then_bulk_create(objects, *args, **kwargs):
            mapping_bulk_create_calls.append([str(obj.resource_id) for obj in objects])
            if len(mapping_bulk_create_calls) == 1:
                raise IntegrityError("rollback after fallback resource creation")
            return original_bulk_create(objects, *args, **kwargs)

        def track_tag_mappings_bulk_create(objects, *args, **kwargs):
            tag_mapping_bulk_create_calls.append([str(obj.tag_id) for obj in objects])
            return original_tag_mapping_bulk_create(objects, *args, **kwargs)

        with (
            patch("tasks.jobs.scan.CELERY_DEADLOCK_ATTEMPTS", 2),
            patch("tasks.jobs.scan.rls_transaction", new=atomic_rls_transaction),
            patch("api.db_utils.rls_transaction", new=atomic_rls_transaction),
            patch.object(
                ResourceTagMapping.objects,
                "bulk_create",
                side_effect=track_tag_mappings_bulk_create,
            ),
            patch.object(
                ResourceFindingMapping.objects,
                "bulk_create",
                side_effect=fail_once_then_bulk_create,
            ),
        ):
            _process_finding_micro_batch(
                str(tenant.id),
                [finding, cached_resource_finding],
                scan,
                provider,
                resource_cache,
                tag_cache,
                {},
                resource_failed_findings_cache,
                set(),
                scan_resource_cache,
                {},
                scan_categories_cache,
                scan_resource_groups_cache,
                group_resources_cache,
            )

        resource = Resource.objects.get(
            tenant_id=tenant.id,
            provider_id=provider.id,
            uid=resource_uid,
        )
        created_finding = Finding.objects.get(
            tenant_id=tenant.id,
            scan_id=scan.id,
            uid=finding.uid,
        )
        cached_resource.refresh_from_db()

        assert len(mapping_bulk_create_calls) == 2
        assert mapping_bulk_create_calls[0] != mapping_bulk_create_calls[1]
        assert len(tag_mapping_bulk_create_calls) == 2
        assert tag_mapping_bulk_create_calls[0] != tag_mapping_bulk_create_calls[1]
        assert created_finding.scan_id == scan.id
        assert resource.findings.filter(
            tenant_id=tenant.id,
            scan_id=scan.id,
            uid=finding.uid,
        ).exists()
        assert cached_resource.findings.filter(
            tenant_id=tenant.id,
            scan_id=scan.id,
            uid=cached_resource_finding.uid,
        ).exists()
        assert cached_resource.name == cached_resource_finding.resource_name
        assert cached_resource.region == cached_resource_finding.region
        assert cached_resource.service == cached_resource_finding.service_name
        assert cached_resource.type == cached_resource_finding.resource_type
        assert resource_cache[resource_uid].id == resource.id
        assert resource_failed_findings_cache[resource_uid] == 1
        assert resource_failed_findings_cache[cached_resource.uid] == 1
        assert scan_resource_cache == {
            (
                str(resource.id),
                finding.service_name,
                finding.region,
                finding.resource_type,
            ),
            (
                str(cached_resource.id),
                cached_resource_finding.service_name,
                cached_resource_finding.region,
                cached_resource_finding.resource_type,
            ),
        }
        assert (
            tag_cache[("team", "platform")].id
            == ResourceTag.objects.get(
                tenant_id=tenant.id,
                key="team",
                value="platform",
            ).id
        )
        assert scan_categories_cache == {
            ("security", "high"): {"total": 2, "failed": 2, "new_failed": 2}
        }
        assert scan_resource_groups_cache == {
            ("identity", "high"): {"total": 2, "failed": 2, "new_failed": 2}
        }
        assert group_resources_cache == {
            "identity": {resource_uid, cached_resource.uid}
        }

    def test_process_finding_micro_batch_propagates_retryable_cache_miss_db_errors(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider
        resource_uid = "arn:aws:securityhub:us-east-1:123456789012:hub/retryable"

        finding = FakeFinding(
            uid="finding-cache-miss-retryable-error",
            status=StatusChoices.FAIL,
            status_extended="missing hub",
            severity=Severity.high,
            check_id="securityhub_enabled",
            resource_uid=resource_uid,
            resource_name="hub/retryable",
            region="us-east-1",
            service_name="securityhub",
            resource_type="hub",
            resource_tags={},
            resource_metadata={},
            resource_details={},
            partition="aws",
            raw={},
            compliance={},
            metadata={},
            muted=False,
        )

        with (
            patch("tasks.jobs.scan.CELERY_DEADLOCK_ATTEMPTS", 1),
            patch.object(
                Resource.objects,
                "create",
                side_effect=OperationalError("deadlock detected"),
            ),
        ):
            with pytest.raises(OperationalError, match="deadlock detected"):
                self._process_one_finding_micro_batch(
                    tenant,
                    scan,
                    provider,
                    finding,
                    resource_cache=CacheMissAfterPreResolve(resource_uid),
                )

        assert not Finding.objects.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        ).exists()

    def test_process_finding_micro_batch_propagates_unrecovered_cache_miss_integrity_error(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider
        resource_uid = "arn:aws:securityhub:us-east-1:123456789012:hub/unrecovered"

        finding = FakeFinding(
            uid="finding-cache-miss-unrecovered-integrity-error",
            status=StatusChoices.FAIL,
            status_extended="missing hub",
            severity=Severity.high,
            check_id="securityhub_enabled",
            resource_uid=resource_uid,
            resource_name="hub/unrecovered",
            region="us-east-1",
            service_name="securityhub",
            resource_type="hub",
            resource_tags={},
            resource_metadata={},
            resource_details={},
            partition="aws",
            raw={},
            compliance={},
            metadata={},
            muted=False,
        )

        original_resource_filter = Resource.objects.filter
        resource_filter_result = MagicMock()
        resource_filter_result.first.side_effect = [None, None]

        def resource_filter_side_effect(*args, **kwargs):
            if kwargs.get("uid") == resource_uid:
                return resource_filter_result
            return original_resource_filter(*args, **kwargs)

        with (
            patch("tasks.jobs.scan.CELERY_DEADLOCK_ATTEMPTS", 1),
            patch.object(
                Resource.objects,
                "filter",
                side_effect=resource_filter_side_effect,
            ),
            patch.object(
                Resource.objects,
                "create",
                side_effect=IntegrityError("constraint violation"),
            ),
        ):
            with pytest.raises(IntegrityError, match="constraint violation"):
                self._process_one_finding_micro_batch(
                    tenant,
                    scan,
                    provider,
                    finding,
                    resource_cache=CacheMissAfterPreResolve(resource_uid),
                )

        assert not Finding.objects.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        ).exists()

    def test_process_finding_micro_batch_creates_records_and_updates_caches(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider

        finding = FakeFinding(
            uid="finding-new",
            status=StatusChoices.PASS,
            status_extended="all good",
            severity=Severity.low,
            check_id="s3_public_buckets",
            resource_uid="arn:aws:s3:::bucket-1",
            resource_name="bucket-1",
            region="us-east-1",
            service_name="s3",
            resource_type="bucket",
            resource_tags={"env": "dev", "team": "security"},
            resource_metadata={"owner": "secops"},
            resource_details={"arn": "arn:aws:s3:::bucket-1"},
            partition="aws",
            raw={"status": "PASS"},
            compliance={"cis": {"1.1": "PASS"}},
            metadata={"source": "prowler"},
            muted=False,
        )

        resource_cache = {}
        tag_cache = {}
        last_status_cache = {}
        resource_failed_findings_cache = {}
        unique_resources: set[tuple[str, str]] = set()
        scan_resource_cache: set[tuple[str, str, str, str]] = set()
        mute_rules_cache = {}
        scan_categories_cache: dict[tuple[str, str], dict[str, int]] = {}
        scan_resource_groups_cache: dict[tuple[str, str], dict[str, int]] = {}
        group_resources_cache: dict[str, set] = {}

        with (
            patch("tasks.jobs.scan.rls_transaction", new=noop_rls_transaction),
            patch("api.db_utils.rls_transaction", new=noop_rls_transaction),
        ):
            _process_finding_micro_batch(
                str(tenant.id),
                [finding],
                scan,
                provider,
                resource_cache,
                tag_cache,
                last_status_cache,
                resource_failed_findings_cache,
                unique_resources,
                scan_resource_cache,
                mute_rules_cache,
                scan_categories_cache,
                scan_resource_groups_cache,
                group_resources_cache,
            )

        created_finding = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        )
        resource = Resource.objects.get(
            tenant_id=tenant.id, provider_id=provider.id, uid=finding.resource_uid
        )

        assert created_finding.scan_id == scan.id
        assert created_finding.status == StatusChoices.PASS
        assert created_finding.delta == Finding.DeltaChoices.NEW
        assert created_finding.muted is False
        expected_metadata = {**finding.metadata, "compliance": finding.compliance}
        assert created_finding.check_metadata == expected_metadata
        assert created_finding.check_metadata["compliance"] == finding.compliance
        assert created_finding.resource_regions == [finding.region]
        assert created_finding.resource_services == [finding.service_name]
        assert created_finding.resource_types == [finding.resource_type]
        assert created_finding.first_seen_at is not None
        assert created_finding.compliance == finding.compliance

        assert resource.provider_id == provider.id
        assert resource.region == finding.region
        assert resource.service == finding.service_name
        assert resource.type == finding.resource_type
        assert resource.name == finding.resource_name
        assert resource.metadata == json.dumps(
            finding.resource_metadata, cls=CustomEncoder
        )
        assert resource.details == f"{finding.resource_details}"
        assert resource.partition == finding.partition
        assert set(resource.tags.values_list("key", "value")) == set(
            finding.resource_tags.items()
        )
        assert resource.findings.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        ).exists()

        assert resource_cache[finding.resource_uid].id == resource.id
        assert resource_failed_findings_cache[finding.resource_uid] == 0
        assert (resource.uid, resource.region) in unique_resources
        assert (
            str(resource.id),
            resource.service,
            resource.region,
            resource.type,
        ) in scan_resource_cache
        assert set(tag_cache.keys()) == set(finding.resource_tags.items())

    def test_process_finding_micro_batch_manual_mute_and_dirty_resources(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider

        existing_resource = Resource.objects.create(
            tenant_id=tenant.id,
            provider=provider,
            uid="arn:aws:ec2:us-east-1:123456789012:instance/i-001",
            name="i-001",
            region="us-east-1",
            service="ec2",
            type="instance",
            metadata=json.dumps({"old": "meta"}),
            details="old-details",
            partition="aws-old",
        )

        previous_first_seen = datetime(2024, 1, 1, tzinfo=UTC)

        finding = FakeFinding(
            uid="finding-muted",
            status=StatusChoices.FAIL,
            status_extended="failing",
            severity=Severity.high,
            check_id="ec2_public_instance",
            resource_uid=existing_resource.uid,
            resource_name=existing_resource.name,
            region="eu-west-1",
            service_name="eks",
            resource_type="cluster",
            resource_tags={"team": "devsec"},
            resource_metadata={"owner": "platform"},
            resource_details={"id": existing_resource.name},
            partition="aws",
            raw={"status": "FAIL"},
            compliance={"cis": {"1.2": "FAIL"}},
            metadata={"source": "prowler"},
            muted=False,
        )

        resource_cache = {existing_resource.uid: existing_resource}
        tag_cache = {}
        last_status_cache = {finding.uid: (StatusChoices.PASS, previous_first_seen)}
        resource_failed_findings_cache = {existing_resource.uid: 2}
        unique_resources: set[tuple[str, str]] = set()
        scan_resource_cache: set[tuple[str, str, str, str]] = set()
        mute_rules_cache = {finding.uid: "Muted via rule"}
        scan_categories_cache: dict[tuple[str, str], dict[str, int]] = {}
        scan_resource_groups_cache: dict[tuple[str, str], dict[str, int]] = {}
        group_resources_cache: dict[str, set] = {}

        with (
            patch("tasks.jobs.scan.rls_transaction", new=noop_rls_transaction),
            patch("api.db_utils.rls_transaction", new=noop_rls_transaction),
        ):
            _process_finding_micro_batch(
                str(tenant.id),
                [finding],
                scan,
                provider,
                resource_cache,
                tag_cache,
                last_status_cache,
                resource_failed_findings_cache,
                unique_resources,
                scan_resource_cache,
                mute_rules_cache,
                scan_categories_cache,
                scan_resource_groups_cache,
                group_resources_cache,
            )

        existing_resource.refresh_from_db()
        created_finding = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        )

        assert created_finding.delta == Finding.DeltaChoices.CHANGED
        assert created_finding.status == StatusChoices.FAIL
        assert created_finding.muted is True
        assert created_finding.muted_reason == "Muted via rule"
        assert created_finding.muted_at is not None
        assert created_finding.first_seen_at == previous_first_seen
        assert created_finding.compliance == finding.compliance
        assert created_finding.resource_regions == [finding.region]
        assert created_finding.resource_services == [finding.service_name]
        assert created_finding.resource_types == [finding.resource_type]
        assert created_finding.scan_id == scan.id

        assert resource_failed_findings_cache[finding.resource_uid] == 2
        assert (finding.resource_uid, finding.region) in unique_resources
        assert (
            str(existing_resource.id),
            finding.service_name,
            finding.region,
            finding.resource_type,
        ) in scan_resource_cache

        assert existing_resource.region == finding.region
        assert existing_resource.service == finding.service_name
        assert existing_resource.type == finding.resource_type
        assert existing_resource.metadata == json.dumps(
            finding.resource_metadata, cls=CustomEncoder
        )
        assert existing_resource.details == f"{finding.resource_details}"
        assert existing_resource.partition == finding.partition
        assert set(existing_resource.tags.values_list("key", "value")) == {
            ("team", "devsec")
        }
        assert existing_resource.findings.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        ).exists()

        assert resource_cache[finding.resource_uid].region == finding.region
        assert resource_cache[finding.resource_uid].service == finding.service_name
        assert tag_cache.keys() == {("team", "devsec")}

    def test_process_finding_micro_batch_removes_outdated_tags(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider

        def create_resource(name):
            resource = Resource.objects.create(
                tenant_id=tenant.id,
                provider=provider,
                uid=f"arn:aws:ec2:us-east-1:123456789012:instance/{name}",
                name=name,
                region="us-east-1",
                service="ec2",
                type="instance",
            )
            resource.upsert_or_delete_tags(
                [
                    ResourceTag.objects.get_or_create(
                        tenant_id=tenant.id, key=key, value=value
                    )[0]
                    for key, value in (("env", "dev"), ("team", "a"), ("old", "tag"))
                ]
            )
            return resource

        retagged = create_resource("i-retagged")
        untagged_finding = create_resource("i-untagged-finding")

        def create_finding(resource, check_id, tags):
            return FakeFinding(
                uid=f"{check_id}-{resource.name}",
                status=StatusChoices.PASS,
                status_extended="passing",
                severity=Severity.low,
                check_id=check_id,
                resource_uid=resource.uid,
                resource_name=resource.name,
                region=resource.region,
                service_name=resource.service,
                resource_type=resource.type,
                resource_tags=tags,
                resource_metadata={},
                resource_details="",
                partition="aws",
                raw={},
                compliance={},
                metadata={},
                muted=False,
            )

        with (
            patch("tasks.jobs.scan.rls_transaction", new=noop_rls_transaction),
            patch("api.db_utils.rls_transaction", new=noop_rls_transaction),
        ):
            _process_finding_micro_batch(
                str(tenant.id),
                [
                    create_finding(retagged, "check_1", {"env": "prod", "team": "a"}),
                    create_finding(retagged, "check_2", {}),
                    create_finding(untagged_finding, "check_1", {}),
                ],
                scan,
                provider,
                {},
                {},
                {},
                {},
                set(),
                set(),
                {},
                {},
                {},
                {},
            )

        # The new value replaces the previous one and the removed tag disappears
        assert set(retagged.tags.values_list("key", "value")) == {
            ("env", "prod"),
            ("team", "a"),
        }
        # Checks that do not report tags leave the known ones untouched
        assert untagged_finding.tags.count() == 3

    def test_process_finding_micro_batch_skips_unchanged_resource(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider

        resource_metadata = {"owner": "platform", "ports": [22, 443]}
        existing_resource = Resource.objects.create(
            tenant_id=tenant.id,
            provider=provider,
            uid="arn:aws:ec2:us-east-1:123456789012:instance/i-001",
            name="i-001",
            region="us-east-1",
            service="ec2",
            type="instance",
            metadata=json.dumps(resource_metadata, cls=CustomEncoder),
            details="details",
            partition="aws",
        )

        finding = FakeFinding(
            uid="finding-unchanged",
            status=StatusChoices.PASS,
            status_extended="passing",
            severity=Severity.low,
            check_id="ec2_public_instance",
            resource_uid=existing_resource.uid,
            resource_name=existing_resource.name,
            region=existing_resource.region,
            service_name=existing_resource.service,
            resource_type=existing_resource.type,
            resource_tags={},
            resource_metadata=resource_metadata,
            resource_details=existing_resource.details,
            partition=existing_resource.partition,
            raw={"status": "PASS"},
            compliance={},
            metadata={"source": "prowler"},
            muted=False,
        )

        with (
            patch("tasks.jobs.scan.rls_transaction", new=noop_rls_transaction),
            patch("api.db_utils.rls_transaction", new=noop_rls_transaction),
            patch(
                "tasks.jobs.scan.Resource.objects.bulk_update",
                wraps=Resource.objects.bulk_update,
            ) as bulk_update,
        ):
            _process_finding_micro_batch(
                str(tenant.id),
                [finding],
                scan,
                provider,
                {existing_resource.uid: existing_resource},
                {},
                {},
                {existing_resource.uid: 0},
                set(),
                set(),
                {},
                {},
                {},
                {},
            )

        bulk_update.assert_not_called()
        assert Finding.objects.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=finding.uid
        ).exists()

    def test_process_finding_micro_batch_refreshes_empty_resource_name(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider

        # Old resource stored before names were persisted: empty name.
        existing_resource = Resource.objects.create(
            tenant_id=tenant.id,
            provider=provider,
            uid="arn:aws:s3:::my-bucket",
            name="",
            region="us-east-1",
            service="s3",
            type="bucket",
        )

        finding = FakeFinding(
            uid="finding-empty-name",
            status=StatusChoices.PASS,
            status_extended="passing",
            severity=Severity.low,
            check_id="s3_bucket_public_access",
            resource_uid=existing_resource.uid,
            resource_name="my-bucket",
            region="us-east-1",
            service_name="s3",
            resource_type="bucket",
            partition="aws",
            raw={"status": "PASS"},
            metadata={"source": "prowler"},
        )

        resource_cache = {existing_resource.uid: existing_resource}
        tag_cache = {}
        last_status_cache = {}
        resource_failed_findings_cache = {existing_resource.uid: 0}
        unique_resources: set[tuple[str, str]] = set()
        scan_resource_cache: set[tuple[str, str, str, str]] = set()
        mute_rules_cache = {}
        scan_categories_cache: dict[tuple[str, str], dict[str, int]] = {}
        scan_resource_groups_cache: dict[tuple[str, str], dict[str, int]] = {}
        group_resources_cache: dict[str, set] = {}

        with (
            patch("tasks.jobs.scan.rls_transaction", new=noop_rls_transaction),
            patch("api.db_utils.rls_transaction", new=noop_rls_transaction),
        ):
            _process_finding_micro_batch(
                str(tenant.id),
                [finding],
                scan,
                provider,
                resource_cache,
                tag_cache,
                last_status_cache,
                resource_failed_findings_cache,
                unique_resources,
                scan_resource_cache,
                mute_rules_cache,
                scan_categories_cache,
                scan_resource_groups_cache,
                group_resources_cache,
            )

        existing_resource.refresh_from_db()
        assert existing_resource.name == finding.resource_name

    def test_process_finding_micro_batch_skips_long_uid(
        self, tenants_fixture, scans_fixture
    ):
        """Test that findings with UID > 300 chars are skipped (temporary workaround)."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider

        # Create a finding with UID > 300 chars
        long_uid = (
            "prowler-aws-ec2_instance_public_ip-123456789012-us-east-1-" + "x" * 250
        )
        assert len(long_uid) > 300

        finding_with_long_uid = FakeFinding(
            uid=long_uid,
            status=StatusChoices.FAIL,
            status_extended="public instance",
            severity=Severity.high,
            check_id="ec2_instance_public_ip",
            resource_uid="arn:aws:ec2:us-east-1:123456789012:instance/i-long",
            resource_name="i-long-uid-instance",
            region="us-east-1",
            service_name="ec2",
            resource_type="instance",
            resource_tags={},
            resource_metadata={},
            resource_details={},
            partition="aws",
            raw={},
            compliance={},
            metadata={},
            muted=False,
        )

        # Create a normal finding that should be processed
        normal_finding = FakeFinding(
            uid="finding-normal",
            status=StatusChoices.PASS,
            status_extended="all good",
            severity=Severity.low,
            check_id="s3_bucket_encryption",
            resource_uid="arn:aws:s3:::bucket-normal",
            resource_name="bucket-normal",
            region="us-east-1",
            service_name="s3",
            resource_type="bucket",
            resource_tags={},
            resource_metadata={},
            resource_details={},
            partition="aws",
            raw={},
            compliance={},
            metadata={},
            muted=False,
        )

        resource_cache = {}
        tag_cache = {}
        last_status_cache = {}
        resource_failed_findings_cache = {}
        unique_resources: set[tuple[str, str]] = set()
        scan_resource_cache: set[tuple[str, str, str, str]] = set()
        mute_rules_cache = {}
        scan_categories_cache: dict[tuple[str, str], dict[str, int]] = {}
        scan_resource_groups_cache: dict[tuple[str, str], dict[str, int]] = {}
        group_resources_cache: dict[str, set] = {}

        with (
            patch("tasks.jobs.scan.rls_transaction", new=noop_rls_transaction),
            patch("api.db_utils.rls_transaction", new=noop_rls_transaction),
            patch("tasks.jobs.scan.logger") as mock_logger,
        ):
            _process_finding_micro_batch(
                str(tenant.id),
                [finding_with_long_uid, normal_finding],
                scan,
                provider,
                resource_cache,
                tag_cache,
                last_status_cache,
                resource_failed_findings_cache,
                unique_resources,
                scan_resource_cache,
                mute_rules_cache,
                scan_categories_cache,
                scan_resource_groups_cache,
                group_resources_cache,
            )

        # Verify the long UID finding was NOT created
        assert not Finding.objects.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=long_uid
        ).exists()

        # Verify the normal finding WAS created
        assert Finding.objects.filter(
            tenant_id=tenant.id, scan_id=scan.id, uid=normal_finding.uid
        ).exists()

        # Verify logging was called for skipped finding
        assert mock_logger.warning.called
        warning_calls = [str(call) for call in mock_logger.warning.call_args_list]
        assert any(
            "Skipping finding with UID exceeding 300 characters" in str(call)
            for call in warning_calls
        )
        assert any(
            f"Scan {scan.id}: Skipped 1 finding(s)" in str(call)
            for call in warning_calls
        )

    def test_process_finding_micro_batch_tracks_categories(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        provider = scan.provider

        finding1 = FakeFinding(
            uid="finding-cat-1",
            status=StatusChoices.PASS,
            status_extended="all good",
            severity=Severity.low,
            check_id="genai_check",
            resource_uid="arn:aws:bedrock:::model/test",
            resource_name="test-model",
            region="us-east-1",
            service_name="bedrock",
            resource_type="model",
            resource_tags={},
            resource_metadata={},
            resource_details={},
            partition="aws",
            raw={},
            compliance={},
            metadata={"categories": ["gen-ai", "security"]},
            muted=False,
        )

        finding2 = FakeFinding(
            uid="finding-cat-2",
            status=StatusChoices.FAIL,
            status_extended="bad",
            severity=Severity.high,
            check_id="iam_check",
            resource_uid="arn:aws:iam:::user/test",
            resource_name="test-user",
            region="us-east-1",
            service_name="iam",
            resource_type="user",
            resource_tags={},
            resource_metadata={},
            resource_details={},
            partition="aws",
            raw={},
            compliance={},
            metadata={"categories": ["security", "iam"]},
            muted=False,
        )

        resource_cache = {}
        tag_cache = {}
        last_status_cache = {}
        resource_failed_findings_cache = {}
        unique_resources: set[tuple[str, str]] = set()
        scan_resource_cache: set[tuple[str, str, str, str]] = set()
        mute_rules_cache = {}
        scan_categories_cache: dict[tuple[str, str], dict[str, int]] = {}
        scan_resource_groups_cache: dict[tuple[str, str], dict[str, int]] = {}
        group_resources_cache: dict[str, set] = {}

        with (
            patch("tasks.jobs.scan.rls_transaction", new=noop_rls_transaction),
            patch("api.db_utils.rls_transaction", new=noop_rls_transaction),
        ):
            _process_finding_micro_batch(
                str(tenant.id),
                [finding1, finding2],
                scan,
                provider,
                resource_cache,
                tag_cache,
                last_status_cache,
                resource_failed_findings_cache,
                unique_resources,
                scan_resource_cache,
                mute_rules_cache,
                scan_categories_cache,
                scan_resource_groups_cache,
                group_resources_cache,
            )

        # finding1: PASS, severity=low, categories=["gen-ai", "security"]
        # finding2: FAIL, severity=high, categories=["security", "iam"]
        # Keys are (category, severity) tuples
        assert set(scan_categories_cache.keys()) == {
            ("gen-ai", "low"),
            ("security", "low"),
            ("security", "high"),
            ("iam", "high"),
        }
        assert scan_categories_cache[("gen-ai", "low")] == {
            "total": 1,
            "failed": 0,
            "new_failed": 0,
        }
        assert scan_categories_cache[("security", "low")] == {
            "total": 1,
            "failed": 0,
            "new_failed": 0,
        }
        assert scan_categories_cache[("security", "high")] == {
            "total": 1,
            "failed": 1,
            "new_failed": 1,
        }
        assert scan_categories_cache[("iam", "high")] == {
            "total": 1,
            "failed": 1,
            "new_failed": 1,
        }

        created_finding1 = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid="finding-cat-1"
        )
        created_finding2 = Finding.objects.get(
            tenant_id=tenant.id, scan_id=scan.id, uid="finding-cat-2"
        )
        assert set(created_finding1.categories) == {"gen-ai", "security"}
        assert set(created_finding2.categories) == {"security", "iam"}


@pytest.mark.django_db
class TestCreateComplianceRequirements:
    def test_create_compliance_requirements_success(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
        findings_fixture,
        resources_fixture,
    ):
        with patch(
            "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
        ) as mock_compliance_template:
            tenant_id = str(tenants_fixture[0].id)
            scan_id = str(scans_fixture[0].id)

            mock_compliance_template.__getitem__.return_value = {
                "cis_1.4_aws": {
                    "framework": "CIS AWS Foundations Benchmark",
                    "version": "1.4.0",
                    "requirements": {
                        "1.1": {
                            "description": "Ensure root access key does not exist",
                            "checks": {"test_check_id": None},
                            "checks_status": {
                                "pass": 0,
                                "fail": 0,
                                "manual": 0,
                                "total": 1,
                            },
                            "status": "PASS",
                        },
                        "1.2": {
                            "description": "Ensure MFA is enabled for root account",
                            "checks": {"test_check_id": None},
                            "checks_status": {
                                "pass": 0,
                                "fail": 1,
                                "manual": 0,
                                "total": 1,
                            },
                            "status": "FAIL",
                        },
                    },
                },
            }

            result = create_compliance_requirements(tenant_id, scan_id)

            assert "requirements_created" in result
            assert "regions_processed" in result
            assert "compliance_frameworks" in result

    def test_create_compliance_requirements_with_findings(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
        findings_fixture,
    ):
        with patch(
            "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
        ) as mock_compliance_template:
            tenant_id = str(tenants_fixture[0].id)
            scan_id = str(scans_fixture[0].id)

            mock_compliance_template.__getitem__.return_value = {
                "test_compliance": {
                    "framework": "Test Framework",
                    "version": "1.0",
                    "requirements": {
                        "req_1": {
                            "description": "Test Requirement 1",
                            "checks": {"test_check_id": None},
                            "checks_status": {
                                "pass": 2,
                                "fail": 1,
                                "manual": 0,
                                "total": 3,
                            },
                            "status": "FAIL",
                        },
                    },
                }
            }

            result = create_compliance_requirements(tenant_id, scan_id)

            assert "requirements_created" in result

    @pytest.mark.django_db(transaction=True)
    def test_create_compliance_requirements_idempotent_on_rerun(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
        findings_fixture,
    ):
        """Re-running compliance materialization must not raise nor duplicate rows.

        Uses transaction=True because the COPY path commits on its own connection,
        so the test must use real commits (mirroring production) rather than the
        default rollback wrapper.
        """
        from api.models import ComplianceRequirementOverview

        with patch(
            "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
        ) as mock_compliance_template:
            tenant_id = str(tenants_fixture[0].id)
            scan_id = str(scans_fixture[0].id)

            mock_compliance_template.__getitem__.return_value = {
                "test_compliance": {
                    "framework": "Test Framework",
                    "version": "1.0",
                    "requirements": {
                        "req_1": {
                            "description": "Test Requirement 1",
                            "checks": {"test_check_id": None},
                            "checks_status": {
                                "pass": 2,
                                "fail": 1,
                                "manual": 0,
                                "total": 3,
                            },
                            "status": "FAIL",
                        },
                    },
                }
            }

            create_compliance_requirements(tenant_id, scan_id)
            count_after_first = ComplianceRequirementOverview.objects.filter(
                scan_id=scan_id
            ).count()

            # Second run must not raise and must not duplicate rows.
            create_compliance_requirements(tenant_id, scan_id)
            count_after_second = ComplianceRequirementOverview.objects.filter(
                scan_id=scan_id
            ).count()

        assert count_after_first > 0
        assert count_after_second == count_after_first
        with rls_transaction(tenant_id):
            row_versions = {
                row_id.version
                for row_id in ComplianceRequirementOverview.objects.filter(
                    scan_id=scan_id
                ).values_list("id", flat=True)
            }
        assert row_versions == {7}

    def test_create_compliance_requirements_threatscore_counts_from_template(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
        findings_fixture,
    ):
        """ThreatScore finding counts are derived from the template mapping,
        not from each finding's stored ``compliance`` payload."""
        from api.models import ComplianceRequirementOverview

        with patch(
            "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
        ) as mock_compliance_template:
            tenant_id = str(tenants_fixture[0].id)
            scan_id = str(scans_fixture[0].id)

            mock_compliance_template.__getitem__.return_value = {
                "prowler_threatscore_aws": {
                    "framework": "ProwlerThreatScore",
                    "version": "1.0",
                    "requirements": {
                        "1.1.1": {
                            "description": "ThreatScore requirement",
                            "checks": {"test_check_id": None},
                        },
                        "1.1.2": {
                            "description": "Unrelated requirement",
                            "checks": {"other_check_id": None},
                        },
                    },
                },
                "other_framework": {
                    "framework": "Other",
                    "version": "2.0",
                    "requirements": {
                        "a": {
                            "description": "Same check, other framework",
                            "checks": {"test_check_id": None},
                        },
                    },
                },
            }

            create_compliance_requirements(tenant_id, scan_id)

        with rls_transaction(tenant_id):
            counted = sum(
                len(finding.resource_regions or [])
                for finding in Finding.all_objects.filter(
                    scan_id=scan_id,
                    muted=False,
                    status__in=["PASS", "FAIL"],
                    check_id="test_check_id",
                )
            )
            rows = list(
                ComplianceRequirementOverview.objects.filter(
                    scan_id=scan_id
                ).values_list("compliance_id", "requirement_id", "total_findings")
            )
        assert counted > 0
        assert (
            sum(
                total
                for compliance_id, requirement_id, total in rows
                if (compliance_id, requirement_id)
                == ("prowler_threatscore_aws", "1.1.1")
            )
            == counted
        )
        assert all(
            total == 0
            for compliance_id, requirement_id, total in rows
            if (compliance_id, requirement_id) == ("prowler_threatscore_aws", "1.1.2")
        )
        assert all(
            total == 0
            for compliance_id, _, total in rows
            if compliance_id == "other_framework"
        )

    def test_create_compliance_requirements_rows_across_regions_and_frameworks(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
    ):
        from api.models import ComplianceRequirementOverview

        tenant_id = str(tenants_fixture[0].id)
        scan_id = str(scans_fixture[0].id)
        check_status_by_region = {
            "us-east-1": {"check_a": "FAIL", "check_b": "PASS"},
            "eu-west-1": {"check_a": "PASS"},
        }
        template = {
            "fw_one": {
                "framework": "One",
                "version": "1",
                "requirements": {
                    "r1": {"description": "a", "checks": {"check_a": None}},
                    "r2": {
                        "description": "a+b",
                        "checks": {"check_a": None, "check_b": None},
                    },
                },
            },
            "fw_two": {
                "framework": "Two",
                "version": "2",
                "requirements": {
                    "m1": {"description": "manual", "checks": {}},
                },
            },
        }

        with (
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
            ) as mock_compliance_template,
            patch(
                "tasks.jobs.scan._aggregate_findings_by_region",
                return_value=(check_status_by_region, {}),
            ),
        ):
            mock_compliance_template.__getitem__.return_value = template
            result = create_compliance_requirements(tenant_id, scan_id)

        assert result["requirements_created"] == 6
        with rls_transaction(tenant_id):
            rows = set(
                ComplianceRequirementOverview.objects.filter(
                    scan_id=scan_id
                ).values_list(
                    "compliance_id",
                    "requirement_id",
                    "region",
                    "requirement_status",
                    "passed_checks",
                    "failed_checks",
                    "total_checks",
                )
            )
        assert rows == {
            ("fw_one", "r1", "us-east-1", "FAIL", 0, 1, 1),
            ("fw_one", "r1", "eu-west-1", "PASS", 1, 0, 1),
            ("fw_one", "r2", "us-east-1", "FAIL", 1, 1, 2),
            ("fw_one", "r2", "eu-west-1", "PASS", 1, 0, 2),
            ("fw_two", "m1", "us-east-1", "MANUAL", 0, 0, 0),
            ("fw_two", "m1", "eu-west-1", "MANUAL", 0, 0, 0),
        }

    def test_create_compliance_requirements_kubernetes_provider(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
        findings_fixture,
    ):
        with patch(
            "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
        ) as mock_compliance_template:
            tenant = tenants_fixture[0]
            scan = scans_fixture[0]
            provider = aws_provider

            provider.provider = Provider.ProviderChoices.KUBERNETES
            provider.save()
            scan.provider = provider
            scan.save()

            tenant_id = str(tenant.id)
            scan_id = str(scan.id)

            mock_compliance_template.__getitem__.return_value = {
                "kubernetes_cis": {
                    "framework": "CIS Kubernetes Benchmark",
                    "version": "1.6.0",
                    "requirements": {
                        "1.1": {
                            "description": "Test requirement",
                            "checks": {"test_check_id": None},
                            "checks_status": {
                                "pass": 0,
                                "fail": 0,
                                "manual": 0,
                                "total": 1,
                            },
                            "status": "PASS",
                        },
                    },
                },
            }

            result = create_compliance_requirements(tenant_id, scan_id)

            assert "regions_processed" in result

    def test_create_compliance_requirements_empty_template(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
        findings_fixture,
    ):
        with patch(
            "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
        ) as mock_compliance_template:
            tenant_id = str(tenants_fixture[0].id)
            scan_id = str(scans_fixture[0].id)

            mock_compliance_template.__getitem__.return_value = {}

            result = create_compliance_requirements(tenant_id, scan_id)

            assert result["requirements_created"] == 0

    def test_create_compliance_requirements_error_handling(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
        findings_fixture,
    ):
        with patch("tasks.jobs.scan.return_prowler_provider") as mock_prowler_provider:
            tenant_id = str(tenants_fixture[0].id)
            scan_id = str(scans_fixture[0].id)

            mock_prowler_provider.side_effect = Exception(
                "Provider initialization failed"
            )

            with pytest.raises(Exception, match="Provider initialization failed"):
                create_compliance_requirements(tenant_id, scan_id)

    def test_create_compliance_requirements_check_status_priority(
        self, tenants_fixture, scans_fixture, findings_fixture
    ):
        with (
            patch(
                "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
            ) as mock_compliance_template,
            patch(
                "tasks.jobs.scan._persist_compliance_requirement_rows"
            ) as mock_persist,
            patch("tasks.jobs.scan._create_compliance_summaries"),
        ):
            tenant_id = str(tenants_fixture[0].id)
            scan = scans_fixture[0]
            scan_id = str(scan.id)
            existing_finding = findings_fixture[0]

            pass_finding = Finding.objects.create(
                tenant_id=scan.tenant_id,
                uid="pass-finding",
                scan=scan,
                delta=None,
                status=Status.PASS,
                status_extended="pass status",
                impact=Severity.low,
                impact_extended="",
                severity=Severity.low,
                raw_result={"status": Status.PASS},
                tags={},
                check_id=existing_finding.check_id,
                check_metadata={"CheckId": existing_finding.check_id},
                first_seen_at=datetime.now(UTC),
                muted=False,
            )
            resource = existing_finding.resources.first()
            pass_finding.add_resources([resource])

            mock_compliance_template.__getitem__.return_value = {
                "cis_1.4_aws": {
                    "framework": "CIS AWS Foundations Benchmark",
                    "version": "1.4.0",
                    "requirements": {
                        "1.1": {
                            "description": "Test requirement",
                            "checks": {existing_finding.check_id: None},
                            "checks_status": {
                                "pass": 0,
                                "fail": 0,
                                "manual": 0,
                                "total": 1,
                            },
                            "status": "PASS",
                        },
                    },
                },
            }

            create_compliance_requirements(tenant_id, scan_id)

            mock_persist.assert_called_once()
            rows_factory = mock_persist.call_args[0][2]
            requirement_row = next(
                row for row in rows_factory() if row["requirement_id"] == "1.1"
            )
            assert requirement_row["requirement_status"] == "FAIL"

    def test_create_compliance_requirements_multiple_regions(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
        findings_fixture,
    ):
        with patch(
            "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
        ) as mock_compliance_template:
            tenant_id = str(tenants_fixture[0].id)
            scan_id = str(scans_fixture[0].id)

            mock_compliance_template.__getitem__.return_value = {
                "test_compliance": {
                    "framework": "Test Framework",
                    "version": "1.0",
                    "requirements": {
                        "req_1": {
                            "description": "Test Requirement 1",
                            "checks": {"test_check_id": None},
                            "checks_status": {
                                "pass": 2,
                                "fail": 0,
                                "manual": 0,
                                "total": 2,
                            },
                            "status": "PASS",
                        }
                    },
                }
            }

            result = create_compliance_requirements(tenant_id, scan_id)

            assert "requirements_created" in result
            assert len(result["regions_processed"]) >= 0

    def test_create_compliance_requirements_mixed_status_requirements(
        self,
        tenants_fixture,
        scans_fixture,
        aws_provider,
        findings_fixture,
    ):
        with patch(
            "tasks.jobs.scan.PROWLER_COMPLIANCE_OVERVIEW_TEMPLATE"
        ) as mock_compliance_template:
            tenant_id = str(tenants_fixture[0].id)
            scan_id = str(scans_fixture[0].id)

            mock_compliance_template.__getitem__.return_value = {
                "test_compliance": {
                    "framework": "Test Framework",
                    "version": "1.0",
                    "requirements": {
                        "req_1": {
                            "description": "Test Requirement 1",
                            "checks": {"test_check_id": None},
                            "checks_status": {
                                "pass": 2,
                                "fail": 0,
                                "manual": 0,
                                "total": 2,
                            },
                            "status": "PASS",
                        },
                        "req_2": {
                            "description": "Test Requirement 2",
                            "checks": {"test_check_id": None},
                            "checks_status": {
                                "pass": 1,
                                "fail": 1,
                                "manual": 0,
                                "total": 2,
                            },
                            "status": "FAIL",
                        },
                    },
                }
            }

            result = create_compliance_requirements(tenant_id, scan_id)

            assert "requirements_created" in result
            assert result["requirements_created"] >= 0


class TestComplianceRequirementCopy:
    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_streams_csv(
        self, mock_psycopg_connection, settings
    ):
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        captured = {}

        def copy_side_effect(sql, file_obj):
            captured["sql"] = sql
            captured["data"] = file_obj.read()

        cursor.copy_expert.side_effect = copy_side_effect

        row = {
            "id": uuid.uuid4(),
            "tenant_id": str(uuid.uuid4()),
            "compliance_id": "cisa_aws",
            "framework": "CISA",
            "version": None,
            "description": "desc",
            "region": "us-east-1",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 1,
            "failed_checks": 0,
            "total_checks": 1,
            "scan_id": uuid.uuid4(),
        }

        with patch.object(MainRouter, "admin_db", "admin"):
            _copy_compliance_requirement_rows(
                str(row["tenant_id"]), str(row["scan_id"]), [row], 2000
            )

        mock_psycopg_connection.assert_called_once_with("admin")
        connection.cursor.assert_called_once()
        # One execute for set_config plus one for the scan's DELETE.
        assert cursor.execute.call_count == 2
        delete_sql, delete_params = cursor.execute.call_args_list[1][0]
        assert "DELETE FROM compliance_requirements_overviews" in delete_sql
        assert delete_params == [str(row["tenant_id"]), str(row["scan_id"])]
        cursor.copy_expert.assert_called_once()
        connection.commit.assert_called_once()

        csv_rows = list(csv.reader(StringIO(captured["data"])))
        assert csv_rows[0][0] == str(row["id"])
        assert csv_rows[0][5] == ""
        assert csv_rows[0][-1] == str(row["scan_id"])

    @patch("tasks.jobs.scan.ComplianceRequirementOverview.objects.filter")
    @patch("tasks.jobs.scan.ComplianceRequirementOverview.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    @patch(
        "tasks.jobs.scan._copy_compliance_requirement_rows",
        side_effect=Exception("copy failed"),
    )
    def test_persist_compliance_requirement_rows_fallback(
        self, mock_copy, mock_rls_transaction, mock_bulk_create, mock_filter
    ):
        inserted_at = datetime.now(UTC)
        row = {
            "id": uuid.uuid4(),
            "tenant_id": str(uuid.uuid4()),
            "inserted_at": inserted_at,
            "compliance_id": "cisa_aws",
            "framework": "CISA",
            "version": "1.0",
            "description": "desc",
            "region": "us-east-1",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 1,
            "failed_checks": 0,
            "total_checks": 1,
            "scan_id": uuid.uuid4(),
        }

        tenant_id = row["tenant_id"]
        scan_id = str(row["scan_id"])

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        _persist_compliance_requirement_rows(tenant_id, scan_id, lambda: [row])

        mock_copy.assert_called_once()
        assert mock_copy.call_args[0][0] == tenant_id
        assert mock_copy.call_args[0][1] == scan_id
        mock_rls_transaction.assert_called_once_with(tenant_id)
        # The fallback replaces the scan's rows: delete + insert atomically.
        mock_filter.assert_called_once_with(scan_id=scan_id)
        mock_filter.return_value.delete.assert_called_once()
        mock_bulk_create.assert_called_once()

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]
        assert len(objects) == 1
        fallback = objects[0]
        assert fallback.version == row["version"]
        assert fallback.compliance_id == row["compliance_id"]

    @patch("tasks.jobs.scan.ComplianceRequirementOverview.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    @patch("tasks.jobs.scan._copy_compliance_requirement_rows", return_value=0)
    def test_persist_compliance_requirement_rows_no_rows(
        self, mock_copy, mock_rls_transaction, mock_bulk_create
    ):
        # Even with no rows the COPY path runs: it must clear the scan's
        # previous rows so a re-run with fewer findings drops stale data.
        total = _persist_compliance_requirement_rows(
            str(uuid.uuid4()), str(uuid.uuid4()), lambda: []
        )

        assert total == 0
        mock_copy.assert_called_once()
        mock_rls_transaction.assert_not_called()
        mock_bulk_create.assert_not_called()

    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_multiple_rows(
        self, mock_psycopg_connection, settings
    ):
        """Test COPY with multiple rows to ensure batch processing works correctly."""
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        captured = {}

        def copy_side_effect(sql, file_obj):
            captured["sql"] = sql
            captured["data"] = file_obj.read()

        cursor.copy_expert.side_effect = copy_side_effect

        tenant_id = str(uuid.uuid4())
        scan_id = uuid.uuid4()
        inserted_at = datetime.now(UTC)

        rows = [
            {
                "id": uuid.uuid4(),
                "tenant_id": tenant_id,
                "inserted_at": inserted_at,
                "compliance_id": "cisa_aws",
                "framework": "CISA",
                "version": "1.0",
                "description": "First requirement",
                "region": "us-east-1",
                "requirement_id": "req-1",
                "requirement_status": "PASS",
                "passed_checks": 5,
                "failed_checks": 0,
                "total_checks": 5,
                "scan_id": scan_id,
            },
            {
                "id": uuid.uuid4(),
                "tenant_id": tenant_id,
                "inserted_at": inserted_at,
                "compliance_id": "cisa_aws",
                "framework": "CISA",
                "version": "1.0",
                "description": "Second requirement",
                "region": "us-west-2",
                "requirement_id": "req-2",
                "requirement_status": "FAIL",
                "passed_checks": 3,
                "failed_checks": 2,
                "total_checks": 5,
                "scan_id": scan_id,
            },
            {
                "id": uuid.uuid4(),
                "tenant_id": tenant_id,
                "inserted_at": inserted_at,
                "compliance_id": "aws_foundational_security_aws",
                "framework": "AWS-Foundational-Security-Best-Practices",
                "version": "2.0",
                "description": "Third requirement",
                "region": "eu-west-1",
                "requirement_id": "req-3",
                "requirement_status": "MANUAL",
                "passed_checks": 0,
                "failed_checks": 0,
                "total_checks": 3,
                "scan_id": scan_id,
            },
        ]

        with patch.object(MainRouter, "admin_db", "admin"):
            _copy_compliance_requirement_rows(tenant_id, str(scan_id), rows, 2000)

        mock_psycopg_connection.assert_called_once_with("admin")
        connection.cursor.assert_called_once()
        # set_config + DELETE of the scan's previous rows.
        assert cursor.execute.call_count == 2
        cursor.copy_expert.assert_called_once()

        csv_rows = list(csv.reader(StringIO(captured["data"])))
        assert len(csv_rows) == 3

        # Validate first row
        assert csv_rows[0][0] == str(rows[0]["id"])
        assert csv_rows[0][1] == tenant_id
        assert csv_rows[0][3] == "cisa_aws"
        assert csv_rows[0][4] == "CISA"
        assert csv_rows[0][6] == "First requirement"
        assert csv_rows[0][7] == "us-east-1"
        assert csv_rows[0][10] == "5"
        assert csv_rows[0][11] == "0"
        assert csv_rows[0][12] == "5"

        # Validate second row
        assert csv_rows[1][0] == str(rows[1]["id"])
        assert csv_rows[1][7] == "us-west-2"
        assert csv_rows[1][9] == "FAIL"
        assert csv_rows[1][10] == "3"
        assert csv_rows[1][11] == "2"

        # Validate third row
        assert csv_rows[2][0] == str(rows[2]["id"])
        assert csv_rows[2][3] == "aws_foundational_security_aws"
        assert csv_rows[2][5] == "2.0"
        assert csv_rows[2][9] == "MANUAL"

    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_batches_share_one_transaction(
        self, mock_psycopg_connection, settings
    ):
        """Every COPY batch runs on the same connection with a single commit."""
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        inserted_at = datetime.now(UTC)
        rows = [
            {
                "id": uuid.uuid4(),
                "tenant_id": tenant_id,
                "inserted_at": inserted_at,
                "compliance_id": "cisa_aws",
                "framework": "CISA",
                "version": "1.0",
                "description": f"Requirement {index}",
                "region": "us-east-1",
                "requirement_id": f"req-{index}",
                "requirement_status": "PASS",
                "passed_checks": 1,
                "failed_checks": 0,
                "total_checks": 1,
                "scan_id": scan_id,
            }
            for index in range(3)
        ]

        with patch.object(MainRouter, "admin_db", "admin"):
            total = _copy_compliance_requirement_rows(tenant_id, scan_id, rows, 1)

        assert total == 3
        # One connection, three COPY statements, one commit for the whole scan.
        mock_psycopg_connection.assert_called_once_with("admin")
        assert cursor.copy_expert.call_count == 3
        connection.commit.assert_called_once()
        connection.rollback.assert_not_called()

    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_null_values(
        self, mock_psycopg_connection, settings
    ):
        """Test COPY handles NULL/None values correctly in nullable fields."""
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        captured = {}

        def copy_side_effect(sql, file_obj):
            captured["sql"] = sql
            captured["data"] = file_obj.read()

        cursor.copy_expert.side_effect = copy_side_effect

        # Row with all nullable fields set to None/empty
        row = {
            "id": uuid.uuid4(),
            "tenant_id": str(uuid.uuid4()),
            "compliance_id": "test_framework",
            "framework": "Test",
            "version": None,  # nullable
            "description": None,  # nullable
            "region": "",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 0,
            "failed_checks": 0,
            "total_checks": 0,
            "scan_id": uuid.uuid4(),
        }

        with patch.object(MainRouter, "admin_db", "admin"):
            _copy_compliance_requirement_rows(
                str(row["tenant_id"]), str(row["scan_id"]), [row], 2000
            )

        csv_rows = list(csv.reader(StringIO(captured["data"])))
        assert len(csv_rows) == 1

        # Validate that None values are converted to empty strings in CSV
        assert csv_rows[0][5] == ""  # version
        assert csv_rows[0][6] == ""  # description

    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_special_characters(
        self, mock_psycopg_connection, settings
    ):
        """Test COPY correctly escapes special characters in CSV."""
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        captured = {}

        def copy_side_effect(sql, file_obj):
            captured["sql"] = sql
            captured["data"] = file_obj.read()

        cursor.copy_expert.side_effect = copy_side_effect

        # Row with special characters that need escaping
        row = {
            "id": uuid.uuid4(),
            "tenant_id": str(uuid.uuid4()),
            "compliance_id": 'framework"with"quotes',
            "framework": "Framework,with,commas",
            "version": "1.0",
            "description": 'Description with "quotes", commas, and\nnewlines',
            "region": "us-east-1",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 1,
            "failed_checks": 0,
            "total_checks": 1,
            "scan_id": uuid.uuid4(),
        }

        with patch.object(MainRouter, "admin_db", "admin"):
            _copy_compliance_requirement_rows(
                str(row["tenant_id"]), str(row["scan_id"]), [row], 2000
            )

        # Verify CSV was generated (csv module handles escaping automatically)
        csv_rows = list(csv.reader(StringIO(captured["data"])))
        assert len(csv_rows) == 1

        # Verify special characters are preserved after CSV parsing
        assert csv_rows[0][3] == 'framework"with"quotes'
        assert csv_rows[0][4] == "Framework,with,commas"
        assert "quotes" in csv_rows[0][6]
        assert "commas" in csv_rows[0][6]

    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_missing_inserted_at(
        self, mock_psycopg_connection, settings
    ):
        """Test COPY uses current datetime when inserted_at is missing."""
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        captured = {}

        def copy_side_effect(sql, file_obj):
            captured["sql"] = sql
            captured["data"] = file_obj.read()

        cursor.copy_expert.side_effect = copy_side_effect

        # Row without inserted_at field
        row = {
            "id": uuid.uuid4(),
            "tenant_id": str(uuid.uuid4()),
            "compliance_id": "test_framework",
            "framework": "Test",
            "version": "1.0",
            "description": "desc",
            "region": "us-east-1",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 1,
            "failed_checks": 0,
            "total_checks": 1,
            "scan_id": uuid.uuid4(),
            # Note: inserted_at is intentionally missing
        }

        before_call = datetime.now(UTC)
        with patch.object(MainRouter, "admin_db", "admin"):
            _copy_compliance_requirement_rows(
                str(row["tenant_id"]), str(row["scan_id"]), [row], 2000
            )
        after_call = datetime.now(UTC)

        csv_rows = list(csv.reader(StringIO(captured["data"])))
        assert len(csv_rows) == 1

        # Verify inserted_at was auto-generated and is a valid ISO datetime
        inserted_at_str = csv_rows[0][2]
        inserted_at = datetime.fromisoformat(inserted_at_str)
        assert before_call <= inserted_at <= after_call

    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_transaction_rollback_on_copy_error(
        self, mock_psycopg_connection, settings
    ):
        """Test transaction is rolled back when copy_expert fails."""
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        # Simulate copy_expert failure
        cursor.copy_expert.side_effect = Exception("COPY command failed")

        row = {
            "id": uuid.uuid4(),
            "tenant_id": str(uuid.uuid4()),
            "compliance_id": "test",
            "framework": "Test",
            "version": "1.0",
            "description": "desc",
            "region": "us-east-1",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 1,
            "failed_checks": 0,
            "total_checks": 1,
            "scan_id": uuid.uuid4(),
        }

        with patch.object(MainRouter, "admin_db", "admin"):
            with pytest.raises(Exception, match="COPY command failed"):
                _copy_compliance_requirement_rows(
                    str(row["tenant_id"]), str(row["scan_id"]), [row], 2000
                )

        # Verify rollback was called
        connection.rollback.assert_called_once()
        connection.commit.assert_not_called()

    @pytest.mark.parametrize("mismatched_field", ["tenant_id", "scan_id"])
    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_rejects_out_of_scope_rows(
        self, mock_psycopg_connection, mismatched_field, settings
    ):
        """COPY bypasses RLS, so rows from another tenant/scan must be rejected."""
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        row = {
            "id": uuid.uuid4(),
            "tenant_id": tenant_id,
            "compliance_id": "test",
            "framework": "Test",
            "version": "1.0",
            "description": "desc",
            "region": "us-east-1",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 1,
            "failed_checks": 0,
            "total_checks": 1,
            "scan_id": scan_id,
        }
        row[mismatched_field] = str(uuid.uuid4())

        with patch.object(MainRouter, "admin_db", "admin"):
            with pytest.raises(ComplianceRowScopeError):
                _copy_compliance_requirement_rows(tenant_id, scan_id, [row], 2000)

        cursor.copy_expert.assert_not_called()
        connection.rollback.assert_called_once()
        connection.commit.assert_not_called()

    @patch("tasks.jobs.scan.ComplianceRequirementOverview")
    @patch("tasks.jobs.scan.rls_transaction")
    @patch(
        "tasks.jobs.scan._copy_compliance_requirement_rows",
        side_effect=ComplianceRowScopeError("out of scope"),
    )
    def test_persist_compliance_requirement_rows_does_not_fall_back_on_scope_error(
        self, mock_copy, mock_rls_transaction, mock_model
    ):
        """A scope violation is a caller bug: the ORM fallback must not persist it."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())

        with pytest.raises(ComplianceRowScopeError):
            _persist_compliance_requirement_rows(tenant_id, scan_id, lambda: [])

        mock_copy.assert_called_once()
        mock_rls_transaction.assert_not_called()
        mock_model.objects.filter.assert_not_called()
        mock_model.objects.bulk_create.assert_not_called()

    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_transaction_rollback_on_set_config_error(
        self, mock_psycopg_connection, settings
    ):
        """Test transaction is rolled back when SET_CONFIG fails."""
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        # Simulate cursor.execute failure
        cursor.execute.side_effect = Exception("SET prowler.tenant_id failed")

        row = {
            "id": uuid.uuid4(),
            "tenant_id": str(uuid.uuid4()),
            "compliance_id": "test",
            "framework": "Test",
            "version": "1.0",
            "description": "desc",
            "region": "us-east-1",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 1,
            "failed_checks": 0,
            "total_checks": 1,
            "scan_id": uuid.uuid4(),
        }

        with patch.object(MainRouter, "admin_db", "admin"):
            with pytest.raises(Exception, match="SET prowler.tenant_id failed"):
                _copy_compliance_requirement_rows(
                    str(row["tenant_id"]), str(row["scan_id"]), [row], 2000
                )

        # Verify rollback was called
        connection.rollback.assert_called_once()
        connection.commit.assert_not_called()

    @patch("tasks.jobs.scan.psycopg_connection")
    def test_copy_compliance_requirement_rows_commit_on_success(
        self, mock_psycopg_connection, settings
    ):
        """Test transaction is committed on successful COPY."""
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        cursor.copy_expert.return_value = None  # Success

        row = {
            "id": uuid.uuid4(),
            "tenant_id": str(uuid.uuid4()),
            "compliance_id": "test",
            "framework": "Test",
            "version": "1.0",
            "description": "desc",
            "region": "us-east-1",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 1,
            "failed_checks": 0,
            "total_checks": 1,
            "scan_id": uuid.uuid4(),
        }

        with patch.object(MainRouter, "admin_db", "admin"):
            _copy_compliance_requirement_rows(
                str(row["tenant_id"]), str(row["scan_id"]), [row], 2000
            )

        # Verify commit was called and rollback was not
        connection.commit.assert_called_once()
        connection.rollback.assert_not_called()
        # Verify autocommit was disabled
        assert connection.autocommit is False

    @patch("tasks.jobs.scan._copy_compliance_requirement_rows")
    def test_persist_compliance_requirement_rows_success(self, mock_copy):
        """Test successful COPY path without fallback to ORM."""
        mock_copy.return_value = 1  # Success, no exception

        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        rows = [
            {
                "id": uuid.uuid4(),
                "tenant_id": tenant_id,
                "inserted_at": datetime.now(UTC),
                "compliance_id": "test",
                "framework": "Test",
                "version": "1.0",
                "description": "desc",
                "region": "us-east-1",
                "requirement_id": "req-1",
                "requirement_status": "PASS",
                "passed_checks": 1,
                "failed_checks": 0,
                "total_checks": 1,
                "scan_id": scan_id,
            }
        ]

        total = _persist_compliance_requirement_rows(tenant_id, scan_id, lambda: rows)

        assert total == 1
        mock_copy.assert_called_once()
        copy_args = mock_copy.call_args[0]
        assert copy_args[0] == tenant_id
        assert copy_args[1] == scan_id
        assert list(copy_args[2]) == rows

    @patch("tasks.jobs.scan.logger")
    @patch("tasks.jobs.scan.ComplianceRequirementOverview.objects.filter")
    @patch("tasks.jobs.scan.ComplianceRequirementOverview.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    @patch(
        "tasks.jobs.scan._copy_compliance_requirement_rows",
        side_effect=Exception("COPY failed"),
    )
    def test_persist_compliance_requirement_rows_fallback_logging(
        self,
        mock_copy,
        mock_rls_transaction,
        mock_bulk_create,
        mock_filter,
        mock_logger,
    ):
        """Test logger.exception is called when COPY fails and fallback occurs."""
        tenant_id = str(uuid.uuid4())
        row = {
            "id": uuid.uuid4(),
            "tenant_id": tenant_id,
            "inserted_at": datetime.now(UTC),
            "compliance_id": "test",
            "framework": "Test",
            "version": "1.0",
            "description": "desc",
            "region": "us-east-1",
            "requirement_id": "req-1",
            "requirement_status": "PASS",
            "passed_checks": 1,
            "failed_checks": 0,
            "total_checks": 1,
            "scan_id": uuid.uuid4(),
        }

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        _persist_compliance_requirement_rows(
            tenant_id, str(row["scan_id"]), lambda: [row]
        )

        # Verify logger.exception was called
        mock_logger.exception.assert_called_once()
        args, kwargs = mock_logger.exception.call_args
        assert "COPY bulk insert" in args[0]
        assert "falling back to ORM" in args[0]
        assert kwargs.get("exc_info") is not None

    @patch("tasks.jobs.scan.ComplianceRequirementOverview.objects.filter")
    @patch("tasks.jobs.scan.ComplianceRequirementOverview.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    @patch(
        "tasks.jobs.scan._copy_compliance_requirement_rows",
        side_effect=Exception("copy failed"),
    )
    def test_persist_compliance_requirement_rows_fallback_multiple_rows(
        self, mock_copy, mock_rls_transaction, mock_bulk_create, mock_filter
    ):
        """Test ORM fallback with multiple rows."""
        tenant_id = str(uuid.uuid4())
        scan_id = uuid.uuid4()
        inserted_at = datetime.now(UTC)

        rows = [
            {
                "id": uuid.uuid4(),
                "tenant_id": tenant_id,
                "inserted_at": inserted_at,
                "compliance_id": "cisa_aws",
                "framework": "CISA",
                "version": "1.0",
                "description": "First requirement",
                "region": "us-east-1",
                "requirement_id": "req-1",
                "requirement_status": "PASS",
                "passed_checks": 5,
                "failed_checks": 0,
                "total_checks": 5,
                "scan_id": scan_id,
            },
            {
                "id": uuid.uuid4(),
                "tenant_id": tenant_id,
                "inserted_at": inserted_at,
                "compliance_id": "cisa_aws",
                "framework": "CISA",
                "version": "1.0",
                "description": "Second requirement",
                "region": "us-west-2",
                "requirement_id": "req-2",
                "requirement_status": "FAIL",
                "passed_checks": 2,
                "failed_checks": 3,
                "total_checks": 5,
                "scan_id": scan_id,
            },
        ]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        total = _persist_compliance_requirement_rows(
            tenant_id, str(scan_id), lambda: rows
        )

        assert total == 2
        mock_copy.assert_called_once()
        mock_rls_transaction.assert_called_once_with(tenant_id)
        mock_filter.assert_called_once_with(scan_id=str(scan_id))
        mock_bulk_create.assert_called_once()

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]
        assert len(objects) == 2
        assert kwargs["batch_size"] == 500

        # Validate first object
        assert objects[0].id == rows[0]["id"]
        assert objects[0].tenant_id == rows[0]["tenant_id"]
        assert objects[0].compliance_id == rows[0]["compliance_id"]
        assert objects[0].framework == rows[0]["framework"]
        assert objects[0].region == rows[0]["region"]
        assert objects[0].passed_checks == 5
        assert objects[0].failed_checks == 0

        # Validate second object
        assert objects[1].id == rows[1]["id"]
        assert objects[1].requirement_id == rows[1]["requirement_id"]
        assert objects[1].requirement_status == rows[1]["requirement_status"]
        assert objects[1].passed_checks == 2
        assert objects[1].failed_checks == 3

    @patch("tasks.jobs.scan.ComplianceRequirementOverview.objects.filter")
    @patch("tasks.jobs.scan.ComplianceRequirementOverview.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    @patch(
        "tasks.jobs.scan._copy_compliance_requirement_rows",
        side_effect=Exception("copy failed"),
    )
    def test_persist_compliance_requirement_rows_fallback_all_fields(
        self, mock_copy, mock_rls_transaction, mock_bulk_create, mock_filter
    ):
        """Test ORM fallback correctly maps all fields from row dict to model."""
        tenant_id = str(uuid.uuid4())
        row_id = uuid.uuid4()
        scan_id = uuid.uuid4()
        inserted_at = datetime.now(UTC)

        row = {
            "id": row_id,
            "tenant_id": tenant_id,
            "inserted_at": inserted_at,
            "compliance_id": "aws_foundational_security_aws",
            "framework": "AWS-Foundational-Security-Best-Practices",
            "version": "2.0",
            "description": "Ensure MFA is enabled",
            "region": "eu-west-1",
            "requirement_id": "iam.1",
            "requirement_status": "FAIL",
            "passed_checks": 10,
            "failed_checks": 5,
            "total_checks": 15,
            "scan_id": scan_id,
        }

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        _persist_compliance_requirement_rows(tenant_id, str(scan_id), lambda: [row])

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]
        assert len(objects) == 1

        obj = objects[0]
        # Validate ALL fields are correctly mapped
        assert obj.id == row_id
        assert obj.tenant_id == tenant_id
        assert obj.inserted_at == inserted_at
        assert obj.compliance_id == "aws_foundational_security_aws"
        assert obj.framework == "AWS-Foundational-Security-Best-Practices"
        assert obj.version == "2.0"
        assert obj.description == "Ensure MFA is enabled"
        assert obj.region == "eu-west-1"
        assert obj.requirement_id == "iam.1"
        assert obj.requirement_status == "FAIL"
        assert obj.passed_checks == 10
        assert obj.failed_checks == 5
        assert obj.total_checks == 15
        assert obj.scan_id == scan_id


@pytest.mark.django_db
class TestCreateComplianceSummaries:
    """Test _create_compliance_summaries function."""

    @patch("tasks.jobs.scan.ComplianceOverviewSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_create_compliance_summaries_mixed_statuses(
        self, mock_rls_transaction, mock_bulk_create
    ):
        """Test creating summaries with mixed requirement statuses (PASS/FAIL/MANUAL)."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())

        # Simulate pre-computed requirement statuses
        requirement_statuses = {
            ("compliance1", "req1"): {
                "fail_count": 0,
                "pass_count": 5,
                "total_count": 5,
            },
            ("compliance1", "req2"): {
                "fail_count": 2,
                "pass_count": 3,
                "total_count": 5,
            },
            ("compliance1", "req3"): {
                "fail_count": 0,
                "pass_count": 3,
                "total_count": 5,
            },
            ("compliance2", "req1"): {
                "fail_count": 1,
                "pass_count": 0,
                "total_count": 5,
            },
        }

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        _create_compliance_summaries(tenant_id, scan_id, requirement_statuses)

        mock_rls_transaction.assert_called_once_with(tenant_id)
        mock_bulk_create.assert_called_once()

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]
        assert len(objects) == 2
        assert kwargs["batch_size"] == 500

        # Find compliance1 and compliance2 summaries
        comp1 = next(obj for obj in objects if obj.compliance_id == "compliance1")
        comp2 = next(obj for obj in objects if obj.compliance_id == "compliance2")

        # compliance1: req1=PASS, req2=FAIL (has fail_count), req3=MANUAL (pass < total)
        assert comp1.total_requirements == 3
        assert comp1.requirements_passed == 1
        assert comp1.requirements_failed == 1
        assert comp1.requirements_manual == 1

        # compliance2: req1=FAIL (has fail_count)
        assert comp2.total_requirements == 1
        assert comp2.requirements_passed == 0
        assert comp2.requirements_failed == 1
        assert comp2.requirements_manual == 0

    @patch("tasks.jobs.scan.ComplianceOverviewSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_create_compliance_summaries_empty_input(
        self, mock_rls_transaction, mock_bulk_create
    ):
        """Test with empty requirement_statuses dict - should not create any summaries."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        requirement_statuses = {}

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        _create_compliance_summaries(tenant_id, scan_id, requirement_statuses)

        # Should not call bulk_create with empty list
        mock_bulk_create.assert_not_called()

    @patch("tasks.jobs.scan.ComplianceOverviewSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_create_compliance_summaries_all_pass(
        self, mock_rls_transaction, mock_bulk_create
    ):
        """Test creating summaries when all requirements pass."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())

        requirement_statuses = {
            ("comp1", "req1"): {"fail_count": 0, "pass_count": 10, "total_count": 10},
            ("comp1", "req2"): {"fail_count": 0, "pass_count": 5, "total_count": 5},
        }

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        _create_compliance_summaries(tenant_id, scan_id, requirement_statuses)

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]
        assert len(objects) == 1

        obj = objects[0]
        assert obj.compliance_id == "comp1"
        assert obj.total_requirements == 2
        assert obj.requirements_passed == 2
        assert obj.requirements_failed == 0
        assert obj.requirements_manual == 0

    @patch("tasks.jobs.scan.ComplianceOverviewSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_create_compliance_summaries_all_fail(
        self, mock_rls_transaction, mock_bulk_create
    ):
        """Test creating summaries when all requirements fail."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())

        requirement_statuses = {
            ("comp1", "req1"): {"fail_count": 3, "pass_count": 7, "total_count": 10},
            ("comp1", "req2"): {"fail_count": 1, "pass_count": 4, "total_count": 5},
        }

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        _create_compliance_summaries(tenant_id, scan_id, requirement_statuses)

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]
        assert len(objects) == 1

        obj = objects[0]
        assert obj.compliance_id == "comp1"
        assert obj.total_requirements == 2
        assert obj.requirements_passed == 0
        assert obj.requirements_failed == 2
        assert obj.requirements_manual == 0

    @patch("tasks.jobs.scan.ComplianceOverviewSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_create_compliance_summaries_correct_aggregation(
        self, mock_rls_transaction, mock_bulk_create
    ):
        """Test that requirements are correctly aggregated to compliance level."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())

        requirement_statuses = {
            ("compliance_a", "req1"): {
                "fail_count": 0,
                "pass_count": 10,
                "total_count": 10,
            },
            ("compliance_a", "req2"): {
                "fail_count": 1,
                "pass_count": 9,
                "total_count": 10,
            },
            ("compliance_a", "req3"): {
                "fail_count": 0,
                "pass_count": 5,
                "total_count": 10,
            },
            ("compliance_b", "req1"): {
                "fail_count": 0,
                "pass_count": 8,
                "total_count": 8,
            },
        }

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        _create_compliance_summaries(tenant_id, scan_id, requirement_statuses)

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]
        assert len(objects) == 2

        comp_a = next(obj for obj in objects if obj.compliance_id == "compliance_a")
        comp_b = next(obj for obj in objects if obj.compliance_id == "compliance_b")

        # compliance_a: req1=PASS, req2=FAIL, req3=MANUAL
        assert comp_a.total_requirements == 3
        assert comp_a.requirements_passed == 1
        assert comp_a.requirements_failed == 1
        assert comp_a.requirements_manual == 1

        # compliance_b: req1=PASS
        assert comp_b.total_requirements == 1
        assert comp_b.requirements_passed == 1
        assert comp_b.requirements_failed == 0
        assert comp_b.requirements_manual == 0


@pytest.mark.django_db
class TestNormalizedComplianceKey:
    """Test _normalized_compliance_key function."""

    def test_normalized_compliance_key_normal_strings(self):
        """Test normalization with normal framework and version strings."""
        result = _normalized_compliance_key("AWS-Foundational-Security", "2.0")
        assert result == "awsfoundationalsecurity20"

    def test_normalized_compliance_key_with_underscores(self):
        """Test normalization removes underscores."""
        result = _normalized_compliance_key("CIS_AWS_Foundations", "1_5_0")
        assert result == "cisawsfoundations150"

    def test_normalized_compliance_key_none_framework(self):
        """Test normalization with None framework."""
        result = _normalized_compliance_key(None, "1.0")
        assert result == "10"

    def test_normalized_compliance_key_none_version(self):
        """Test normalization with None version."""
        result = _normalized_compliance_key("AWS-Security", None)
        assert result == "awssecurity"

    def test_normalized_compliance_key_both_none(self):
        """Test normalization with both framework and version as None."""
        result = _normalized_compliance_key(None, None)
        assert result == ""

    def test_normalized_compliance_key_empty_strings(self):
        """Test normalization with empty strings."""
        result = _normalized_compliance_key("", "")
        assert result == ""

    def test_normalized_compliance_key_mixed_case(self):
        """Test normalization lowercases strings."""
        result = _normalized_compliance_key("AWS-FOUNDATIONAL", "V2.0")
        assert result == "awsfoundationalv20"

    def test_normalized_compliance_key_complex_pattern(self):
        """Test normalization with complex patterns."""
        result = _normalized_compliance_key("PCI-DSS_v3-2-1", "2023-Update")
        assert result == "pcidssv3212023update"


@pytest.mark.django_db
class TestAggregateFindings:
    """Test aggregate_findings function."""

    @patch("tasks.jobs.scan.ScanSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_creates_scan_summaries(
        self,
        mock_rls_transaction,
        mock_bulk_create,
        tenants_fixture,
        scans_fixture,
        findings_fixture,
    ):
        """Test that aggregate_findings creates ScanSummary records."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        aggregate_findings(str(tenant.id), str(scan.id))

        mock_rls_transaction.assert_called()
        mock_bulk_create.assert_called_once()

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]
        assert kwargs["batch_size"] == 3000
        # Should have created at least one summary
        assert len(objects) > 0

    @patch("tasks.jobs.scan.Finding.objects.filter")
    @patch("tasks.jobs.scan.ScanSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_excludes_muted_from_counts(
        self, mock_rls_transaction, mock_bulk_create, mock_findings_filter
    ):
        """Test that muted findings are excluded from fail/pass counts but counted separately."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())

        # Mock findings queryset
        mock_queryset = MagicMock()
        mock_queryset.values.return_value = mock_queryset
        mock_queryset.annotate.return_value = [
            {
                "check_id": "check1",
                "resources__service": "s3",
                "severity": "high",
                "resources__region": "us-east-1",
                "fail": 5,
                "_pass": 10,
                "muted_count": 3,
                "total": 18,
                "new": 2,
                "changed": 1,
                "unchanged": 12,
                "fail_new": 1,
                "fail_changed": 0,
                "pass_new": 1,
                "pass_changed": 0,
                "muted_new": 0,
                "muted_changed": 1,
            }
        ]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        aggregate_findings(tenant_id, scan_id)

        mock_bulk_create.assert_called_once()
        args, kwargs = mock_bulk_create.call_args
        objects = args[0]

        summary = list(objects)[0]
        assert summary.fail == 5
        assert summary._pass == 10
        assert summary.muted == 3
        assert summary.total == 18

    @patch("tasks.jobs.scan.Finding.objects.filter")
    @patch("tasks.jobs.scan.ScanSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_computes_deltas_correctly(
        self, mock_rls_transaction, mock_bulk_create, mock_findings_filter
    ):
        """Test that delta counts (new, changed, unchanged) are computed correctly."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())

        mock_queryset = MagicMock()
        mock_queryset.values.return_value = mock_queryset
        mock_queryset.annotate.return_value = [
            {
                "check_id": "check1",
                "resources__service": "ec2",
                "severity": "critical",
                "resources__region": "us-west-2",
                "fail": 8,
                "_pass": 12,
                "muted_count": 2,
                "total": 22,
                "new": 5,
                "changed": 3,
                "unchanged": 12,
                "fail_new": 3,
                "fail_changed": 2,
                "pass_new": 2,
                "pass_changed": 1,
                "muted_new": 1,
                "muted_changed": 0,
            }
        ]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        aggregate_findings(tenant_id, scan_id)

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]

        summary = list(objects)[0]
        assert summary.new == 5
        assert summary.changed == 3
        assert summary.unchanged == 12
        assert summary.fail_new == 3
        assert summary.fail_changed == 2
        assert summary.pass_new == 2
        assert summary.pass_changed == 1
        assert summary.muted_new == 1
        assert summary.muted_changed == 0

    @patch("tasks.jobs.scan.Finding.objects.filter")
    @patch("tasks.jobs.scan.ScanSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_groups_by_dimensions(
        self, mock_rls_transaction, mock_bulk_create, mock_findings_filter
    ):
        """Test that findings are grouped by check_id, service, severity, and region."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())

        mock_queryset = MagicMock()
        mock_queryset.values.return_value = mock_queryset
        mock_queryset.annotate.return_value = [
            {
                "check_id": "check1",
                "resources__service": "s3",
                "severity": "high",
                "resources__region": "us-east-1",
                "fail": 5,
                "_pass": 10,
                "muted_count": 0,
                "total": 15,
                "new": 2,
                "changed": 1,
                "unchanged": 12,
                "fail_new": 1,
                "fail_changed": 0,
                "pass_new": 1,
                "pass_changed": 1,
                "muted_new": 0,
                "muted_changed": 0,
            },
            {
                "check_id": "check1",
                "resources__service": "s3",
                "severity": "high",
                "resources__region": "us-west-2",
                "fail": 3,
                "_pass": 7,
                "muted_count": 1,
                "total": 11,
                "new": 1,
                "changed": 0,
                "unchanged": 9,
                "fail_new": 1,
                "fail_changed": 0,
                "pass_new": 0,
                "pass_changed": 0,
                "muted_new": 0,
                "muted_changed": 1,
            },
        ]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        aggregate_findings(tenant_id, scan_id)

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]

        # Should create 2 summaries (different regions)
        assert len(list(objects)) == 2

        summaries = list(objects)
        assert all(s.check_id == "check1" for s in summaries)
        assert all(s.service == "s3" for s in summaries)
        assert all(s.severity == "high" for s in summaries)

        regions = {s.region for s in summaries}
        assert regions == {"us-east-1", "us-west-2"}

    @patch("tasks.jobs.scan.Finding.objects.filter")
    @patch("tasks.jobs.scan.ScanSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_orders_upserts_by_conflict_key(
        self, mock_rls_transaction, mock_bulk_create, mock_findings_filter
    ):
        """Scan summaries must use a stable lock order for concurrent upserts."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        counts = {
            "fail": 1,
            "_pass": 0,
            "muted_count": 0,
            "total": 1,
            "new": 1,
            "changed": 0,
            "unchanged": 0,
            "fail_new": 1,
            "fail_changed": 0,
            "pass_new": 0,
            "pass_changed": 0,
            "muted_new": 0,
            "muted_changed": 0,
        }

        mock_queryset = MagicMock()
        mock_queryset.values.return_value = mock_queryset
        mock_queryset.annotate.return_value = [
            {
                "check_id": "check-b",
                "resources__service": "s3",
                "severity": "high",
                "resources__region": "us-east-1",
                **counts,
            },
            {
                "check_id": "check-a",
                "resources__service": "sqs",
                "severity": "high",
                "resources__region": "us-east-1",
                **counts,
            },
            {
                "check_id": "check-a",
                "resources__service": "s3",
                "severity": "medium",
                "resources__region": "us-east-1",
                **counts,
            },
            {
                "check_id": "check-a",
                "resources__service": "s3",
                "severity": "high",
                "resources__region": "us-west-2",
                **counts,
            },
            {
                "check_id": "check-a",
                "resources__service": "s3",
                "severity": "high",
                "resources__region": "us-east-1",
                **counts,
            },
        ]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        aggregate_findings(tenant_id, scan_id)

        summaries = mock_bulk_create.call_args.args[0]
        assert isinstance(summaries, list)
        conflict_keys = [
            (
                str(summary.tenant_id),
                str(summary.scan_id),
                summary.check_id,
                summary.service,
                summary.severity,
                summary.region,
            )
            for summary in summaries
        ]
        assert len(conflict_keys) == 5
        assert conflict_keys == sorted(conflict_keys)

    @patch("tasks.jobs.scan.Finding.objects.filter")
    @patch("tasks.jobs.scan.ScanSummary.objects.bulk_create")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_skips_rows_with_null_service_or_region(
        self, mock_rls_transaction, mock_bulk_create, mock_findings_filter
    ):
        """Aggregation rows with NULL service or region (orphan Findings whose
        ResourceFindingMapping is missing) must be dropped before
        ``bulk_create`` so the NOT NULL constraints on ``scan_summaries`` are
        not violated. Valid rows in the same batch must still be persisted."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())

        base_counts = {
            "fail": 1,
            "_pass": 0,
            "muted_count": 0,
            "total": 1,
            "new": 0,
            "changed": 0,
            "unchanged": 1,
            "fail_new": 0,
            "fail_changed": 0,
            "pass_new": 0,
            "pass_changed": 0,
            "muted_new": 0,
            "muted_changed": 0,
        }

        mock_queryset = MagicMock()
        mock_queryset.values.return_value = mock_queryset
        mock_queryset.annotate.return_value = [
            {
                "check_id": "check_valid",
                "resources__service": "s3",
                "severity": "high",
                "resources__region": "us-east-1",
                **base_counts,
            },
            {
                "check_id": "check_null_service",
                "resources__service": None,
                "severity": "high",
                "resources__region": "us-east-1",
                **base_counts,
            },
            {
                "check_id": "check_null_region",
                "resources__service": "ec2",
                "severity": "low",
                "resources__region": None,
                **base_counts,
            },
            {
                "check_id": "check_null_both",
                "resources__service": None,
                "severity": "medium",
                "resources__region": None,
                **base_counts,
            },
        ]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        aggregate_findings(tenant_id, scan_id)

        mock_bulk_create.assert_called_once()
        args, _ = mock_bulk_create.call_args
        summaries = list(args[0])

        assert len(summaries) == 1
        assert summaries[0].check_id == "check_valid"
        assert summaries[0].service == "s3"
        assert summaries[0].region == "us-east-1"

    def test_aggregate_findings_is_idempotent_on_rerun(
        self,
        tenants_fixture,
        scans_fixture,
        findings_fixture,
    ):
        """Re-running `aggregate_findings` for the same scan must not violate
        the `unique_scan_summary` constraint. The post-mute reaggregation
        pipeline re-dispatches `perform_scan_summary_task` against scans
        whose summaries already exist; upsert must update existing rows in
        place (same primary keys) rather than inserting duplicates."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]

        value_columns = (
            "check_id",
            "service",
            "severity",
            "region",
            "fail",
            "_pass",
            "muted",
            "total",
        )

        aggregate_findings(str(tenant.id), str(scan.id))
        first_run_ids = set(
            ScanSummary.all_objects.filter(
                tenant_id=tenant.id, scan_id=scan.id
            ).values_list("id", flat=True)
        )
        first_run_rows = list(
            ScanSummary.all_objects.filter(tenant_id=tenant.id, scan_id=scan.id).values(
                *value_columns
            )
        )

        # Second invocation must not raise and must not duplicate rows.
        aggregate_findings(str(tenant.id), str(scan.id))
        second_run_ids = set(
            ScanSummary.all_objects.filter(
                tenant_id=tenant.id, scan_id=scan.id
            ).values_list("id", flat=True)
        )
        second_run_rows = list(
            ScanSummary.all_objects.filter(tenant_id=tenant.id, scan_id=scan.id).values(
                *value_columns
            )
        )

        # Upsert preserves the original row identities; values stay stable
        # because the underlying Finding set is unchanged between runs.
        assert second_run_rows == first_run_rows
        assert first_run_ids == second_run_ids

    def test_aggregate_findings_reflects_mute_between_runs(
        self,
        tenants_fixture,
        scans_fixture,
        findings_fixture,
    ):
        """Re-running `aggregate_findings` after a finding is muted between
        runs must move counters: the matching ScanSummary row's `fail`
        decrements and `muted` increments. Guards against a regression where
        upsert silently keeps stale values from the first run."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        finding1, _ = findings_fixture  # finding1 is FAIL and not muted.

        aggregate_findings(str(tenant.id), str(scan.id))
        before = ScanSummary.all_objects.get(
            tenant_id=tenant.id,
            scan_id=scan.id,
            check_id=finding1.check_id,
            service="ec2",
            severity=finding1.severity,
            region="us-east-1",
        )
        assert before.fail == 1
        assert before.muted == 0

        Finding.all_objects.filter(pk=finding1.pk).update(muted=True)

        aggregate_findings(str(tenant.id), str(scan.id))
        after = ScanSummary.all_objects.get(pk=before.pk)

        assert after.fail == 0
        assert after.muted == 1
        assert after.total == before.total


@pytest.mark.django_db
class TestAggregateFindingsByRegion:
    """Test _aggregate_findings_by_region function."""

    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_by_region_returns_correct_structure(
        self, mock_rls_transaction, mock_findings_filter
    ):
        """Test function returns correct data structure."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        normalized_id = "prowlerthreatscore10"

        # (check_id, status, resource_regions) tuples
        finding_rows = [("check1", "FAIL", ["us-east-1"])]
        threatscore_by_check = {"check1": ["req1", "req2"]}

        mock_queryset = MagicMock()
        mock_queryset.values_list.return_value = mock_queryset
        mock_queryset.iterator.return_value = finding_rows

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        check_status_by_region, findings_count_by_compliance = (
            _aggregate_findings_by_region(
                tenant_id,
                scan_id,
                normalized_id,
                threatscore_by_check,
            )
        )

        # Streaming query contract: column-scoped values_list + iterator
        mock_queryset.values_list.assert_called_once_with(
            "check_id", "status", "resource_regions"
        )
        mock_queryset.iterator.assert_called_once()

        # Verify structure of check_status_by_region
        assert isinstance(check_status_by_region, dict)
        assert "us-east-1" in check_status_by_region
        assert "check1" in check_status_by_region["us-east-1"]
        assert check_status_by_region["us-east-1"]["check1"] == "FAIL"

        # Verify structure of findings_count_by_compliance
        assert isinstance(findings_count_by_compliance, dict)

    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_by_region_fail_status_priority(
        self, mock_rls_transaction, mock_findings_filter
    ):
        """Test that FAIL status takes priority over other statuses."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        normalized_id = "prowlerthreatscore10"

        # Same check/region: PASS first, then FAIL — FAIL must win
        finding_rows = [
            ("check1", "PASS", ["us-east-1"]),
            ("check1", "FAIL", ["us-east-1"]),
        ]
        threatscore_by_check = {}

        mock_queryset = MagicMock()
        mock_queryset.values_list.return_value = mock_queryset
        mock_queryset.iterator.return_value = finding_rows

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        check_status_by_region, _ = _aggregate_findings_by_region(
            tenant_id,
            scan_id,
            normalized_id,
            threatscore_by_check,
        )

        # Streaming query contract: column-scoped values_list + iterator
        mock_queryset.values_list.assert_called_once_with(
            "check_id", "status", "resource_regions"
        )
        mock_queryset.iterator.assert_called_once()

        # FAIL should override PASS
        assert check_status_by_region["us-east-1"]["check1"] == "FAIL"

    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_by_region_filters_muted(
        self, mock_rls_transaction, mock_findings_filter
    ):
        """Test that muted findings are filtered out (muted=False in query)."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        normalized_id = "prowlerthreatscore10"

        threatscore_by_check = {}
        mock_queryset = MagicMock()
        mock_queryset.values_list.return_value = mock_queryset
        mock_queryset.iterator.return_value = []

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        _aggregate_findings_by_region(
            tenant_id,
            scan_id,
            normalized_id,
            threatscore_by_check,
        )

        # Streaming query contract: column-scoped values_list + iterator
        mock_queryset.values_list.assert_called_once_with(
            "check_id", "status", "resource_regions"
        )
        mock_queryset.iterator.assert_called_once()

        # Verify filter was called with muted=False
        mock_findings_filter.assert_called_once_with(
            tenant_id=tenant_id,
            scan_id=scan_id,
            muted=False,
            status__in=["PASS", "FAIL"],
        )

    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_by_region_processes_compliance_counts(
        self, mock_rls_transaction, mock_findings_filter
    ):
        """Test that ThreatScore compliance counts are processed correctly."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        normalized_id = "prowlerthreatscore10"

        # PASS and FAIL findings mapped to the same ThreatScore requirement
        finding_rows = [
            ("check1", "PASS", ["us-east-1"]),
            ("check2", "FAIL", ["us-east-1"]),
        ]
        threatscore_by_check = {"check1": ["req1"], "check2": ["req1"]}

        mock_queryset = MagicMock()
        mock_queryset.values_list.return_value = mock_queryset
        mock_queryset.iterator.return_value = finding_rows

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        _, findings_count_by_compliance = _aggregate_findings_by_region(
            tenant_id,
            scan_id,
            normalized_id,
            threatscore_by_check,
        )

        # Streaming query contract: column-scoped values_list + iterator
        mock_queryset.values_list.assert_called_once_with(
            "check_id", "status", "resource_regions"
        )
        mock_queryset.iterator.assert_called_once()

        # Verify compliance counts
        assert "us-east-1" in findings_count_by_compliance
        assert normalized_id in findings_count_by_compliance["us-east-1"]
        assert "req1" in findings_count_by_compliance["us-east-1"][normalized_id]

        req_stats = findings_count_by_compliance["us-east-1"][normalized_id]["req1"]
        assert req_stats["total"] == 2
        assert req_stats["pass"] == 1

    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_by_region_multiple_regions(
        self, mock_rls_transaction, mock_findings_filter
    ):
        """Test aggregation across multiple regions."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        normalized_id = "prowlerthreatscore10"

        # One finding per region
        finding_rows = [
            ("check1", "FAIL", ["us-east-1"]),
            ("check1", "PASS", ["us-west-2"]),
        ]
        threatscore_by_check = {}

        mock_queryset = MagicMock()
        mock_queryset.values_list.return_value = mock_queryset
        mock_queryset.iterator.return_value = finding_rows

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        check_status_by_region, _ = _aggregate_findings_by_region(
            tenant_id,
            scan_id,
            normalized_id,
            threatscore_by_check,
        )

        # Streaming query contract: column-scoped values_list + iterator
        mock_queryset.values_list.assert_called_once_with(
            "check_id", "status", "resource_regions"
        )
        mock_queryset.iterator.assert_called_once()

        # Verify both regions are present with correct statuses
        assert "us-east-1" in check_status_by_region
        assert "us-west-2" in check_status_by_region
        assert check_status_by_region["us-east-1"]["check1"] == "FAIL"
        assert check_status_by_region["us-west-2"]["check1"] == "PASS"

    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_by_region_multi_region_finding(
        self, mock_rls_transaction, mock_findings_filter
    ):
        """A finding with multiple resource_regions is tallied in every region."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        normalized_id = "prowlerthreatscore10"

        finding_rows = [("check1", "FAIL", ["us-east-1", "eu-west-1"])]
        threatscore_by_check = {"check1": ["req1"]}

        mock_queryset = MagicMock()
        mock_queryset.values_list.return_value = mock_queryset
        mock_queryset.iterator.return_value = finding_rows

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        check_status_by_region, findings_count_by_compliance = (
            _aggregate_findings_by_region(
                tenant_id,
                scan_id,
                normalized_id,
                threatscore_by_check,
            )
        )

        # Streaming query contract: column-scoped values_list + iterator
        mock_queryset.values_list.assert_called_once_with(
            "check_id", "status", "resource_regions"
        )
        mock_queryset.iterator.assert_called_once()

        for region in ("us-east-1", "eu-west-1"):
            assert check_status_by_region[region]["check1"] == "FAIL"
            req_stats = findings_count_by_compliance[region][normalized_id]["req1"]
            assert req_stats == {"total": 1, "pass": 0}

    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_by_region_skips_empty_regions(
        self, mock_rls_transaction, mock_findings_filter
    ):
        """A finding with no denormalized regions contributes nothing."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        normalized_id = "prowlerthreatscore10"

        finding_rows = [
            ("check1", "FAIL", []),
            ("check2", "PASS", None),
        ]
        threatscore_by_check = {"check1": ["req1"]}

        mock_queryset = MagicMock()
        mock_queryset.values_list.return_value = mock_queryset
        mock_queryset.iterator.return_value = finding_rows

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        check_status_by_region, findings_count_by_compliance = (
            _aggregate_findings_by_region(
                tenant_id,
                scan_id,
                normalized_id,
                threatscore_by_check,
            )
        )

        # Streaming query contract: column-scoped values_list + iterator
        mock_queryset.values_list.assert_called_once_with(
            "check_id", "status", "resource_regions"
        )
        mock_queryset.iterator.assert_called_once()

        assert check_status_by_region == {}
        assert findings_count_by_compliance == {}

    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_findings_by_region_empty_findings(
        self, mock_rls_transaction, mock_findings_filter
    ):
        """Test with no findings - should return empty dicts."""
        tenant_id = str(uuid.uuid4())
        scan_id = str(uuid.uuid4())
        normalized_id = "prowlerthreatscore10"

        threatscore_by_check = {}
        mock_queryset = MagicMock()
        mock_queryset.values_list.return_value = mock_queryset
        mock_queryset.iterator.return_value = []

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        check_status_by_region, findings_count_by_compliance = (
            _aggregate_findings_by_region(
                tenant_id,
                scan_id,
                normalized_id,
                threatscore_by_check,
            )
        )

        # Streaming query contract: column-scoped values_list + iterator
        mock_queryset.values_list.assert_called_once_with(
            "check_id", "status", "resource_regions"
        )
        mock_queryset.iterator.assert_called_once()

        assert check_status_by_region == {}
        assert findings_count_by_compliance == {}


@pytest.mark.django_db
class TestAggregateAttackSurface:
    """Test aggregate_attack_surface function and related caching."""

    def setup_method(self):
        """Clear cache before each test."""
        _ATTACK_SURFACE_MAPPING_CACHE.clear()

    def teardown_method(self):
        """Clear cache after each test."""
        _ATTACK_SURFACE_MAPPING_CACHE.clear()

    @patch("tasks.jobs.scan.CheckMetadata.list")
    def test_get_attack_surface_mapping_caches_result(self, mock_check_metadata_list):
        """Test that _get_attack_surface_mapping_from_provider caches results."""
        mock_check_metadata_list.return_value = {"check_internet_exposed_1"}

        # First call should hit CheckMetadata.list
        result1 = _get_attack_surface_mapping_from_provider("aws")
        assert mock_check_metadata_list.call_count == 2  # internet-exposed, secrets

        # Second call should use cache
        result2 = _get_attack_surface_mapping_from_provider("aws")
        assert mock_check_metadata_list.call_count == 2  # No additional calls

        assert result1 is result2
        assert "aws" in _ATTACK_SURFACE_MAPPING_CACHE

    @patch("tasks.jobs.scan.CheckMetadata.list")
    def test_get_attack_surface_mapping_different_providers(
        self, mock_check_metadata_list
    ):
        """Test caching works independently for different providers."""
        mock_check_metadata_list.return_value = {"check_1"}

        _get_attack_surface_mapping_from_provider("aws")
        aws_call_count = mock_check_metadata_list.call_count

        _get_attack_surface_mapping_from_provider("gcp")
        gcp_call_count = mock_check_metadata_list.call_count

        # Both providers should have made calls
        assert gcp_call_count > aws_call_count
        assert "aws" in _ATTACK_SURFACE_MAPPING_CACHE
        assert "gcp" in _ATTACK_SURFACE_MAPPING_CACHE

    @patch("tasks.jobs.scan.CheckMetadata.list")
    def test_get_attack_surface_mapping_returns_hardcoded_checks(
        self, mock_check_metadata_list
    ):
        """Test that hardcoded check IDs are returned for privilege-escalation and ec2-imdsv1."""
        mock_check_metadata_list.return_value = set()

        result = _get_attack_surface_mapping_from_provider("aws")

        # Hardcoded checks should be present
        assert (
            "iam_policy_allows_privilege_escalation" in result["privilege-escalation"]
        )
        assert (
            "iam_inline_policy_allows_privilege_escalation"
            in result["privilege-escalation"]
        )
        assert "ec2_instance_imdsv2_enabled" in result["ec2-imdsv1"]
        assert "ec2_instance_account_imdsv2_enabled" in result["ec2-imdsv1"]

    @patch("tasks.jobs.scan.AttackSurfaceOverview.objects.bulk_create")
    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan._get_attack_surface_mapping_from_provider")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_attack_surface_creates_overview_records(
        self,
        mock_rls_transaction,
        mock_get_mapping,
        mock_findings_filter,
        mock_bulk_create,
        tenants_fixture,
        scans_fixture,
    ):
        """Test that aggregate_attack_surface creates AttackSurfaceOverview records."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        scan.provider.provider = "aws"
        scan.provider.save()

        mock_get_mapping.return_value = {
            "internet-exposed": {"check_internet_1", "check_internet_2"},
            "secrets": {"check_secrets_1"},
            "privilege-escalation": {"check_privesc_1"},
            "ec2-imdsv1": {"check_imdsv1_1"},
        }

        # Mock findings aggregation
        mock_queryset = MagicMock()
        mock_queryset.values.return_value = mock_queryset
        mock_queryset.annotate.return_value = [
            {
                "check_id": "check_internet_1",
                "total": 10,
                "failed": 3,
                "muted_count": 1,
            },
            {"check_id": "check_secrets_1", "total": 5, "failed": 2, "muted_count": 0},
        ]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        aggregate_attack_surface(str(tenant.id), str(scan.id))

        mock_bulk_create.assert_called_once()
        args, kwargs = mock_bulk_create.call_args
        objects = args[0]

        # Should create records for internet-exposed and secrets (the ones with findings)
        assert len(objects) == 2
        assert kwargs["batch_size"] == 500

    @patch("tasks.jobs.scan.AttackSurfaceOverview.objects.bulk_create")
    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan._get_attack_surface_mapping_from_provider")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_attack_surface_skips_unsupported_provider(
        self,
        mock_rls_transaction,
        mock_get_mapping,
        mock_findings_filter,
        mock_bulk_create,
        tenants_fixture,
        scans_fixture,
    ):
        """Test that ec2-imdsv1 is skipped for non-AWS providers."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        scan.provider.provider = "gcp"
        scan.provider.uid = "gcp-test-project-id"
        scan.provider.save()

        mock_get_mapping.return_value = {
            "internet-exposed": {"check_internet_1"},
            "secrets": {"check_secrets_1"},
            "privilege-escalation": set(),  # Not supported for GCP
            "ec2-imdsv1": {"check_imdsv1_1"},  # Should be skipped for GCP
        }

        mock_queryset = MagicMock()
        mock_queryset.values.return_value = mock_queryset
        mock_queryset.annotate.return_value = [
            {"check_id": "check_internet_1", "total": 5, "failed": 1, "muted_count": 0},
        ]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        aggregate_attack_surface(str(tenant.id), str(scan.id))

        # ec2-imdsv1 check_ids should not be in the filter
        filter_call = mock_findings_filter.call_args
        check_ids_in_filter = filter_call[1]["check_id__in"]
        assert "check_imdsv1_1" not in check_ids_in_filter

    @patch("tasks.jobs.scan.AttackSurfaceOverview.objects.bulk_create")
    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan._get_attack_surface_mapping_from_provider")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_attack_surface_no_findings(
        self,
        mock_rls_transaction,
        mock_get_mapping,
        mock_findings_filter,
        mock_bulk_create,
        tenants_fixture,
        scans_fixture,
    ):
        """Test that no records are created when there are no findings."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]

        mock_get_mapping.return_value = {
            "internet-exposed": {"check_1"},
            "secrets": {"check_2"},
            "privilege-escalation": set(),
            "ec2-imdsv1": set(),
        }

        mock_queryset = MagicMock()
        mock_queryset.values.return_value = mock_queryset
        mock_queryset.annotate.return_value = []  # No findings

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        aggregate_attack_surface(str(tenant.id), str(scan.id))

        mock_bulk_create.assert_not_called()

    @patch("tasks.jobs.scan.AttackSurfaceOverview.objects.bulk_create")
    @patch("tasks.jobs.scan.Finding.all_objects.filter")
    @patch("tasks.jobs.scan._get_attack_surface_mapping_from_provider")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_attack_surface_aggregates_counts_correctly(
        self,
        mock_rls_transaction,
        mock_get_mapping,
        mock_findings_filter,
        mock_bulk_create,
        tenants_fixture,
        scans_fixture,
    ):
        """Test that counts from multiple check_ids are aggregated per attack surface type."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        scan.provider.provider = "aws"
        scan.provider.save()

        mock_get_mapping.return_value = {
            "internet-exposed": {"check_internet_1", "check_internet_2"},
            "secrets": set(),
            "privilege-escalation": set(),
            "ec2-imdsv1": set(),
        }

        mock_queryset = MagicMock()
        mock_queryset.values.return_value = mock_queryset
        mock_queryset.annotate.return_value = [
            {
                "check_id": "check_internet_1",
                "total": 10,
                "failed": 3,
                "muted_count": 1,
            },
            {"check_id": "check_internet_2", "total": 5, "failed": 2, "muted_count": 0},
        ]

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx
        mock_findings_filter.return_value = mock_queryset

        aggregate_attack_surface(str(tenant.id), str(scan.id))

        args, kwargs = mock_bulk_create.call_args
        objects = args[0]

        assert len(objects) == 1
        overview = objects[0]
        assert overview.attack_surface_type == "internet-exposed"
        assert overview.total_findings == 15  # 10 + 5
        assert overview.failed_findings == 5  # 3 + 2
        assert overview.muted_failed_findings == 1  # 1 + 0

    @patch("tasks.jobs.scan._get_attack_surface_mapping_from_provider")
    def test_aggregate_attack_surface_counts_real_findings(
        self, mock_get_mapping, tenants_fixture, scans_fixture
    ):
        """Run the aggregation query against real Finding rows.

        The other tests mock the queryset, so they never execute the real
        `annotate`. This one guards the row keys the query returns."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]

        mock_get_mapping.return_value = {
            "privilege-escalation": {"check_privesc_1"},
            "secrets": {"check_secrets_1"},
        }

        def create_finding(uid, check_id, status, muted):
            Finding.objects.create(
                tenant_id=tenant.id,
                uid=uid,
                scan=scan,
                status=status,
                status_extended="status extended",
                impact=Severity.high,
                severity=Severity.high,
                raw_result={"status": status},
                check_id=check_id,
                check_metadata={"CheckId": check_id},
                muted=muted,
                first_seen_at="2024-01-02T00:00:00Z",
            )

        create_finding("privesc_fail", "check_privesc_1", Status.FAIL, False)
        create_finding("privesc_fail_2", "check_privesc_1", Status.FAIL, False)
        create_finding("privesc_fail_muted", "check_privesc_1", Status.FAIL, True)
        create_finding("privesc_pass", "check_privesc_1", Status.PASS, False)
        create_finding("secrets_pass_muted", "check_secrets_1", Status.PASS, True)
        create_finding("unmapped_fail", "check_unmapped", Status.FAIL, False)

        aggregate_attack_surface(str(tenant.id), str(scan.id))

        overviews = {
            overview.attack_surface_type: overview
            for overview in AttackSurfaceOverview.objects.filter(
                tenant_id=tenant.id, scan_id=scan.id
            )
        }

        assert set(overviews) == {"privilege-escalation", "secrets"}
        assert overviews["privilege-escalation"].total_findings == 4
        assert overviews["privilege-escalation"].failed_findings == 2
        assert overviews["privilege-escalation"].muted_failed_findings == 1
        assert overviews["secrets"].total_findings == 1
        assert overviews["secrets"].failed_findings == 0
        assert overviews["secrets"].muted_failed_findings == 0

    @pytest.mark.parametrize(
        "check_id, expected_surfaces",
        [
            ("ec2_instance_imdsv2_enabled", {"secrets", "ec2-imdsv1"}),
            (
                "secretsmanager_not_publicly_accessible",
                {"internet-exposed", "secrets"},
            ),
        ],
    )
    def test_aggregate_attack_surface_counts_shared_check_in_every_surface(
        self, check_id, expected_surfaces, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        Finding.objects.create(
            tenant_id=tenant.id,
            uid="shared_check_fail",
            scan=scan,
            status=Status.FAIL,
            status_extended="status extended",
            impact=Severity.high,
            severity=Severity.high,
            raw_result={},
            check_id=check_id,
            check_metadata={"CheckId": check_id},
            first_seen_at="2024-01-02T00:00:00Z",
        )

        aggregate_attack_surface(str(tenant.id), str(scan.id))

        failed_by_surface = dict(
            AttackSurfaceOverview.objects.filter(
                tenant_id=tenant.id, scan_id=scan.id
            ).values_list("attack_surface_type", "failed_findings")
        )
        assert failed_by_surface == dict.fromkeys(expected_surfaces, 1)

    @patch("tasks.jobs.scan.Scan.all_objects.select_related")
    @patch("tasks.jobs.scan.rls_transaction")
    def test_aggregate_attack_surface_uses_select_related(
        self, mock_rls_transaction, mock_select_related, tenants_fixture, scans_fixture
    ):
        """Test that select_related is used to avoid N+1 query."""
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]

        mock_scan = MagicMock()
        mock_scan.provider.provider = "aws"

        mock_select_related.return_value.get.return_value = mock_scan

        ctx = MagicMock()
        ctx.__enter__.return_value = None
        ctx.__exit__.return_value = False
        mock_rls_transaction.return_value = ctx

        with patch(
            "tasks.jobs.scan._get_attack_surface_mapping_from_provider"
        ) as mock_map:
            mock_map.return_value = {}

            aggregate_attack_surface(str(tenant.id), str(scan.id))

        mock_select_related.assert_called_once_with("provider")


class TestAggregateCategoryCounts:
    """Test aggregate_category_counts helper function."""

    def test_aggregate_category_counts_basic(self):
        """Test basic category counting for a non-muted PASS finding."""
        cache: dict[tuple[str, str], dict[str, int]] = {}
        aggregate_category_counts(
            categories=["security", "iam"],
            severity="high",
            status="PASS",
            delta=None,
            muted=False,
            cache=cache,
        )

        assert ("security", "high") in cache
        assert ("iam", "high") in cache
        assert cache[("security", "high")] == {"total": 1, "failed": 0, "new_failed": 0}
        assert cache[("iam", "high")] == {"total": 1, "failed": 0, "new_failed": 0}

    def test_aggregate_category_counts_fail_not_muted(self):
        """Test category counting for a non-muted FAIL finding."""
        cache: dict[tuple[str, str], dict[str, int]] = {}
        aggregate_category_counts(
            categories=["security"],
            severity="critical",
            status="FAIL",
            delta=None,
            muted=False,
            cache=cache,
        )

        assert cache[("security", "critical")] == {
            "total": 1,
            "failed": 1,
            "new_failed": 0,
        }

    def test_aggregate_category_counts_new_fail(self):
        """Test category counting for a new FAIL finding (delta='new')."""
        cache: dict[tuple[str, str], dict[str, int]] = {}
        aggregate_category_counts(
            categories=["gen-ai"],
            severity="high",
            status="FAIL",
            delta="new",
            muted=False,
            cache=cache,
        )

        assert cache[("gen-ai", "high")] == {"total": 1, "failed": 1, "new_failed": 1}

    def test_aggregate_category_counts_muted_finding(self):
        """Test that muted findings are excluded from all counts."""
        cache: dict[tuple[str, str], dict[str, int]] = {}
        aggregate_category_counts(
            categories=["security"],
            severity="high",
            status="FAIL",
            delta="new",
            muted=True,
            cache=cache,
        )

        assert cache[("security", "high")] == {"total": 0, "failed": 0, "new_failed": 0}

    def test_aggregate_category_counts_accumulates(self):
        """Test that multiple calls accumulate counts."""
        cache: dict[tuple[str, str], dict[str, int]] = {}

        # First finding: PASS
        aggregate_category_counts(
            categories=["security"],
            severity="high",
            status="PASS",
            delta=None,
            muted=False,
            cache=cache,
        )

        # Second finding: FAIL (new)
        aggregate_category_counts(
            categories=["security"],
            severity="high",
            status="FAIL",
            delta="new",
            muted=False,
            cache=cache,
        )

        # Third finding: FAIL (changed)
        aggregate_category_counts(
            categories=["security"],
            severity="high",
            status="FAIL",
            delta="changed",
            muted=False,
            cache=cache,
        )

        assert cache[("security", "high")] == {"total": 3, "failed": 2, "new_failed": 1}

    def test_aggregate_category_counts_empty_categories(self):
        """Test with empty categories list."""
        cache: dict[tuple[str, str], dict[str, int]] = {}
        aggregate_category_counts(
            categories=[],
            severity="high",
            status="FAIL",
            delta="new",
            muted=False,
            cache=cache,
        )

        assert cache == {}

    def test_aggregate_category_counts_changed_delta(self):
        """Test that changed delta increments failed but not new_failed."""
        cache: dict[tuple[str, str], dict[str, int]] = {}
        aggregate_category_counts(
            categories=["iam"],
            severity="medium",
            status="FAIL",
            delta="changed",
            muted=False,
            cache=cache,
        )

        assert cache[("iam", "medium")] == {"total": 1, "failed": 1, "new_failed": 0}

    def test_aggregate_category_counts_multiple_categories_single_finding(self):
        """Test single finding with multiple categories."""
        cache: dict[tuple[str, str], dict[str, int]] = {}
        aggregate_category_counts(
            categories=["security", "compliance", "data-protection"],
            severity="low",
            status="FAIL",
            delta="new",
            muted=False,
            cache=cache,
        )

        assert len(cache) == 3
        for cat in ["security", "compliance", "data-protection"]:
            assert cache[(cat, "low")] == {"total": 1, "failed": 1, "new_failed": 1}


@pytest.mark.django_db
class TestUpdateProviderComplianceScores:
    @patch("tasks.jobs.scan.psycopg_connection")
    def test_update_provider_compliance_scores_basic(
        self,
        mock_psycopg_connection,
        tenants_fixture,
        scans_fixture,
        settings,
    ):
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        tenant_id = str(tenant.id)
        scan_id = str(scan.id)

        scan.state = StateChoices.COMPLETED
        scan.completed_at = datetime.now(UTC)
        scan.save()

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False
        connection.autocommit = True

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        cursor.rowcount = 2

        result = update_provider_compliance_scores(tenant_id, scan_id)

        assert result["status"] == "completed"
        assert result["upserted"] == 2
        assert cursor.execute.call_count >= 3
        connection.commit.assert_called_once()

    def test_update_provider_compliance_scores_skips_incomplete_scan(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[1]
        tenant_id = str(tenant.id)
        scan_id = str(scan.id)

        scan.state = StateChoices.AVAILABLE
        scan.completed_at = None
        scan.save()

        result = update_provider_compliance_scores(tenant_id, scan_id)

        assert result["status"] == "skipped"
        assert result["reason"] == "scan not completed"

    def test_update_provider_compliance_scores_skips_no_completed_at(
        self, tenants_fixture, scans_fixture
    ):
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        tenant_id = str(tenant.id)
        scan_id = str(scan.id)

        scan.state = StateChoices.COMPLETED
        scan.completed_at = None
        scan.save()

        result = update_provider_compliance_scores(tenant_id, scan_id)

        assert result["status"] == "skipped"
        assert result["reason"] == "no completed_at"

    @patch("tasks.jobs.scan.psycopg_connection")
    def test_update_provider_compliance_scores_executes_sql_queries(
        self,
        mock_psycopg_connection,
        tenants_fixture,
        aws_provider,
        scans_fixture,
        settings,
    ):
        settings.DATABASES.setdefault("admin", settings.DATABASES["default"])
        tenant = tenants_fixture[0]
        scan = scans_fixture[0]
        tenant_id = str(tenant.id)
        scan_id = str(scan.id)

        scan.state = StateChoices.COMPLETED
        scan.completed_at = datetime.now(UTC)
        scan.save()

        connection = MagicMock()
        cursor = MagicMock()
        cursor_context = MagicMock()
        cursor_context.__enter__.return_value = cursor
        cursor_context.__exit__.return_value = False
        connection.cursor.return_value = cursor_context
        connection.__enter__.return_value = connection
        connection.__exit__.return_value = False

        context_manager = MagicMock()
        context_manager.__enter__.return_value = connection
        context_manager.__exit__.return_value = False
        mock_psycopg_connection.return_value = context_manager

        cursor.rowcount = 1
        cursor.fetchall.side_effect = [[("aws_cis_2.0",)], []]

        result = update_provider_compliance_scores(tenant_id, scan_id)

        assert result["status"] == "completed"

        calls = [str(c) for c in cursor.execute.call_args_list]
        assert any("provider_compliance_scores" in c for c in calls)
        assert any("tenant_compliance_summaries" in c for c in calls)
        assert any("pg_advisory_xact_lock" in c for c in calls)


class TestScanIsFullScope:
    def _live_trigger(self):
        return Scan.TriggerChoices.MANUAL

    @pytest.mark.parametrize(
        "scanner_args",
        [
            {},
            {"unrelated": "value"},
            {"checks": None},
            {"services": []},
            {"severities": ""},
        ],
    )
    def test_full_scope_when_no_filters_present(self, scanner_args):
        scan = Scan(scanner_args=scanner_args, trigger=self._live_trigger())
        assert scan.is_full_scope() is True

    def test_full_scope_covers_every_sdk_kwarg(self):
        # Lock the predicate to whatever ProwlerScan's __init__ exposes today.
        # If the SDK adds a new filter, this test still passes via the
        # introspection-driven derivation; if it adds a non-filter kwarg
        # (e.g. provider-like), keep the exclusion list in sync in models.py.
        import inspect

        from prowler.lib.scan.scan import Scan as ProwlerScan

        expected = tuple(
            name
            for name in inspect.signature(ProwlerScan.__init__).parameters
            if name not in ("self", "provider")
        )
        assert Scan.get_scoping_scanner_arg_keys() == expected
        # Spot-check a few well-known filters survive the introspection.
        assert "checks" in expected
        assert "services" in expected
        assert "severities" in expected

    def test_partial_scope_for_each_sdk_filter(self):
        for key in Scan.get_scoping_scanner_arg_keys():
            scan = Scan(scanner_args={key: ["x"]}, trigger=self._live_trigger())
            assert scan.is_full_scope() is False, f"{key} should mark scan as partial"

    def test_imported_scan_is_never_full_scope(self):
        # Forward-defensive: any trigger outside LIVE_SCAN_TRIGGERS (e.g. a
        # future "imported" trigger) must never qualify, even with empty args.
        scan = Scan(scanner_args={}, trigger="imported")
        assert scan.is_full_scope() is False

    def test_handles_none_scanner_args(self):
        scan = Scan(scanner_args=None, trigger=self._live_trigger())
        assert scan.is_full_scope() is True


@pytest.mark.django_db
class TestResetEphemeralResourceFindingsCount:
    def _make_scan_summary(self, tenant_id, scan_id, resource):
        return ResourceScanSummary.objects.create(
            tenant_id=tenant_id,
            scan_id=scan_id,
            resource_id=resource.id,
            service=resource.service,
            region=resource.region,
            resource_type=resource.type,
        )

    def test_resets_only_resources_missing_from_full_scope_scan(
        self, tenants_fixture, scans_fixture, aws_provider, resources_fixture
    ):
        tenant, *_ = tenants_fixture
        scan1, scan2, *_ = scans_fixture
        resource1, resource2, resource3 = resources_fixture

        Resource.objects.filter(id=resource1.id).update(failed_findings_count=3)
        Resource.objects.filter(id=resource2.id).update(failed_findings_count=5)
        Resource.objects.filter(id=resource3.id).update(failed_findings_count=7)

        # Only resource1 was scanned in scan1; resource2 is ephemeral.
        self._make_scan_summary(tenant.id, scan1.id, resource1)

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "completed"
        assert result["reset"] == 1

        resource1.refresh_from_db()
        resource2.refresh_from_db()
        resource3.refresh_from_db()

        assert resource1.failed_findings_count == 3
        assert resource2.failed_findings_count == 0
        # Other provider's resource is never touched.
        assert resource3.failed_findings_count == 7

    @pytest.mark.django_db(transaction=True)
    def test_closes_the_scan_cursor_before_its_transaction_ends(
        self, tenants_fixture, scans_fixture, resources_fixture, monkeypatch
    ):
        """The walk over the provider's scans stops at the first full-scope one.

        Uses transaction=True because the server-side cursor only becomes
        invalid on a real commit: left open, it is closed when the iterator is
        finalised afterwards and Python reports "named cursor isn't valid
        anymore" as an unraisable exception, which the worker logs after
        every scan.
        """
        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        resource1, *_ = resources_fixture
        self._make_scan_summary(tenant.id, scan1.id, resource1)

        unraisable = []
        monkeypatch.setattr(sys, "unraisablehook", unraisable.append)

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )
        gc.collect()

        assert result["status"] == "completed"
        messages = [str(u.exc_value) for u in unraisable]
        assert not [m for m in messages if "named cursor" in m]

    def test_skips_when_scan_not_completed(
        self, tenants_fixture, scans_fixture, resources_fixture
    ):
        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        resource1, resource2, _ = resources_fixture

        Scan.objects.filter(id=scan1.id).update(state=StateChoices.EXECUTING)
        Resource.objects.filter(id=resource2.id).update(failed_findings_count=5)

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "skipped"
        assert result["reason"] == "scan not completed"

        resource2.refresh_from_db()
        assert resource2.failed_findings_count == 5

    def test_skips_when_scan_has_scoping_filters(
        self, tenants_fixture, scans_fixture, resources_fixture
    ):
        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        _, resource2, _ = resources_fixture

        Scan.objects.filter(id=scan1.id).update(scanner_args={"checks": ["check1"]})
        Resource.objects.filter(id=resource2.id).update(failed_findings_count=5)

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "skipped"
        assert result["reason"] == "partial scan scope"

        resource2.refresh_from_db()
        assert resource2.failed_findings_count == 5

    def test_skips_when_scan_not_found(self, tenants_fixture):
        tenant, *_ = tenants_fixture

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(uuid.uuid4())
        )

        assert result["status"] == "skipped"
        assert result["reason"] == "scan not found"

    def test_skips_when_newer_scan_completed_for_same_provider(
        self, tenants_fixture, scans_fixture, aws_provider, resources_fixture
    ):
        # If a newer completed scan exists for the same provider, our
        # ResourceScanSummary set is stale relative to the resources' current
        # counts, and applying the diff would corrupt them.
        from datetime import timedelta

        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        provider = aws_provider
        _, resource2, _ = resources_fixture

        Resource.objects.filter(id=resource2.id).update(failed_findings_count=5)

        # Create a newer COMPLETED scan for the same provider, with an
        # explicit completed_at strictly after scan1's so ordering is
        # deterministic regardless of clock resolution.
        newer_completed_at = scan1.completed_at + timedelta(minutes=5)
        Scan.objects.create(
            name="Newer Scan",
            provider=provider,
            trigger=Scan.TriggerChoices.MANUAL,
            state=StateChoices.COMPLETED,
            tenant_id=tenant.id,
            started_at=newer_completed_at,
            completed_at=newer_completed_at,
        )

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "skipped"
        assert result["reason"] == "newer scan exists"

        resource2.refresh_from_db()
        assert resource2.failed_findings_count == 5

    def test_runs_when_newer_scan_is_not_full_scope(
        self, tenants_fixture, scans_fixture, aws_provider, resources_fixture
    ):
        """A newer scoped scan must not block the full-scope scan's cleanup.

        The race guard used to pick the newest COMPLETED scan of any scope
        despite being named after full-scope ones, so a single scoped scan
        landing after a complete one made the complete scan skip its cleanup
        and leave ephemeral resources with a stale count permanently.
        """
        from datetime import timedelta

        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        resource1, resource2, _ = resources_fixture

        Resource.objects.filter(id=resource2.id).update(failed_findings_count=5)
        self._make_scan_summary(tenant.id, scan1.id, resource1)

        newer_completed_at = scan1.completed_at + timedelta(minutes=5)
        Scan.objects.create(
            name="Newer scoped scan",
            provider=aws_provider,
            trigger=Scan.TriggerChoices.MANUAL,
            state=StateChoices.COMPLETED,
            tenant_id=tenant.id,
            started_at=newer_completed_at,
            completed_at=newer_completed_at,
            scanner_args={"checks": ["check1"]},
        )

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "completed"

        resource2.refresh_from_db()
        assert resource2.failed_findings_count == 0

    def test_runs_when_many_newer_scans_are_not_full_scope(
        self, tenants_fixture, scans_fixture, aws_provider, resources_fixture
    ):
        """The walk must not give up before it reaches the full-scope scan.

        A fixed look-back window returned None once more newer scoped scans
        had landed than it inspected, and skipped the cleanup exactly like the
        original bug did with one.
        """
        from datetime import timedelta

        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        resource1, resource2, _ = resources_fixture

        Resource.objects.filter(id=resource2.id).update(failed_findings_count=5)
        self._make_scan_summary(tenant.id, scan1.id, resource1)

        for minutes in range(1, 41):
            newer_completed_at = scan1.completed_at + timedelta(minutes=minutes)
            Scan.objects.create(
                name=f"Newer scoped scan {minutes}",
                provider=aws_provider,
                trigger=Scan.TriggerChoices.MANUAL,
                state=StateChoices.COMPLETED,
                tenant_id=tenant.id,
                started_at=newer_completed_at,
                completed_at=newer_completed_at,
                scanner_args={"checks": ["check1"]},
            )

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "completed"

        resource2.refresh_from_db()
        assert resource2.failed_findings_count == 0

    def test_runs_when_completed_at_is_null(
        self, tenants_fixture, scans_fixture, aws_provider, resources_fixture
    ):
        """NULL `completed_at` used to make the reset never run at all.

        The old guard filtered `completed_at__isnull=False`, so a provider
        whose completed scans all had a NULL `completed_at` resolved the
        "latest" scan to None, which never equals `scan.id`.
        """
        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        resource1, resource2, _ = resources_fixture

        Scan.all_objects.filter(id=scan1.id).update(completed_at=None)
        Resource.objects.filter(id=resource2.id).update(failed_findings_count=5)
        self._make_scan_summary(tenant.id, scan1.id, resource1)

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "completed"

        resource2.refresh_from_db()
        assert resource2.failed_findings_count == 0

    def test_does_not_touch_other_providers_resources(
        self, tenants_fixture, scans_fixture, aws_provider, resources_fixture
    ):
        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        _, _, resource3 = resources_fixture

        # resource3 belongs to provider2 with failed_findings_count > 0 and is
        # not in scan1's summary. It MUST NOT be reset.
        Resource.objects.filter(id=resource3.id).update(failed_findings_count=9)

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "completed"
        assert result["reset"] == 0

        resource3.refresh_from_db()
        assert resource3.failed_findings_count == 9

    def test_resources_already_zero_are_not_rewritten(
        self, tenants_fixture, scans_fixture, resources_fixture
    ):
        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        resource1, resource2, _ = resources_fixture

        # Both resources already at 0, neither in summary -> nothing to update.
        Resource.objects.filter(id=resource1.id).update(failed_findings_count=0)
        Resource.objects.filter(id=resource2.id).update(failed_findings_count=0)

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "completed"
        assert result["reset"] == 0

    def test_skips_when_summaries_missing_for_scan_with_resources(
        self, tenants_fixture, scans_fixture, resources_fixture
    ):
        # Catastrophic guard: if a scan reports unique_resource_count > 0 but
        # no ResourceScanSummary rows are persisted (e.g. bulk_create silently
        # failed), the anti-join would classify EVERY resource as ephemeral
        # and zero their counts. The gate must skip and preserve the data.
        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        resource1, resource2, _ = resources_fixture

        Scan.objects.filter(id=scan1.id).update(unique_resource_count=10)
        Resource.objects.filter(id=resource1.id).update(failed_findings_count=3)
        Resource.objects.filter(id=resource2.id).update(failed_findings_count=5)

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "skipped"
        assert result["reason"] == "summaries missing"

        resource1.refresh_from_db()
        resource2.refresh_from_db()
        assert resource1.failed_findings_count == 3
        assert resource2.failed_findings_count == 5

    def test_ignores_sibling_scan_with_null_completed_at(
        self, tenants_fixture, scans_fixture, aws_provider, resources_fixture
    ):
        # Postgres orders NULL first in DESC; a sibling COMPLETED scan with a
        # missing completed_at must not be treated as the latest scan and
        # cause us to incorrectly skip the reset.
        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        provider = aws_provider
        resource1, resource2, _ = resources_fixture

        Resource.objects.filter(id=resource2.id).update(failed_findings_count=5)
        self._make_scan_summary(tenant.id, scan1.id, resource1)

        Scan.objects.create(
            name="Ghost Scan",
            provider=provider,
            trigger=Scan.TriggerChoices.MANUAL,
            state=StateChoices.COMPLETED,
            tenant_id=tenant.id,
            started_at=scan1.completed_at,
            completed_at=None,
        )

        result = reset_ephemeral_resource_findings_count(
            tenant_id=str(tenant.id), scan_id=str(scan1.id)
        )

        assert result["status"] == "completed"
        assert result["reset"] == 1

        resource2.refresh_from_db()
        assert resource2.failed_findings_count == 0

    def test_batches_updates_when_many_ephemeral_resources(
        self, tenants_fixture, scans_fixture, resources_fixture
    ):
        # Forces multiple batches to confirm the chunked UPDATE path executes
        # cleanly and the count is the sum across batches.
        tenant, *_ = tenants_fixture
        scan1, *_ = scans_fixture
        resource1, resource2, _ = resources_fixture

        Resource.objects.filter(id=resource1.id).update(failed_findings_count=2)
        Resource.objects.filter(id=resource2.id).update(failed_findings_count=4)

        # No ResourceScanSummary -> both resource1 and resource2 are ephemeral.
        # Force a 1-row batch via the shared findings batch size knob.
        with patch("tasks.jobs.scan.DJANGO_FINDINGS_BATCH_SIZE", 1):
            result = reset_ephemeral_resource_findings_count(
                tenant_id=str(tenant.id), scan_id=str(scan1.id)
            )

        assert result["status"] == "completed"
        assert result["reset"] == 2

        resource1.refresh_from_db()
        resource2.refresh_from_db()
        assert resource1.failed_findings_count == 0
        assert resource2.failed_findings_count == 0
