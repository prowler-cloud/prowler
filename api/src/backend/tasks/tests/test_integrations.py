from contextlib import ExitStack
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
from api.db_router import READ_REPLICA_ALIAS, MainRouter
from api.db_utils import rls_transaction
from api.models import Finding, Integration
from api.utils import prowler_integration_connection_test
from django.db import OperationalError
from django.test import override_settings
from django.urls import reverse
from prowler.lib.outputs.jira.exceptions.exceptions import (
    JiraRefreshTokenError,
    JiraRequiredCustomFieldsError,
)
from prowler.lib.outputs.jira.jira import Jira
from prowler.lib.outputs.jira.models import JiraCreationOutcome, JiraCreationResult
from prowler.providers.aws.lib.security_hub.security_hub import SecurityHubConnection
from prowler.providers.common.models import Connection
from tasks.jobs.integrations import (
    _send_finding_to_jira,
    build_jira_finding_url,
    build_jira_issue_labels,
    get_s3_client_from_integration,
    get_security_hub_client_from_integration,
    get_tenant_name,
    send_findings_to_jira,
    upload_s3_integration,
    upload_security_hub_integration,
)


@pytest.fixture(autouse=True)
def stored_secret_passes_through():
    """These tests build MagicMock providers; the field filter is tested in api."""
    with patch(
        "api.utils.declared_secret_fields",
        side_effect=lambda _provider_type, _secret_type, secret: dict(secret),
    ):
        yield


@pytest.mark.django_db
class TestS3IntegrationUploads:
    @patch("tasks.jobs.integrations.S3")
    def test_get_s3_client_from_integration_success(self, mock_s3_class):
        mock_integration = MagicMock()
        mock_integration.credentials = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }
        mock_integration.configuration = {
            "bucket_name": "test-bucket",
            "output_directory": "test-prefix",
        }

        mock_s3 = MagicMock()
        mock_connection = MagicMock()
        mock_connection.is_connected = True
        mock_s3.test_connection.return_value = mock_connection
        mock_s3_class.return_value = mock_s3

        connected, s3 = get_s3_client_from_integration(mock_integration)

        assert connected is True
        assert s3 == mock_s3
        mock_s3_class.assert_called_once_with(
            **mock_integration.credentials,
            bucket_name="test-bucket",
            output_directory="test-prefix",
        )
        mock_s3.test_connection.assert_called_once_with(
            **mock_integration.credentials,
            bucket_name="test-bucket",
        )

    @patch("tasks.jobs.integrations.S3")
    def test_get_s3_client_from_integration_failure(self, mock_s3_class):
        mock_integration = MagicMock()
        mock_integration.credentials = {}
        mock_integration.configuration = {
            "bucket_name": "test-bucket",
            "output_directory": "test-prefix",
        }

        from prowler.providers.common.models import Connection

        mock_connection = Connection()
        mock_connection.is_connected = False
        mock_connection.error = Exception("test error")

        mock_s3 = MagicMock()
        mock_s3.test_connection.return_value = mock_connection
        mock_s3_class.return_value = mock_s3

        connected, connection = get_s3_client_from_integration(mock_integration)

        assert connected is False
        assert isinstance(connection, Connection)
        assert str(connection.error) == "test error"

    @patch("tasks.jobs.integrations.GenericCompliance")
    @patch("tasks.jobs.integrations.ASFF")
    @patch("tasks.jobs.integrations.OCSF")
    @patch("tasks.jobs.integrations.HTML")
    @patch("tasks.jobs.integrations.CSV")
    @patch("tasks.jobs.integrations.glob")
    @patch("tasks.jobs.integrations.get_s3_client_from_integration")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    def test_upload_s3_integration_uploads_serialized_outputs(
        self,
        mock_integration_model,
        mock_rls,
        mock_get_s3,
        mock_glob,
        mock_csv,
        mock_html,
        mock_ocsf,
        mock_asff,
        mock_compliance,
    ):
        tenant_id = "tenant-id"
        provider_id = "provider-id"

        integration = MagicMock()
        integration.id = "i-1"
        integration.configuration = {
            "bucket_name": "bucket",
            "output_directory": "prefix",
        }
        mock_integration_model.objects.filter.return_value = [integration]

        mock_s3 = MagicMock()
        mock_get_s3.return_value = (True, mock_s3)

        # Mock the output classes to return mock instances
        mock_csv_instance = MagicMock()
        mock_html_instance = MagicMock()
        mock_ocsf_instance = MagicMock()
        mock_asff_instance = MagicMock()
        mock_compliance_instance = MagicMock()

        mock_csv.return_value = mock_csv_instance
        mock_html.return_value = mock_html_instance
        mock_ocsf.return_value = mock_ocsf_instance
        mock_asff.return_value = mock_asff_instance
        mock_compliance.return_value = mock_compliance_instance

        # Mock glob to return test files
        output_directory = "/tmp/prowler_output/scan123"
        mock_glob.side_effect = [
            ["/tmp/prowler_output/scan123.csv"],
            ["/tmp/prowler_output/scan123.html"],
            ["/tmp/prowler_output/scan123.ocsf.json"],
            ["/tmp/prowler_output/scan123.asff.json"],
            ["/tmp/prowler_output/compliance/compliance.csv"],
        ]

        with patch("os.path.exists", return_value=True):
            with patch("os.getenv", return_value="/tmp/prowler_api_output"):
                result = upload_s3_integration(tenant_id, provider_id, output_directory)

        assert result is True
        mock_s3.send_to_bucket.assert_called_once()

    @patch("tasks.jobs.integrations.get_s3_client_from_integration")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.logger")
    def test_upload_s3_integration_fails_connection_logs_error(
        self, mock_logger, mock_integration_model, mock_rls, mock_get_s3
    ):
        tenant_id = "tenant-id"
        provider_id = "provider-id"

        integration = MagicMock()
        integration.id = "i-1"
        integration.connected = True
        mock_s3_client = MagicMock()
        mock_s3_client.error = "Connection failed"

        status_update = MagicMock()
        mock_integration_model.objects.filter.side_effect = [
            [integration],
            status_update,
        ]
        mock_get_s3.return_value = (False, mock_s3_client)

        output_directory = "/tmp/prowler_output/scan123"
        result = upload_s3_integration(tenant_id, provider_id, output_directory)

        assert result is False
        integration.save.assert_not_called()
        status_update.update.assert_called_once()
        assert status_update.update.call_args.kwargs["connected"] is False
        mock_logger.error.assert_any_call(
            "S3 upload failed, connection failed for integration i-1: Connection failed"
        )

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.logger")
    def test_upload_s3_integration_logs_if_no_integrations(
        self, mock_logger, mock_integration_model, mock_rls
    ):
        mock_integration_model.objects.filter.return_value = []
        output_directory = "/tmp/prowler_output/scan123"
        result = upload_s3_integration("tenant", "provider", output_directory)

        assert result is False
        mock_logger.error.assert_called_once_with(
            "No S3 integrations found for provider provider"
        )

    @patch(
        "tasks.jobs.integrations.get_s3_client_from_integration",
        side_effect=Exception("failed"),
    )
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.logger")
    def test_upload_s3_integration_logs_connection_exception_and_continues(
        self, mock_logger, mock_integration_model, mock_rls, mock_get_s3
    ):
        tenant_id = "tenant-id"
        provider_id = "provider-id"

        integration = MagicMock()
        integration.id = "i-1"
        integration.configuration = {
            "bucket_name": "bucket",
            "output_directory": "prefix",
        }
        mock_integration_model.objects.filter.side_effect = [
            [integration],
            MagicMock(),
        ]

        output_directory = "/tmp/prowler_output/scan123"
        result = upload_s3_integration(tenant_id, provider_id, output_directory)

        assert result is False
        mock_logger.info.assert_any_call(
            "S3 connection failed for integration i-1: failed"
        )

    @pytest.mark.parametrize(
        "connection_result",
        [Exception("failed"), (False, MagicMock(error="Connection failed"))],
    )
    @pytest.mark.parametrize("deleted", [False, True])
    @patch("tasks.jobs.integrations.rls_transaction", wraps=rls_transaction)
    @patch("tasks.jobs.integrations.get_s3_client_from_integration")
    def test_upload_s3_integration_failed_connection_only_updates_the_status(
        self,
        mock_get_s3,
        mock_rls,
        integrations_fixture,
        aws_provider_pair,
        connection_result,
        deleted,
    ):
        """Keep the changes made to the integration during the connection test."""
        broken, working = integrations_fixture
        tenant_id = str(broken.tenant_id)
        mock_s3 = MagicMock()

        def connect(integration):
            if integration.id != broken.id:
                return True, mock_s3
            row = Integration.objects.filter(id=broken.id)
            if deleted:
                row.delete()
            else:
                row.update(enabled=False, configuration={"bucket_name": "new"})
            if isinstance(connection_result, Exception):
                raise connection_result
            return connection_result

        mock_get_s3.side_effect = connect

        result = upload_s3_integration(
            tenant_id, str(aws_provider_pair[0].id), "/tmp/prowler_output/scan123"
        )

        assert result is False
        mock_s3.send_to_bucket.assert_called_once()
        # Without the tenant context, RLS rejects the update
        mock_rls.assert_called_with(tenant_id, using=MainRouter.default_db)
        working.refresh_from_db()
        assert working.connected is True
        if deleted:
            assert not Integration.objects.filter(id=broken.id).exists()
        else:
            broken.refresh_from_db()
            assert broken.connected is False
            assert broken.connection_last_checked_at is not None
            assert broken.enabled is False
            assert broken.configuration == {"bucket_name": "new"}

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration.objects.filter")
    def test_upload_s3_integration_filters_enabled_only(
        self, mock_integration_filter, mock_rls
    ):
        """Test that upload_s3_integration only processes enabled integrations."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        output_directory = "/tmp/prowler_output/scan123"

        # Mock that no enabled integrations are found
        mock_integration_filter.return_value = []
        mock_rls.return_value.__enter__.return_value = None

        result = upload_s3_integration(tenant_id, provider_id, output_directory)

        assert result is False
        # Verify the filter includes the correct parameters including enabled=True
        mock_integration_filter.assert_called_once_with(
            integrationproviderrelationship__provider_id=provider_id,
            integration_type=Integration.IntegrationChoices.AMAZON_S3,
            enabled=True,
        )

    def test_s3_integration_validates_and_normalizes_output_directory(self):
        """Test that S3 integration validation normalizes output_directory paths."""
        from api.models import Integration
        from api.v1.serializers import BaseWriteIntegrationSerializer

        integration_type = Integration.IntegrationChoices.AMAZON_S3
        providers = []
        configuration = {
            "bucket_name": "test-bucket",
            "output_directory": "///////test",  # This should be normalized
        }
        credentials = {
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret123",
        }

        # Should not raise an exception and should normalize the path
        BaseWriteIntegrationSerializer.validate_integration_data(
            integration_type, providers, configuration, credentials
        )

        # Verify that the path was normalized
        assert configuration["output_directory"] == "test"

    def test_s3_integration_rejects_invalid_output_directory_characters(self):
        """Test that S3 integration validation rejects invalid characters."""
        from api.models import Integration
        from api.v1.serializers import BaseWriteIntegrationSerializer
        from rest_framework.exceptions import ValidationError

        integration_type = Integration.IntegrationChoices.AMAZON_S3
        providers = []
        configuration = {
            "bucket_name": "test-bucket",
            "output_directory": "test<invalid",  # Contains invalid character
        }
        credentials = {
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret123",
        }

        with pytest.raises(ValidationError) as exc_info:
            BaseWriteIntegrationSerializer.validate_integration_data(
                integration_type, providers, configuration, credentials
            )

        # Should contain validation error about invalid characters
        assert "Output directory contains invalid characters" in str(exc_info.value)

    def test_s3_integration_rejects_empty_output_directory(self):
        """Test that S3 integration validation rejects empty directories."""
        from api.models import Integration
        from api.v1.serializers import BaseWriteIntegrationSerializer
        from rest_framework.exceptions import ValidationError

        integration_type = Integration.IntegrationChoices.AMAZON_S3
        providers = []
        configuration = {
            "bucket_name": "test-bucket",
            "output_directory": "/////",  # This becomes empty after normalization
        }
        credentials = {
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret123",
        }

        with pytest.raises(ValidationError) as exc_info:
            BaseWriteIntegrationSerializer.validate_integration_data(
                integration_type, providers, configuration, credentials
            )

        # Should contain validation error about empty directory
        assert "Output directory cannot be empty" in str(exc_info.value)

    def test_s3_integration_normalizes_complex_paths(self):
        """Test that S3 integration validation handles complex path normalization."""
        from api.models import Integration
        from api.v1.serializers import BaseWriteIntegrationSerializer

        integration_type = Integration.IntegrationChoices.AMAZON_S3
        providers = []
        configuration = {
            "bucket_name": "test-bucket",
            "output_directory": "//test//folder///subfolder//",
        }
        credentials = {
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret123",
        }

        BaseWriteIntegrationSerializer.validate_integration_data(
            integration_type, providers, configuration, credentials
        )

        # Verify complex path normalization
        assert configuration["output_directory"] == "test/folder/subfolder"

    @patch("tasks.jobs.integrations.S3")
    def test_s3_client_uses_output_directory_in_object_paths(self, mock_s3_class):
        """Test that S3 client uses output_directory correctly when generating object paths."""
        mock_integration = MagicMock()
        mock_integration.credentials = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }
        mock_integration.configuration = {
            "bucket_name": "test-bucket",
            "output_directory": "my-custom-prefix/scan-results",
        }

        mock_s3_instance = MagicMock()
        mock_connection = MagicMock()
        mock_connection.is_connected = True
        mock_s3_instance.test_connection.return_value = mock_connection
        mock_s3_class.return_value = mock_s3_instance

        connected, s3 = get_s3_client_from_integration(mock_integration)

        assert connected is True
        # Verify S3 was initialized with the correct output_directory
        mock_s3_class.assert_called_once_with(
            **mock_integration.credentials,
            bucket_name="test-bucket",
            output_directory="my-custom-prefix/scan-results",
        )


@pytest.mark.django_db
class TestProwlerIntegrationConnectionTest:
    @patch("api.utils.S3")
    def test_s3_integration_connection_success(self, mock_s3_class):
        """Test successful S3 integration connection."""
        integration = MagicMock()
        integration.integration_type = Integration.IntegrationChoices.AMAZON_S3
        integration.credentials = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }
        integration.configuration = {"bucket_name": "test-bucket"}

        mock_connection = Connection(is_connected=True)
        mock_s3_class.test_connection.return_value = mock_connection

        result = prowler_integration_connection_test(integration)

        assert result.is_connected is True
        mock_s3_class.test_connection.assert_called_once_with(
            **integration.credentials,
            bucket_name="test-bucket",
            raise_on_exception=False,
        )

    @patch("api.utils.S3")
    def test_aws_provider_exception_handling(self, mock_s3_class):
        """Test S3 connection exception is properly caught and returned."""
        integration = MagicMock()
        integration.integration_type = Integration.IntegrationChoices.AMAZON_S3
        integration.credentials = {
            "aws_access_key_id": "invalid_key",
            "aws_secret_access_key": "invalid_secret",
        }
        integration.configuration = {"bucket_name": "test-bucket"}

        test_exception = Exception("Invalid credentials")
        mock_connection = Connection(is_connected=False, error=test_exception)
        mock_s3_class.test_connection.return_value = mock_connection

        result = prowler_integration_connection_test(integration)

        assert result.is_connected is False
        assert result.error == test_exception
        mock_s3_class.test_connection.assert_called_once_with(
            aws_access_key_id="invalid_key",
            aws_secret_access_key="invalid_secret",
            bucket_name="test-bucket",
            raise_on_exception=False,
        )

    @patch("api.utils.S3")
    def test_s3_integration_connection_failure(self, mock_s3_class):
        """Test S3 integration connection failure."""
        integration = MagicMock()
        integration.integration_type = Integration.IntegrationChoices.AMAZON_S3
        integration.credentials = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }
        integration.configuration = {"bucket_name": "test-bucket"}

        mock_connection = Connection(
            is_connected=False, error=Exception("Bucket not found")
        )
        mock_s3_class.test_connection.return_value = mock_connection

        result = prowler_integration_connection_test(integration)

        assert result.is_connected is False
        assert str(result.error) == "Bucket not found"

    @patch("api.utils.SecurityHub")
    def test_aws_security_hub_integration_connection_success(
        self, mock_security_hub_class
    ):
        """Test successful AWS Security Hub integration connection."""
        integration = MagicMock()
        integration.integration_type = Integration.IntegrationChoices.AWS_SECURITY_HUB
        integration.credentials = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }
        integration.configuration = {"send_only_fails": True}

        # Mock integration provider relationship
        mock_provider = MagicMock()
        mock_provider.uid = "123456789012"
        mock_relationship = MagicMock()
        mock_relationship.provider = mock_provider
        integration.integrationproviderrelationship_set.first.return_value = (
            mock_relationship
        )

        # Mock successful SecurityHub connection with regions
        mock_connection = SecurityHubConnection(
            is_connected=True,
            error=None,
            enabled_regions={"us-east-1", "us-west-2", "eu-west-1"},
            disabled_regions={"us-east-2", "eu-west-2"},
        )
        mock_security_hub_class.test_connection.return_value = mock_connection

        result = prowler_integration_connection_test(integration)

        assert result.is_connected is True
        mock_security_hub_class.test_connection.assert_called_once_with(
            aws_account_id="123456789012",
            raise_on_exception=False,
            aws_access_key_id="test_key_id",
            aws_secret_access_key="test_secret_key",
        )
        # Verify regions were saved
        assert integration.configuration["regions"]["us-east-1"] is True
        assert integration.configuration["regions"]["us-west-2"] is True
        assert integration.configuration["regions"]["eu-west-1"] is True
        assert integration.configuration["regions"]["us-east-2"] is False
        assert integration.configuration["regions"]["eu-west-2"] is False
        integration.save.assert_called_once()

    @patch("api.utils.SecurityHub")
    def test_aws_security_hub_integration_connection_failure(
        self, mock_security_hub_class
    ):
        """Test AWS Security Hub integration connection failure resets regions."""
        integration = MagicMock()
        integration.integration_type = Integration.IntegrationChoices.AWS_SECURITY_HUB
        integration.credentials = {
            "aws_access_key_id": "invalid_key",
            "aws_secret_access_key": "invalid_secret",
        }
        integration.configuration = {
            "send_only_fails": False,
            "regions": {"us-east-1": True, "us-west-2": False},  # Existing regions
        }

        # Mock integration provider relationship
        mock_provider = MagicMock()
        mock_provider.uid = "123456789012"
        mock_relationship = MagicMock()
        mock_relationship.provider = mock_provider
        integration.integrationproviderrelationship_set.first.return_value = (
            mock_relationship
        )

        # Mock failed SecurityHub connection
        test_exception = Exception("SecurityHub not enabled")
        mock_connection = SecurityHubConnection(
            is_connected=False,
            error=test_exception,
            enabled_regions=set(),
            disabled_regions=set(),
        )
        mock_security_hub_class.test_connection.return_value = mock_connection

        result = prowler_integration_connection_test(integration)

        assert result.is_connected is False
        assert result.error == test_exception
        # Verify regions were reset to empty dict when connection failed
        assert integration.configuration["regions"] == {}
        integration.save.assert_called_once()

    @patch("api.utils.SecurityHub")
    def test_aws_security_hub_integration_with_provider_credentials(
        self, mock_security_hub_class
    ):
        """Test AWS Security Hub integration using provider credentials."""
        integration = MagicMock()
        integration.integration_type = Integration.IntegrationChoices.AWS_SECURITY_HUB
        integration.credentials = None  # No custom credentials
        integration.configuration = {"send_only_fails": True}

        # Mock integration provider relationship
        mock_provider = MagicMock()
        mock_provider.uid = "123456789012"
        mock_provider.secret.secret = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }
        mock_relationship = MagicMock()
        mock_relationship.provider = mock_provider
        integration.integrationproviderrelationship_set.first.return_value = (
            mock_relationship
        )

        # Mock successful SecurityHub connection with regions
        mock_connection = SecurityHubConnection(
            is_connected=True,
            error=None,
            enabled_regions={"us-east-1", "eu-central-1"},
            disabled_regions={"ap-south-1"},
        )
        mock_security_hub_class.test_connection.return_value = mock_connection

        result = prowler_integration_connection_test(integration)

        assert result.is_connected
        # Should use provider credentials
        mock_security_hub_class.test_connection.assert_called_once_with(
            aws_account_id="123456789012",
            raise_on_exception=False,
            aws_access_key_id="test_key_id",
            aws_secret_access_key="test_secret_key",
        )
        # Verify regions were saved
        assert integration.configuration["regions"]["us-east-1"]
        assert integration.configuration["regions"]["eu-central-1"]
        assert not integration.configuration["regions"]["ap-south-1"]
        integration.save.assert_called_once()

    @patch("api.utils.SecurityHub")
    def test_aws_security_hub_connection_failure_with_multiple_regions_clears_all(
        self, mock_security_hub_class
    ):
        """Test that SecurityHub connection failure clears all existing regions data."""
        integration = MagicMock()
        integration.integration_type = Integration.IntegrationChoices.AWS_SECURITY_HUB
        integration.credentials = {
            "aws_access_key_id": "test_key",
            "aws_secret_access_key": "test_secret",
        }
        # Start with complex regions configuration
        integration.configuration = {
            "send_only_fails": True,
            "regions": {
                "us-east-1": True,
                "us-east-2": False,
                "us-west-1": True,
                "us-west-2": True,
                "eu-west-1": False,
                "eu-west-2": True,
                "eu-central-1": True,
                "ap-northeast-1": False,
                "ap-southeast-1": True,
                "ap-southeast-2": False,
            },
        }

        # Mock integration provider relationship
        mock_provider = MagicMock()
        mock_provider.uid = "987654321098"
        mock_relationship = MagicMock()
        mock_relationship.provider = mock_provider
        integration.integrationproviderrelationship_set.first.return_value = (
            mock_relationship
        )

        # Mock failed SecurityHub connection
        mock_connection = SecurityHubConnection(
            is_connected=False,
            error=Exception("Invalid credentials or permissions"),
            enabled_regions=set(),
            disabled_regions=set(),
        )
        mock_security_hub_class.test_connection.return_value = mock_connection

        result = prowler_integration_connection_test(integration)

        assert result.is_connected is False
        assert str(result.error) == "Invalid credentials or permissions"

        # Verify all regions were completely cleared
        assert integration.configuration["regions"] == {}
        assert len(integration.configuration["regions"]) == 0

        # Verify save was called to persist the cleared regions
        integration.save.assert_called_once()

        # Verify the test_connection was called with correct parameters
        mock_security_hub_class.test_connection.assert_called_once_with(
            aws_account_id="987654321098",
            raise_on_exception=False,
            aws_access_key_id="test_key",
            aws_secret_access_key="test_secret",
        )

    def test_unsupported_integration_type(self):
        """Test unsupported integration type raises ValueError."""
        integration = MagicMock()
        integration.integration_type = "UNSUPPORTED_TYPE"
        integration.credentials = {}
        integration.configuration = {}

        with pytest.raises(
            ValueError, match="Integration type UNSUPPORTED_TYPE not supported"
        ):
            prowler_integration_connection_test(integration)


@pytest.mark.django_db
class TestSecurityHubIntegrationUploads:
    @patch("tasks.jobs.integrations.AwsProvider")
    @patch("tasks.jobs.integrations.SecurityHub.test_connection")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    def test_get_security_hub_client_from_integration_success(
        self, mock_initialize_provider, mock_test_connection, mock_aws_provider
    ):
        """Test successful SecurityHub client creation."""
        # Mock integration
        mock_integration = MagicMock()
        mock_integration.configuration = {"send_only_fails": True}
        mock_integration.credentials = {}  # Empty credentials, use provider
        mock_integration.connected = False
        mock_integration.connection_last_checked_at = None

        # Mock tenant_id
        tenant_id = "550e8400-e29b-41d4-a716-446655440000"  # Valid UUID

        # Mock provider relationship
        mock_provider = MagicMock()
        mock_provider.uid = "123456789012"
        mock_provider.secret.secret = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }
        mock_relationship = MagicMock()
        mock_relationship.provider = mock_provider
        mock_integration.integrationproviderrelationship_set.first.return_value = (
            mock_relationship
        )

        # Mock prowler provider
        mock_prowler_provider = MagicMock()
        mock_prowler_provider.identity.account = "123456789012"
        mock_prowler_provider.identity.partition = "aws"
        mock_prowler_provider.identity.audited_regions = ["us-east-1", "us-west-2"]
        mock_prowler_provider.session.current_session = MagicMock()
        mock_prowler_provider.get_available_aws_service_regions.return_value = [
            "us-east-1",
            "us-west-2",
        ]
        mock_initialize_provider.return_value = mock_prowler_provider

        # Mock successful connection with SecurityHub-specific attributes
        mock_connection = MagicMock()
        mock_connection.is_connected = True
        mock_connection.partition = "aws"
        mock_connection.enabled_regions = {"us-east-1": True, "us-west-2": True}
        mock_test_connection.return_value = mock_connection

        # Mock AwsProvider.get_available_aws_service_regions
        mock_aws_provider.get_available_aws_service_regions.return_value = [
            "us-east-1",
            "us-west-2",
        ]

        # Mock findings
        mock_findings = [{"finding": "test"}]

        with patch("tasks.jobs.integrations.SecurityHub") as mock_security_hub_class:
            mock_security_hub = MagicMock()
            mock_security_hub._enabled_regions = {"us-east-1": True, "us-west-2": True}
            mock_security_hub_class.return_value = mock_security_hub
            # Configure the test_connection to return our mock_connection
            mock_security_hub_class.test_connection = mock_test_connection

            checked_at_before = datetime.now(tz=UTC)
            connected, security_hub = get_security_hub_client_from_integration(
                mock_integration, tenant_id, mock_findings
            )
            checked_at_after = datetime.now(tz=UTC)

        assert connected is True
        assert security_hub == mock_security_hub
        assert mock_integration.connected is True
        assert mock_integration.connection_last_checked_at.tzinfo is UTC
        assert (
            checked_at_before
            <= mock_integration.connection_last_checked_at
            <= checked_at_after
        )
        mock_integration.save.assert_called_once()

        # Verify SecurityHub was called once to create the client
        assert mock_security_hub_class.call_count == 1

        # Verify the call has the correct parameters
        actual_call = mock_security_hub_class.call_args_list[0]
        assert actual_call.kwargs["aws_account_id"] == "123456789012"
        assert actual_call.kwargs["findings"] == mock_findings
        assert actual_call.kwargs["send_only_fails"]
        # Check that available_regions list was passed correctly
        assert actual_call.kwargs["aws_security_hub_available_regions"] == [
            "us-east-1",
            "us-west-2",
        ]

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.SecurityHub.test_connection")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    def test_get_security_hub_client_from_integration_failure(
        self, mock_initialize_provider, mock_test_connection, mock_rls
    ):
        """Test SecurityHub client creation failure resets regions."""
        # Mock integration
        mock_integration = MagicMock()
        mock_integration.configuration = {
            "send_only_fails": False,
            "regions": {"us-east-1": True, "us-west-2": False},  # Existing regions
        }
        mock_integration.credentials = {}  # Empty credentials, use provider

        # Mock tenant_id
        tenant_id = "550e8400-e29b-41d4-a716-446655440000"  # Valid UUID

        # Mock provider relationship
        mock_provider = MagicMock()
        mock_provider.uid = "123456789012"
        mock_provider.secret.secret = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }
        mock_relationship = MagicMock()
        mock_relationship.provider = mock_provider
        mock_integration.integrationproviderrelationship_set.first.return_value = (
            mock_relationship
        )

        # Mock failed connection
        mock_connection = MagicMock()
        mock_connection.is_connected = False
        mock_connection.error = "Connection failed"
        mock_test_connection.return_value = mock_connection

        # Mock findings
        mock_findings = [{"finding": "test"}]

        # Mock RLS context manager
        mock_rls.return_value.__enter__.return_value = None

        connected, connection = get_security_hub_client_from_integration(
            mock_integration, tenant_id, mock_findings
        )

        assert connected is False
        assert connection == mock_connection

        # Verify test_connection was called with correct parameters
        mock_test_connection.assert_called_once_with(
            aws_account_id="123456789012",
            raise_on_exception=False,
            aws_access_key_id="test_key_id",
            aws_secret_access_key="test_secret_key",
        )

        # Verify regions were reset to empty when connection failed
        assert mock_integration.configuration["regions"] == {}
        mock_integration.save.assert_called_once()
        # Verify RLS transaction was used for the reset
        assert (
            mock_rls.call_count == 2
        )  # Once for getting provider, once for resetting regions

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.SecurityHub.test_connection")
    def test_get_security_hub_client_from_integration_failure_clears_existing_regions(
        self, mock_test_connection, mock_rls
    ):
        """Test that SecurityHub client creation failure clears existing regions configuration."""
        # Mock integration with pre-existing regions configuration
        mock_integration = MagicMock()
        mock_integration.configuration = {
            "send_only_fails": True,
            "regions": {
                "us-east-1": True,
                "us-west-2": True,
                "eu-west-1": False,
                "ap-south-1": False,
            },  # Pre-existing regions configuration
        }
        mock_integration.credentials = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }

        # Mock tenant_id
        tenant_id = "550e8400-e29b-41d4-a716-446655440000"

        # Mock provider relationship
        mock_provider = MagicMock()
        mock_provider.uid = "123456789012"
        mock_provider.secret.secret = {
            "aws_access_key_id": "provider_key",
            "aws_secret_access_key": "provider_secret",
        }
        mock_relationship = MagicMock()
        mock_relationship.provider = mock_provider
        mock_integration.integrationproviderrelationship_set.first.return_value = (
            mock_relationship
        )

        # Mock failed connection with specific error
        mock_connection = MagicMock()
        mock_connection.is_connected = False
        mock_connection.error = "Access denied: SecurityHub not enabled in region"
        mock_test_connection.return_value = mock_connection

        # Mock findings
        mock_findings = [{"finding": "test1"}, {"finding": "test2"}]

        # Mock RLS context manager
        mock_rls.return_value.__enter__.return_value = None

        # Call the function
        connected, connection = get_security_hub_client_from_integration(
            mock_integration, tenant_id, mock_findings
        )

        # Assertions
        assert connected is False
        assert connection == mock_connection
        assert connection.error == "Access denied: SecurityHub not enabled in region"

        # Verify that regions configuration was completely cleared
        assert mock_integration.configuration["regions"] == {}

        # Verify save was called to persist the change
        mock_integration.save.assert_called_once()

        # Verify RLS transaction was used correctly
        # Should be called twice: once for getting provider info, once for resetting regions
        assert mock_rls.call_count == 2
        mock_rls.assert_any_call(tenant_id, using=READ_REPLICA_ALIAS)
        mock_rls.assert_any_call(tenant_id, using=MainRouter.default_db)

        # Verify test_connection was called with integration credentials (not provider's)
        mock_test_connection.assert_called_once_with(
            aws_account_id="123456789012",
            raise_on_exception=False,
            aws_access_key_id="test_key_id",
            aws_secret_access_key="test_secret_key",
        )

    @patch("tasks.jobs.integrations.AwsProvider")
    @patch("tasks.jobs.integrations.SecurityHub.test_connection")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    def test_get_security_hub_client_from_integration_no_audited_regions(
        self, mock_initialize_provider, mock_test_connection, mock_aws_provider
    ):
        """Test SecurityHub client creation when no audited regions are specified."""
        # Mock integration
        mock_integration = MagicMock()
        mock_integration.configuration = {"send_only_fails": False}
        mock_integration.credentials = {}  # Empty credentials, use provider

        # Mock tenant_id
        tenant_id = "550e8400-e29b-41d4-a716-446655440000"  # Valid UUID

        # Mock provider relationship
        mock_provider = MagicMock()
        mock_provider.uid = "123456789012"
        mock_provider.secret.secret = {
            "aws_access_key_id": "test_key_id",
            "aws_secret_access_key": "test_secret_key",
        }
        mock_relationship = MagicMock()
        mock_relationship.provider = mock_provider
        mock_integration.integrationproviderrelationship_set.first.return_value = (
            mock_relationship
        )

        # Mock prowler provider with no audited regions
        mock_prowler_provider = MagicMock()
        mock_prowler_provider.identity.account = "123456789012"
        mock_prowler_provider.identity.partition = "aws"
        mock_prowler_provider.identity.audited_regions = None
        mock_prowler_provider.session.current_session = MagicMock()
        mock_prowler_provider.get_available_aws_service_regions.return_value = [
            "us-east-1",
            "us-west-2",
            "eu-west-1",
        ]
        mock_initialize_provider.return_value = mock_prowler_provider

        # Mock successful connection with SecurityHub-specific attributes
        mock_connection = MagicMock()
        mock_connection.is_connected = True
        mock_connection.partition = "aws"
        mock_connection.enabled_regions = {"us-east-1": True, "us-west-2": True}
        mock_test_connection.return_value = mock_connection

        # Mock AwsProvider.get_available_aws_service_regions
        mock_aws_provider.get_available_aws_service_regions.return_value = [
            "us-east-1",
            "us-west-2",
            "eu-west-1",
        ]

        # Mock findings
        mock_findings = [{"finding": "test"}]

        with patch("tasks.jobs.integrations.SecurityHub") as mock_security_hub_class:
            mock_security_hub = MagicMock()
            mock_security_hub._enabled_regions = {"us-east-1": True, "us-west-2": True}
            mock_security_hub_class.return_value = mock_security_hub
            # Configure the test_connection to return our mock_connection
            mock_security_hub_class.test_connection = mock_test_connection

            connected, security_hub = get_security_hub_client_from_integration(
                mock_integration, tenant_id, mock_findings
            )

        assert connected is True

        # Verify SecurityHub was called once to create the client
        assert mock_security_hub_class.call_count == 1

        # Verify the call has the correct parameters
        actual_call = mock_security_hub_class.call_args_list[0]
        assert actual_call.kwargs["aws_account_id"] == "123456789012"
        assert actual_call.kwargs["findings"] == mock_findings
        assert not actual_call.kwargs["send_only_fails"]
        # Check that available_regions list was passed correctly
        assert actual_call.kwargs["aws_security_hub_available_regions"] == [
            "us-east-1",
            "us-west-2",
        ]

    @patch("tasks.jobs.integrations.ASFF")
    @patch("tasks.jobs.integrations.FindingOutput")
    @patch("tasks.jobs.integrations.batched")
    @patch("tasks.jobs.integrations.get_security_hub_client_from_integration")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_success(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
        mock_initialize_provider,
        mock_get_security_hub,
        mock_batched,
        mock_finding_output,
        mock_asff,
    ):
        """Test successful SecurityHub integration upload."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        # Mock integration
        integration = MagicMock()
        integration.id = "integration-1"
        integration.configuration = {
            "send_only_fails": True,
            "archive_previous_findings": True,
        }
        mock_integration_model.objects.filter.return_value = [integration]

        # Mock provider
        provider = MagicMock()
        mock_provider_model.objects.get.return_value = provider

        # Mock prowler provider
        mock_prowler_provider = MagicMock()
        mock_initialize_provider.return_value = mock_prowler_provider

        # Mock findings
        mock_findings = [MagicMock(), MagicMock()]
        mock_finding_model.all_objects.filter.return_value.order_by.return_value.prefetch_related.return_value.iterator.return_value = iter(
            mock_findings
        )

        # Mock batched to return findings in one batch
        mock_batched.return_value = [(mock_findings, None)]

        # Mock transformed findings
        transformed_findings = [MagicMock(), MagicMock()]
        mock_finding_output.transform_api_finding.side_effect = transformed_findings

        # Mock ASFF transformer
        mock_asff_instance = MagicMock()
        finding1 = MagicMock()
        finding1.Compliance.Status = "FAILED"
        finding2 = MagicMock()
        finding2.Compliance.Status = "FAILED"
        mock_asff_instance.data = [finding1, finding2]
        mock_asff_instance._data = MagicMock()
        mock_asff.return_value = mock_asff_instance

        # Mock SecurityHub client
        mock_security_hub = MagicMock()
        mock_security_hub._findings_per_region = {"us-east-1": mock_asff_instance.data}
        mock_security_hub.batch_send_to_security_hub.return_value = 2
        mock_security_hub.archive_previous_findings.return_value = 5
        mock_get_security_hub.return_value = (True, mock_security_hub)

        result = upload_security_hub_integration(tenant_id, provider_id, scan_id)

        assert result is True

        # Verify findings were transformed and sent
        assert mock_finding_output.transform_api_finding.call_count == 2
        mock_asff.assert_called_once()
        mock_asff_instance.transform.assert_not_called()
        mock_security_hub.batch_send_to_security_hub.assert_called_once()
        mock_security_hub.archive_previous_findings.assert_called_once()

    @patch("tasks.jobs.integrations.time.sleep")
    @patch("tasks.jobs.integrations.batched")
    @patch("tasks.jobs.integrations.get_security_hub_client_from_integration")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_retries_on_operational_error(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
        mock_initialize_provider,
        mock_get_security_hub,
        mock_batched,
        mock_sleep,
    ):
        """Test SecurityHub upload retries on transient OperationalError."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        integration = MagicMock()
        integration.id = "integration-1"
        integration.configuration = {
            "send_only_fails": True,
            "archive_previous_findings": False,
        }
        mock_integration_model.objects.filter.return_value = [integration]

        provider = MagicMock()
        mock_provider_model.objects.get.return_value = provider

        mock_prowler_provider = MagicMock()
        mock_initialize_provider.return_value = mock_prowler_provider

        mock_findings = [MagicMock(), MagicMock()]
        mock_finding_model.all_objects.filter.return_value.order_by.return_value.prefetch_related.return_value.iterator.return_value = iter(
            mock_findings
        )

        transformed_findings = [MagicMock(), MagicMock()]
        with patch("tasks.jobs.integrations.FindingOutput") as mock_finding_output:
            mock_finding_output.transform_api_finding.side_effect = transformed_findings

            with patch("tasks.jobs.integrations.ASFF") as mock_asff:
                mock_asff_instance = MagicMock()
                finding1 = MagicMock()
                finding1.Compliance.Status = "FAILED"
                finding2 = MagicMock()
                finding2.Compliance.Status = "FAILED"
                mock_asff_instance.data = [finding1, finding2]
                mock_asff_instance._data = MagicMock()
                mock_asff.return_value = mock_asff_instance

                mock_security_hub = MagicMock()
                mock_security_hub._findings_per_region = {
                    "us-east-1": mock_asff_instance.data
                }
                mock_security_hub.batch_send_to_security_hub.return_value = 2
                mock_get_security_hub.return_value = (True, mock_security_hub)

                mock_rls.return_value.__enter__.return_value = None
                mock_rls.return_value.__exit__.return_value = False

                mock_batched.side_effect = [
                    OperationalError("Conflict with recovery"),
                    [(mock_findings, None)],
                ]

                with patch("tasks.jobs.integrations.REPLICA_MAX_ATTEMPTS", 2):
                    with patch("tasks.jobs.integrations.READ_REPLICA_ALIAS", "replica"):
                        result = upload_security_hub_integration(
                            tenant_id, provider_id, scan_id
                        )

        assert result is True
        mock_sleep.assert_called_once()

    @patch("tasks.jobs.integrations.get_security_hub_client_from_integration")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_no_integrations(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
        mock_initialize_provider,
        mock_get_security_hub,
    ):
        """Test SecurityHub upload when no integrations are found."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        # Mock no integrations found
        mock_integration_model.objects.filter.return_value = []

        result = upload_security_hub_integration(tenant_id, provider_id, scan_id)

        assert result is False

    @patch("tasks.jobs.integrations.batched")
    @patch("tasks.jobs.integrations.get_security_hub_client_from_integration")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_no_findings(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
        mock_initialize_provider,
        mock_get_security_hub,
        mock_batched,
    ):
        """Test SecurityHub upload when no findings are found."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        # Mock integration
        integration = MagicMock()
        integration.id = "integration-1"
        mock_integration_model.objects.filter.return_value = [integration]

        # Mock provider
        provider = MagicMock()
        mock_provider_model.objects.get.return_value = provider

        # Mock prowler provider
        mock_prowler_provider = MagicMock()
        mock_initialize_provider.return_value = mock_prowler_provider

        # Mock no findings
        mock_finding_model.all_objects.filter.return_value.order_by.return_value.prefetch_related.return_value.iterator.return_value = iter(
            []
        )
        mock_batched.return_value = []

        result = upload_security_hub_integration(tenant_id, provider_id, scan_id)

        assert result is True  # No findings is considered success

    @patch("tasks.jobs.integrations.get_security_hub_client_from_integration")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_connection_failure(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
        mock_initialize_provider,
        mock_get_security_hub,
    ):
        """Test SecurityHub upload when connection fails."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        # Mock integration
        integration = MagicMock()
        integration.id = "integration-1"
        integration.connected = True
        mock_integration_model.objects.filter.return_value = [integration]

        # Mock provider
        provider = MagicMock()
        mock_provider_model.objects.get.return_value = provider

        # Mock prowler provider
        mock_prowler_provider = MagicMock()
        mock_initialize_provider.return_value = mock_prowler_provider

        # Mock findings exist
        mock_findings = [MagicMock()]
        mock_finding_model.all_objects.filter.return_value.order_by.return_value.prefetch_related.return_value.iterator.return_value = iter(
            mock_findings
        )

        # Mock failed connection
        mock_connection = MagicMock()
        mock_connection.error = "Connection failed"
        mock_get_security_hub.return_value = (False, mock_connection)

        with patch("tasks.jobs.integrations.batched") as mock_batched:
            with patch("tasks.jobs.integrations.FindingOutput") as mock_finding_output:
                with patch("tasks.jobs.integrations.ASFF") as mock_asff:
                    # Mock batched and transformation
                    mock_batched.return_value = [(mock_findings, None)]
                    transformed_findings = [MagicMock()]
                    mock_finding_output.transform_api_finding.return_value = (
                        transformed_findings[0]
                    )

                    mock_asff_instance = MagicMock()
                    finding1 = MagicMock()
                    finding1.Compliance.Status = "FAILED"
                    mock_asff_instance.data = [finding1]
                    mock_asff_instance._data = MagicMock()
                    mock_asff.return_value = mock_asff_instance

                    result = upload_security_hub_integration(
                        tenant_id, provider_id, scan_id
                    )

        assert result is False

    @patch("tasks.jobs.integrations.ASFF")
    @patch("tasks.jobs.integrations.FindingOutput")
    @patch("tasks.jobs.integrations.batched")
    @patch("tasks.jobs.integrations.get_security_hub_client_from_integration")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_skip_archive(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
        mock_initialize_provider,
        mock_get_security_hub,
        mock_batched,
        mock_finding_output,
        mock_asff,
    ):
        """Test SecurityHub upload with archive_previous_findings disabled."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        # Mock integration with archive_previous_findings disabled
        integration = MagicMock()
        integration.id = "integration-1"
        integration.configuration = {
            "send_only_fails": False,
            "archive_previous_findings": False,
        }
        mock_integration_model.objects.filter.return_value = [integration]

        # Mock provider
        provider = MagicMock()
        mock_provider_model.objects.get.return_value = provider

        # Mock prowler provider
        mock_prowler_provider = MagicMock()
        mock_initialize_provider.return_value = mock_prowler_provider

        # Mock findings
        mock_findings = [MagicMock()]
        mock_finding_model.all_objects.filter.return_value.order_by.return_value.prefetch_related.return_value.iterator.return_value = iter(
            mock_findings
        )

        # Mock batched and transformation
        mock_batched.return_value = [(mock_findings, None)]
        transformed_findings = [MagicMock()]
        mock_finding_output.transform_api_finding.return_value = transformed_findings[0]

        # Mock ASFF transformer
        mock_asff_instance = MagicMock()
        finding1 = MagicMock()
        finding1.Compliance.Status = "FAILED"
        mock_asff_instance.data = [finding1]
        mock_asff_instance._data = MagicMock()
        mock_asff.return_value = mock_asff_instance

        # Mock SecurityHub client
        mock_security_hub = MagicMock()
        mock_security_hub._findings_per_region = {"us-east-1": mock_asff_instance.data}
        mock_security_hub.batch_send_to_security_hub.return_value = 1
        mock_get_security_hub.return_value = (True, mock_security_hub)

        result = upload_security_hub_integration(tenant_id, provider_id, scan_id)

        assert result is True

        # Verify archiving was skipped
        mock_security_hub.archive_previous_findings.assert_not_called()
        mock_security_hub.batch_send_to_security_hub.assert_called_once()

    @patch("tasks.jobs.integrations.ASFF")
    @patch("tasks.jobs.integrations.FindingOutput")
    @patch("tasks.jobs.integrations.batched")
    @patch("tasks.jobs.integrations.get_security_hub_client_from_integration")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_archive_failure(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
        mock_initialize_provider,
        mock_get_security_hub,
        mock_batched,
        mock_finding_output,
        mock_asff,
    ):
        """Test SecurityHub upload when archiving fails but sending succeeds."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        # Mock integration
        integration = MagicMock()
        integration.id = "integration-1"
        integration.configuration = {
            "send_only_fails": False,
            "archive_previous_findings": True,
        }
        mock_integration_model.objects.filter.return_value = [integration]

        # Mock provider
        provider = MagicMock()
        mock_provider_model.objects.get.return_value = provider

        # Mock prowler provider
        mock_prowler_provider = MagicMock()
        mock_initialize_provider.return_value = mock_prowler_provider

        # Mock findings
        mock_findings = [MagicMock()]
        mock_finding_model.all_objects.filter.return_value.order_by.return_value.prefetch_related.return_value.iterator.return_value = iter(
            mock_findings
        )

        # Mock batched and transformation
        mock_batched.return_value = [(mock_findings, None)]
        transformed_findings = [MagicMock()]
        mock_finding_output.transform_api_finding.return_value = transformed_findings[0]

        # Mock ASFF transformer
        mock_asff_instance = MagicMock()
        finding1 = MagicMock()
        finding1.Compliance.Status = "FAILED"
        mock_asff_instance.data = [finding1]
        mock_asff_instance._data = MagicMock()
        mock_asff.return_value = mock_asff_instance

        # Mock SecurityHub client - sending succeeds, archiving fails
        mock_security_hub = MagicMock()
        mock_security_hub._findings_per_region = {"us-east-1": mock_asff_instance.data}
        mock_security_hub.batch_send_to_security_hub.return_value = 1
        mock_security_hub.archive_previous_findings.side_effect = Exception(
            "Archive failed"
        )
        mock_get_security_hub.return_value = (True, mock_security_hub)

        result = upload_security_hub_integration(tenant_id, provider_id, scan_id)

        assert result is True  # Should still succeed even if archiving fails

        # Verify both methods were called
        mock_security_hub.batch_send_to_security_hub.assert_called_once()
        mock_security_hub.archive_previous_findings.assert_called_once()

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_general_exception(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
    ):
        """Test SecurityHub upload handles general exceptions."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        # Mock exception during integration retrieval
        mock_integration_model.objects.filter.side_effect = Exception("Database error")

        result = upload_security_hub_integration(tenant_id, provider_id, scan_id)

        assert result is False

    @patch("tasks.jobs.integrations.ASFF")
    @patch("tasks.jobs.integrations.FindingOutput")
    @patch("tasks.jobs.integrations.batched")
    @patch("tasks.jobs.integrations.get_security_hub_client_from_integration")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_send_only_fails_filters_findings(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
        mock_initialize_provider,
        mock_get_security_hub,
        mock_batched,
        mock_finding_output,
        mock_asff,
    ):
        """Test that send_only_fails=True filters findings to only include FAILED status."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        # Mock integration with send_only_fails=True
        integration = MagicMock()
        integration.id = "integration-1"
        integration.configuration = {
            "send_only_fails": True,
            "archive_previous_findings": True,
        }
        mock_integration_model.objects.filter.return_value = [integration]

        # Mock provider
        provider = MagicMock()
        mock_provider_model.objects.get.return_value = provider

        # Mock prowler provider
        mock_prowler_provider = MagicMock()
        mock_initialize_provider.return_value = mock_prowler_provider

        # Mock findings
        mock_findings = [MagicMock(), MagicMock()]
        mock_finding_model.all_objects.filter.return_value.order_by.return_value.prefetch_related.return_value.iterator.return_value = iter(
            mock_findings
        )

        # Mock batched to return findings in one batch
        mock_batched.return_value = [(mock_findings, None)]

        # Mock transformed findings
        transformed_findings = [MagicMock(), MagicMock()]
        mock_finding_output.transform_api_finding.side_effect = transformed_findings

        # Mock ASFF transformer with mixed findings (FAILED and PASSED)
        mock_asff_instance = MagicMock()
        failed_finding = MagicMock()
        failed_finding.Compliance.Status = "FAILED"
        passed_finding = MagicMock()
        passed_finding.Compliance.Status = "PASSED"
        mock_asff_instance.data = [failed_finding, passed_finding]
        mock_asff_instance._data = MagicMock()
        mock_asff.return_value = mock_asff_instance

        # Mock SecurityHub client
        mock_security_hub = MagicMock()
        mock_security_hub._findings_per_region = {"us-east-1": [failed_finding]}
        mock_security_hub.batch_send_to_security_hub.return_value = (
            1  # Only 1 finding sent (FAILED)
        )
        mock_security_hub.archive_previous_findings.return_value = 2
        mock_get_security_hub.return_value = (True, mock_security_hub)

        result = upload_security_hub_integration(tenant_id, provider_id, scan_id)

        assert result is True

        # Verify SecurityHub client was created with ALL findings (both FAILED and PASSED)
        # The SecurityHub client internally filters based on send_only_fails configuration
        mock_get_security_hub.assert_called_once()
        call_args = mock_get_security_hub.call_args[0]
        all_findings = call_args[2]  # Third argument is the findings list

        # Should contain both FAILED and PASSED findings
        assert len(all_findings) == 2
        assert any(f.Compliance.Status == "FAILED" for f in all_findings)
        assert any(f.Compliance.Status == "PASSED" for f in all_findings)

        # The SecurityHub client should have been configured with send_only_fails=True
        # and will filter internally when sending
        mock_security_hub.batch_send_to_security_hub.assert_called_once()
        mock_security_hub.archive_previous_findings.assert_called_once()

    @patch("tasks.jobs.integrations.ASFF")
    @patch("tasks.jobs.integrations.FindingOutput")
    @patch("tasks.jobs.integrations.batched")
    @patch("tasks.jobs.integrations.get_security_hub_client_from_integration")
    @patch("tasks.jobs.integrations.initialize_prowler_provider")
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.Provider")
    @patch("tasks.jobs.integrations.Finding")
    def test_upload_security_hub_integration_send_only_fails_false_sends_all(
        self,
        mock_finding_model,
        mock_provider_model,
        mock_integration_model,
        mock_rls,
        mock_initialize_provider,
        mock_get_security_hub,
        mock_batched,
        mock_finding_output,
        mock_asff,
    ):
        """Test that send_only_fails=False sends all findings."""
        tenant_id = "tenant-id"
        provider_id = "provider-id"
        scan_id = "scan-123"

        # Mock integration with send_only_fails=False
        integration = MagicMock()
        integration.id = "integration-1"
        integration.configuration = {
            "send_only_fails": False,
            "archive_previous_findings": True,
        }
        mock_integration_model.objects.filter.return_value = [integration]

        # Mock provider
        provider = MagicMock()
        mock_provider_model.objects.get.return_value = provider

        # Mock prowler provider
        mock_prowler_provider = MagicMock()
        mock_initialize_provider.return_value = mock_prowler_provider

        # Mock findings
        mock_findings = [MagicMock(), MagicMock()]
        mock_finding_model.all_objects.filter.return_value.order_by.return_value.prefetch_related.return_value.iterator.return_value = iter(
            mock_findings
        )

        # Mock batched to return findings in one batch
        mock_batched.return_value = [(mock_findings, None)]

        # Mock transformed findings
        transformed_findings = [MagicMock(), MagicMock()]
        mock_finding_output.transform_api_finding.side_effect = transformed_findings

        # Mock ASFF transformer with mixed findings (FAILED and PASSED)
        mock_asff_instance = MagicMock()
        mock_asff_instance.data = [
            SimpleNamespace(
                Id="failed-finding", Compliance=SimpleNamespace(Status="FAILED")
            ),
            SimpleNamespace(
                Id="passed-finding", Compliance=SimpleNamespace(Status="PASSED")
            ),
        ]
        mock_asff_instance._data = MagicMock()
        mock_asff.return_value = mock_asff_instance

        # Mock SecurityHub client
        mock_security_hub = MagicMock()
        mock_security_hub._findings_per_region = {"us-east-1": mock_asff_instance.data}
        mock_security_hub.batch_send_to_security_hub.return_value = (
            2  # Both findings sent
        )
        mock_security_hub.archive_previous_findings.return_value = 2
        mock_get_security_hub.return_value = (True, mock_security_hub)

        result = upload_security_hub_integration(tenant_id, provider_id, scan_id)

        assert result is True

        # Verify SecurityHub client was created with all findings
        mock_get_security_hub.assert_called_once()
        call_args = mock_get_security_hub.call_args[0]
        filtered_findings = call_args[2]  # Third argument is the findings list

        # Should contain all findings
        assert len(filtered_findings) == 2

        mock_security_hub.batch_send_to_security_hub.assert_called_once()
        mock_security_hub.archive_previous_findings.assert_called_once()


@pytest.fixture
def security_hub_upload():
    """Synthetic database pages with concrete eligible payloads, without AWS access."""
    with ExitStack() as stack:
        mocks = {
            name: stack.enter_context(patch(f"tasks.jobs.integrations.{name}"))
            for name in (
                "rls_transaction",
                "Integration",
                "Provider",
                "Finding",
                "initialize_prowler_provider",
                "FindingOutput",
                "ASFF",
                "get_security_hub_client_from_integration",
            )
        }
        integration = SimpleNamespace(
            id="integration-1",
            configuration={"archive_previous_findings": True, "send_only_fails": False},
        )
        mocks["Integration"].objects.filter.return_value = [integration]
        findings = [SimpleNamespace(status="FAIL"), SimpleNamespace(status="FAIL")]
        mocks[
            "Finding"
        ].all_objects.filter.return_value.order_by.return_value.prefetch_related.return_value.iterator.side_effect = (
            lambda chunk_size: iter(findings)
        )
        mocks["FindingOutput"].transform_api_finding.side_effect = (
            lambda finding, provider: finding
        )
        payload = [SimpleNamespace(Id="finding-1"), SimpleNamespace(Id="finding-2")]
        transformer = mocks["ASFF"].return_value
        transformer.data = payload
        client = MagicMock()
        client._findings_per_region = {"us-east-1": payload}
        client.filter.return_value = client._findings_per_region
        client.batch_send_to_security_hub.return_value = 2
        mocks["get_security_hub_client_from_integration"].return_value = (True, client)
        yield SimpleNamespace(
            mocks=mocks,
            integration=integration,
            findings=findings,
            payload=payload,
            client=client,
        )


@pytest.fixture
def real_security_hub_conversion(security_hub_upload):
    """Run the installed ASFF converter and SDK sender against synthetic finding fields."""
    from prowler.lib.outputs.asff.asff import ASFF
    from prowler.providers.aws.lib.security_hub.security_hub import SecurityHub

    upload = security_hub_upload
    upload.mocks["ASFF"].side_effect = ASFF
    endpoint = MagicMock()
    endpoint.batch_import_findings.side_effect = lambda Findings: {
        "SuccessCount": len(Findings),
        "FailedCount": 0,
    }
    sdk = object.__new__(SecurityHub)
    sdk._enabled_regions = {"us-east-1": endpoint}
    sdk.archive_previous_findings = MagicMock()

    def make_client(integration, tenant, payload):
        """Apply real SDK filtering to the converter's validated ASFF output."""
        sdk._findings_per_region = sdk.filter(
            payload, integration.configuration["send_only_fails"]
        )
        return True, sdk

    upload.mocks["get_security_hub_client_from_integration"].side_effect = make_client

    def finding(identifier, status="FAIL", valid=True):
        """Provide all converter fields, with an optional invalid resource tag shape."""
        return SimpleNamespace(
            status=status,
            muted=False,
            compliance={},
            partition="aws",
            account_uid="123456789012",
            account_ou_uid="",
            account_ou_name="",
            region="us-east-1",
            resource_uid=f"arn:aws:ec2:us-east-1:123456789012:instance/{identifier}",
            resource_tags={} if valid else ["invalid-tags"],
            status_extended="Synthetic resource observation",
            metadata=SimpleNamespace(
                CheckID="synthetic_check",
                CheckType=[],
                Severity=SimpleNamespace(value="high"),
                CheckTitle="Synthetic check",
                ResourceType="AwsEc2Instance",
                Remediation=SimpleNamespace(
                    Recommendation=SimpleNamespace(
                        Text="Synthetic guidance", Url="https://example.com/guidance"
                    )
                ),
            ),
        )

    return SimpleNamespace(upload=upload, endpoint=endpoint, sdk=sdk, finding=finding)


@pytest.mark.django_db
class TestSecurityHubDelivery:
    @pytest.mark.parametrize("count", [1, 2])
    def test_real_asff_converts_each_row_once(
        self, real_security_hub_conversion, count
    ):
        """Healthy rows each produce one validated ASFF item and one accepted send."""
        scenario = real_security_hub_conversion
        scenario.upload.findings[:] = [
            scenario.finding(f"finding-{index}") for index in range(count)
        ]
        assert upload_security_hub_integration("tenant", "provider", "scan") is True
        sent = scenario.endpoint.batch_import_findings.call_args.kwargs["Findings"]
        assert len(sent) == count
        assert len({finding["Id"] for finding in sent}) == count

    @pytest.mark.parametrize(
        "validity", [[True, False], [True, False, True], [False, True]]
    )
    def test_real_asff_partial_conversion_skips_archive(
        self, real_security_hub_conversion, validity
    ):
        """A converted prefix cannot authorize success after a later row fails validation."""
        scenario = real_security_hub_conversion
        scenario.upload.findings[:] = [
            scenario.finding(f"finding-{index}", valid=valid)
            for index, valid in enumerate(validity)
        ]
        assert upload_security_hub_integration("tenant", "provider", "scan") is False
        scenario.sdk.archive_previous_findings.assert_not_called()
        converted_prefix = validity.index(False)
        assert scenario.endpoint.batch_import_findings.call_count == bool(
            converted_prefix
        )
        if converted_prefix:
            assert (
                len(
                    scenario.endpoint.batch_import_findings.call_args.kwargs["Findings"]
                )
                == converted_prefix
            )

    @pytest.mark.parametrize("statuses", [["MANUAL"], ["FAIL", "MANUAL", "PASS"]])
    def test_real_asff_manual_and_pass_filtering(
        self, real_security_hub_conversion, statuses
    ):
        """MANUAL conversion exclusion and SDK PASS filtering remain distinct no-op policies."""
        scenario = real_security_hub_conversion
        scenario.upload.integration.configuration["send_only_fails"] = True
        scenario.upload.findings[:] = [
            scenario.finding(f"finding-{index}", status=status)
            for index, status in enumerate(statuses)
        ]
        assert upload_security_hub_integration("tenant", "provider", "scan") is (
            "FAIL" in statuses
        )
        if "FAIL" in statuses:
            sent = scenario.endpoint.batch_import_findings.call_args.kwargs["Findings"]
            assert len(sent) == 1
            assert sent[0]["Compliance"]["Status"] == "FAILED"
            scenario.sdk.archive_previous_findings.assert_called_once()
        else:
            scenario.endpoint.batch_import_findings.assert_not_called()
            scenario.sdk.archive_previous_findings.assert_not_called()

    def test_real_asff_conversion_failure_stays_sticky(
        self, real_security_hub_conversion
    ):
        """A later healthy page cannot clear an earlier partial conversion loss."""
        scenario = real_security_hub_conversion
        scenario.upload.findings[:] = [
            scenario.finding("first"),
            scenario.finding("invalid", valid=False),
            scenario.finding("skipped"),
            scenario.finding("healthy-1"),
            scenario.finding("healthy-2"),
            scenario.finding("healthy-3"),
        ]
        with patch("tasks.jobs.integrations.DJANGO_FINDINGS_BATCH_SIZE", 3):
            assert (
                upload_security_hub_integration("tenant", "provider", "scan") is False
            )
        assert [
            len(call.kwargs["Findings"])
            for call in scenario.endpoint.batch_import_findings.call_args_list
        ] == [1, 3]
        scenario.sdk.archive_previous_findings.assert_not_called()

    def test_partial_delivery_skips_archival(self, security_hub_upload):
        """Partial acceptance reports incomplete delivery and prevents archival."""
        security_hub_upload.client.batch_send_to_security_hub.return_value = 1

        with patch("tasks.jobs.integrations.logger") as logger:
            assert (
                upload_security_hub_integration("tenant", "provider", "scan") is False
            )
        assert not any(
            "completed successfully" in call.args[0]
            for call in logger.info.call_args_list
        )
        logger.warning.assert_called_once_with(
            "Incomplete finding delivery to Security Hub via integration integration-1; accepted 1 findings"
        )
        security_hub_upload.client.archive_previous_findings.assert_not_called()

    def test_intentional_empty_payload_succeeds(self, security_hub_upload):
        """Connected intentional filtering to zero eligible entries succeeds."""
        security_hub_upload.client._findings_per_region = {"us-east-1": []}
        security_hub_upload.client.batch_send_to_security_hub.return_value = 0

        assert upload_security_hub_integration("tenant", "provider", "scan") is True

    def test_database_retry_discards_previous_client_and_counts(
        self, security_hub_upload
    ):
        """Only the recreated client from a completed replay reaches archival."""
        upload = security_hub_upload
        replacement = MagicMock()
        replacement._findings_per_region = {"us-east-1": upload.payload}
        replacement.batch_send_to_security_hub.return_value = 2
        upload.mocks["get_security_hub_client_from_integration"].side_effect = [
            (True, upload.client),
            (True, replacement),
        ]

        def interrupted_page():
            """Yield a processed page before a synthetic replica conflict."""
            yield upload.findings, None
            raise OperationalError("Conflict with recovery")

        with (
            patch(
                "tasks.jobs.integrations.batched",
                side_effect=[interrupted_page(), [(upload.findings, None)]],
            ),
            patch("tasks.jobs.integrations.READ_REPLICA_ALIAS", "replica"),
            patch("tasks.jobs.integrations.REPLICA_MAX_ATTEMPTS", 2),
            patch("tasks.jobs.integrations.time.sleep"),
        ):
            assert upload_security_hub_integration("tenant", "provider", "scan") is True

        upload.client.archive_previous_findings.assert_not_called()
        replacement.archive_previous_findings.assert_called_once()

    def test_empty_database_with_real_batches(self, security_hub_upload):
        """The real empty terminal batch creates no transformer or client."""
        security_hub_upload.findings.clear()

        assert upload_security_hub_integration("tenant", "provider", "scan") is True
        security_hub_upload.mocks["ASFF"].assert_not_called()
        security_hub_upload.mocks[
            "get_security_hub_client_from_integration"
        ].assert_not_called()

    def test_zero_conversion_after_accepted_page_fails(self, security_hub_upload):
        """A later empty conversion cannot hide lost non-MANUAL input."""
        upload = security_hub_upload
        upload.payload[:] = upload.payload[:1]
        upload.client.batch_send_to_security_hub.return_value = 1
        upload.mocks["ASFF"].side_effect = [
            SimpleNamespace(
                data=upload.payload, _data=MagicMock(), transform=MagicMock()
            ),
            SimpleNamespace(data=[], _data=MagicMock(), transform=MagicMock()),
        ]
        with patch("tasks.jobs.integrations.DJANGO_FINDINGS_BATCH_SIZE", 1):
            assert (
                upload_security_hub_integration("tenant", "provider", "scan") is False
            )
        upload.client.archive_previous_findings.assert_not_called()

    @pytest.mark.parametrize("accepted", [0, 3])
    def test_delivery_count_mismatch(self, security_hub_upload, accepted):
        """Rejected or excessive accepted counts prevent success and archival."""
        upload = security_hub_upload
        upload.client.batch_send_to_security_hub.return_value = accepted
        assert upload_security_hub_integration("tenant", "provider", "scan") is False
        upload.client.archive_previous_findings.assert_not_called()

    @pytest.mark.parametrize(
        "outcomes", [[0, 2], [2, 0], [RuntimeError("send failed"), 2]]
    )
    def test_delivery_failure_stays_incomplete_across_pages(
        self, security_hub_upload, outcomes
    ):
        """Healthy pages never clear earlier delivery shortfalls or send errors."""
        upload = security_hub_upload
        upload.findings[:] = [SimpleNamespace(status="FAIL") for _ in range(4)]
        upload.client.batch_send_to_security_hub.side_effect = outcomes
        with patch("tasks.jobs.integrations.DJANGO_FINDINGS_BATCH_SIZE", 2):
            assert (
                upload_security_hub_integration("tenant", "provider", "scan") is False
            )
        upload.client.archive_previous_findings.assert_not_called()

    @pytest.mark.parametrize("count", [0, 999, 1000, 1001, 2000])
    def test_real_batch_boundaries(self, security_hub_upload, count):
        """Actual per-page payload sizes and accepted totals match nonempty database batches."""
        upload = security_hub_upload
        upload.findings[:] = [
            SimpleNamespace(Id=f"finding-{index}", status="FAIL")
            for index in range(count)
        ]
        upload.mocks["ASFF"].side_effect = lambda **kwargs: SimpleNamespace(
            data=list(kwargs["findings"]), _data=MagicMock(), transform=MagicMock()
        )
        sent_sizes = []

        def create_client(integration, tenant, payload):
            """Select the current page payload for the synthetic sender."""
            upload.client._findings_per_region = {"us-east-1": payload}
            return True, upload.client

        def send():
            """Record the actual page size and return its accepted count."""
            size = sum(
                len(findings)
                for findings in upload.client._findings_per_region.values()
            )
            sent_sizes.append(size)
            return size

        upload.mocks[
            "get_security_hub_client_from_integration"
        ].side_effect = create_client
        upload.client.filter.side_effect = lambda findings, send_only_fails: {
            "us-east-1": findings
        }
        upload.client.batch_send_to_security_hub.side_effect = send
        expected_sizes = [min(1000, count - start) for start in range(0, count, 1000)]

        with patch("tasks.jobs.integrations.logger") as logger:
            assert upload_security_hub_integration("tenant", "provider", "scan") is True
        assert sent_sizes == expected_sizes
        assert sum(sent_sizes) == count
        assert upload.mocks["ASFF"].call_count == len(expected_sizes)
        assert [
            len(call.kwargs["findings"]) for call in upload.mocks["ASFF"].call_args_list
        ] == expected_sizes
        assert upload.client.batch_send_to_security_hub.call_count == len(
            expected_sizes
        )
        assert upload.mocks["FindingOutput"].transform_api_finding.call_count == count
        if count:
            assert any(
                f"Successfully sent {count} total findings" in call.args[0]
                for call in logger.info.call_args_list
            )
        else:
            upload.mocks["get_security_hub_client_from_integration"].assert_not_called()
            upload.client.archive_previous_findings.assert_not_called()

    @pytest.mark.parametrize("status", ["MANUAL", "FAIL"])
    def test_empty_asff_preserves_failure(self, security_hub_upload, status):
        """Empty ASFF preserves MANUAL-only failure and rejects non-MANUAL conversion loss."""
        upload = security_hub_upload
        upload.findings[:] = [SimpleNamespace(status=status)]
        upload.mocks["ASFF"].return_value.data = []
        assert upload_security_hub_integration("tenant", "provider", "scan") is False
        upload.mocks["get_security_hub_client_from_integration"].assert_not_called()

    def test_escaping_transform_error(self, security_hub_upload):
        """An escaping finding transformation error prevents archival."""
        upload = security_hub_upload
        upload.mocks["FindingOutput"].transform_api_finding.side_effect = ValueError(
            "conversion failed"
        )
        assert upload_security_hub_integration("tenant", "provider", "scan") is False
        upload.client.archive_previous_findings.assert_not_called()

    def test_integrations_keep_separate_delivery_results(self, security_hub_upload):
        """A healthy integration cannot conceal another integration delivery failure."""
        upload = security_hub_upload
        second = SimpleNamespace(
            id="integration-2", configuration=upload.integration.configuration
        )
        upload.mocks["Integration"].objects.filter.return_value = [
            upload.integration,
            second,
        ]
        healthy = MagicMock()
        healthy._findings_per_region = {"us-east-1": upload.payload}
        healthy.batch_send_to_security_hub.return_value = 2
        upload.client.batch_send_to_security_hub.return_value = 1
        upload.mocks["get_security_hub_client_from_integration"].side_effect = [
            (True, upload.client),
            (True, healthy),
        ]
        assert upload_security_hub_integration("tenant", "provider", "scan") is False
        upload.client.archive_previous_findings.assert_not_called()
        healthy.archive_previous_findings.assert_called_once()

    @pytest.mark.parametrize("failure", ["rejected", "request", "region"])
    def test_locked_sdk_shortfall(self, security_hub_upload, failure):
        """Real SDK rejection, request, and Region failures produce the incomplete-delivery warning."""
        from prowler.providers.aws.lib.security_hub.security_hub import SecurityHub

        upload = security_hub_upload
        sdk = object.__new__(SecurityHub)
        east = MagicMock()
        west = MagicMock()
        sdk._enabled_regions = {"us-east-1": east, "us-west-2": west}
        findings = []
        for index in range(201 if failure == "request" else 2):
            region = "us-west-2" if failure == "region" and index else "us-east-1"
            identifier = f"synthetic-{index}"
            finding = SimpleNamespace(
                Id=identifier,
                Compliance=SimpleNamespace(Status="FAILED"),
                Resources=[SimpleNamespace(Region=region)],
                dict=lambda identifier=identifier, **kwargs: {"Id": identifier},
            )
            findings.append(finding)
        upload.findings[:] = [SimpleNamespace(status="FAIL") for _ in findings]
        upload.mocks["ASFF"].return_value.data = findings
        sdk._findings_per_region = sdk.filter(findings, False)
        success = {"SuccessCount": 100, "FailedCount": 0}
        rejected = {
            "SuccessCount": 1 if failure == "rejected" else 0,
            "FailedCount": 1,
            "FailedFindings": [
                {"ErrorCode": "InvalidInput", "ErrorMessage": "synthetic rejection"}
            ],
        }
        east.batch_import_findings.side_effect = (
            [success, RuntimeError("synthetic request failure")]
            if failure == "request"
            else [
                rejected
                if failure == "rejected"
                else {"SuccessCount": 1, "FailedCount": 0}
            ]
        )
        west.batch_import_findings.return_value = rejected
        sdk.archive_previous_findings = MagicMock()
        upload.mocks["get_security_hub_client_from_integration"].return_value = (
            True,
            sdk,
        )
        with patch("tasks.jobs.integrations.logger") as logger:
            assert (
                upload_security_hub_integration("tenant", "provider", "scan") is False
            )
        sdk.archive_previous_findings.assert_not_called()
        assert east.batch_import_findings.call_count == (
            2 if failure == "request" else 1
        )
        assert west.batch_import_findings.call_count == (
            1 if failure == "region" else 0
        )
        accepted = 100 if failure == "request" else 1
        logger.warning.assert_called_once_with(
            f"Incomplete finding delivery to Security Hub via integration integration-1; accepted {accepted} findings"
        )
        logger.error.assert_not_called()

    @pytest.mark.parametrize("status", ["PASSED", "WARNING"])
    def test_locked_sdk_intentional_filtering(self, security_hub_upload, status):
        """Real SDK PASS and muted filtering sends nothing and succeeds."""
        from prowler.providers.aws.lib.security_hub.security_hub import SecurityHub

        upload = security_hub_upload
        sdk = object.__new__(SecurityHub)
        sdk._enabled_regions = {"us-east-1": MagicMock()}
        finding = SimpleNamespace(
            Compliance=SimpleNamespace(Status=status),
            Resources=[SimpleNamespace(Region="us-east-1")],
        )
        sdk._findings_per_region = sdk.filter([finding], True)
        sdk.archive_previous_findings = MagicMock()
        upload.mocks["get_security_hub_client_from_integration"].return_value = (
            True,
            sdk,
        )
        assert upload_security_hub_integration("tenant", "provider", "scan") is True
        sdk._enabled_regions["us-east-1"].batch_import_findings.assert_not_called()

    @pytest.mark.parametrize("first_accepted, final_accepted", [(0, 2), (2, 0)])
    def test_retry_uses_only_completed_attempt(
        self, security_hub_upload, first_accepted, final_accepted
    ):
        """Completed replay counts and delivery results exclude the abandoned attempt."""
        upload = security_hub_upload
        replacement = MagicMock()
        replacement._findings_per_region = {"us-west-2": upload.payload}
        replacement.batch_send_to_security_hub.return_value = final_accepted
        upload.client.batch_send_to_security_hub.return_value = first_accepted
        upload.mocks["get_security_hub_client_from_integration"].side_effect = [
            (True, upload.client),
            (True, replacement),
        ]

        def interrupted():
            """Yield a processed page before raising the recorded replica iterator error."""
            yield upload.findings, None
            raise OperationalError("Conflict with recovery")

        with (
            patch(
                "tasks.jobs.integrations.batched",
                side_effect=[interrupted(), [(upload.findings, None)]],
            ),
            patch("tasks.jobs.integrations.READ_REPLICA_ALIAS", "replica"),
            patch("tasks.jobs.integrations.REPLICA_MAX_ATTEMPTS", 2),
            patch("tasks.jobs.integrations.time.sleep"),
            patch("tasks.jobs.integrations.logger") as logger,
        ):
            assert upload_security_hub_integration("tenant", "provider", "scan") is (
                final_accepted == 2
            )
        upload.client.archive_previous_findings.assert_not_called()
        if final_accepted == 2:
            replacement.archive_previous_findings.assert_called_once()
            assert any(
                "Successfully sent 2 total" in call.args[0]
                for call in logger.info.call_args_list
            )
        else:
            replacement.archive_previous_findings.assert_not_called()

    @pytest.mark.parametrize("final", ["empty", "connection", "exhausted"])
    def test_retry_does_not_archive_abandoned_state(self, security_hub_upload, final):
        """Empty, disconnected, or exhausted replay never archives abandoned client state."""
        upload = security_hub_upload
        reached_errors = []
        replacement = MagicMock()
        replacement._findings_per_region = {"us-east-1": upload.payload}
        replacement.batch_send_to_security_hub.return_value = 2

        def interrupted(attempt):
            """Yield a processed page before raising the recorded replica iterator error."""
            yield upload.findings, None
            reached_errors.append(attempt)
            raise OperationalError(f"Conflict with recovery in attempt {attempt}")

        last = (
            []
            if final == "empty"
            else interrupted(2)
            if final == "exhausted"
            else [(upload.findings, None)]
        )
        upload.mocks["get_security_hub_client_from_integration"].side_effect = [
            (True, upload.client),
            (True, replacement)
            if final == "exhausted"
            else (False, SimpleNamespace(error="synthetic connection failure")),
        ]
        with (
            patch(
                "tasks.jobs.integrations.batched", side_effect=[interrupted(1), last]
            ),
            patch("tasks.jobs.integrations.READ_REPLICA_ALIAS", "replica"),
            patch("tasks.jobs.integrations.REPLICA_MAX_ATTEMPTS", 2),
            patch("tasks.jobs.integrations.time.sleep"),
        ):
            assert upload_security_hub_integration("tenant", "provider", "scan") is (
                final == "empty"
            )
        assert reached_errors == ([1, 2] if final == "exhausted" else [1])
        upload.client.archive_previous_findings.assert_not_called()
        replacement.archive_previous_findings.assert_not_called()
        if final == "exhausted":
            replacement.batch_send_to_security_hub.assert_called_once()

    @pytest.mark.parametrize("result", [True, False])
    def test_task_wrapper_preserves_business_result(self, result):
        """The actual Celery wrapper returns the integration business boolean unchanged."""
        from tasks.tasks import security_hub_integration_task

        with patch("tasks.tasks.upload_security_hub_integration", return_value=result):
            assert (
                security_hub_integration_task.run("tenant", "provider", "scan")
                is result
            )


@pytest.mark.django_db
class TestJiraIntegration:
    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Finding")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.initialize_prowler_integration")
    def test_send_findings_to_jira_success(
        self,
        mock_initialize_integration,
        mock_integration_model,
        mock_finding_model,
        mock_rls_transaction,
    ):
        """Test successful sending of findings to Jira using send_finding method"""
        tenant_id = "tenant-123"
        integration_id = "integration-456"
        project_key = "PROJ"
        issue_type = "Task"
        finding_ids = ["finding-1", "finding-2"]

        # Mock RLS transaction
        mock_rls_transaction.return_value.__enter__ = MagicMock()
        mock_rls_transaction.return_value.__exit__ = MagicMock()

        # Mock integration
        integration = MagicMock()
        mock_integration_model.objects.get.return_value = integration

        # Mock Jira integration
        mock_jira_integration = MagicMock()
        mock_jira_integration.send_finding.side_effect = [True, True]  # Both succeed
        mock_initialize_integration.return_value = mock_jira_integration

        # Mock findings with resources
        resource1 = MagicMock()
        resource1.uid = "resource-uid-1"
        resource1.name = "resource-name-1"
        resource1.region = "us-east-1"
        resource1.get_tags.return_value = {"env": "prod", "team": "security"}

        resource2 = MagicMock()
        resource2.uid = "resource-uid-2"
        resource2.name = "resource-name-2"
        resource2.region = "eu-west-1"
        resource2.get_tags.return_value = {"env": "dev"}

        finding1 = MagicMock()
        finding1.id = "finding-1"
        finding1.uid = "prowler-aws-check_001-123456789012-us-east-1-my bucket"
        finding1.check_id = "check_001"
        finding1.severity = "high"
        finding1.status = "FAIL"
        finding1.status_extended = "Resource is not compliant"
        finding1.resource_regions = ["us-east-1"]
        finding1.compliance = {"cis": ["1.1", "1.2"]}
        finding1.resources.exists.return_value = True
        finding1.resources.first.return_value = resource1
        finding1.scan.provider.provider = "aws"
        finding1.check_metadata = {
            "checktitle": "Check Title 1",
            "risk": "High risk finding",
            "remediation": {
                "recommendation": {
                    "text": "Fix this issue",
                    "url": "https://docs.example.com/fix",
                },
                "code": {
                    "nativeiac": "native code",
                    "terraform": "terraform code",
                    "cli": "aws cli command",
                    "other": "",
                },
            },
        }

        finding2 = MagicMock()
        finding2.id = "finding-2"
        finding2.uid = "prowler-azure-check_002-sub/resource"
        finding2.check_id = "check_002"
        finding2.severity = "medium"
        finding2.status = "PASS"
        finding2.status_extended = None
        finding2.resource_regions = []
        finding2.compliance = {}
        finding2.resources.exists.return_value = True
        finding2.resources.first.return_value = resource2
        finding2.scan.provider.provider = "azure"
        finding2.check_metadata = {
            "checktitle": "Check Title 2",
            "risk": "Medium risk",
            "remediation": {
                "recommendation": {"text": "Consider fixing", "url": ""},
                "code": {},
            },
        }

        mock_finding_model.all_objects.select_related.return_value.prefetch_related.return_value.get.side_effect = [
            finding1,
            finding2,
        ]

        # Call the function
        with (
            override_settings(UI_BASE_URL="https://cloud.example.com"),
            patch("tasks.jobs.integrations.get_tenant_name", return_value="Acme"),
        ):
            result = send_findings_to_jira(
                tenant_id, integration_id, project_key, issue_type, finding_ids
            )

        # Assertions
        assert result == {"created_count": 2, "failed_count": 0}

        # Verify Jira integration was initialized
        mock_initialize_integration.assert_called_once_with(integration)

        # Verify send_finding was called twice with correct parameters
        assert mock_jira_integration.send_finding.call_count == 2

        # Verify first call
        first_call = mock_jira_integration.send_finding.call_args_list[0]
        assert first_call.kwargs["check_id"] == "check_001"
        assert first_call.kwargs["check_title"] == "Check Title 1"
        assert first_call.kwargs["severity"] == "high"
        assert first_call.kwargs["status"] == "FAIL"
        assert first_call.kwargs["resource_uid"] == "resource-uid-1"
        assert first_call.kwargs["resource_name"] == "resource-name-1"
        assert first_call.kwargs["region"] == "us-east-1"
        assert first_call.kwargs["provider"] == "aws"
        assert first_call.kwargs["project_key"] == project_key
        assert first_call.kwargs["issue_type"] == issue_type
        # Finding reference: labels, link back and tenant info
        assert first_call.kwargs["issue_labels"] == [
            "prowler",
            "prowler-aws",
            "prowler-high",
            "prowler-check_001",
            "prowler-finding-prowler-aws-check_001-123456789012-us-east-1-my_bucket",
        ]
        assert first_call.kwargs["finding_url"] == (
            "https://cloud.example.com/findings?filter%5Bcheck_id%5D=check_001"
            "&filter%5Bresource_uid%5D=resource-uid-1&filter%5Bmuted%5D=include"
            "&expandedCheckId=check_001"
        )
        assert first_call.kwargs["tenant_info"] == "Acme"

        # Verify second call
        second_call = mock_jira_integration.send_finding.call_args_list[1]
        assert second_call.kwargs["check_id"] == "check_002"
        assert second_call.kwargs["severity"] == "medium"
        assert second_call.kwargs["status"] == "PASS"
        assert second_call.kwargs["issue_labels"] == [
            "prowler",
            "prowler-azure",
            "prowler-medium",
            "prowler-check_002",
            "prowler-finding-prowler-azure-check_002-sub/resource",
        ]
        assert second_call.kwargs["finding_url"] == (
            "https://cloud.example.com/findings?filter%5Bcheck_id%5D=check_002"
            "&filter%5Bresource_uid%5D=resource-uid-2&filter%5Bmuted%5D=include"
            "&expandedCheckId=check_002"
        )

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Finding")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.initialize_prowler_integration")
    @patch("tasks.jobs.integrations.logger")
    def test_send_findings_to_jira_partial_failure(
        self,
        mock_logger,
        mock_initialize_integration,
        mock_integration_model,
        mock_finding_model,
        mock_rls_transaction,
    ):
        """Test partial failure when sending findings to Jira"""
        tenant_id = "tenant-123"
        integration_id = "integration-456"
        project_key = "PROJ"
        issue_type = "Task"
        finding_ids = ["finding-1", "finding-2", "finding-3"]

        # Mock RLS transaction
        mock_rls_transaction.return_value.__enter__ = MagicMock()
        mock_rls_transaction.return_value.__exit__ = MagicMock()

        # Mock integration
        integration = MagicMock()
        mock_integration_model.objects.get.return_value = integration

        # Mock Jira integration with mixed results
        mock_jira_integration = MagicMock()
        mock_jira_integration.send_finding.side_effect = [
            True,
            JiraCreationResult(
                outcome=JiraCreationOutcome.CONFIRMED_REJECTION,
                error_message="'labels': 'Field cannot be set.'",
            ),
            False,
            True,
        ]  # Second fails, also when it is sent again without labels
        mock_initialize_integration.return_value = mock_jira_integration

        # Mock findings (simplified for this test)
        findings = []
        for i in range(3):
            finding = MagicMock()
            finding.id = f"finding-{i + 1}"
            finding.check_id = f"check_{i + 1:03d}"
            finding.severity = "low"
            finding.status = "FAIL"
            finding.status_extended = ""
            finding.resource_regions = []
            finding.compliance = {}

            finding.resources.exists.return_value = False
            finding.resources.first.return_value = None
            finding.scan.provider.provider = "aws"
            finding.check_metadata = {
                "checktitle": f"Check {i + 1}",
                "risk": "Low risk",
                "remediation": {"recommendation": {}, "code": {}},
            }
            findings.append(finding)

        mock_finding_model.all_objects.select_related.return_value.prefetch_related.return_value.get.side_effect = findings

        # Call the function
        result = send_findings_to_jira(
            tenant_id, integration_id, project_key, issue_type, finding_ids
        )

        # Assertions
        assert result == {
            "created_count": 2,
            "failed_count": 1,
            "error": "Failed to create Jira issue.",
        }
        sent = [call.kwargs for call in mock_jira_integration.send_finding.mock_calls]
        assert [(kwargs["check_id"], "issue_labels" in kwargs) for kwargs in sent] == [
            ("check_001", True),
            ("check_002", True),
            ("check_002", False),
            ("check_003", True),
        ]

        # Verify error was logged for the failed finding
        mock_logger.error.assert_called_with("Failed to create Jira issue.")

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Finding")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.initialize_prowler_integration")
    @patch("tasks.jobs.integrations.logger")
    def test_send_findings_to_jira_preserves_exception_message(
        self,
        mock_logger,
        mock_initialize_integration,
        mock_integration_model,
        mock_finding_model,
        mock_rls_transaction,
    ):
        """Test Jira send exceptions are returned for UI polling."""
        tenant_id = "tenant-123"
        integration_id = "integration-456"
        project_key = "PROJ"
        issue_type = "Task"
        finding_ids = ["finding-1"]
        error_message = "Jira project requires custom fields: Team is required"

        mock_rls_transaction.return_value.__enter__ = MagicMock()
        mock_rls_transaction.return_value.__exit__ = MagicMock()

        integration = MagicMock()
        mock_integration_model.objects.get.return_value = integration

        mock_jira_integration = MagicMock()

        mock_jira_integration.send_finding.side_effect = JiraRequiredCustomFieldsError(
            message=error_message
        )
        mock_initialize_integration.return_value = mock_jira_integration

        finding = MagicMock()
        finding.id = "finding-1"
        finding.check_id = "check_001"
        finding.severity = "high"
        finding.status = "FAIL"
        finding.status_extended = "Resource is not compliant"
        finding.compliance = {}
        finding.resources.exists.return_value = False
        finding.resources.first.return_value = None
        finding.scan.provider.provider = "aws"
        finding.check_metadata = {
            "checktitle": "Check Title",
            "risk": "High risk",
            "remediation": {"recommendation": {}, "code": {}},
        }
        mock_select_related = mock_finding_model.all_objects.select_related.return_value
        mock_finding_query = mock_select_related.prefetch_related.return_value
        mock_finding_query.get.return_value = finding

        result = send_findings_to_jira(
            tenant_id, integration_id, project_key, issue_type, finding_ids
        )

        assert result == {
            "created_count": 0,
            "failed_count": 1,
            "error": error_message,
        }
        mock_logger.exception.assert_called_with(
            "Failed to send finding %s to Jira: %s",
            "finding-1",
            error_message,
        )

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Finding")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.initialize_prowler_integration")
    @patch("tasks.jobs.integrations.logger")
    def test_send_findings_to_jira_preserves_refresh_token_error_message(
        self,
        mock_logger,
        mock_initialize_integration,
        mock_integration_model,
        mock_finding_model,
        mock_rls_transaction,
    ):
        """Test Jira refresh token exceptions return their UI-friendly message."""
        tenant_id = "tenant-123"
        integration_id = "integration-456"
        project_key = "PROJ"
        issue_type = "Task"
        finding_ids = ["finding-1"]
        error_message = "Failed to refresh the access token"

        mock_rls_transaction.return_value.__enter__ = MagicMock()
        mock_rls_transaction.return_value.__exit__ = MagicMock()

        integration = MagicMock()
        mock_integration_model.objects.get.return_value = integration

        mock_jira_integration = MagicMock()

        mock_jira_integration.send_finding.side_effect = JiraRefreshTokenError(
            message=error_message
        )
        mock_initialize_integration.return_value = mock_jira_integration

        finding = MagicMock()
        finding.id = "finding-1"
        finding.check_id = "check_001"
        finding.severity = "high"
        finding.status = "FAIL"
        finding.status_extended = "Resource is not compliant"
        finding.compliance = {}
        finding.resources.exists.return_value = False
        finding.resources.first.return_value = None
        finding.scan.provider.provider = "aws"
        finding.check_metadata = {
            "checktitle": "Check Title",
            "risk": "High risk",
            "remediation": {"recommendation": {}, "code": {}},
        }
        mock_select_related = mock_finding_model.all_objects.select_related.return_value
        mock_finding_query = mock_select_related.prefetch_related.return_value
        mock_finding_query.get.return_value = finding

        result = send_findings_to_jira(
            tenant_id, integration_id, project_key, issue_type, finding_ids
        )

        assert result == {
            "created_count": 0,
            "failed_count": 1,
            "error": error_message,
        }
        mock_logger.exception.assert_called_with(
            "Failed to send finding %s to Jira: %s",
            "finding-1",
            error_message,
        )

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Finding")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.initialize_prowler_integration")
    @patch("tasks.jobs.integrations.logger")
    def test_send_findings_to_jira_sanitizes_unexpected_exception_message(
        self,
        mock_logger,
        mock_initialize_integration,
        mock_integration_model,
        mock_finding_model,
        mock_rls_transaction,
    ):
        """Test unexpected Jira send exceptions do not leak raw details to UI."""
        tenant_id = "tenant-123"
        integration_id = "integration-456"
        project_key = "PROJ"
        issue_type = "Task"
        finding_ids = ["finding-1"]

        mock_rls_transaction.return_value.__enter__ = MagicMock()
        mock_rls_transaction.return_value.__exit__ = MagicMock()

        integration = MagicMock()
        mock_integration_model.objects.get.return_value = integration

        mock_jira_integration = MagicMock()
        mock_jira_integration.send_finding.side_effect = Exception("token=secret-value")
        mock_initialize_integration.return_value = mock_jira_integration

        finding = MagicMock()
        finding.id = "finding-1"
        finding.check_id = "check_001"
        finding.severity = "high"
        finding.status = "FAIL"
        finding.status_extended = "Resource is not compliant"
        finding.compliance = {}
        finding.resources.exists.return_value = False
        finding.resources.first.return_value = None
        finding.scan.provider.provider = "aws"
        finding.check_metadata = {
            "checktitle": "Check Title",
            "risk": "High risk",
            "remediation": {"recommendation": {}, "code": {}},
        }
        mock_select_related = mock_finding_model.all_objects.select_related.return_value
        mock_finding_query = mock_select_related.prefetch_related.return_value
        mock_finding_query.get.return_value = finding

        result = send_findings_to_jira(
            tenant_id, integration_id, project_key, issue_type, finding_ids
        )

        assert result == {
            "created_count": 0,
            "failed_count": 1,
            "error": "Failed to create Jira issue.",
        }
        assert "secret-value" not in result["error"]
        mock_logger.exception.assert_called_with(
            "Failed to send finding %s to Jira", "finding-1"
        )

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Finding")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.initialize_prowler_integration")
    def test_send_findings_to_jira_no_resources(
        self,
        mock_initialize_integration,
        mock_integration_model,
        mock_finding_model,
        mock_rls_transaction,
    ):
        """Test sending findings to Jira when finding has no resources"""
        tenant_id = "tenant-123"
        integration_id = "integration-456"
        project_key = "PROJ"
        issue_type = "Task"
        finding_ids = ["finding-1"]

        # Mock RLS transaction
        mock_rls_transaction.return_value.__enter__ = MagicMock()
        mock_rls_transaction.return_value.__exit__ = MagicMock()

        # Mock integration
        integration = MagicMock()
        mock_integration_model.objects.get.return_value = integration

        # Mock Jira integration
        mock_jira_integration = MagicMock()
        mock_jira_integration.send_finding.return_value = True
        mock_initialize_integration.return_value = mock_jira_integration

        # Mock finding without resources
        finding = MagicMock()
        finding.id = "finding-1"
        finding.check_id = "check_001"
        finding.severity = "critical"
        finding.status = "FAIL"
        finding.status_extended = "Critical issue found"
        finding.resource_regions = None
        finding.compliance = {"pci": ["3.1"]}

        finding.resources.exists.return_value = False
        finding.resources.first.return_value = None
        finding.scan.provider.provider = "gcp"
        finding.check_metadata = {
            "checktitle": "Critical Check",
            "risk": "Very high risk",
            "remediation": {
                "recommendation": {
                    "text": "Immediate action required",
                    "url": "https://example.com/critical",
                },
                "code": {
                    "nativeiac": "",
                    "terraform": "terraform fix",
                    "cli": "",
                    "other": "manual fix",
                },
            },
        }

        mock_finding_model.all_objects.select_related.return_value.prefetch_related.return_value.get.return_value = finding

        # Call the function
        result = send_findings_to_jira(
            tenant_id, integration_id, project_key, issue_type, finding_ids
        )

        # Assertions
        assert result == {"created_count": 1, "failed_count": 0}

        # Verify send_finding was called with empty resource fields
        call_kwargs = mock_jira_integration.send_finding.call_args.kwargs
        assert call_kwargs["resource_uid"] == ""
        assert call_kwargs["resource_name"] == ""
        assert call_kwargs["resource_tags"] == {}
        assert call_kwargs["region"] == ""

    @patch("tasks.jobs.integrations.rls_transaction")
    @patch("tasks.jobs.integrations.Finding")
    @patch("tasks.jobs.integrations.Integration")
    @patch("tasks.jobs.integrations.initialize_prowler_integration")
    def test_send_findings_to_jira_with_empty_check_metadata(
        self,
        mock_initialize_integration,
        mock_integration_model,
        mock_finding_model,
        mock_rls_transaction,
    ):
        """Test sending findings to Jira when check_metadata is empty or missing fields"""
        tenant_id = "tenant-123"
        integration_id = "integration-456"
        project_key = "PROJ"
        issue_type = "Task"
        finding_ids = ["finding-1"]

        # Mock RLS transaction
        mock_rls_transaction.return_value.__enter__ = MagicMock()
        mock_rls_transaction.return_value.__exit__ = MagicMock()

        # Mock integration
        integration = MagicMock()
        mock_integration_model.objects.get.return_value = integration

        # Mock Jira integration
        mock_jira_integration = MagicMock()
        mock_jira_integration.send_finding.return_value = True
        mock_initialize_integration.return_value = mock_jira_integration

        # Mock finding with minimal/empty check_metadata
        finding = MagicMock()
        finding.id = "finding-1"
        finding.check_id = "check_001"
        finding.severity = "low"
        finding.status = "PASS"
        finding.status_extended = None
        finding.resource_regions = []
        finding.compliance = None

        finding.resources.exists.return_value = False
        finding.resources.first.return_value = None
        finding.scan.provider.provider = "kubernetes"
        finding.check_metadata = {}  # Empty metadata

        mock_finding_model.all_objects.select_related.return_value.prefetch_related.return_value.get.return_value = finding

        # Call the function
        result = send_findings_to_jira(
            tenant_id, integration_id, project_key, issue_type, finding_ids
        )

        # Assertions
        assert result == {"created_count": 1, "failed_count": 0}

        # Verify send_finding was called with default/empty values
        call_kwargs = mock_jira_integration.send_finding.call_args.kwargs
        assert call_kwargs["check_title"] == ""
        assert call_kwargs["risk"] == ""
        assert call_kwargs["recommendation_text"] == ""
        assert call_kwargs["recommendation_url"] == ""
        assert call_kwargs["remediation_code_native_iac"] == ""
        assert call_kwargs["remediation_code_terraform"] == ""
        assert call_kwargs["remediation_code_cli"] == ""
        assert call_kwargs["remediation_code_other"] == ""
        assert call_kwargs["compliance"] == {}


class TestJiraFindingReference:
    """Helpers that give Jira issues a stable reference back to the finding."""

    def test_build_jira_issue_labels(self):
        assert build_jira_issue_labels(
            finding_uid="prowler-aws-check-123-eu-west-1-hub/unknown",
            provider="aws",
            severity="critical",
            check_id="iam_root_mfa",
        ) == [
            "prowler",
            "prowler-aws",
            "prowler-critical",
            "prowler-iam_root_mfa",
            "prowler-finding-prowler-aws-check-123-eu-west-1-hub/unknown",
        ]

    def test_build_jira_issue_labels_skips_empty_parts(self):
        assert build_jira_issue_labels(
            finding_uid="", provider="", severity="", check_id=""
        ) == ["prowler"]

    def test_build_jira_issue_labels_sanitizes_metadata(self):
        assert build_jira_issue_labels(
            finding_uid=" uid\x00 with spaces ",
            provider="aws cloud",
            severity="high severity",
            check_id="check id",
        ) == [
            "prowler",
            "prowler-aws_cloud",
            "prowler-high_severity",
            "prowler-check_id",
            "prowler-finding-uid_with_spaces",
        ]

    def test_build_jira_issue_labels_preserves_maximum_length_uid(self):
        finding_uid = "u" * (Jira.LABEL_MAX_LENGTH - len(Jira.FINDING_LABEL_PREFIX) - 1)
        finding_label = build_jira_issue_labels(
            finding_uid=finding_uid,
            provider="gcp",
            severity="low",
            check_id="check",
        )[-1]

        assert finding_label == f"{Jira.FINDING_LABEL_PREFIX}-{finding_uid}"
        assert len(finding_label) == Jira.LABEL_MAX_LENGTH

    def test_build_jira_issue_labels_distinguishes_long_uids(self):
        common_prefix = "u" * 300
        first_uid = f"{common_prefix}-first"
        second_uid = f"{common_prefix}-second"

        first_label = build_jira_issue_labels(
            finding_uid=first_uid,
            provider="gcp",
            severity="low",
            check_id="check",
        )[-1]
        second_label = build_jira_issue_labels(
            finding_uid=second_uid,
            provider="gcp",
            severity="low",
            check_id="check",
        )[-1]

        assert first_label == Jira.build_finding_label(first_uid)
        assert second_label == Jira.build_finding_label(second_uid)
        assert first_label != second_label
        assert len(first_label) == Jira.LABEL_MAX_LENGTH
        assert len(second_label) == Jira.LABEL_MAX_LENGTH

    @override_settings(UI_BASE_URL="")
    def test_build_jira_finding_url_without_base_url(self):
        assert build_jira_finding_url("check_001", "resource-1") == ""

    @override_settings(UI_BASE_URL="https://cloud.example.com")
    def test_build_jira_finding_url_with_base_url(self):
        # uid characters that would break the query string are encoded
        assert build_jira_finding_url("check_001", "a/b c&d") == (
            "https://cloud.example.com/findings?filter%5Bcheck_id%5D=check_001"
            "&filter%5Bresource_uid%5D=a%2Fb+c%26d&filter%5Bmuted%5D=include"
            "&expandedCheckId=check_001"
        )
        # A finding without resources, such as an IaC one, links to its group
        assert build_jira_finding_url("check_001") == (
            "https://cloud.example.com/findings?filter%5Bcheck_id%5D=check_001"
            "&filter%5Bmuted%5D=include&expandedCheckId=check_001"
        )
        assert build_jira_finding_url("", "resource-1") == ""

    @pytest.mark.django_db
    @override_settings(UI_BASE_URL="https://cloud.example.com")
    @pytest.mark.parametrize("muted", [False, True])
    def test_jira_finding_url_filters_return_the_resource(
        self, authenticated_client, finding_groups_fixture, muted
    ):
        """The findings page sends the link filters to both endpoints."""
        finding = finding_groups_fixture[0]
        resource = finding.resources.get()
        Finding.all_objects.filter(id=finding.id).update(muted=muted)
        query = parse_qs(
            urlsplit(build_jira_finding_url(finding.check_id, resource.uid)).query
        )
        filters = {key: value[0] for key, value in query.items() if "filter" in key}

        groups = authenticated_client.get(reverse("finding-group-latest"), filters)
        resources = authenticated_client.get(
            reverse(
                "finding-group-latest_resources", kwargs={"check_id": finding.check_id}
            ),
            filters,
        )

        assert [group["id"] for group in groups.json()["data"]] == [finding.check_id]
        assert [
            row["attributes"]["resource"]["uid"] for row in resources.json()["data"]
        ] == [resource.uid]

    @pytest.mark.django_db
    def test_get_tenant_name(self, tenants_fixture):
        tenant = tenants_fixture[0]
        assert get_tenant_name(str(tenant.id)) == tenant.name

    @pytest.mark.django_db
    def test_get_tenant_name_unknown_or_invalid(self):
        assert get_tenant_name("00000000-0000-0000-0000-000000000000") == ""
        assert get_tenant_name("not-a-uuid") == ""


class TestSendFindingToJira:
    """Labels must never stop a finding from reaching Jira."""

    PAYLOAD = {"check_id": "check_001", "issue_labels": ["prowler"]}
    LABELS_ERROR = (
        "Failed to create Jira issue: 'labels': 'Field 'labels' cannot be set. "
        "It is not on the appropriate screen, or unknown.'"
    )

    @staticmethod
    def _failure(error_message, outcome=JiraCreationOutcome.CONFIRMED_REJECTION):
        return JiraCreationResult(outcome=outcome, error_message=error_message)

    def _send(self, *results):
        jira = MagicMock()
        jira.send_finding.side_effect = results
        result = _send_finding_to_jira(
            jira, **self.PAYLOAD, project_key="PROJ", issue_type="Task"
        )
        return result, [call.kwargs for call in jira.send_finding.call_args_list]

    def test_retries_once_without_labels(self):
        result, calls = self._send(self._failure(self.LABELS_ERROR), True)

        destination = {"project_key": "PROJ", "issue_type": "Task"}
        assert result is True
        assert calls == [
            {**self.PAYLOAD, **destination},
            {"check_id": "check_001", **destination},
        ]

    def test_returns_the_error_of_the_retry(self):
        second_failure = self._failure("'summary': 'Field is required.'")
        result, calls = self._send(self._failure(self.LABELS_ERROR), second_failure)

        assert result is second_failure
        assert len(calls) == 2

    @pytest.mark.parametrize(
        "result",
        [
            True,
            False,
            JiraCreationResult(
                outcome=JiraCreationOutcome.CONFIRMED_REJECTION,
                error_message="'summary': 'Field is required.'",
            ),
            # The issue may exist, so a retry could duplicate it
            JiraCreationResult(
                outcome=JiraCreationOutcome.UNCERTAIN, error_message=LABELS_ERROR
            ),
        ],
    )
    def test_does_not_retry_other_results(self, result):
        sent_result, calls = self._send(result)

        assert sent_result is result
        assert len(calls) == 1

    def test_matches_the_error_built_by_the_sdk(self):
        response = MagicMock(status_code=400, headers={})
        response.json.return_value = {
            "errorMessages": [],
            "errors": {"labels": "Field 'labels' cannot be set."},
        }
        rejection = Jira._classify_creation_response(Jira.__new__(Jira), response)
        _, calls = self._send(rejection, True)

        assert len(calls) == 2
        assert "issue_labels" not in calls[1]
