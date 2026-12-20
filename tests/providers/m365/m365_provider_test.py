import asyncio
import base64
import os
from argparse import Namespace
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, mock_open, patch
from urllib.parse import urlparse
from uuid import uuid4

import httpx
import pytest
import requests
from azure.core.credentials import AccessToken
from azure.identity import (
    CertificateCredential,
    ClientSecretCredential,
    DefaultAzureCredential,
    InteractiveBrowserCredential,
    WorkloadIdentityCredential,
)
from kiota_authentication_azure.azure_identity_authentication_provider import (
    AzureIdentityAuthenticationProvider,
)
from kiota_http.middleware.options import UrlReplaceHandlerOption
from msgraph_core import GraphClientFactory

from prowler.config.config import (
    default_config_file_path,
    default_fixer_config_file_path,
    load_and_validate_config_file,
)
from prowler.providers.common import provider as common_provider
from prowler.providers.common.models import Connection
from prowler.providers.m365.exceptions.exceptions import (
    M365BrowserAuthNoFlagError,
    M365BrowserAuthNoTenantIDError,
    M365ClientIdAndClientSecretNotBelongingToTenantIdError,
    M365ConfigCredentialsError,
    M365CredentialsUnavailableError,
    M365DefaultAzureCredentialError,
    M365EnvironmentVariableError,
    M365GetTokenIdentityError,
    M365HTTPResponseError,
    M365InvalidProviderIdError,
    M365NoAuthenticationMethodError,
    M365NotTenantIdButClientIdAndClientSecretError,
    M365NotValidCertificateContentError,
    M365NotValidCertificatePathError,
    M365NotValidClientIdError,
    M365NotValidClientSecretError,
    M365NotValidTenantIdError,
    M365SetUpRegionConfigError,
    M365TenantIdAndClientIdNotBelongingToClientSecretError,
    M365TenantIdAndClientSecretNotBelongingToClientIdError,
)
from prowler.providers.m365.m365_provider import M365Provider
from prowler.providers.m365.models import (
    M365Credentials,
    M365IdentityInfo,
    M365RegionConfig,
)
from tests.providers.m365.m365_fixtures import (
    CLIENT_ID,
    CLIENT_SECRET,
    DOMAIN,
    IDENTITY_ID,
    IDENTITY_TYPE,
    LOCATION,
    TENANT_ID,
)


class TestM365Provider:
    def test_m365_provider(self):
        tenant_id = None
        client_id = None
        client_secret = None

        fixer_config = load_and_validate_config_file(
            "m365", default_fixer_config_file_path
        )
        azure_region = "M365Global"

        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session",
                return_value=ClientSecretCredential(
                    client_id=CLIENT_ID,
                    tenant_id=TENANT_ID,
                    client_secret=CLIENT_SECRET,
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type=IDENTITY_TYPE,
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    location=LOCATION,
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_powershell",
                return_value=M365Credentials(
                    client_id=CLIENT_ID,
                    tenant_id=TENANT_ID,
                    client_secret=CLIENT_SECRET,
                ),
            ),
        ):
            m365_provider = M365Provider(
                sp_env_auth=True,
                az_cli_auth=False,
                browser_auth=False,
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret=client_secret,
                region=azure_region,
                config_path=default_config_file_path,
                fixer_config=fixer_config,
            )

            assert m365_provider.region_config == M365RegionConfig(
                name="M365Global",
                authority=None,
                base_url="https://graph.microsoft.com",
                credential_scopes=["https://graph.microsoft.com/.default"],
                powershell={
                    "exchange_environment": None,
                    "exchange_scope": "https://outlook.office365.com/.default",
                    "teams_environment": None,
                },
            )
            assert m365_provider.identity == M365IdentityInfo(
                identity_id=IDENTITY_ID,
                identity_type=IDENTITY_TYPE,
                tenant_id=TENANT_ID,
                tenant_domain=DOMAIN,
                location=LOCATION,
            )

    def test_m365_provider_cli_auth(self):
        """Test M365 Provider initialization with CLI authentication"""
        azure_region = "M365Global"
        fixer_config = load_and_validate_config_file(
            "m365", default_fixer_config_file_path
        )

        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session",
                return_value=DefaultAzureCredential(
                    exclude_environment_credential=True,
                    exclude_cli_credential=False,
                    exclude_managed_identity_credential=True,
                    exclude_visual_studio_code_credential=True,
                    exclude_shared_token_cache_credential=True,
                    exclude_powershell_credential=True,
                    exclude_browser_credential=True,
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="User",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    location=LOCATION,
                ),
            ),
        ):
            m365_provider = M365Provider(
                sp_env_auth=False,
                az_cli_auth=True,
                browser_auth=False,
                region=azure_region,
                config_path=default_config_file_path,
                fixer_config=fixer_config,
            )

            assert m365_provider.region_config == M365RegionConfig(
                name="M365Global",
                authority=None,
                base_url="https://graph.microsoft.com",
                credential_scopes=["https://graph.microsoft.com/.default"],
                powershell={
                    "exchange_environment": None,
                    "exchange_scope": "https://outlook.office365.com/.default",
                    "teams_environment": None,
                },
            )
            assert m365_provider.identity == M365IdentityInfo(
                identity_id=IDENTITY_ID,
                identity_type="User",
                tenant_id=TENANT_ID,
                tenant_domain=DOMAIN,
                location=LOCATION,
            )
            assert isinstance(m365_provider.session, DefaultAzureCredential)

    def test_m365_provider_browser_auth(self):
        """Test M365 Provider initialization with Browser authentication"""
        azure_region = "M365Global"
        fixer_config = load_and_validate_config_file(
            "m365", default_fixer_config_file_path
        )

        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session",
                return_value=InteractiveBrowserCredential(
                    tenant_id=TENANT_ID,
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="User",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    location=LOCATION,
                ),
            ),
        ):
            m365_provider = M365Provider(
                sp_env_auth=False,
                az_cli_auth=False,
                browser_auth=True,
                tenant_id=TENANT_ID,
                region=azure_region,
                config_path=default_config_file_path,
                fixer_config=fixer_config,
            )

            assert m365_provider.region_config == M365RegionConfig(
                name="M365Global",
                authority=None,
                base_url="https://graph.microsoft.com",
                credential_scopes=["https://graph.microsoft.com/.default"],
                powershell={
                    "exchange_environment": None,
                    "exchange_scope": "https://outlook.office365.com/.default",
                    "teams_environment": None,
                },
            )
            assert m365_provider.identity == M365IdentityInfo(
                identity_id=IDENTITY_ID,
                identity_type="User",
                tenant_id=TENANT_ID,
                tenant_domain=DOMAIN,
                location=LOCATION,
            )
            assert isinstance(m365_provider.session, InteractiveBrowserCredential)

    def test_test_connection_browser_auth(self):
        with (
            patch(
                "prowler.providers.m365.m365_provider.DefaultAzureCredential"
            ) as mock_default_credential,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session"
            ) as mock_setup_session,
            patch(
                "prowler.providers.m365.m365_provider.GraphServiceClient"
            ) as mock_graph_client,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            patch("prowler.providers.m365.m365_provider.M365Provider.setup_powershell"),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="User",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    tenant_domains=["test.onmicrosoft.com"],
                    location=LOCATION,
                ),
            ),
        ):
            # Mock the return value of DefaultAzureCredential
            mock_credentials = MagicMock()
            mock_credentials.get_token.return_value = AccessToken(
                token="fake_token", expires_on=9999999999
            )
            mock_default_credential.return_value = mock_credentials

            # Mock setup_session to return a mocked session object
            mock_session = MagicMock()
            mock_setup_session.return_value = mock_session

            # Mock GraphServiceClient
            mock_client = MagicMock()
            mock_graph_client.return_value = mock_client

            test_connection = M365Provider.test_connection(
                browser_auth=True,
                tenant_id=str(uuid4()),
                region="M365Global",
                raise_on_exception=False,
                provider_id="test.onmicrosoft.com",
            )

            assert isinstance(test_connection, Connection)
            assert test_connection.is_connected
            assert test_connection.error is None

    def test_test_connection_tenant_id_client_id_client_secret(self):
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session"
            ) as mock_setup_session,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_static_credentials"
            ) as mock_validate_static_credentials,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            patch("prowler.providers.m365.m365_provider.M365Provider.setup_powershell"),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="User",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    tenant_domains=["test.onmicrosoft.com"],
                    location=LOCATION,
                ),
            ),
        ):
            # Mock setup_session to return a mocked session object
            mock_session = MagicMock()
            mock_setup_session.return_value = mock_session

            # Mock ValidateStaticCredentials to avoid real API calls
            mock_validate_static_credentials.return_value = None

            test_connection = M365Provider.test_connection(
                tenant_id=str(uuid4()),
                region="M365Global",
                raise_on_exception=False,
                client_id=str(uuid4()),
                client_secret=str(uuid4()),
                provider_id="test.onmicrosoft.com",
            )

            assert isinstance(test_connection, Connection)
            assert test_connection.is_connected
            assert test_connection.error is None

    def test_test_connection_with_httpresponseerror(self):
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session"
            ) as mock_setup_session,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            patch("prowler.providers.m365.m365_provider.M365Provider.setup_powershell"),
        ):
            mock_setup_session.side_effect = M365HTTPResponseError(
                file="test_file", original_exception="Simulated HttpResponseError"
            )

            with pytest.raises(M365HTTPResponseError) as exception:
                M365Provider.test_connection(
                    az_cli_auth=True,
                    raise_on_exception=True,
                )

            assert exception.type == M365HTTPResponseError
            assert (
                exception.value.args[0]
                == "[6003] Error in HTTP response from Microsoft 365 - Simulated HttpResponseError"
            )

    def test_test_connection_with_exception(self):
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session"
            ) as mock_setup_session,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            patch("prowler.providers.m365.m365_provider.M365Provider.setup_powershell"),
        ):
            mock_setup_session.side_effect = Exception("Simulated Exception")

            with pytest.raises(Exception) as exception:
                M365Provider.test_connection(
                    sp_env_auth=True,
                    raise_on_exception=True,
                )

            assert exception.type is Exception
            assert exception.value.args[0] == "Simulated Exception"

    def test_test_connection_without_any_method(self):
        with pytest.raises(M365NoAuthenticationMethodError) as exception:
            M365Provider.test_connection()

        assert exception.type == M365NoAuthenticationMethodError
        assert (
            "M365 provider requires at least one authentication method set: [--az-cli-auth | --sp-env-auth | --browser-auth | --certificate-auth]"
            in exception.value.args[0]
        )

    def test_setup_powershell_valid_credentials(self):
        credentials_dict = {
            "client_id": "test_client_id",
            "tenant_id": "test_tenant_id",
            "client_secret": "test_client_secret",
        }

        with patch("prowler.providers.m365.m365_provider.M365PowerShell") as mock_ps:
            mock_session = MagicMock()
            mock_session.test_credentials.return_value = True
            mock_session.close = MagicMock()
            mock_ps.return_value = mock_session

            result = M365Provider.setup_powershell(
                m365_credentials=credentials_dict,
                identity=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="User",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    tenant_domains=["test.onmicrosoft.com"],
                    location=LOCATION,
                ),
            )

            assert result.client_id == credentials_dict["client_id"]
            assert result.client_secret == credentials_dict["client_secret"]

    def test_validate_static_credentials_invalid_tenant_id(self):
        with pytest.raises(M365NotValidTenantIdError) as exception:
            M365Provider.validate_static_credentials(
                tenant_id="invalid-tenant-id",
                client_id="12345678-1234-5678-1234-567812345678",
                client_secret="test_secret",
            )
        assert "The provided Tenant ID is not valid." in str(exception.value)

    def test_validate_static_credentials_missing_client_id(self):
        with pytest.raises(M365NotValidClientIdError) as exception:
            M365Provider.validate_static_credentials(
                tenant_id="12345678-1234-5678-1234-567812345678",
                client_id="",
                client_secret="test_secret",
            )
        assert "The provided Client ID is not valid." in str(exception.value)

    def test_validate_static_credentials_missing_client_secret(self):
        with pytest.raises(M365NotValidClientSecretError) as exception:
            M365Provider.validate_static_credentials(
                tenant_id="12345678-1234-5678-1234-567812345678",
                client_id="12345678-1234-5678-1234-567812345678",
                client_secret="",
            )
        assert (
            "You must provide a client secret, certificate content or certificate path. Please check your credentials and try again."
            in str(exception.value)
        )

    def test_test_connection_invalid_provider_id(self):
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session"
            ) as mock_setup_session,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_static_credentials"
            ) as mock_validate_static_credentials,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            patch("prowler.providers.m365.m365_provider.M365Provider.setup_powershell"),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="User",
                    tenant_id=TENANT_ID,
                    tenant_domain="contoso.com",
                    tenant_domains=["contoso.com"],
                    location=LOCATION,
                ),
            ),
        ):
            # Mock setup_session to return a mocked session object
            mock_session = MagicMock()
            mock_setup_session.return_value = mock_session

            # Mock ValidateStaticCredentials to avoid real API calls
            mock_validate_static_credentials.return_value = None

            user_domain = "contoso.com"
            provider_id = "Test.com"

            with pytest.raises(M365InvalidProviderIdError) as exception:
                M365Provider.test_connection(
                    tenant_id=str(uuid4()),
                    region="M365Global",
                    raise_on_exception=True,
                    client_id=str(uuid4()),
                    client_secret=str(uuid4()),
                    provider_id=provider_id,
                )

            assert exception.type == M365InvalidProviderIdError
            assert (
                f"The provider ID {provider_id} does not match any of the service principal tenant domains: {user_domain}"
                in str(exception.value)
            )

    def test_provider_init_modules_false(self):
        """Test that initialize_m365_powershell_modules is not called when init_modules is False"""
        credentials_dict = {
            "client_id": "test_client_id",
            "tenant_id": "test_tenant_id",
            "client_secret": "test_client_secret",
        }

        with (
            patch("prowler.providers.m365.m365_provider.M365PowerShell") as mock_ps,
            patch(
                "prowler.providers.m365.m365_provider.initialize_m365_powershell_modules"
            ) as mock_init_modules,
        ):
            mock_session = MagicMock()
            mock_session.test_credentials.return_value = True
            mock_session.close = MagicMock()
            mock_ps.return_value = mock_session

            M365Provider.setup_powershell(
                m365_credentials=credentials_dict,
                identity=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="User",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    tenant_domains=["test.onmicrosoft.com"],
                    location=LOCATION,
                ),
                init_modules=False,
            )
            mock_init_modules.assert_not_called()

    def test_provider_init_modules_true(self):
        """Test that initialize_m365_powershell_modules is called when init_modules is True"""
        credentials_dict = {
            "client_id": "test_client_id",
            "tenant_id": "test_tenant_id",
            "client_secret": "test_client_secret",
        }

        with (
            patch("prowler.providers.m365.m365_provider.M365PowerShell") as mock_ps,
            patch(
                "prowler.providers.m365.m365_provider.initialize_m365_powershell_modules"
            ) as mock_init_modules,
        ):
            mock_session = MagicMock()
            mock_session.test_credentials.return_value = True
            mock_session.close = MagicMock()
            mock_ps.return_value = mock_session

            M365Provider.setup_powershell(
                m365_credentials=credentials_dict,
                identity=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="User",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    tenant_domains=["test.onmicrosoft.com"],
                    location=LOCATION,
                ),
                init_modules=True,
            )
            mock_init_modules.assert_called_once()

    def test_setup_powershell_init_modules_failure(self):
        """Test that setup_powershell handles initialization failures correctly"""
        credentials_dict = {
            "client_id": "test_client_id",
            "tenant_id": "test_tenant_id",
            "client_secret": "test_client_secret",
        }

        with (
            patch("prowler.providers.m365.m365_provider.M365PowerShell") as mock_ps,
            patch(
                "prowler.providers.m365.m365_provider.initialize_m365_powershell_modules",
                side_effect=Exception("Module initialization failed"),
            ),
        ):
            mock_session = MagicMock()
            mock_session.test_credentials.return_value = True
            mock_session.close = MagicMock()
            mock_ps.return_value = mock_session

            with pytest.raises(Exception) as exc_info:
                M365Provider.setup_powershell(
                    m365_credentials=credentials_dict,
                    identity=M365IdentityInfo(
                        identity_id=IDENTITY_ID,
                        identity_type="User",
                        tenant_id=TENANT_ID,
                        tenant_domain=DOMAIN,
                        tenant_domains=["test.onmicrosoft.com"],
                        location=LOCATION,
                    ),
                    init_modules=True,
                )

            assert str(exc_info.value) == "Module initialization failed"

    def test_test_connection_provider_id_not_in_tenant_domains(self):
        """Test that an exception is raised when provider_id is not in tenant_domains"""
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session"
            ) as mock_setup_session,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_static_credentials"
            ) as mock_validate_static_credentials,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            patch("prowler.providers.m365.m365_provider.M365Provider.setup_powershell"),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="User",
                    tenant_id=TENANT_ID,
                    tenant_domain="contoso.onmicrosoft.com",
                    tenant_domains=["contoso.onmicrosoft.com", "contoso.com"],
                    location=LOCATION,
                ),
            ),
        ):
            # Mock setup_session to return a mocked session object
            mock_session = MagicMock()
            mock_setup_session.return_value = mock_session

            # Mock ValidateStaticCredentials to avoid real API calls
            mock_validate_static_credentials.return_value = None

            provider_id = "test.onmicrosoft.com"

            with pytest.raises(M365InvalidProviderIdError) as exception:
                M365Provider.test_connection(
                    tenant_id=str(uuid4()),
                    region="M365Global",
                    raise_on_exception=True,
                    client_id=str(uuid4()),
                    client_secret=str(uuid4()),
                    provider_id=provider_id,
                )

            assert exception.type == M365InvalidProviderIdError
            assert (
                f"The provider ID {provider_id} does not match any of the service principal tenant domains: contoso.onmicrosoft.com, contoso.com"
                in str(exception.value)
            )

    def test_m365_provider_certificate_auth(self):
        """Test M365 Provider initialization with certificate authentication"""
        tenant_id = None
        client_id = None
        client_secret = None
        certificate_content = base64.b64encode(b"fake_certificate").decode("utf-8")

        fixer_config = load_and_validate_config_file(
            "m365", default_fixer_config_file_path
        )
        azure_region = "M365Global"

        # Mock certificate credential
        mock_cert_credential = MagicMock()
        mock_cert_credential.__class__ = CertificateCredential

        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session",
                return_value=mock_cert_credential,
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="Service Principal with Certificate",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    location=LOCATION,
                    certificate_thumbprint="ABC123",
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_powershell",
                return_value=M365Credentials(
                    client_id=CLIENT_ID,
                    tenant_id=TENANT_ID,
                    certificate_content=certificate_content,
                ),
            ),
        ):
            m365_provider = M365Provider(
                sp_env_auth=False,
                az_cli_auth=False,
                browser_auth=False,
                certificate_auth=True,
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret=client_secret,
                certificate_content=certificate_content,
                region=azure_region,
                config_path=default_config_file_path,
                fixer_config=fixer_config,
            )

            assert m365_provider.region_config == M365RegionConfig(
                name="M365Global",
                authority=None,
                base_url="https://graph.microsoft.com",
                credential_scopes=["https://graph.microsoft.com/.default"],
                powershell={
                    "exchange_environment": None,
                    "exchange_scope": "https://outlook.office365.com/.default",
                    "teams_environment": None,
                },
            )
            assert (
                m365_provider.identity.identity_type
                == "Service Principal with Certificate"
            )
            assert m365_provider.session == mock_cert_credential

    def test_check_service_principal_creds_env_vars_missing_client_id(self):
        """Test check_service_principal_creds_env_vars with missing AZURE_CLIENT_ID"""
        with (
            patch.dict(os.environ, {}, clear=True),
            pytest.raises(M365EnvironmentVariableError) as exception,
        ):
            M365Provider.check_service_principal_creds_env_vars()

        assert exception.type == M365EnvironmentVariableError
        assert (
            "Missing environment variable AZURE_CLIENT_ID required to authenticate."
            in str(exception.value)
        )

    def test_check_service_principal_creds_env_vars_missing_tenant_id(self):
        """Test check_service_principal_creds_env_vars with missing AZURE_TENANT_ID"""
        with (
            patch.dict(os.environ, {"AZURE_CLIENT_ID": "test_client_id"}, clear=True),
            pytest.raises(M365EnvironmentVariableError) as exception,
        ):
            M365Provider.check_service_principal_creds_env_vars()

        assert exception.type == M365EnvironmentVariableError
        assert (
            "Missing environment variable AZURE_TENANT_ID required to authenticate."
            in str(exception.value)
        )

    def test_check_service_principal_creds_env_vars_missing_client_secret(self):
        """Test check_service_principal_creds_env_vars with missing AZURE_CLIENT_SECRET"""
        with (
            patch.dict(
                os.environ,
                {
                    "AZURE_CLIENT_ID": "test_client_id",
                    "AZURE_TENANT_ID": "test_tenant_id",
                },
                clear=True,
            ),
            pytest.raises(M365EnvironmentVariableError) as exception,
        ):
            M365Provider.check_service_principal_creds_env_vars()

        assert exception.type == M365EnvironmentVariableError
        assert (
            "Missing environment variable AZURE_CLIENT_SECRET or AZURE_CLIENT_CERTIFICATE_PATH required to authenticate."
            in str(exception.value)
        )

    def test_check_service_principal_creds_env_vars_certificate_path(self):
        """Certificate path satisfies the check without AZURE_CLIENT_SECRET"""
        with patch.dict(
            os.environ,
            {
                "AZURE_CLIENT_ID": "test_client_id",
                "AZURE_TENANT_ID": "test_tenant_id",
                "AZURE_CLIENT_CERTIFICATE_PATH": "/path/to/cert.pem",
            },
            clear=True,
        ):
            M365Provider.check_service_principal_creds_env_vars()

    def test_check_service_principal_creds_env_vars_success(self):
        """Test check_service_principal_creds_env_vars with all required variables"""
        with patch.dict(
            os.environ,
            {
                "AZURE_CLIENT_ID": "test_client_id",
                "AZURE_TENANT_ID": "test_tenant_id",
                "AZURE_CLIENT_SECRET": "test_client_secret",
            },
        ):
            # Should not raise any exception
            M365Provider.check_service_principal_creds_env_vars()

    def test_check_certificate_creds_env_vars_missing_client_id(self):
        """Test check_certificate_creds_env_vars with missing AZURE_CLIENT_ID"""
        with (
            patch.dict(os.environ, {}, clear=True),
            pytest.raises(M365EnvironmentVariableError) as exception,
        ):
            M365Provider.check_certificate_creds_env_vars(
                check_certificate_content=True
            )

        assert exception.type == M365EnvironmentVariableError
        assert (
            "Missing environment variable AZURE_CLIENT_ID required to authenticate."
            in str(exception.value)
        )

    def test_check_certificate_creds_env_vars_missing_tenant_id(self):
        """Test check_certificate_creds_env_vars with missing AZURE_TENANT_ID"""
        with (
            patch.dict(os.environ, {"AZURE_CLIENT_ID": "test_client_id"}, clear=True),
            pytest.raises(M365EnvironmentVariableError) as exception,
        ):
            M365Provider.check_certificate_creds_env_vars(
                check_certificate_content=True
            )

        assert exception.type == M365EnvironmentVariableError
        assert (
            "Missing environment variable AZURE_TENANT_ID required to authenticate."
            in str(exception.value)
        )

    def test_check_certificate_creds_env_vars_missing_certificate_content(self):
        """Test check_certificate_creds_env_vars with missing M365_CERTIFICATE_CONTENT"""
        with (
            patch.dict(
                os.environ,
                {
                    "AZURE_CLIENT_ID": "test_client_id",
                    "AZURE_TENANT_ID": "test_tenant_id",
                },
                clear=True,
            ),
            pytest.raises(M365EnvironmentVariableError) as exception,
        ):
            M365Provider.check_certificate_creds_env_vars(
                check_certificate_content=True
            )

        assert exception.type == M365EnvironmentVariableError
        assert (
            "Missing environment variable M365_CERTIFICATE_CONTENT required to authenticate."
            in str(exception.value)
        )

    def test_check_certificate_creds_env_vars_missing_certificate_content_but_certificate_path(
        self,
    ):
        """Test check_certificate_creds_env_vars with missing M365_CERTIFICATE_CONTENT"""
        with patch.dict(
            os.environ,
            {
                "AZURE_CLIENT_ID": "test_client_id",
                "AZURE_TENANT_ID": "test_tenant_id",
            },
            clear=True,
        ):
            # This should not raise an exception since check_certificate_content=False
            M365Provider.check_certificate_creds_env_vars(
                check_certificate_content=False
            )

    def test_check_certificate_creds_env_vars_success(self):
        """Test check_certificate_creds_env_vars with all required variables"""
        with patch.dict(
            os.environ,
            {
                "AZURE_CLIENT_ID": "test_client_id",
                "AZURE_TENANT_ID": "test_tenant_id",
                "M365_CERTIFICATE_CONTENT": base64.b64encode(
                    b"fake_certificate"
                ).decode("utf-8"),
            },
        ):
            # Should not raise any exception
            M365Provider.check_certificate_creds_env_vars(
                check_certificate_content=True
            )

    def test_setup_powershell_sp_env_auth_success(self):
        """Test setup_powershell with sp_env_auth and valid environment variables"""
        with (
            patch.dict(
                os.environ,
                {
                    "AZURE_CLIENT_ID": CLIENT_ID,
                    "AZURE_CLIENT_SECRET": CLIENT_SECRET,
                    "AZURE_TENANT_ID": TENANT_ID,
                },
            ),
            patch("prowler.providers.m365.m365_provider.M365PowerShell") as mock_ps,
        ):
            mock_session = MagicMock()
            mock_session.test_credentials.return_value = True
            mock_session.close = MagicMock()
            mock_ps.return_value = mock_session

            result = M365Provider.setup_powershell(
                sp_env_auth=True,
                identity=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="Service Principal",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    tenant_domains=["test.onmicrosoft.com"],
                    location=LOCATION,
                ),
            )

            assert result.client_id == CLIENT_ID
            assert result.client_secret == CLIENT_SECRET
            assert result.tenant_id == TENANT_ID

    def test_setup_powershell_certificate_auth_success(self):
        """Test setup_powershell with certificate_auth and valid environment variables"""
        certificate_content = base64.b64encode(b"fake_certificate").decode("utf-8")

        with (
            patch.dict(
                os.environ,
                {
                    "AZURE_CLIENT_ID": CLIENT_ID,
                    "AZURE_TENANT_ID": TENANT_ID,
                    "M365_CERTIFICATE_CONTENT": certificate_content,
                },
            ),
            patch("prowler.providers.m365.m365_provider.M365PowerShell") as mock_ps,
        ):
            mock_session = MagicMock()
            mock_session.test_credentials.return_value = True
            mock_session.close = MagicMock()
            mock_ps.return_value = mock_session

            identity = M365IdentityInfo(
                identity_id=IDENTITY_ID,
                identity_type="Service Principal with Certificate",
                tenant_id=TENANT_ID,
                tenant_domain=DOMAIN,
                tenant_domains=["test.onmicrosoft.com"],
                location=LOCATION,
            )

            result = M365Provider.setup_powershell(
                certificate_auth=True,
                identity=identity,
            )

            assert result.client_id == CLIENT_ID
            assert result.tenant_id == TENANT_ID
            assert result.certificate_content == certificate_content
            assert identity.identity_type == "Service Principal with Certificate"

    def test_validate_arguments_browser_auth_without_tenant_id(self):
        """Test validate_arguments with browser_auth but missing tenant_id"""
        with pytest.raises(M365BrowserAuthNoTenantIDError) as exception:
            M365Provider.validate_arguments(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=True,
                certificate_auth=False,
                tenant_id=None,
                client_id=None,
                client_secret=None,
                certificate_content=None,
                certificate_path=None,
            )

        assert exception.type == M365BrowserAuthNoTenantIDError
        assert (
            "M365 Tenant ID (--tenant-id) is required for browser authentication mode"
            in str(exception.value)
        )

    def test_validate_arguments_tenant_id_without_browser_flag(self):
        """Test validate_arguments with tenant_id but without browser auth flag"""
        with pytest.raises(M365BrowserAuthNoFlagError) as exception:
            M365Provider.validate_arguments(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=False,
                certificate_auth=False,
                tenant_id=TENANT_ID,
                client_id=None,
                client_secret=None,
                certificate_content=None,
                certificate_path=None,
            )

        assert exception.type == M365BrowserAuthNoFlagError
        assert "browser authentication flag (--browser-auth) not found" in str(
            exception.value
        )

    def test_validate_arguments_missing_tenant_id_with_credentials(self):
        """Test validate_arguments with client credentials but missing tenant_id"""
        with pytest.raises(M365NotTenantIdButClientIdAndClientSecretError) as exception:
            M365Provider.validate_arguments(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=False,
                certificate_auth=False,
                tenant_id=None,
                client_id=CLIENT_ID,
                client_secret=CLIENT_SECRET,
                certificate_content=None,
                certificate_path=None,
            )

        assert exception.type == M365NotTenantIdButClientIdAndClientSecretError
        assert "Tenant Id is required for M365 static credentials" in str(
            exception.value
        )

    def test_test_connection_certificate_auth(self):
        """Test test_connection with certificate authentication"""
        certificate_content = base64.b64encode(b"fake_certificate").decode("utf-8")

        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session"
            ) as mock_setup_session,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            patch("prowler.providers.m365.m365_provider.M365Provider.setup_powershell"),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="Service Principal with Certificate",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    tenant_domains=["test.onmicrosoft.com"],
                    location=LOCATION,
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_static_credentials",
                return_value={
                    "tenant_id": TENANT_ID,
                    "client_id": CLIENT_ID,
                    "client_secret": None,
                    "certificate_content": certificate_content,
                },
            ),
        ):
            mock_session = MagicMock()
            mock_setup_session.return_value = mock_session

            test_connection = M365Provider.test_connection(
                certificate_auth=True,
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_content=certificate_content,
                region="M365Global",
                raise_on_exception=False,
                provider_id="test.onmicrosoft.com",
            )

            assert isinstance(test_connection, Connection)
            assert test_connection.is_connected
            assert test_connection.error is None

    def test_test_connection_get_token_identity_error(self):
        """Test test_connection when setup_identity returns None"""
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session"
            ) as mock_setup_session,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=None,
            ),
            pytest.raises(M365GetTokenIdentityError) as exception,
        ):
            mock_session = MagicMock()
            mock_setup_session.return_value = mock_session

            M365Provider.test_connection(
                az_cli_auth=True,
                raise_on_exception=True,
            )

        assert exception.type == M365GetTokenIdentityError
        assert "Failed to retrieve M365 identity" in str(exception.value)

    def test_validate_static_credentials_client_id_secret_tenant_error(self):
        """Test validate_static_credentials with client/secret/tenant mismatch errors"""
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.verify_client",
                side_effect=M365NotValidTenantIdError(
                    file="test", message="Invalid tenant"
                ),
            ),
            pytest.raises(
                M365ClientIdAndClientSecretNotBelongingToTenantIdError
            ) as exception,
        ):
            M365Provider.validate_static_credentials(
                tenant_id=str(uuid4()),
                client_id=str(uuid4()),
                client_secret="test_secret",
            )

        assert exception.type == M365ClientIdAndClientSecretNotBelongingToTenantIdError
        assert (
            "The provided Client ID and Client Secret do not belong to the specified Tenant ID."
            in str(exception.value)
        )

    def test_validate_static_credentials_tenant_secret_client_error(self):
        """Test validate_static_credentials with tenant/secret/client mismatch errors"""
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.verify_client",
                side_effect=M365NotValidClientIdError(
                    file="test", message="Invalid client ID"
                ),
            ),
            pytest.raises(
                M365TenantIdAndClientSecretNotBelongingToClientIdError
            ) as exception,
        ):
            M365Provider.validate_static_credentials(
                tenant_id=str(uuid4()),
                client_id=str(uuid4()),
                client_secret="test_secret",
            )

        assert exception.type == M365TenantIdAndClientSecretNotBelongingToClientIdError
        assert (
            "The provided Tenant ID and Client Secret do not belong to the specified Client ID."
            in str(exception.value)
        )

    def test_validate_static_credentials_tenant_client_secret_error(self):
        """Test validate_static_credentials with tenant/client/secret mismatch errors"""
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.verify_client",
                side_effect=M365NotValidClientSecretError(
                    file="test", message="Invalid client secret"
                ),
            ),
            pytest.raises(
                M365TenantIdAndClientIdNotBelongingToClientSecretError
            ) as exception,
        ):
            M365Provider.validate_static_credentials(
                tenant_id=str(uuid4()),
                client_id=str(uuid4()),
                client_secret="test_secret",
            )

        assert exception.type == M365TenantIdAndClientIdNotBelongingToClientSecretError
        assert (
            "The provided Tenant ID and Client ID do not belong to the specified Client Secret."
            in str(exception.value)
        )

    def test_test_connection_default_azure_credential_error(self):
        """Test test_connection with DefaultAzureCredential error in exception handling"""
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session",
                side_effect=M365DefaultAzureCredentialError(
                    file="test",
                    original_exception=Exception("Default credential error"),
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            pytest.raises(M365DefaultAzureCredentialError) as exception,
        ):
            M365Provider.test_connection(
                az_cli_auth=True,
                raise_on_exception=True,
            )

        assert exception.type == M365DefaultAzureCredentialError

    def test_test_connection_credentials_unavailable_error_handling(self):
        """Test test_connection with CredentialsUnavailableError in exception handling"""
        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session",
                side_effect=M365CredentialsUnavailableError(
                    file="test", original_exception=Exception("Credentials unavailable")
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.validate_arguments"
            ),
            pytest.raises(M365CredentialsUnavailableError) as exception,
        ):
            M365Provider.test_connection(
                sp_env_auth=True,
                raise_on_exception=True,
            )

        assert exception.type == M365CredentialsUnavailableError

    def test_setup_session_certificate_auth_success(self):
        """Test setup_session method with certificate authentication - success"""
        with (
            patch.dict(
                os.environ,
                {
                    "AZURE_CLIENT_ID": CLIENT_ID,
                    "AZURE_TENANT_ID": TENANT_ID,
                    "M365_CERTIFICATE_CONTENT": base64.b64encode(
                        b"fake_certificate"
                    ).decode("utf-8"),
                },
            ),
            patch(
                "prowler.providers.m365.m365_provider.CertificateCredential"
            ) as mock_cert_credential,
        ):
            mock_credential_instance = MagicMock()
            mock_cert_credential.return_value = mock_credential_instance

            region_config = M365RegionConfig(
                name="M365Global",
                authority=None,
                base_url="https://graph.microsoft.com",
                credential_scopes=["https://graph.microsoft.com/.default"],
            )

            result = M365Provider.setup_session(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=False,
                certificate_auth=True,
                certificate_path=None,
                tenant_id=None,
                m365_credentials=None,
                region_config=region_config,
            )

            assert result == mock_credential_instance
            mock_cert_credential.assert_called_once_with(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_data=base64.b64decode(
                    base64.b64encode(b"fake_certificate").decode("utf-8")
                ),
                authority=None,
            )

    def test_setup_session_certificate_auth_client_authentication_error(self):
        """Test setup_session method with certificate authentication - ClientAuthenticationError"""
        from azure.core.exceptions import ClientAuthenticationError

        from prowler.providers.m365.exceptions.exceptions import M365SetUpSessionError

        with (
            patch.dict(
                os.environ,
                {
                    "AZURE_CLIENT_ID": CLIENT_ID,
                    "AZURE_TENANT_ID": TENANT_ID,
                    "M365_CERTIFICATE_CONTENT": base64.b64encode(
                        b"fake_certificate"
                    ).decode("utf-8"),
                },
            ),
            patch(
                "prowler.providers.m365.m365_provider.CertificateCredential",
                side_effect=ClientAuthenticationError("Authentication failed"),
            ),
            pytest.raises(M365SetUpSessionError) as exception,
        ):
            region_config = M365RegionConfig(
                name="M365Global",
                authority=None,
                base_url="https://graph.microsoft.com",
                credential_scopes=["https://graph.microsoft.com/.default"],
            )

            M365Provider.setup_session(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=False,
                certificate_auth=True,
                certificate_path=None,
                tenant_id=None,
                m365_credentials=None,
                region_config=region_config,
            )

        # The error should be wrapped in M365SetUpSessionError and contain the ClientAuthenticationError
        assert exception.type == M365SetUpSessionError
        assert "M365ClientAuthenticationError" in str(exception.value)

    def test_setup_session_certificate_auth_with_static_credentials(self):
        """Test setup_session method with certificate authentication using static credentials"""
        certificate_content = base64.b64encode(b"fake_certificate").decode("utf-8")
        m365_credentials = {
            "tenant_id": TENANT_ID,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "certificate_content": certificate_content,
        }

        with (
            patch(
                "prowler.providers.m365.m365_provider.CertificateCredential"
            ) as mock_credential,
        ):
            mock_credential_instance = MagicMock()
            mock_credential.return_value = mock_credential_instance

            region_config = M365RegionConfig(
                name="M365Global",
                authority=None,
                base_url="https://graph.microsoft.com",
                credential_scopes=["https://graph.microsoft.com/.default"],
            )

            result = M365Provider.setup_session(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=False,
                certificate_auth=False,
                certificate_path=None,
                tenant_id=None,
                m365_credentials=m365_credentials,
                region_config=region_config,
            )

            assert result == mock_credential_instance
            mock_credential.assert_called_once_with(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_data=base64.b64decode(certificate_content),
                authority=None,
            )

    def test_setup_powershell_certificate_auth_missing_env_vars(self):
        """Test setup_powershell with certificate_auth but missing environment variables"""
        from pydantic.v1.error_wrappers import ValidationError

        with (patch.dict(os.environ, {}, clear=True),):
            identity = M365IdentityInfo(
                identity_id=IDENTITY_ID,
                identity_type="Service Principal with Certificate",
                tenant_id=TENANT_ID,
                tenant_domain=DOMAIN,
                tenant_domains=["test.onmicrosoft.com"],
                location=LOCATION,
            )

            # Should raise ValidationError when trying to create credentials with None values
            with pytest.raises(ValidationError) as exc_info:
                M365Provider.setup_powershell(
                    certificate_auth=True,
                    identity=identity,
                )

            # Verify the error is about None values not being allowed
            assert "none is not an allowed value" in str(exc_info.value).lower()

    def test_validate_arguments_certificate_auth_valid(self):
        """Test validate_arguments method with valid certificate authentication arguments"""
        certificate_content = base64.b64encode(b"fake_certificate").decode("utf-8")

        # Should not raise any exception
        M365Provider.validate_arguments(
            az_cli_auth=False,
            sp_env_auth=False,
            browser_auth=False,
            certificate_auth=True,
            tenant_id=TENANT_ID,
            client_id=CLIENT_ID,
            client_secret=None,
            certificate_content=certificate_content,
            certificate_path=None,
        )

    def test_validate_arguments_certificate_auth_missing_certificate_content(self):
        """Test validate_arguments method with certificate auth but missing certificate content"""
        with pytest.raises(M365ConfigCredentialsError) as exception:
            M365Provider.validate_arguments(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=False,
                certificate_auth=False,
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                client_secret=None,
                certificate_content=None,
                certificate_path=None,
            )

        assert "You must provide a valid set of credentials" in str(exception.value)

    def test_print_credentials_with_certificate(self):
        """Test print_credentials method with certificate authentication"""
        certificate_content = base64.b64encode(b"fake_certificate").decode("utf-8")

        # Mock certificate credential
        mock_cert_credential = MagicMock()
        mock_cert_credential.__class__ = CertificateCredential

        with (
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session",
                return_value=mock_cert_credential,
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(
                    identity_id=IDENTITY_ID,
                    identity_type="Service Principal with Certificate",
                    tenant_id=TENANT_ID,
                    tenant_domain=DOMAIN,
                    location=LOCATION,
                    certificate_thumbprint="ABC123DEF456",
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_powershell",
                return_value=M365Credentials(
                    client_id=CLIENT_ID,
                    tenant_id=TENANT_ID,
                    certificate_content=certificate_content,
                ),
            ),
            patch(
                "prowler.providers.m365.m365_provider.print_boxes"
            ) as mock_print_boxes,
        ):
            m365_provider = M365Provider(
                certificate_auth=True,
                region="M365Global",
            )

            m365_provider.print_credentials()

            # Verify print_boxes was called
            mock_print_boxes.assert_called_once()
            args, _ = mock_print_boxes.call_args
            report_lines = args[0]

            # Check that certificate thumbprint is in the output
            cert_line_found = any(
                "Certificate Thumbprint" in line for line in report_lines
            )
            assert (
                cert_line_found
            ), "Certificate thumbprint should be in printed credentials"

    def test_validate_static_credentials_invalid_certificate_content(self):
        """Test validate_static_credentials method with invalid certificate content"""
        invalid_cert_content = "invalid_base64_content"

        with pytest.raises(RuntimeError) as exception:
            M365Provider.validate_static_credentials(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_content=invalid_cert_content,
            )

        assert "An unexpected error occurred" in str(exception.value)

    def test_validate_static_credentials_invalid_certificate_path(self):
        """Test validate_static_credentials method with invalid certificate path"""
        invalid_cert_path = "/non/existent/path/cert.pem"

        with pytest.raises(M365NotValidCertificatePathError) as exception:
            M365Provider.validate_static_credentials(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_path=invalid_cert_path,
            )

        assert "certificate path is not valid" in str(exception.value)

    def test_validate_static_credentials_certificate_base64_validation_error(self):
        """Test validate_static_credentials method with invalid base64 certificate content"""
        invalid_cert_content = "not_valid_base64!@#$%"

        with pytest.raises(M365NotValidCertificateContentError) as exception:
            M365Provider.validate_static_credentials(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_content=invalid_cert_content,
            )

        assert "certificate content is not valid base64 encoded data" in str(
            exception.value
        )

    def test_validate_static_credentials_certificate_path_file_not_found(self):
        """Test validate_static_credentials method with certificate path that doesn't exist"""
        invalid_cert_path = "/totally/non/existent/path/cert.pem"

        with pytest.raises(M365NotValidCertificatePathError) as exception:
            M365Provider.validate_static_credentials(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_path=invalid_cert_path,
            )

        assert "certificate path is not valid" in str(exception.value)

    def test_validate_static_credentials_valid_certificate_content(self):
        """Test validate_static_credentials method with valid certificate content"""
        certificate_content = base64.b64encode(b"fake_certificate").decode("utf-8")

        with patch(
            "prowler.providers.m365.m365_provider.M365Provider.verify_client"
        ) as mock_verify:
            mock_verify.return_value = None

            result = M365Provider.validate_static_credentials(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_content=certificate_content,
            )

            assert result["tenant_id"] == TENANT_ID
            assert result["client_id"] == CLIENT_ID
            assert result["certificate_content"] == certificate_content
            mock_verify.assert_called_once_with(
                TENANT_ID,
                CLIENT_ID,
                None,
                certificate_content,
                None,
                region_config=None,
            )

    @patch("builtins.open", mock_open(read_data=b"fake_certificate_data"))
    def test_validate_static_credentials_valid_certificate_path(self):
        """Test validate_static_credentials method with valid certificate path"""
        certificate_path = "/path/to/cert.pem"

        with patch(
            "prowler.providers.m365.m365_provider.M365Provider.verify_client"
        ) as mock_verify:
            mock_verify.return_value = None

            result = M365Provider.validate_static_credentials(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_path=certificate_path,
            )

            assert result["tenant_id"] == TENANT_ID
            assert result["client_id"] == CLIENT_ID
            assert result["certificate_path"] == certificate_path
            mock_verify.assert_called_once_with(
                TENANT_ID,
                CLIENT_ID,
                None,
                b"fake_certificate_data",
                certificate_path,
                region_config=None,
            )

    @patch("prowler.providers.m365.m365_provider.asyncio.run")
    @patch("prowler.providers.m365.m365_provider.M365Provider.build_graph_client")
    @patch("prowler.providers.m365.m365_provider.CertificateCredential")
    def test_verify_client_certificate_content_success(
        self, mock_cert_cred, mock_graph, mock_asyncio_run
    ):
        """Test verify_client method with valid certificate content"""
        certificate_content = base64.b64encode(b"fake_certificate").decode("utf-8")

        # Mock the async call result
        mock_asyncio_run.return_value = [{"id": "domain.com"}]

        # Mock credential and graph client
        mock_credential = MagicMock()
        mock_cert_cred.return_value = mock_credential
        mock_client = MagicMock()
        mock_graph.return_value = mock_client

        # Should not raise any exception
        M365Provider.verify_client(
            TENANT_ID, CLIENT_ID, None, certificate_content, None
        )

        mock_cert_cred.assert_called_once()
        mock_graph.assert_called_once_with(
            mock_credential, M365Provider.setup_region_config("M365Global")
        )

    @patch("prowler.providers.m365.m365_provider.asyncio.run")
    @patch("prowler.providers.m365.m365_provider.GraphServiceClient")
    @patch("prowler.providers.m365.m365_provider.CertificateCredential")
    def test_verify_client_certificate_content_failure(
        self, mock_cert_cred, mock_graph, mock_asyncio_run
    ):
        """Test verify_client method with certificate content that fails validation"""
        certificate_content = base64.b64encode(b"fake_certificate").decode("utf-8")

        # Mock the async call to return empty result (invalid certificate)
        mock_asyncio_run.return_value = None

        # Mock credential and graph client
        mock_credential = MagicMock()
        mock_cert_cred.return_value = mock_credential
        mock_client = MagicMock()
        mock_graph.return_value = mock_client

        with pytest.raises(RuntimeError) as exception:
            M365Provider.verify_client(
                TENANT_ID, CLIENT_ID, None, certificate_content, None
            )

        assert "certificate content is not valid" in str(exception.value)

    @patch("builtins.open", mock_open(read_data=b"fake_certificate_data"))
    @patch("prowler.providers.m365.m365_provider.asyncio.run")
    @patch("prowler.providers.m365.m365_provider.M365Provider.build_graph_client")
    @patch("prowler.providers.m365.m365_provider.CertificateCredential")
    def test_verify_client_certificate_path_success(
        self, mock_cert_cred, mock_graph, mock_asyncio_run
    ):
        """Test verify_client method with valid certificate path"""
        certificate_path = "/path/to/cert.pem"

        # Mock the async call result
        mock_asyncio_run.return_value = [{"id": "domain.com"}]

        # Mock credential and graph client
        mock_credential = MagicMock()
        mock_cert_cred.return_value = mock_credential
        mock_client = MagicMock()
        mock_graph.return_value = mock_client

        # Should not raise any exception
        M365Provider.verify_client(TENANT_ID, CLIENT_ID, None, None, certificate_path)

        mock_cert_cred.assert_called_once()
        mock_graph.assert_called_once_with(
            mock_credential, M365Provider.setup_region_config("M365Global")
        )

    @patch("builtins.open", mock_open(read_data=b"fake_certificate_data"))
    @patch("prowler.providers.m365.m365_provider.asyncio.run")
    @patch("prowler.providers.m365.m365_provider.GraphServiceClient")
    @patch("prowler.providers.m365.m365_provider.CertificateCredential")
    def test_verify_client_certificate_path_failure(
        self, mock_cert_cred, mock_graph, mock_asyncio_run
    ):
        """Test verify_client method with certificate path that fails validation"""
        certificate_path = "/path/to/cert.pem"

        # Mock the async call to return empty result (invalid certificate)
        mock_asyncio_run.return_value = None

        # Mock credential and graph client
        mock_credential = MagicMock()
        mock_cert_cred.return_value = mock_credential
        mock_client = MagicMock()
        mock_graph.return_value = mock_client

        with pytest.raises(RuntimeError) as exception:
            M365Provider.verify_client(
                TENANT_ID, CLIENT_ID, None, None, certificate_path
            )

        assert "certificate is not valid" in str(exception.value)

    def test_setup_session_certificate_auth_with_certificate_path(self):
        """Test setup_session method with certificate authentication using certificate path"""
        certificate_path = "/path/to/cert.pem"
        mock_cert_data = b"fake_certificate_data"

        with (
            patch("builtins.open", mock_open(read_data=mock_cert_data)),
            patch("prowler.providers.m365.m365_provider.getenv") as mock_getenv,
            patch(
                "prowler.providers.m365.m365_provider.CertificateCredential"
            ) as mock_cert_cred,
        ):
            mock_getenv.side_effect = lambda var: {
                "AZURE_TENANT_ID": TENANT_ID,
                "AZURE_CLIENT_ID": CLIENT_ID,
            }.get(var)

            mock_credential = MagicMock()
            mock_cert_cred.return_value = mock_credential

            result = M365Provider.setup_session(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=False,
                certificate_auth=True,
                certificate_path=certificate_path,
                tenant_id=None,
                m365_credentials=None,
                region_config=M365RegionConfig(),
            )

            assert result == mock_credential
            mock_cert_cred.assert_called_once_with(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_data=mock_cert_data,
                authority=None,
            )

    def test_setup_session_certificate_auth_with_static_credentials_certificate_path(
        self,
    ):
        """Test setup_session method with certificate authentication using static credentials with certificate path"""
        certificate_path = "/path/to/cert.pem"
        mock_cert_data = b"fake_certificate_data"

        m365_credentials = {
            "tenant_id": TENANT_ID,
            "client_id": CLIENT_ID,
            "client_secret": None,
            "certificate_content": None,
            "certificate_path": certificate_path,
        }

        with (
            patch("builtins.open", mock_open(read_data=mock_cert_data)),
            patch(
                "prowler.providers.m365.m365_provider.CertificateCredential"
            ) as mock_cert_cred,
        ):
            mock_credential = MagicMock()
            mock_cert_cred.return_value = mock_credential

            result = M365Provider.setup_session(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=False,
                certificate_auth=False,
                certificate_path=None,
                tenant_id=None,
                m365_credentials=m365_credentials,
                region_config=M365RegionConfig(),
            )

            assert result == mock_credential
            mock_cert_cred.assert_called_once_with(
                tenant_id=TENANT_ID,
                client_id=CLIENT_ID,
                certificate_data=mock_cert_data,
                authority=None,
            )

    def test_check_certificate_creds_env_vars_with_certificate_content_success(self):
        """Test check_certificate_creds_env_vars method with certificate content check"""
        with patch("prowler.providers.m365.m365_provider.getenv") as mock_getenv:
            mock_getenv.side_effect = lambda var: {
                "AZURE_CLIENT_ID": CLIENT_ID,
                "AZURE_TENANT_ID": TENANT_ID,
                "M365_CERTIFICATE_CONTENT": "fake_certificate_content",
            }.get(var)

            # Should not raise any exception
            M365Provider.check_certificate_creds_env_vars(
                check_certificate_content=True
            )

    def test_check_certificate_creds_env_vars_without_certificate_content_success(self):
        """Test check_certificate_creds_env_vars method without certificate content check"""
        with patch("prowler.providers.m365.m365_provider.getenv") as mock_getenv:
            mock_getenv.side_effect = lambda var: {
                "AZURE_CLIENT_ID": CLIENT_ID,
                "AZURE_TENANT_ID": TENANT_ID,
            }.get(var)

            # Should not raise any exception
            M365Provider.check_certificate_creds_env_vars(
                check_certificate_content=False
            )

    def test_check_certificate_creds_env_vars_missing_client_id_with_certificate(self):
        """Test check_certificate_creds_env_vars method missing client ID with certificate content"""
        with patch("prowler.providers.m365.m365_provider.getenv") as mock_getenv:
            mock_getenv.side_effect = lambda var: {
                "AZURE_TENANT_ID": TENANT_ID,
                "M365_CERTIFICATE_CONTENT": "fake_certificate_content",
            }.get(var)

            with pytest.raises(M365EnvironmentVariableError) as exception:
                M365Provider.check_certificate_creds_env_vars(
                    check_certificate_content=True
                )

            assert "Missing environment variable AZURE_CLIENT_ID" in str(
                exception.value
            )

    def test_check_certificate_creds_env_vars_missing_tenant_id_with_certificate(self):
        """Test check_certificate_creds_env_vars method missing tenant ID with certificate content"""
        with patch("prowler.providers.m365.m365_provider.getenv") as mock_getenv:
            mock_getenv.side_effect = lambda var: {
                "AZURE_CLIENT_ID": CLIENT_ID,
                "M365_CERTIFICATE_CONTENT": "fake_certificate_content",
            }.get(var)

            with pytest.raises(M365EnvironmentVariableError) as exception:
                M365Provider.check_certificate_creds_env_vars(
                    check_certificate_content=True
                )

            assert "Missing environment variable AZURE_TENANT_ID" in str(
                exception.value
            )

    def test_check_certificate_creds_env_vars_missing_certificate_content_when_required(
        self,
    ):
        """Test check_certificate_creds_env_vars method missing certificate content when required"""
        with patch("prowler.providers.m365.m365_provider.getenv") as mock_getenv:
            mock_getenv.side_effect = lambda var: {
                "AZURE_CLIENT_ID": CLIENT_ID,
                "AZURE_TENANT_ID": TENANT_ID,
            }.get(var)

            with pytest.raises(M365EnvironmentVariableError) as exception:
                M365Provider.check_certificate_creds_env_vars(
                    check_certificate_content=True
                )

            assert "Missing environment variable M365_CERTIFICATE_CONTENT" in str(
                exception.value
            )


class TestM365ProviderEventLoop:
    """Regression for Celery workers on Python 3.12 where
    asyncio.get_event_loop() raised
    `RuntimeError: There is no current event loop in thread 'MainThread'.`
    M365Provider.setup_identity and M365Provider.validate_static_credentials
    must work without a pre-existing loop in the current thread."""

    def _without_event_loop(self, callable_):
        # Simulate the Celery worker state: no event loop registered for the
        # current thread.
        asyncio.set_event_loop(None)
        try:
            return callable_()
        finally:
            # Re-arm a loop so sibling tests that rely on the default don't
            # bleed into each other.
            asyncio.set_event_loop(asyncio.new_event_loop())

    def test_setup_identity_succeeds_without_active_event_loop(self):
        domain = MagicMock()
        domain.id = "tenant.onmicrosoft.com"
        domain.is_default = True

        org = MagicMock()
        org.id = TENANT_ID

        graph_client = MagicMock()
        graph_client.domains.get = AsyncMock(return_value=MagicMock(value=[domain]))
        graph_client.organization.get = AsyncMock(return_value=MagicMock(value=[org]))

        session = MagicMock()
        # `setup_identity` reads `session.credentials[0]._credential.client_id`
        # when sp_env_auth is True to populate identity.identity_id.
        session.credentials = [MagicMock()]
        session.credentials[0]._credential.client_id = CLIENT_ID

        def call():
            with patch(
                "prowler.providers.m365.m365_provider.GraphServiceClient",
                return_value=graph_client,
            ):
                return M365Provider.setup_identity(
                    sp_env_auth=True,
                    browser_auth=False,
                    az_cli_auth=False,
                    certificate_auth=False,
                    session=session,
                )

        identity = self._without_event_loop(call)

        assert isinstance(identity, M365IdentityInfo)
        assert identity.tenant_id == TENANT_ID
        graph_client.domains.get.assert_awaited_once()
        graph_client.organization.get.assert_awaited_once()

    def test_verify_client_certificate_content_without_active_event_loop(self):
        # `verify_client` is the function the Sentry trace exercises through
        # certificate-based credential validation; it must run an asyncio
        # coroutine to call `client.domains.get()` and previously relied on
        # `asyncio.get_event_loop()`.
        graph_client = MagicMock()
        graph_client.domains.get = AsyncMock(
            return_value=MagicMock(value=[MagicMock()])
        )

        def call():
            with (
                patch("prowler.providers.m365.m365_provider.CertificateCredential"),
                patch(
                    "prowler.providers.m365.m365_provider.GraphServiceClient",
                    return_value=graph_client,
                ),
                patch(
                    "prowler.providers.m365.m365_provider.base64.b64decode",
                    return_value=b"cert-bytes",
                ),
            ):
                M365Provider.verify_client(
                    tenant_id=TENANT_ID,
                    client_id=CLIENT_ID,
                    client_secret=None,
                    certificate_content="dGVzdA==",
                    certificate_path=None,
                )

        # Must not raise "There is no current event loop in thread 'MainThread'.".
        self._without_event_loop(call)
        graph_client.domains.get.assert_awaited_once()


CUSTOM_REGION_ENDPOINTS = {
    "authority_host": "https://login.custom.cloud/",
    "graph": "https://graph.custom.cloud/",
}
CUSTOM_REGION_CONFIG = M365RegionConfig(
    name="M365Custom",
    authority="login.custom.cloud",
    base_url="https://graph.custom.cloud",
    credential_scopes=["https://graph.custom.cloud/.default"],
)


class TestM365ProviderRegionConfig:
    """Credentials and Graph clients must use the selected region's endpoints,
    not always login.microsoftonline.com and graph.microsoft.com."""

    @pytest.mark.parametrize(
        "region_config, graph_host",
        [
            (None, "https://graph.microsoft.com"),
            (
                M365Provider.setup_region_config("M365USGovernment"),
                "https://graph.microsoft.us",
            ),
            (
                M365Provider.setup_region_config("M365China"),
                "https://microsoftgraph.chinacloudapi.cn",
            ),
        ],
    )
    def test_build_graph_client_targets_the_region_graph_host(
        self, region_config, graph_host
    ):
        with (
            patch(
                "prowler.providers.m365.m365_provider.AzureIdentityAuthenticationProvider",
                wraps=AzureIdentityAuthenticationProvider,
            ) as auth_provider,
            patch.object(
                GraphClientFactory,
                "create_with_default_middleware",
                wraps=GraphClientFactory.create_with_default_middleware,
            ) as create_http_client,
        ):
            client = M365Provider.build_graph_client(MagicMock(), region_config)

        assert client.request_adapter.base_url == f"{graph_host}/v1.0/"
        assert auth_provider.call_args.kwargs["scopes"] == [f"{graph_host}/.default"]
        # Without msgraph's default options client.me requests /users/me-token-to-replace
        url_replace_option = create_http_client.call_args.kwargs["options"][
            UrlReplaceHandlerOption.get_key()
        ]
        assert url_replace_option.replacement_pairs == {
            "/users/me-token-to-replace": "/me"
        }

    @pytest.mark.parametrize("entry_point", ["provider", "test_connection"])
    def test_region_graph_host_receives_every_graph_request(self, entry_point):
        requested_hosts = []

        async def record_request(_, request):
            requested_hosts.append(request.url.host)
            return httpx.Response(
                200,
                json={"value": [{"id": DOMAIN, "isDefault": True}]},
                request=request,
            )

        with (
            patch(
                "prowler.providers.m365.m365_provider.ClientSecretCredential"
            ) as mock_credential,
            patch(
                "prowler.providers.m365.m365_provider.ConfidentialClientApplication"
            ) as mock_app,
            patch("prowler.providers.m365.m365_provider.M365Provider.setup_powershell"),
            patch.object(
                httpx.AsyncHTTPTransport, "handle_async_request", record_request
            ),
        ):
            mock_credential.return_value.get_token.return_value = AccessToken(
                "token", 9999999999
            )
            mock_app.return_value.acquire_token_for_client.return_value = {
                "access_token": "token"
            }
            if entry_point == "provider":
                M365Provider(
                    tenant_id=TENANT_ID,
                    client_id=CLIENT_ID,
                    client_secret=CLIENT_SECRET,
                    region="M365USGovernment",
                    config_path=default_config_file_path,
                )
            else:
                M365Provider.test_connection(
                    tenant_id=TENANT_ID,
                    client_id=CLIENT_ID,
                    client_secret=CLIENT_SECRET,
                    region="M365USGovernment",
                    provider_id=DOMAIN,
                )

        assert requested_hosts
        assert set(requested_hosts) == {"graph.microsoft.us"}

    def test_signed_in_user_lookup_targets_the_region_graph_host(self):
        requested = []

        async def record_request(_, request):
            requested.append((request.url.host, request.url.path))
            return httpx.Response(
                200,
                json={
                    "userPrincipalName": f"user@{DOMAIN}",
                    "value": [{"id": TENANT_ID}],
                },
                request=request,
            )

        credential = MagicMock()
        credential.get_token.return_value = AccessToken("token", 9999999999)
        with patch.object(
            httpx.AsyncHTTPTransport, "handle_async_request", record_request
        ):
            identity = M365Provider.setup_identity(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=True,
                certificate_auth=False,
                session=credential,
                region_config=M365Provider.setup_region_config("M365USGovernment"),
            )

        assert {host for host, _ in requested} == {"graph.microsoft.us"}
        assert any(path.endswith("/me") for _, path in requested)
        assert identity.identity_id == f"user@{DOMAIN}"

    def test_setup_session_static_credentials_use_region_authority(self):
        with patch(
            "prowler.providers.m365.m365_provider.ClientSecretCredential"
        ) as mock_client_secret_credential:
            M365Provider.setup_session(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=False,
                certificate_auth=False,
                certificate_path=None,
                tenant_id=None,
                m365_credentials={
                    "tenant_id": TENANT_ID,
                    "client_id": CLIENT_ID,
                    "client_secret": CLIENT_SECRET,
                    "certificate_content": None,
                    "certificate_path": None,
                },
                region_config=M365Provider.setup_region_config("M365USGovernment"),
            )

        mock_client_secret_credential.assert_called_once_with(
            tenant_id=TENANT_ID,
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET,
            authority="login.microsoftonline.us",
        )

    def test_setup_session_browser_auth_uses_region_authority(self):
        with patch(
            "prowler.providers.m365.m365_provider.InteractiveBrowserCredential"
        ) as mock_browser_credential:
            M365Provider.setup_session(
                az_cli_auth=False,
                sp_env_auth=False,
                browser_auth=True,
                certificate_auth=False,
                certificate_path=None,
                tenant_id=TENANT_ID,
                m365_credentials=None,
                region_config=M365Provider.setup_region_config("M365USGovernment"),
            )

        mock_browser_credential.assert_called_once_with(
            tenant_id=TENANT_ID, authority="login.microsoftonline.us"
        )

    @pytest.mark.parametrize(
        "region_config, authority, scopes",
        [
            (
                None,
                f"https://login.microsoftonline.com/{TENANT_ID}",
                ["https://graph.microsoft.com/.default"],
            ),
            (
                M365Provider.setup_region_config("M365USGovernment"),
                f"https://login.microsoftonline.us/{TENANT_ID}",
                ["https://graph.microsoft.us/.default"],
            ),
            (
                M365Provider.setup_region_config("M365China"),
                f"https://login.chinacloudapi.cn/{TENANT_ID}",
                ["https://microsoftgraph.chinacloudapi.cn/.default"],
            ),
        ],
    )
    def test_verify_client_client_secret_uses_region_endpoints(
        self, region_config, authority, scopes
    ):
        with patch(
            "prowler.providers.m365.m365_provider.ConfidentialClientApplication"
        ) as mock_app:
            mock_app.return_value.acquire_token_for_client.return_value = {
                "access_token": "token"
            }
            M365Provider.verify_client(
                TENANT_ID,
                CLIENT_ID,
                CLIENT_SECRET,
                None,
                None,
                region_config=region_config,
            )

        mock_app.assert_called_once()
        assert mock_app.call_args.kwargs["client_id"] == CLIENT_ID
        assert mock_app.call_args.kwargs["client_credential"] == CLIENT_SECRET
        assert mock_app.call_args.kwargs["authority"] == authority
        mock_app.return_value.acquire_token_for_client.assert_called_once_with(
            scopes=scopes
        )

    def test_verify_client_certificate_uses_region_endpoints(self):
        region_config = M365Provider.setup_region_config("M365USGovernment")
        graph_client = MagicMock()
        graph_client.domains.get = AsyncMock(
            return_value=MagicMock(value=[MagicMock()])
        )
        with (
            patch(
                "prowler.providers.m365.m365_provider.CertificateCredential"
            ) as mock_certificate_credential,
            patch.object(
                M365Provider, "build_graph_client", return_value=graph_client
            ) as build_graph_client,
        ):
            M365Provider.verify_client(
                TENANT_ID,
                CLIENT_ID,
                None,
                base64.b64encode(b"fake_certificate").decode("utf-8"),
                None,
                region_config=region_config,
            )

        mock_certificate_credential.assert_called_once_with(
            client_id=CLIENT_ID,
            tenant_id=TENANT_ID,
            certificate_data=b"fake_certificate",
            authority="login.microsoftonline.us",
        )
        build_graph_client.assert_called_once_with(
            mock_certificate_credential.return_value, region_config
        )

    def test_setup_powershell_uses_region_config(self):
        region_config = M365Provider.setup_region_config("M365USGovernment")
        identity = M365IdentityInfo(tenant_domains=["contoso.onmicrosoft.us"])

        with patch("prowler.providers.m365.m365_provider.M365PowerShell") as mock_ps:
            credentials = M365Provider.setup_powershell(
                m365_credentials={
                    "client_id": CLIENT_ID,
                    "tenant_id": TENANT_ID,
                    "client_secret": CLIENT_SECRET,
                },
                identity=identity,
                region_config=region_config,
            )

        mock_ps.assert_called_once_with(credentials, identity, region_config)


class TestM365ProviderCustomRegion:
    """M365Custom takes its endpoints from the operator and never starts PowerShell."""

    SP_ENV_VARS = {
        "AZURE_CLIENT_ID": CLIENT_ID,
        "AZURE_CLIENT_SECRET": CLIENT_SECRET,
        "AZURE_TENANT_ID": TENANT_ID,
    }

    def test_m365_provider_custom_region(self):
        with (
            patch.dict(os.environ, self.SP_ENV_VARS),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_session"
            ) as mock_setup_session,
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(tenant_domains=[DOMAIN]),
            ) as mock_setup_identity,
            patch(
                "prowler.providers.m365.m365_provider.M365PowerShell"
            ) as mock_powershell,
        ):
            m365_provider = M365Provider(
                sp_env_auth=True,
                region="M365Custom",
                region_endpoints=CUSTOM_REGION_ENDPOINTS,
                config_path=default_config_file_path,
            )

        assert m365_provider.region_config == CUSTOM_REGION_CONFIG
        assert CUSTOM_REGION_CONFIG in mock_setup_session.call_args.args
        assert (
            mock_setup_identity.call_args.kwargs["region_config"]
            == CUSTOM_REGION_CONFIG
        )
        mock_powershell.assert_not_called()
        assert not m365_provider.credentials

    def test_test_connection_custom_region(self):
        with (
            patch.dict(os.environ, self.SP_ENV_VARS),
            patch("prowler.providers.m365.m365_provider.M365Provider.setup_session"),
            patch(
                "prowler.providers.m365.m365_provider.M365Provider.setup_identity",
                return_value=M365IdentityInfo(tenant_domains=[DOMAIN]),
            ),
            patch(
                "prowler.providers.m365.m365_provider.M365PowerShell"
            ) as mock_powershell,
        ):
            test_connection = M365Provider.test_connection(
                sp_env_auth=True,
                region="M365Custom",
                region_endpoints=CUSTOM_REGION_ENDPOINTS,
                provider_id=DOMAIN,
            )

        assert test_connection.is_connected
        mock_powershell.assert_not_called()

    def test_test_connection_custom_region_missing_endpoints(self):
        test_connection = M365Provider.test_connection(
            sp_env_auth=True,
            region="M365Custom",
            raise_on_exception=False,
        )

        assert isinstance(test_connection.error, M365SetUpRegionConfigError)
        assert "authority_host, graph" in str(test_connection.error)

    @pytest.mark.parametrize("sp_env_auth", [False, True])
    @pytest.mark.parametrize(
        "authority_host", ["login.custom.cloud", "login.custom.cloud:8443"]
    )
    def test_custom_region_sign_in_only_reaches_the_custom_authority(
        self, authority_host, sp_env_auth
    ):
        region_config = M365Provider.setup_region_config(
            "M365Custom", {**CUSTOM_REGION_ENDPOINTS, "authority_host": authority_host}
        )
        requested_hosts = []

        def record_request(_, request, **kwargs):
            requested_hosts.append(urlparse(request.url).netloc)
            raise requests.ConnectionError("no network in tests")

        static_credentials = {
            "tenant_id": TENANT_ID,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "certificate_content": None,
            "certificate_path": None,
        }
        with (
            patch.dict(os.environ, self.SP_ENV_VARS),
            patch.object(requests.Session, "send", record_request),
        ):
            credential = M365Provider.setup_session(
                az_cli_auth=False,
                sp_env_auth=sp_env_auth,
                browser_auth=False,
                certificate_auth=False,
                certificate_path=None,
                tenant_id=None,
                m365_credentials=None if sp_env_auth else static_credentials,
                region_config=region_config,
            )
            with pytest.raises(Exception):
                credential.get_token("https://graph.custom.cloud/.default")
            token_hosts, requested_hosts[:] = set(requested_hosts), []
            with pytest.raises(Exception):
                M365Provider.verify_client(
                    TENANT_ID,
                    CLIENT_ID,
                    CLIENT_SECRET,
                    None,
                    None,
                    region_config=region_config,
                )

        assert token_hosts == {authority_host}
        assert set(requested_hosts) == {authority_host}

    def test_az_cli_auth_ignores_workload_identity_environment(
        self, monkeypatch, tmp_path
    ):
        token_file = tmp_path / "federated-token"
        token_file.write_text("token")
        monkeypatch.setenv("AZURE_CLIENT_ID", CLIENT_ID)
        monkeypatch.setenv("AZURE_TENANT_ID", TENANT_ID)
        monkeypatch.setenv("AZURE_FEDERATED_TOKEN_FILE", str(token_file))
        monkeypatch.setenv("AZURE_AUTHORITY_HOST", "https://login.microsoftonline.com")

        credential = M365Provider.setup_session(
            az_cli_auth=True,
            sp_env_auth=False,
            browser_auth=False,
            certificate_auth=False,
            certificate_path=None,
            tenant_id=None,
            m365_credentials=None,
            region_config=M365Provider.setup_region_config(
                "M365Custom", CUSTOM_REGION_ENDPOINTS
            ),
        )

        assert not any(
            isinstance(chained, WorkloadIdentityCredential)
            for chained in credential.credentials
        )

    def test_init_global_provider_passes_custom_endpoints_from_cli(self, monkeypatch):
        captured_kwargs = {}

        class FakeM365Provider:
            def __init__(self, **kwargs):
                captured_kwargs.update(kwargs)

        arguments = Namespace(
            provider="m365",
            region="M365Custom",
            m365_authority_host="login.custom.cloud",
            m365_graph_endpoint="https://graph.custom.cloud",
            config_file="config.yaml",
            mutelist_file=None,
            fixer_config="fixer_config.yaml",
            sp_env_auth=True,
            az_cli_auth=False,
            browser_auth=False,
            certificate_auth=False,
            certificate_path=None,
            tenant_id=None,
            init_modules=False,
        )
        monkeypatch.setattr(common_provider.Provider, "_global", None)

        with (
            patch.object(
                common_provider,
                "import_module",
                return_value=SimpleNamespace(M365Provider=FakeM365Provider),
            ),
            patch.object(
                common_provider, "load_and_validate_config_file", return_value={}
            ),
        ):
            common_provider.Provider.init_global_provider(arguments)

        assert captured_kwargs["region"] == "M365Custom"
        assert captured_kwargs["region_endpoints"] == {
            "authority_host": "login.custom.cloud",
            "graph": "https://graph.custom.cloud",
        }
