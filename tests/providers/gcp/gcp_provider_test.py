from argparse import Namespace
from datetime import datetime
from os import environ

import pytest
from freezegun import freeze_time
from mock import MagicMock, patch

from prowler.config.config import (
    default_config_file_path,
    default_fixer_config_file_path,
    load_and_validate_config_file,
)
from prowler.providers.common.models import Connection
from prowler.providers.gcp.exceptions.exceptions import (
    GCPGetOrganizationProjectsError,
    GCPInvalidProviderIdError,
    GCPNoAccesibleProjectsError,
    GCPSetUpSessionError,
    GCPTestConnectionError,
)
from prowler.providers.gcp.gcp_provider import GcpProvider
from prowler.providers.gcp.models import GCPIdentityInfo, GCPOrganization, GCPProject

COMPLETE_SERVICE_ACCOUNT_KEY = {
    "type": "service_account",
    "project_id": "test-project",
    "private_key_id": "private-key-id",
    "private_key": "fake-private-key",
    "client_email": "prowler@test-project.iam.gserviceaccount.com",
    "client_id": "client-id",
    "token_uri": "https://oauth2.googleapis.com/token",
}


class TestGCPProvider:
    def test_gcp_provider(self):
        project_id = []
        excluded_project_id = []
        list_project_id = False
        credentials_file = ""
        impersonate_service_account = ""
        fixer_config = load_and_validate_config_file(
            "gcp", default_fixer_config_file_path
        )
        client_id = "test-client-id"
        client_secret = "test-client-secret"
        refresh_token = "test-refresh-token"

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            )
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )

        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.setup_session",
                return_value=(None, "test-project"),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                project_ids=project_id,
                excluded_project_ids=excluded_project_id,
                credentials_file=credentials_file,
                impersonate_service_account=impersonate_service_account,
                list_project_ids=list_project_id,
                config_path=default_config_file_path,
                fixer_config=fixer_config,
                client_id=client_id,
                client_secret=client_secret,
                refresh_token=refresh_token,
            )
            assert gcp_provider.session is None
            assert gcp_provider.project_ids == ["test-project"]
            assert gcp_provider.projects == projects
            assert gcp_provider.default_project_id == "test-project"
            assert gcp_provider.identity == GCPIdentityInfo(profile="default")
            assert gcp_provider.audit_config == {
                "shodan_api_key": None,
                "threat_signatures": [],
                "max_unused_account_days": 180,
                "storage_min_retention_days": 90,
                "secretmanager_max_rotation_days": 90,
                "appengine_php_min_version": "8.2",
                "mig_min_zones": 2,
                "max_snapshot_age_days": 90,
            }

    @freeze_time(datetime.today())
    def test_is_project_matching(self):
        arguments = Namespace()
        arguments.project_id = []
        arguments.excluded_project_id = []
        arguments.organization_id = None
        arguments.list_project_id = False
        arguments.credentials_file = ""
        arguments.impersonate_service_account = ""
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path

        # Output options
        arguments.status = []
        arguments.output_formats = ["csv"]
        arguments.output_directory = "output_test_directory"
        arguments.verbose = True
        arguments.only_logs = False
        arguments.unix_timestamp = False
        arguments.shodan = "test-api-key"

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            )
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )
        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.setup_session",
                return_value=(None, None),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                organization_id=arguments.organization_id,
                project_ids=arguments.project_id,
                excluded_project_ids=arguments.excluded_project_id,
                credentials_file=arguments.credentials_file,
                impersonate_service_account=arguments.impersonate_service_account,
                list_project_ids=arguments.list_project_id,
                config_path=arguments.config_file,
                fixer_config=arguments.fixer_config,
                client_id="test-client-id",
                client_secret="test-client-secret",
                refresh_token="test-refresh-token",
            )

            input_project = "sys-*"
            project_to_match = "sys-12345678"
            assert gcp_provider.is_project_matching(input_project, project_to_match)
            input_project = "*prowler"
            project_to_match = "test-prowler"
            assert gcp_provider.is_project_matching(input_project, project_to_match)
            input_project = "test-project"
            project_to_match = "test-project"
            assert gcp_provider.is_project_matching(input_project, project_to_match)
            input_project = "*test*"
            project_to_match = "prowler-test-project"
            assert gcp_provider.is_project_matching(input_project, project_to_match)
            input_project = "prowler-test-project"
            project_to_match = "prowler-test"
            assert not gcp_provider.is_project_matching(input_project, project_to_match)

    def test_setup_session_with_credentials_file_no_impersonate(self):
        mocked_credentials = MagicMock()

        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"

        arguments = Namespace()
        arguments.project_id = []
        arguments.excluded_project_id = []
        arguments.organization_id = None
        arguments.list_project_id = False
        arguments.credentials_file = "test_credentials_file"
        arguments.impersonate_service_account = ""
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            )
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )
        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "os.path.abspath",
                return_value="test_credentials_file",
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.default",
                return_value=(mocked_credentials, MagicMock()),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                organization_id=arguments.organization_id,
                project_ids=arguments.project_id,
                excluded_project_ids=arguments.excluded_project_id,
                credentials_file=arguments.credentials_file,
                impersonate_service_account=arguments.impersonate_service_account,
                list_project_ids=arguments.list_project_id,
                config_path=arguments.config_file,
                fixer_config=arguments.fixer_config,
                client_id=None,
                client_secret=None,
                refresh_token=None,
            )
            assert environ["GOOGLE_APPLICATION_CREDENTIALS"] == "test_credentials_file"
            assert gcp_provider.session is not None
            assert gcp_provider.identity.profile == "test-service-account-email"

    def test_setup_session_with_credentials_file_and_impersonate(self):
        mocked_credentials = MagicMock()

        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"

        arguments = Namespace()
        arguments.project_id = []
        arguments.excluded_project_id = []
        arguments.organization_id = None
        arguments.list_project_id = False
        arguments.credentials_file = "test_credentials_file"
        arguments.impersonate_service_account = "test-impersonate-service-account"
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            )
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )
        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "os.path.abspath",
                return_value="test_credentials_file",
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.default",
                return_value=(mocked_credentials, MagicMock()),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                organization_id=arguments.organization_id,
                project_ids=arguments.project_id,
                excluded_project_ids=arguments.excluded_project_id,
                credentials_file=arguments.credentials_file,
                impersonate_service_account=arguments.impersonate_service_account,
                list_project_ids=arguments.list_project_id,
                config_path=arguments.config_file,
                fixer_config=arguments.fixer_config,
                client_id=None,
                client_secret=None,
                refresh_token=None,
            )
            assert environ["GOOGLE_APPLICATION_CREDENTIALS"] == "test_credentials_file"
            assert gcp_provider.session is not None
            assert (
                gcp_provider.session.service_account_email
                == "test-impersonate-service-account"
            )
            assert gcp_provider.identity.profile == "default"
            assert (
                gcp_provider.impersonated_service_account
                == "test-impersonate-service-account"
            )

    def test_setup_session_with_access_token(self, monkeypatch):
        from google.oauth2.credentials import Credentials as TokenCredentials

        access_token = "fake-access-token"
        default_project_id = "test-access-token-project"

        monkeypatch.setenv("CLOUDSDK_AUTH_ACCESS_TOKEN", access_token)
        monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", default_project_id)

        session, project_id = GcpProvider.setup_session(
            credentials_file=None,
            service_account=None,
            gcp_credentials=None,
            service_account_key=None,
        )

        assert isinstance(session, TokenCredentials)
        assert session.token == access_token
        assert project_id == default_project_id

    @pytest.mark.parametrize(
        "service_account_key",
        [
            # Complete keys whose only problem is the type or token_uri, so the
            # validator (not google-auth) is what has to reject them.
            {**COMPLETE_SERVICE_ACCOUNT_KEY, "type": "external_account"},
            {**COMPLETE_SERVICE_ACCOUNT_KEY, "type": "authorized_user"},
            {**COMPLETE_SERVICE_ACCOUNT_KEY, "type": "impersonated_service_account"},
            {k: v for k, v in COMPLETE_SERVICE_ACCOUNT_KEY.items() if k != "type"},
            {k: v for k, v in COMPLETE_SERVICE_ACCOUNT_KEY.items() if k != "token_uri"},
            {
                **COMPLETE_SERVICE_ACCOUNT_KEY,
                "token_uri": "http://169.254.169.254/computeMetadata/v1/",
            },
            {
                **COMPLETE_SERVICE_ACCOUNT_KEY,
                "token_uri": "https://attacker.example.com/token",
            },
            {
                **COMPLETE_SERVICE_ACCOUNT_KEY,
                "token_uri": "http://oauth2.googleapis.com/token",
            },
            {
                **COMPLETE_SERVICE_ACCOUNT_KEY,
                "token_uri": "https://oauth2.googleapis.com.attacker.example/token",
            },
            {
                **COMPLETE_SERVICE_ACCOUNT_KEY,
                "token_uri": ["https://oauth2.googleapis.com/token"],
            },
            {**COMPLETE_SERVICE_ACCOUNT_KEY, "token_uri": {"url": "x"}},
            # external_account configs as an attacker would submit them.
            {
                "type": "external_account",
                "audience": "//iam.googleapis.com/test",
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "token_url": "https://attacker.example.com/token",
                "credential_source": {"file": "/etc/passwd"},
            },
            {
                "type": "external_account",
                "audience": "//iam.googleapis.com/test",
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "token_url": "https://attacker.example.com/token",
                "credential_source": {"url": "http://169.254.169.254/"},
            },
            {},
            "not-a-dict",
        ],
    )
    def test_setup_session_rejects_non_service_account_key(self, service_account_key):
        with (
            patch(
                "prowler.providers.gcp.gcp_provider.load_credentials_from_dict"
            ) as mocked_loader,
            patch(
                "prowler.providers.gcp.gcp_provider.google_service_account.Credentials.from_service_account_info"
            ) as mocked_from_info,
        ):
            with pytest.raises(GCPSetUpSessionError) as error:
                GcpProvider.setup_session(
                    credentials_file=None,
                    service_account=None,
                    service_account_key=service_account_key,
                )
        mocked_loader.assert_not_called()
        mocked_from_info.assert_not_called()
        assert "service_account" in error.value.args[0]

    @pytest.mark.parametrize(
        "token_uri",
        [
            "https://oauth2.googleapis.com/token",
            "https://accounts.google.com/o/oauth2/token",
        ],
    )
    def test_validate_service_account_key_accepts_google_token_uris(self, token_uri):
        GcpProvider.validate_service_account_key(
            {**COMPLETE_SERVICE_ACCOUNT_KEY, "token_uri": token_uri}
        )

    def test_setup_session_with_service_account_key(self):
        service_account_key = {
            "type": "service_account",
            "project_id": "test-project",
            "client_email": "prowler@test-project.iam.gserviceaccount.com",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
        mocked_credentials = MagicMock()

        with patch(
            "prowler.providers.gcp.gcp_provider.google_service_account.Credentials.from_service_account_info",
            return_value=mocked_credentials,
        ) as mocked_from_info:
            credentials, project_id = GcpProvider.setup_session(
                credentials_file=None,
                service_account=None,
                service_account_key=service_account_key,
            )

        mocked_from_info.assert_called_once_with(
            service_account_key,
            scopes=["https://www.googleapis.com/auth/cloud-platform"],
        )
        assert credentials is mocked_credentials
        assert project_id == "test-project"

    def test_setup_session_with_static_credentials_and_impersonate(self):
        gcp_credentials = {
            "client_id": "test-client-id",
            "client_secret": "test-client-secret",
            "refresh_token": "test-refresh-token",
            "type": "authorized_user",
        }
        source_credentials = MagicMock()
        impersonated = MagicMock()

        with (
            patch(
                "prowler.providers.gcp.gcp_provider.load_credentials_from_dict",
                return_value=(source_credentials, None),
            ) as mocked_loader,
            patch(
                "prowler.providers.gcp.gcp_provider.impersonated_credentials.Credentials",
                return_value=impersonated,
            ) as mocked_impersonated,
        ):
            credentials, project_id = GcpProvider.setup_session(
                credentials_file=None,
                service_account="prowler@test-project.iam.gserviceaccount.com",
                gcp_credentials=gcp_credentials,
            )

        mocked_loader.assert_called_once_with(info=gcp_credentials)
        mocked_impersonated.assert_called_once_with(
            source_credentials=source_credentials,
            target_principal="prowler@test-project.iam.gserviceaccount.com",
            target_scopes=["https://www.googleapis.com/auth/cloud-platform"],
        )
        assert credentials is impersonated
        assert project_id is None

    def test_setup_session_with_static_credentials_no_impersonate(self):
        source_credentials = MagicMock()

        with (
            patch(
                "prowler.providers.gcp.gcp_provider.load_credentials_from_dict",
                return_value=(source_credentials, "test-project"),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.impersonated_credentials.Credentials"
            ) as mocked_impersonated,
        ):
            credentials, project_id = GcpProvider.setup_session(
                credentials_file=None,
                service_account=None,
                gcp_credentials={
                    "client_id": "test-client-id",
                    "client_secret": "test-client-secret",
                    "refresh_token": "test-refresh-token",
                    "type": "authorized_user",
                },
            )

        mocked_impersonated.assert_not_called()
        assert credentials is source_credentials
        assert project_id == "test-project"

    def test_setup_session_with_service_account_key_and_impersonate(self):
        source_credentials = MagicMock()
        impersonated = MagicMock()

        with (
            patch(
                "prowler.providers.gcp.gcp_provider.google_service_account.Credentials.from_service_account_info",
                return_value=source_credentials,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.impersonated_credentials.Credentials",
                return_value=impersonated,
            ) as mocked_impersonated,
        ):
            credentials, project_id = GcpProvider.setup_session(
                credentials_file=None,
                service_account="target@other-project.iam.gserviceaccount.com",
                service_account_key=COMPLETE_SERVICE_ACCOUNT_KEY,
            )

        mocked_impersonated.assert_called_once_with(
            source_credentials=source_credentials,
            target_principal="target@other-project.iam.gserviceaccount.com",
            target_scopes=["https://www.googleapis.com/auth/cloud-platform"],
        )
        assert credentials is impersonated
        assert project_id == "test-project"

    def test_init_static_credentials_with_impersonate(self):
        mocked_credentials = MagicMock()
        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"
        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={},
                lifecycle_state="ACTIVE",
            )
        }

        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.setup_session",
                return_value=(mocked_credentials, None),
            ) as mocked_setup_session,
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=MagicMock(),
            ),
        ):
            gcp_provider = GcpProvider(
                project_ids=["test-project"],
                client_id="test-client-id",
                client_secret="test-client-secret",
                refresh_token="test-refresh-token",
                impersonate_service_account="prowler@test-project.iam.gserviceaccount.com",
            )

        mocked_setup_session.assert_called_once_with(
            credentials_file=None,
            service_account="prowler@test-project.iam.gserviceaccount.com",
            gcp_credentials={
                "client_id": "test-client-id",
                "client_secret": "test-client-secret",
                "refresh_token": "test-refresh-token",
                "type": "authorized_user",
            },
            service_account_key=None,
        )
        assert (
            gcp_provider.impersonated_service_account
            == "prowler@test-project.iam.gserviceaccount.com"
        )

    def test_setup_session_with_organization_id(self):
        mocked_credentials = MagicMock()

        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"

        arguments = Namespace()
        arguments.project_id = []
        arguments.excluded_project_id = []
        arguments.organization_id = "test-organization-id"
        arguments.list_project_id = False
        arguments.credentials_file = "test_credentials_file"
        arguments.impersonate_service_account = ""
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
                organization=GCPOrganization(
                    id="test-organization-id",
                    name="test-organization",
                    display_name="Test Organization",
                ),
            )
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )
        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "os.path.abspath",
                return_value="test_credentials_file",
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.default",
                return_value=(mocked_credentials, MagicMock()),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                organization_id=arguments.organization_id,
                project_ids=arguments.project_id,
                excluded_project_ids=arguments.excluded_project_id,
                credentials_file=arguments.credentials_file,
                impersonate_service_account=arguments.impersonate_service_account,
                list_project_ids=arguments.list_project_id,
                config_path=arguments.config_file,
                fixer_config=arguments.fixer_config,
                client_id=None,
                client_secret=None,
                refresh_token=None,
            )
            assert environ["GOOGLE_APPLICATION_CREDENTIALS"] == "test_credentials_file"
            assert gcp_provider.session is not None
            assert (
                gcp_provider.projects["test-project"].organization.id
                == "test-organization-id"
            )

    def test_setup_session_with_inactive_project(self):
        mocked_credentials = MagicMock()

        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"

        arguments = Namespace()
        arguments.project_id = ["project/55555555"]
        arguments.excluded_project_id = []
        arguments.organization_id = None
        arguments.list_project_id = False
        arguments.credentials_file = "test_credentials_file"
        arguments.impersonate_service_account = ""
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="DELETE_REQUESTED",
            )
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )
        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "os.path.abspath",
                return_value="test_credentials_file",
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.default",
                return_value=(mocked_credentials, MagicMock()),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            with pytest.raises(Exception) as e:
                GcpProvider(
                    retries_max_attempts=None,
                    organization_id=arguments.organization_id,
                    project_ids=arguments.project_id,
                    excluded_project_ids=arguments.excluded_project_id,
                    credentials_file=arguments.credentials_file,
                    impersonate_service_account=arguments.impersonate_service_account,
                    list_project_ids=arguments.list_project_id,
                    config_path=arguments.config_file,
                    fixer_config=arguments.fixer_config,
                    client_id=None,
                    client_secret=None,
                    refresh_token=None,
                )
            assert e.type == GCPNoAccesibleProjectsError

    def test_setup_session_with_inactive_default_project(self):
        mocked_credentials = MagicMock()

        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"

        arguments = Namespace()
        arguments.project_id = ["default_project", "active_project"]
        arguments.excluded_project_id = []
        arguments.organization_id = None
        arguments.list_project_id = False
        arguments.credentials_file = "test_credentials_file"
        arguments.impersonate_service_account = ""
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path

        projects = {
            "default_project": GCPProject(
                number="55555555",
                id="default_project",
                name="default_project",
                labels={"test": "value"},
                lifecycle_state="DELETE_REQUESTED",
            ),
            "active_project": GCPProject(
                number="12345678",
                id="active_project",
                name="active_project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            ),
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )
        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "os.path.abspath",
                return_value="test_credentials_file",
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.default",
                return_value=(mocked_credentials, "default_project"),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                organization_id=arguments.organization_id,
                project_ids=arguments.project_id,
                excluded_project_ids=arguments.excluded_project_id,
                credentials_file=arguments.credentials_file,
                impersonate_service_account=arguments.impersonate_service_account,
                list_project_ids=arguments.list_project_id,
                config_path=arguments.config_file,
                fixer_config=arguments.fixer_config,
                client_id=None,
                client_secret=None,
                refresh_token=None,
            )
            assert gcp_provider.default_project_id == "active_project"

    def test_print_credentials_default_options(self, capsys):
        mocked_credentials = MagicMock()

        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"

        arguments = Namespace()
        arguments.project_id = []
        arguments.excluded_project_id = []
        arguments.organization_id = None
        arguments.list_project_id = False
        arguments.credentials_file = "test_credentials_file"
        arguments.impersonate_service_account = ""
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            )
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )
        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "os.path.abspath",
                return_value="test_credentials_file",
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.default",
                return_value=(mocked_credentials, MagicMock()),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                organization_id=arguments.organization_id,
                project_ids=arguments.project_id,
                excluded_project_ids=arguments.excluded_project_id,
                credentials_file=arguments.credentials_file,
                impersonate_service_account=arguments.impersonate_service_account,
                list_project_ids=arguments.list_project_id,
                config_path=arguments.config_file,
                fixer_config=arguments.fixer_config,
                client_id=None,
                client_secret=None,
                refresh_token=None,
            )
            gcp_provider.print_credentials()
            captured = capsys.readouterr()
            assert "Using the GCP credentials below:" in captured.out
            assert (
                "GCP Account:" in captured.out
                and "test-service-account-email" in captured.out
            )
            assert "GCP Project IDs:" in captured.out and "test-project" in captured.out
            assert "Impersonated Service Account" not in captured.out
            assert "Excluded GCP Project IDs" not in captured.out

    def test_print_credentials_impersonated_service_account(self, capsys):
        mocked_credentials = MagicMock()

        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"

        arguments = Namespace()
        arguments.project_id = []
        arguments.excluded_project_id = []
        arguments.organization_id = None
        arguments.list_project_id = False
        arguments.credentials_file = "test_credentials_file"
        arguments.impersonate_service_account = "test-impersonate-service-account"
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            )
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )
        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "os.path.abspath",
                return_value="test_credentials_file",
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.default",
                return_value=(mocked_credentials, MagicMock()),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                organization_id=arguments.organization_id,
                project_ids=arguments.project_id,
                excluded_project_ids=arguments.excluded_project_id,
                credentials_file=arguments.credentials_file,
                impersonate_service_account=arguments.impersonate_service_account,
                list_project_ids=arguments.list_project_id,
                config_path=arguments.config_file,
                fixer_config=arguments.fixer_config,
                client_id=None,
                client_secret=None,
                refresh_token=None,
            )
            gcp_provider.print_credentials()
            captured = capsys.readouterr()
            assert "Using the GCP credentials below:" in captured.out
            assert "GCP Account:" in captured.out and "default" in captured.out
            assert "GCP Project IDs:" in captured.out and "test-project" in captured.out
            assert (
                "Impersonated Service Account:" in captured.out
                and "test-impersonate-service-account" in captured.out
            )
            assert "Excluded GCP Project IDs" not in captured.out

    def test_print_credentials_excluded_project_ids(self, capsys):
        mocked_credentials = MagicMock()

        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"

        arguments = Namespace()
        arguments.project_id = []
        arguments.excluded_project_id = ["test-excluded-project"]
        arguments.organization_id = None
        arguments.list_project_id = False
        arguments.credentials_file = "test_credentials_file"
        arguments.impersonate_service_account = ""
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            ),
            "test-excluded-project": GCPProject(
                number="12345678",
                id="project/12345678",
                name="test-excluded-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            ),
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )

        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "os.path.abspath",
                return_value="test_credentials_file",
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.default",
                return_value=(mocked_credentials, MagicMock()),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                organization_id=arguments.organization_id,
                project_ids=arguments.project_id,
                excluded_project_ids=arguments.excluded_project_id,
                credentials_file=arguments.credentials_file,
                impersonate_service_account=arguments.impersonate_service_account,
                list_project_ids=arguments.list_project_id,
                config_path=arguments.config_file,
                fixer_config=arguments.fixer_config,
                client_id=None,
                client_secret=None,
                refresh_token=None,
            )
            gcp_provider.print_credentials()
            captured = capsys.readouterr()
            assert "Using the GCP credentials below:" in captured.out
            assert (
                "GCP Account:" in captured.out
                and "test-service-account-email" in captured.out
            )
            assert "GCP Project IDs:" in captured.out and "test-project" in captured.out
            assert "Impersonated Service Account" not in captured.out
            assert (
                "Excluded GCP Project IDs:" in captured.out
                and "test-excluded-project" in captured.out
            )

    def test_init_only_client_id(self):
        with pytest.raises(Exception) as e:
            GcpProvider(retries_max_attempts=None, client_id="test-client-id")
        assert "client_secret and refresh_token are required" in e.value.args[0]

    def test_validate_static_arguments(self):
        output = GcpProvider.validate_static_arguments(
            client_id="test-client-id",
            client_secret="test-client-secret",
            refresh_token="test-refresh-token",
        )

        assert output == {
            "client_id": "test-client-id",
            "client_secret": "test-client-secret",
            "refresh_token": "test-refresh-token",
            "type": "authorized_user",
        }

    def test_test_connection_with_exception(self):
        with patch(
            "prowler.providers.gcp.gcp_provider.GcpProvider.setup_session",
            side_effect=Exception("Test exception"),
        ):
            with pytest.raises(Exception) as e:
                GcpProvider.test_connection(
                    provider_id="test-provider-id",
                    client_id="test-client-id",
                    client_secret="test-client-secret",
                    refresh_token="test-refresh-token",
                )
            assert e.type == GCPTestConnectionError
            assert "Test exception" in e.value.args[0]

    def test_test_connection_with_exception_no_project_id(self):
        with patch(
            "prowler.providers.gcp.gcp_provider.GcpProvider.setup_session",
            side_effect=GCPInvalidProviderIdError("Test exception"),
        ):
            with pytest.raises(GCPInvalidProviderIdError) as e:
                GcpProvider.test_connection(
                    client_id="test-client-id",
                    client_secret="test-client-secret",
                    refresh_token="test-refresh-token",
                )
            assert e.type == GCPInvalidProviderIdError
            assert "[3008] Provider ID is required." in e.value.args[0]

    def test_test_connection_with_exception_service_account_key(self):
        with patch(
            "prowler.providers.gcp.gcp_provider.GcpProvider.setup_session",
            side_effect=Exception("Test exception"),
        ):
            with pytest.raises(Exception) as e:
                GcpProvider.test_connection(
                    provider_id="test-provider-id",
                    service_account_key={"test": "key"},
                )
            assert e.type == GCPTestConnectionError
            assert "Test exception" in e.value.args[0]

    def test_test_connection_valid_project_id(self):
        project_id = "test-project-id"
        mocked_service = MagicMock()

        mocked_service.projects.get.return_value = MagicMock(
            execute=MagicMock(return_value={"projectId": project_id})
        )

        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.setup_session",
                return_value=(None, project_id),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
        ):
            output = GcpProvider.test_connection(
                client_id="test-client-id",
                client_secret="test-client-secret",
                refresh_token="test-refresh-token",
                provider_id=project_id,
            )
            assert Connection(is_connected=True, error=None) == output

    def test_test_connection_invalid_project_id(self):
        mocked_service = MagicMock()

        projects = {
            "test-valid-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            ),
        }

        mocked_service.projects.get.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )

        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.setup_session",
                return_value=(None, "test-valid-project"),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.validate_project_id"
            ) as mock_validate_project_id,
        ):
            mock_validate_project_id.side_effect = GCPInvalidProviderIdError(
                "Invalid project ID"
            )

            with pytest.raises(Exception) as e:
                GcpProvider.test_connection(
                    client_id="test-client-id",
                    client_secret="test-client-secret",
                    refresh_token="test-refresh-token",
                    provider_id="test-invalid-project",
                )

            assert e.type == GCPInvalidProviderIdError

    def test_discovery_build_with_retry(self):
        """Test that discovery.build includes num_retries parameter"""
        from prowler.providers.gcp.config import DEFAULT_RETRY_ATTEMPTS
        from prowler.providers.gcp.lib.service.service import GCPService

        with patch("googleapiclient.discovery.build") as mock_build:
            mock_build.return_value = MagicMock()

            # Create a mock provider with required attributes
            mock_provider = MagicMock()
            mock_provider.project_ids = ["test-project"]
            mock_provider.session = MagicMock()
            mock_provider.projects = {}
            mock_provider.default_project_id = "test-project"
            mock_provider.audit_config = {}
            mock_provider.fixer_config = {}

            # This should call discovery.build with num_retries=DEFAULT_RETRY_ATTEMPTS
            GCPService("testservice", mock_provider)

            # Verify that discovery.build was called with num_retries=DEFAULT_RETRY_ATTEMPTS
            mock_build.assert_called()
            found_retry_param = False
            for call in mock_build.call_args_list:
                if (
                    "num_retries" in call[1]
                    and call[1]["num_retries"] == DEFAULT_RETRY_ATTEMPTS
                ):
                    found_retry_param = True
                    break
            assert (
                found_retry_param
            ), "discovery.build was not called with num_retries parameter"

    def test_config_import(self):
        """Test that config values can be imported correctly"""
        from prowler.providers.gcp.config import DEFAULT_RETRY_ATTEMPTS

        assert DEFAULT_RETRY_ATTEMPTS == 3

    def test_skip_api_check_argument(self):
        """Test that skip_api_check argument is set correctly in GcpProvider"""

        mocked_credentials = MagicMock()

        mocked_credentials.refresh.return_value = None
        mocked_credentials._service_account_email = "test-service-account-email"

        arguments = Namespace()
        arguments.project_id = []
        arguments.excluded_project_id = []
        arguments.organization_id = None
        arguments.list_project_id = False
        arguments.credentials_file = "test_credentials_file"
        arguments.impersonate_service_account = ""
        arguments.config_file = default_config_file_path
        arguments.fixer_config = default_fixer_config_file_path
        arguments.skip_api_check = True

        projects = {
            "test-project": GCPProject(
                number="55555555",
                id="project/55555555",
                name="test-project",
                labels={"test": "value"},
                lifecycle_state="ACTIVE",
            ),
        }

        mocked_service = MagicMock()

        mocked_service.projects.list.return_value = MagicMock(
            execute=MagicMock(return_value={"projects": projects})
        )

        mocked_is_api_active = MagicMock()
        mocked_is_api_active.return_value = projects.keys()

        with (
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.get_projects",
                return_value=projects,
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.GcpProvider.update_projects_with_organizations",
                return_value=None,
            ),
            patch(
                "os.path.abspath",
                return_value="test_credentials_file",
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.default",
                return_value=(mocked_credentials, MagicMock()),
            ),
            patch(
                "prowler.providers.gcp.gcp_provider.discovery.build",
                return_value=mocked_service,
            ),
            patch(
                "prowler.providers.gcp.lib.service.service.GCPService.__is_api_active__",
                mocked_is_api_active,
            ),
        ):
            gcp_provider = GcpProvider(
                retries_max_attempts=None,
                organization_id=arguments.organization_id,
                project_ids=arguments.project_id,
                excluded_project_ids=arguments.excluded_project_id,
                credentials_file=arguments.credentials_file,
                impersonate_service_account=arguments.impersonate_service_account,
                list_project_ids=arguments.list_project_id,
                config_path=arguments.config_file,
                fixer_config=arguments.fixer_config,
                client_id=None,
                client_secret=None,
                refresh_token=None,
                skip_api_check=arguments.skip_api_check,
            )

            from prowler.providers.gcp.lib.service.service import GCPService

            GCPService("testservice", gcp_provider)

            assert gcp_provider.skip_api_check is True
            mocked_is_api_active.assert_not_called()

    def test_get_projects_organization_id_permission_denied_raises(self):
        """When --organization-id is set and the Cloud Asset API returns a 403,
        get_projects must raise GCPGetOrganizationProjectsError instead of
        silently falling back to the service account's home project.

        Regression test for https://github.com/prowler-cloud/prowler/issues/11250.
        """
        from googleapiclient.errors import HttpError

        forbidden_response = MagicMock(status=403, reason="Forbidden")
        http_error = HttpError(
            resp=forbidden_response,
            content=b'{"error": {"code": 403, "message": "Permission denied on resource organization"}}',
            uri="https://cloudasset.googleapis.com/v1/organizations/123:listAssets",
        )

        asset_service = MagicMock()
        asset_service.assets.return_value.list.return_value.execute.side_effect = (
            http_error
        )

        with patch(
            "prowler.providers.gcp.gcp_provider.discovery.build",
            return_value=asset_service,
        ):
            with pytest.raises(GCPGetOrganizationProjectsError):
                GcpProvider.get_projects(
                    credentials=MagicMock(),
                    organization_id="test-organization-id",
                    credentials_file="test_credentials_file",
                )

    def test_get_projects_organization_id_cloud_asset_api_disabled_raises(self):
        """When --organization-id is set and the Cloud Asset API is disabled,
        get_projects must raise GCPGetOrganizationProjectsError with the
        enable-API remediation rather than swallowing the error."""
        from googleapiclient.errors import HttpError

        disabled_response = MagicMock(status=403, reason="Forbidden")
        http_error = HttpError(
            resp=disabled_response,
            content=b'{"error": {"message": "Cloud Asset API has not been used in project 123 before or it is disabled."}}',
            uri="https://cloudasset.googleapis.com/v1/organizations/123:listAssets",
        )

        asset_service = MagicMock()
        asset_service.assets.return_value.list.return_value.execute.side_effect = (
            http_error
        )

        with patch(
            "prowler.providers.gcp.gcp_provider.discovery.build",
            return_value=asset_service,
        ):
            with pytest.raises(GCPGetOrganizationProjectsError) as exc_info:
                GcpProvider.get_projects(
                    credentials=MagicMock(),
                    organization_id="test-organization-id",
                    credentials_file="test_credentials_file",
                )

        assert "Cloud Asset API" in str(exc_info.value)
