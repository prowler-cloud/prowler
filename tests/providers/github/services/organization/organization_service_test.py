from unittest.mock import MagicMock, call, patch

import pytest
from github import (
    GithubException,
    RateLimitExceededException,
    UnknownObjectException,
)
from pytest import raises

from prowler.providers.github.models import GithubAppIdentityInfo
from prowler.providers.github.services.organization.organization_service import (
    Org,
    Organization,
)
from tests.providers.github.github_fixtures import set_mocked_github_provider


def mock_list_organizations(_):
    return {
        1: Org(
            id=1,
            name="test-organization",
            mfa_required=True,
        ),
    }


@patch(
    "prowler.providers.github.services.organization.organization_service.Organization._list_organizations",
    new=mock_list_organizations,
)
class Test_Repository_Service:
    def test_get_client(self):
        repository_service = Organization(set_mocked_github_provider())
        assert repository_service.clients[0].__class__.__name__ == "Github"

    def test_get_service(self):
        repository_service = Organization(set_mocked_github_provider())
        assert repository_service.__class__.__name__ == "Organization"

    def test_list_organizations(self):
        repository_service = Organization(set_mocked_github_provider())
        assert len(repository_service.organizations) == 1
        assert repository_service.organizations[1].name == "test-organization"
        assert repository_service.organizations[1].mfa_required


class Test_Organization_Scoping:
    def setup_method(self):
        self.mock_org1 = MagicMock()
        self.mock_org1.id = 1
        self.mock_org1.login = "test-org1"
        self.mock_org1.two_factor_requirement_enabled = True
        self.mock_org1.default_repository_permission = None

        self.mock_org2 = MagicMock()
        self.mock_org2.id = 2
        self.mock_org2.login = "test-org2"
        self.mock_org2.two_factor_requirement_enabled = False
        self.mock_org2.default_repository_permission = None

        self.mock_user = MagicMock()
        self.mock_user.id = 100
        self.mock_user.login = "test-user"

    def test_no_organization_scoping(self):
        """Test that all user organizations are returned when no scoping is specified"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []

        mock_client = MagicMock()
        mock_user = MagicMock()
        mock_orgs = MagicMock()
        mock_orgs.totalCount = 2
        mock_orgs.__iter__ = MagicMock(
            return_value=iter([self.mock_org1, self.mock_org2])
        )
        mock_user.get_orgs.return_value = mock_orgs
        mock_client.get_user.return_value = mock_user

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            assert len(orgs) == 2
            assert 1 in orgs
            assert 2 in orgs
            assert orgs[1].name == "test-org1"
            assert orgs[2].name == "test-org2"

    def test_no_organizations_found_for_user(self):
        """Test that when user has no organizations, empty dict is returned"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []

        mock_client = MagicMock()
        mock_user = MagicMock()
        mock_orgs = MagicMock()
        mock_orgs.totalCount = 0
        mock_user.get_orgs.return_value = mock_orgs
        mock_client.get_user.return_value = mock_user

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            assert len(orgs) == 0

    def test_github_app_organization_scoping(self):
        """Test GitHub App organization listing"""
        from prowler.providers.github.models import GithubAppIdentityInfo

        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []
        # Set GitHub App identity
        provider.identity = GithubAppIdentityInfo(
            app_id="test-app-id",
            app_name="test-app",
            installations=["test-org1", "test-org2"],
        )

        mock_client = MagicMock()
        mock_client.get_organization.side_effect = [self.mock_org1, self.mock_org2]

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            assert len(orgs) == 2
            assert 1 in orgs
            assert 2 in orgs
            assert orgs[1].name == "test-org1"
            assert orgs[2].name == "test-org2"
            assert mock_client.get_organization.call_args_list == [
                call("test-org1"),
                call("test-org2"),
            ]
            mock_client.get_organizations.assert_not_called()

    def test_github_app_no_organizations_found(self):
        """Test GitHub App when no organizations are accessible"""
        from prowler.providers.github.models import GithubAppIdentityInfo

        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []
        # Set GitHub App identity
        provider.identity = GithubAppIdentityInfo(
            app_id="test-app-id", app_name="test-app", installations=[]
        )

        mock_client = MagicMock()

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            assert len(orgs) == 0
            mock_client.get_organizations.assert_not_called()

    def test_base_permission_extraction(self):
        """Test that base_permission is populated from organization's default_repository_permission"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = ["test-org1"]

        mock_client = MagicMock()
        # Organization with default_repository_permission set to "read"
        org_with_perm = MagicMock()
        org_with_perm.id = 1
        org_with_perm.login = "test-org1"
        org_with_perm.two_factor_requirement_enabled = True
        org_with_perm.default_repository_permission = "read"
        mock_client.get_organization.return_value = org_with_perm

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            assert len(orgs) == 1
            assert 1 in orgs
            assert orgs[1].name == "test-org1"
            assert orgs[1].base_permission == "read"

    def test_specific_organization_scoping(self):
        """Test that only specified organizations are returned"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = ["test-org1"]

        mock_client = MagicMock()
        mock_client.get_organization.return_value = self.mock_org1

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            assert len(orgs) == 1
            assert 1 in orgs
            assert orgs[1].name == "test-org1"
            assert orgs[1].mfa_required is True
            mock_client.get_organization.assert_called_once_with("test-org1")

    def test_multiple_organization_scoping(self):
        """Test that multiple specified organizations are returned"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = ["test-org1", "test-org2"]

        mock_client = MagicMock()
        mock_client.get_organization.side_effect = [self.mock_org1, self.mock_org2]

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            assert len(orgs) == 2
            assert 1 in orgs
            assert 2 in orgs
            assert orgs[1].name == "test-org1"
            assert orgs[2].name == "test-org2"
            assert mock_client.get_organization.call_count == 2

    def test_organization_as_user_fallback(self):
        """Test that organization scoping falls back to user when organization not found"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = ["test-user"]

        mock_client = MagicMock()
        # Organization lookup fails
        mock_client.get_organization.side_effect = GithubException(
            404, "Not Found", None
        )
        # User lookup succeeds
        mock_client.get_user.return_value = self.mock_user

        # Create service without calling the parent constructor
        organization_service = Organization.__new__(Organization)
        organization_service.clients = [mock_client]
        organization_service.provider = provider

        orgs = organization_service._list_organizations()

        assert len(orgs) == 1
        assert 100 in orgs
        assert orgs[100].name == "test-user"
        assert orgs[100].mfa_required is None  # Users don't have MFA requirements
        mock_client.get_organization.assert_called_once_with("test-user")
        mock_client.get_user.assert_called_once_with("test-user")

    def test_repository_only_scoping_no_organization_checks(self):
        """Test that repository-only scoping does NOT perform organization checks"""
        provider = set_mocked_github_provider()
        provider.repositories = ["owner1/repo1", "owner2/repo2"]
        provider.organizations = []

        mock_client = MagicMock()

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            # Should be empty - no organization checks when only repositories are specified
            assert len(orgs) == 0
            # Should not call get_organization at all
            mock_client.get_organization.assert_not_called()
            mock_client.get_user.assert_not_called()

    def test_combined_repository_and_organization_scoping(self):
        """Test that both repository owners and specified organizations are included"""
        provider = set_mocked_github_provider()
        provider.repositories = ["owner1/repo1"]
        provider.organizations = ["specific-org"]

        mock_client = MagicMock()
        # Mock different organizations for owner1 and specific-org
        mock_owner_org = MagicMock()
        mock_owner_org.id = 1
        mock_owner_org.login = "owner1"
        mock_owner_org.two_factor_requirement_enabled = True
        mock_owner_org.default_repository_permission = None

        mock_specific_org = MagicMock()
        mock_specific_org.id = 2
        mock_specific_org.login = "specific-org"
        mock_specific_org.two_factor_requirement_enabled = False
        mock_specific_org.default_repository_permission = None

        mock_client.get_organization.side_effect = [
            mock_owner_org,
            mock_specific_org,
        ]

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            assert len(orgs) == 2
            assert 1 in orgs
            assert 2 in orgs
            assert orgs[1].name == "owner1"
            assert orgs[2].name == "specific-org"
            assert mock_client.get_organization.call_count == 2

    def test_organization_not_found(self):
        """Test that inaccessible organizations are skipped with warning"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = ["nonexistent-org"]

        mock_client = MagicMock()
        # Both organization and user lookups fail
        mock_client.get_organization.side_effect = Exception("404 Not Found")
        mock_client.get_user.side_effect = Exception("404 Not Found")

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            # Should be empty since organization/user wasn't found
            assert len(orgs) == 0

    def test_organization_error_handling(self):
        """Test that other errors (non-404) are handled gracefully"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = ["error-org"]

        mock_client = MagicMock()
        # Organization lookup fails with non-404 error
        mock_client.get_organization.side_effect = Exception(
            "500 Internal Server Error"
        )

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            # Should be empty since organization wasn't accessible
            assert len(orgs) == 0

    def test_duplicate_organizations_handling(self):
        """Test that duplicate organizations (e.g., from repositories and organizations) are handled correctly"""
        provider = set_mocked_github_provider()
        provider.repositories = ["test-org1/repo1"]
        provider.organizations = ["test-org1"]  # Same organization specified twice

        mock_client = MagicMock()
        mock_client.get_organization.return_value = self.mock_org1

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            orgs = organization_service._list_organizations()

            # Should only have one organization despite being specified twice
            assert len(orgs) == 1
            assert 1 in orgs
            assert orgs[1].name == "test-org1"
            # Should only call get_organization once due to set deduplication
            mock_client.get_organization.assert_called_once_with("test-org1")


class Test_Organization_ErrorHandling:
    def setup_method(self):
        self.mock_org1 = MagicMock()
        self.mock_org1.id = 1
        self.mock_org1.login = "test-org1"
        self.mock_org1.two_factor_requirement_enabled = True
        self.mock_org1.default_repository_permission = None

    def test_github_api_error_handling(self):
        """Test that GitHub API errors are handled properly"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = ["test-org1"]

        mock_client = MagicMock()
        mock_client.get_organization.side_effect = GithubException(
            403, "Forbidden", None
        )

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            with patch(
                "prowler.providers.github.services.organization.organization_service.logger"
            ) as mock_logger:
                orgs = organization_service._list_organizations()

                # Should be empty due to API error
                assert len(orgs) == 0
                # Should log specific error message
                mock_logger.warning.assert_called()
                # Check if Access denied message was logged (could be in warning or error calls)
                log_messages = [
                    str(call)
                    for call in mock_logger.warning.call_args_list
                    + mock_logger.error.call_args_list
                ]
                assert any("Access denied" in msg for msg in log_messages)

    def test_rate_limit_error_handling(self):
        """Test that rate limit errors in the scoped-organization path are propagated"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = ["test-org1"]

        mock_client = MagicMock()
        mock_client.get_organization.side_effect = RateLimitExceededException(
            429, "Rate limit exceeded", None
        )

        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            organization_service = Organization(provider)
            organization_service.clients = [mock_client]
            organization_service.provider = provider

            with patch(
                "prowler.providers.github.services.organization.organization_service.logger"
            ) as mock_logger:
                # Rate limit errors are logged and propagated instead of silently
                # dropping the scoped organization
                with raises(RateLimitExceededException):
                    organization_service._list_organizations()

                mock_logger.error.assert_called()
                assert "Rate limit exceeded" in str(mock_logger.error.call_args)
                mock_client.get_user.assert_not_called()


class Test_Organization_Default_Workflow_Permissions:
    def _get_service(self):
        """Build an Organization service without contacting GitHub"""
        with patch(
            "prowler.providers.github.services.organization.organization_service.GithubService.__init__"
        ):
            return Organization(set_mocked_github_provider())

    def test_default_workflow_permissions_read(self):
        """Test that the default workflow permissions value is read from the API response"""
        organization_service = self._get_service()
        mock_org = MagicMock()
        mock_org.login = "test-org"
        mock_org._requester.requestJsonAndCheck.return_value = (
            {},
            {"default_workflow_permissions": "read"},
        )

        assert (
            organization_service._get_actions_workflow_permissions(mock_org)[0]
            == "read"
        ), "The organization default GITHUB_TOKEN permissions should be read from the Actions permissions endpoint"
        mock_org._requester.requestJsonAndCheck.assert_called_once_with(
            "GET",
            "/orgs/test-org/actions/permissions/workflow",
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )

    def test_can_approve_pull_request_reviews(self):
        """Test that the pull request approval setting is read from the same API response"""
        organization_service = self._get_service()
        mock_org = MagicMock()
        mock_org.login = "test-org"
        mock_org._requester.requestJsonAndCheck.return_value = (
            {},
            {
                "default_workflow_permissions": "write",
                "can_approve_pull_request_reviews": True,
            },
        )

        assert organization_service._get_actions_workflow_permissions(mock_org) == (
            "write",
            True,
        ), "Both Actions workflow permissions settings should come from a single request"
        assert (
            mock_org._requester.requestJsonAndCheck.call_count == 1
        ), "Both settings should be read without issuing a second request"

    def test_default_workflow_permissions_missing_field(self):
        """Test that a response without the permissions field yields no value"""
        organization_service = self._get_service()
        mock_org = MagicMock()
        mock_org.login = "test-org"
        mock_org._requester.requestJsonAndCheck.return_value = ({}, {})

        assert organization_service._get_actions_workflow_permissions(mock_org) == (
            None,
            None,
        ), "An unexpected response payload should not be reported as a permissions value"

    def test_default_workflow_permissions_unsupported_value(self):
        """Test that a value outside read/write is treated as unknown rather than a failure

        The endpoint documents only "read" and "write". Accepting any string meant a
        value such as "READ" or "none" reached the check and produced a FAIL finding,
        reporting a write-capable default the organization may not actually have.
        """
        organization_service = self._get_service()
        mock_org = MagicMock()
        mock_org.login = "test-org"
        mock_org._requester.requestJsonAndCheck.return_value = (
            {},
            {"default_workflow_permissions": "none"},
        )

        assert organization_service._get_actions_workflow_permissions(mock_org) == (
            None,
            None,
        ), "An unsupported permissions value should be left unknown instead of reported as write"

    def test_default_workflow_permissions_not_available(self):
        """Test that accounts without Actions permissions settings yield no value"""
        organization_service = self._get_service()
        mock_org = MagicMock()
        mock_org.login = "test-user"
        mock_org._requester.requestJsonAndCheck.side_effect = GithubException(
            404, "Not Found", None
        )

        assert organization_service._get_actions_workflow_permissions(mock_org) == (
            None,
            None,
        ), "Accounts without Actions permissions settings should not produce a value"

    def test_default_workflow_permissions_access_denied(self):
        """Test that a token without organization administration access yields no value"""
        organization_service = self._get_service()
        mock_org = MagicMock()
        mock_org.login = "test-org"
        mock_org._requester.requestJsonAndCheck.side_effect = GithubException(
            403, "Forbidden", None
        )

        with patch(
            "prowler.providers.github.services.organization.organization_service.logger"
        ) as mock_logger:
            assert organization_service._get_actions_workflow_permissions(mock_org) == (
                None,
                None,
            ), "Insufficient permissions should not produce a value"
            mock_logger.warning.assert_called()

    def test_default_workflow_permissions_rate_limit(self):
        """Test that rate limit errors are propagated instead of being reported as unavailable"""
        organization_service = self._get_service()
        mock_org = MagicMock()
        mock_org.login = "test-org"
        mock_org._requester.requestJsonAndCheck.side_effect = (
            RateLimitExceededException(403, "Rate limit exceeded", None)
        )

        with raises(RateLimitExceededException):
            organization_service._get_actions_workflow_permissions(mock_org)


class Test_Organization_App_Installations:
    """A GitHub App has one client per installation; each account is read by its own."""

    def _org(self, org_id, login, member_view=True):
        org = MagicMock()
        org.id = org_id
        org.login = login
        org.two_factor_requirement_enabled = True if member_view else None
        org.default_repository_permission = "read" if member_view else None
        org.members_can_delete_repositories = False if member_view else None
        return org

    def _provider(self, installations, organizations):
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = organizations
        provider.identity = GithubAppIdentityInfo(
            app_id="1", app_name="app", installations=installations
        )
        return provider

    def _service(self, provider, clients, installation_clients):
        organization_service = Organization.__new__(Organization)
        organization_service.clients = clients
        organization_service.installation_clients = installation_clients
        organization_service.provider = provider
        return organization_service

    @pytest.mark.parametrize("reverse", [False, True])
    def test_scoped_organization_is_read_only_by_its_own_installation(self, reverse):
        """The public view of another installation must not replace the full record"""
        client_a, client_b = MagicMock(), MagicMock()
        client_a.get_organization.return_value = self._org(1, "org-a")
        client_b.get_organization.return_value = self._org(
            1, "org-a", member_view=False
        )
        clients = [client_b, client_a] if reverse else [client_a, client_b]
        organization_service = self._service(
            self._provider(["org-a", "org-b"], ["org-a"]),
            clients,
            {"org-a": client_a, "org-b": client_b},
        )

        orgs = organization_service._list_organizations()

        assert orgs[1].mfa_required is True
        assert orgs[1].base_permission == "read"
        assert orgs[1].members_can_delete_repositories is False
        client_a.get_organization.assert_called_once_with("org-a")
        client_b.get_organization.assert_not_called()

    def test_unscoped_app_lists_the_installed_organizations(self):
        """An unscoped scan reads each installation, not every organization on GitHub"""
        client_a, client_b = MagicMock(), MagicMock()
        client_a.get_organization.return_value = self._org(1, "org-a")
        client_b.get_organization.return_value = self._org(2, "org-b")
        organization_service = self._service(
            self._provider(["org-a", "org-b"], []),
            [client_a, client_b],
            {"org-a": client_a, "org-b": client_b},
        )

        orgs = organization_service._list_organizations()

        assert {org.name for org in orgs.values()} == {"org-a", "org-b"}
        client_a.get_organization.assert_called_once_with("org-a")
        client_b.get_organization.assert_called_once_with("org-b")
        client_a.get_organizations.assert_not_called()
        client_b.get_organizations.assert_not_called()

    def test_organization_name_matches_installation_case_insensitively(self):
        client_a, client_b = MagicMock(), MagicMock()
        client_a.get_organization.return_value = self._org(1, "org-a")
        organization_service = self._service(
            self._provider(["org-a", "org-b"], ["Org-A"]),
            [client_b, client_a],
            {"org-a": client_a, "org-b": client_b},
        )

        orgs = organization_service._list_organizations()

        assert orgs[1].mfa_required is True
        client_a.get_organization.assert_called_once_with("Org-A")
        client_b.get_organization.assert_not_called()

    def _personal_account_clients(self):
        client_a, client_b = MagicMock(), MagicMock()
        client_a.get_organization.return_value = self._org(1, "org-a")
        client_b.get_organization.side_effect = UnknownObjectException(
            404, "Not Found", None
        )
        user = MagicMock()
        user.id = 100
        user.login = "user-b"
        client_b.get_user.return_value = user
        return client_a, client_b

    def test_scoped_personal_account_is_read_by_its_own_installation(self):
        client_a, client_b = self._personal_account_clients()
        organization_service = self._service(
            self._provider(["org-a", "user-b"], ["user-b"]),
            [client_a, client_b],
            {"org-a": client_a, "user-b": client_b},
        )

        orgs = organization_service._list_organizations()

        assert list(orgs) == [100]
        assert orgs[100].name == "user-b"
        client_b.get_organization.assert_called_once_with("user-b")
        client_b.get_user.assert_called_once_with("user-b")
        client_a.get_organization.assert_not_called()
        client_a.get_user.assert_not_called()

    def test_unscoped_app_skips_personal_account_installations(self):
        """Unscoped scans list organizations only, as they do for a token"""
        client_a, client_b = self._personal_account_clients()
        organization_service = self._service(
            self._provider(["org-a", "user-b"], []),
            [client_a, client_b],
            {"org-a": client_a, "user-b": client_b},
        )

        orgs = organization_service._list_organizations()

        assert list(orgs) == [1]
        client_a.get_organization.assert_called_once_with("org-a")
        client_b.get_organization.assert_called_once_with("user-b")
        client_b.get_user.assert_not_called()

    def test_organization_without_installation_is_read_once(self):
        client_a, client_b = MagicMock(), MagicMock()
        public_view = self._org(3, "other-org", member_view=False)
        client_a.get_organization.return_value = public_view
        client_b.get_organization.return_value = public_view
        organization_service = self._service(
            self._provider(["org-a", "org-b"], ["other-org"]),
            [client_a, client_b],
            {"org-a": client_a, "org-b": client_b},
        )

        with patch("prowler.providers.github.lib.service.service.logger") as logger:
            orgs = organization_service._list_organizations()

        assert orgs[3].name == "other-org"
        client_a.get_organization.assert_called_once_with("other-org")
        client_b.get_organization.assert_not_called()
        assert "no active installation on 'other-org'" in str(logger.warning.call_args)

    def test_unscoped_app_keeps_going_when_an_installation_fails(self):
        client_a, client_b = MagicMock(), MagicMock()
        client_a.get_organization.side_effect = GithubException(403, "Forbidden", None)
        client_b.get_organization.return_value = self._org(2, "org-b")
        organization_service = self._service(
            self._provider(["org-a", "org-b"], []),
            [client_a, client_b],
            {"org-a": client_a, "org-b": client_b},
        )

        orgs = organization_service._list_organizations()

        assert list(orgs) == [2]
        client_a.get_organization.assert_called_once_with("org-a")
        client_b.get_organization.assert_called_once_with("org-b")

    def test_unscoped_app_propagates_rate_limit(self):
        client_a = MagicMock()
        client_a.get_organization.side_effect = RateLimitExceededException(
            429, "Rate limit exceeded", None
        )
        organization_service = self._service(
            self._provider(["org-a"], []), [client_a], {"org-a": client_a}
        )

        with raises(RateLimitExceededException):
            organization_service._list_organizations()

        client_a.get_organization.assert_called_once_with("org-a")

    @pytest.mark.parametrize("organizations", [["org-a"], []])
    def test_app_without_active_installations_lists_nothing(self, organizations):
        """With every installation suspended there is no client to read through"""
        organization_service = self._service(
            self._provider(["org-a"], organizations), [], {}
        )

        with patch("prowler.lib.logger.logger.error") as log_error:
            orgs = organization_service._list_organizations()

        assert orgs == {}
        log_error.assert_not_called()
