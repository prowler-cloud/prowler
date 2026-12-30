from unittest.mock import MagicMock, patch

from prowler.providers.github.lib.service.service import GithubService
from prowler.providers.github.models import GithubSession
from tests.providers.github.github_fixtures import (
    APP_ID,
    APP_KEY,
    set_mocked_github_provider,
)


def _installation(login, suspended_at=None):
    installation = MagicMock()
    installation.raw_data = {
        "account": {"login": login},
        "suspended_at": suspended_at,
    }
    return installation


class Test_GithubService_Clients:
    def test_token_session_has_one_client_and_no_installations(self):
        service = GithubService("test", set_mocked_github_provider())

        assert len(service.clients) == 1
        assert service.installation_clients == {}

    def test_app_session_records_the_account_of_each_installation(self):
        installation_a = _installation("Org-A")
        installation_b = _installation("org-b")
        client_a = installation_a.get_github_for_installation.return_value
        client_b = installation_b.get_github_for_installation.return_value
        provider = set_mocked_github_provider(
            credentials=GithubSession(token="", id=APP_ID, key=APP_KEY)
        )

        with patch(
            "prowler.providers.github.lib.service.service.GithubIntegration"
        ) as mock_integration:
            mock_integration.return_value.get_installations.return_value = [
                installation_a,
                installation_b,
            ]
            service = GithubService("test", provider)

        assert service.clients == [client_a, client_b]
        assert service.installation_clients == {"org-a": client_a, "org-b": client_b}

    def test_app_session_skips_suspended_installations(self):
        """GitHub lists a suspended installation but refuses its token requests"""
        suspended = _installation("org-a", suspended_at="2026-01-01T00:00:00Z")
        active = _installation("org-b")
        active_client = active.get_github_for_installation.return_value
        provider = set_mocked_github_provider(
            credentials=GithubSession(token="", id=APP_ID, key=APP_KEY)
        )

        with patch(
            "prowler.providers.github.lib.service.service.GithubIntegration"
        ) as mock_integration:
            mock_integration.return_value.get_installations.return_value = [
                suspended,
                active,
            ]
            service = GithubService("test", provider)

        assert service.clients == [active_client]
        assert service._get_client_for_owner("org-a") is active_client
        assert service._get_client_for_owner("other-org") is active_client


class Test_GithubService_Client_For_Owner:
    def _service(self, clients, installation_clients=None):
        service = GithubService.__new__(GithubService)
        service.clients = clients
        if installation_clients is not None:
            service.installation_clients = installation_clients
        return service

    def test_token_client_reads_every_owner(self):
        client = MagicMock()
        service = self._service([client])

        assert service._get_client_for_owner("any-owner") is client

    def test_owner_is_read_through_its_own_installation(self):
        client_a, client_b = MagicMock(), MagicMock()
        service = self._service(
            [client_a, client_b], {"org-a": client_a, "org-b": client_b}
        )

        assert service._get_client_for_owner("org-b") is client_b

    def test_owner_login_is_case_insensitive(self):
        client_a, client_b = MagicMock(), MagicMock()
        service = self._service(
            [client_a, client_b], {"org-a": client_a, "org-b": client_b}
        )

        assert service._get_client_for_owner("Org-B") is client_b

    def test_owner_without_installation_warns_and_uses_one_client(self):
        client_a, client_b = MagicMock(), MagicMock()
        service = self._service(
            [client_a, client_b], {"org-a": client_a, "org-b": client_b}
        )

        with patch("prowler.providers.github.lib.service.service.logger") as logger:
            client = service._get_client_for_owner("other-org")

        assert client is client_a
        logger.warning.assert_called_once()
        assert "no active installation on 'other-org'" in str(logger.warning.call_args)

    def test_no_clients_returns_none(self):
        assert self._service([])._get_client_for_owner("any-owner") is None
