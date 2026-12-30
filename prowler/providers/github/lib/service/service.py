import github
from github import Auth, Github, GithubIntegration
from github.GithubRetry import GithubRetry

from prowler.lib.logger import logger
from prowler.providers.github.github_provider import GithubProvider


class GithubService:
    # GitHub App clients keyed by the lower-cased login of the installation account
    installation_clients: dict = {}

    def __init__(
        self,
        service: str,
        provider: GithubProvider,
    ):
        self.provider = provider
        self.clients = self.__set_clients__(
            provider.session,
        )

        self.audit_config = provider.audit_config
        self.fixer_config = provider.fixer_config

    def __set_clients__(self, session):
        clients = []
        self.installation_clients = {}
        try:
            retry_config = GithubRetry(total=3)
            if session.token:
                auth = Auth.Token(session.token)
                clients = [Github(auth=auth, retry=retry_config)]

            elif session.key and session.id:
                auth = Auth.AppAuth(
                    session.id,
                    session.key,
                )
                gi = GithubIntegration(auth=auth, retry=retry_config)

                for installation in gi.get_installations():
                    login = installation.raw_data.get("account", {}).get("login")
                    # GitHub refuses every request of a suspended installation
                    if installation.raw_data.get("suspended_at"):
                        logger.warning(
                            f"The GitHub App installation on '{login}' is suspended, skipping it."
                        )
                        continue
                    client = installation.get_github_for_installation()
                    clients.append(client)
                    if login:
                        self.installation_clients[login.lower()] = client

        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return clients

    def _get_client_for_owner(self, owner: str):
        """Return the client that reads the resources of an organization or user.

        A token has a single client. A GitHub App has one client per installation,
        and only the installation of an account can read its non-public settings.

        Args:
            owner: Login of the organization or user, case-insensitive.

        Returns:
            The client of the owner's installation, otherwise the first client, or
            None when there are no clients.
        """
        client = self.installation_clients.get(owner.lower())
        if client:
            return client
        if self.installation_clients:
            logger.warning(
                f"The GitHub App has no active installation on '{owner}': only its public data can be read."
            )
        return self.clients[0] if self.clients else None

    def _handle_github_api_error(
        self, error, context: str, item_name: str, reraise_rate_limit: bool = False
    ):
        """Centralized GitHub API error handling"""
        if isinstance(error, github.RateLimitExceededException):
            logger.error(f"Rate limit exceeded while {context} '{item_name}': {error}")
            if reraise_rate_limit:
                raise
        elif isinstance(error, github.GithubException):
            if "404" in str(error):
                logger.error(f"'{item_name}' not found or not accessible")
            elif "403" in str(error):
                logger.error(
                    f"Access denied to '{item_name}' - insufficient permissions"
                )
            else:
                logger.error(f"GitHub API error for '{item_name}': {error}")
        else:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_repositories_from_owner(self, client, name: str):
        """Get repositories from organization or user entity"""
        try:
            org = client.get_organization(name)
            return org.get_repos(), "organization"
        except github.GithubException as error:
            if "404" in str(error):
                logger.info(f"'{name}' not found as organization, trying as user...")
                try:
                    user = client.get_user(name)
                    return user.get_repos(), "user"
                except github.GithubException as user_error:
                    self._handle_github_api_error(
                        user_error, "accessing", f"{name} as user"
                    )
                    return [], "none"
                except Exception as user_error:
                    self._handle_github_api_error(
                        user_error, "accessing", f"{name} as user"
                    )
                    return [], "none"
            else:
                self._handle_github_api_error(error, "accessing organization", name)
                return [], "none"
        except Exception as error:
            self._handle_github_api_error(error, "accessing organization", name)
            return [], "none"
