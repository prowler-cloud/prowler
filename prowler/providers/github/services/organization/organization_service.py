from typing import Optional, Tuple

import github
from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.github.lib.service.service import GithubService
from prowler.providers.github.models import GithubAppIdentityInfo


class Organization(GithubService):
    def __init__(self, provider):
        super().__init__(__class__.__name__, provider)
        self.organizations = self._list_organizations()

    def _list_organizations(self):
        """
        List organizations based on provider scoping configuration.

        Scoping behavior:
        - No scoping: Returns all organizations for authenticated user, or the
          organizations a GitHub App is installed in
        - Organization scoping: Returns only specified organizations
          Example: --organization org1 org2
        - Repository + Organization scoping: Returns specified organizations + repository owners
          Example: --repository owner1/repo1 --organization org2
        - Repository only: Returns empty (no organization checks)
          Example: --repository owner1/repo1

        Returns:
            dict: Dictionary of organization ID to Org objects

        Raises:
            github.GithubException: When GitHub API access fails
            github.RateLimitExceededException: When API rate limits are exceeded
        """
        logger.info("Organization - Listing Organizations...")
        organizations = {}
        org_names_to_check = set()

        try:
            if self.provider.organizations:
                org_names_to_check.update(self.provider.organizations)

            # If repositories are specified without organizations, don't perform organization checks
            # Only add repository owners to organization checks if organizations are also specified
            if getattr(self.provider, "repositories", None) and getattr(
                self.provider, "organizations", None
            ):
                for repo_name in self.provider.repositories:
                    if "/" in repo_name:
                        owner_name = repo_name.split("/")[0]
                        org_names_to_check.add(owner_name)
                        logger.info(
                            f"Adding owner '{owner_name}' from repository '{repo_name}' to organization check list"
                        )

            # If specific organizations/owners are specified, check them directly
            if org_names_to_check:
                for org_name in org_names_to_check:
                    client = self._get_client_for_owner(org_name)
                    if not client:
                        continue
                    try:
                        try:
                            org = client.get_organization(org_name)
                            self._process_organization(org, organizations)
                        except github.RateLimitExceededException:
                            # Rate limits are transient and must not be mistaken
                            # for a missing organization or a permissions gap
                            raise
                        except github.GithubException as org_error:
                            # If organization fails, try as a user (personal account)
                            if "404" in str(org_error):
                                logger.info(
                                    f"'{org_name}' not found as organization, trying as user..."
                                )
                                try:
                                    user = client.get_user(org_name)
                                    # Create a pseudo-organization for the user
                                    organizations[user.id] = Org(
                                        id=user.id,
                                        name=user.login,
                                        mfa_required=None,  # Users don't have MFA requirements like orgs
                                        members_can_delete_repositories=None,
                                        is_verified=None,
                                    )
                                    logger.info(
                                        f"Added user '{user.login}' as organization for checks"
                                    )
                                except github.GithubException as user_error:
                                    if "404" in str(user_error):
                                        logger.warning(
                                            f"'{org_name}' not found as organization or user"
                                        )
                                    elif "403" in str(user_error):
                                        logger.warning(
                                            f"Access denied to '{org_name}' - insufficient permissions"
                                        )
                                    else:
                                        logger.warning(
                                            f"GitHub API error accessing '{org_name}' as user: {user_error}"
                                        )
                                except Exception as user_error:
                                    logger.error(
                                        f"{user_error.__class__.__name__}[{user_error.__traceback__.tb_lineno}]: {user_error}"
                                    )
                            elif "403" in str(org_error):
                                logger.warning(
                                    f"Access denied to organization '{org_name}' - insufficient permissions"
                                )
                            else:
                                logger.error(
                                    f"GitHub API error accessing organization '{org_name}': {org_error}"
                                )
                    except github.RateLimitExceededException as error:
                        logger.error(
                            f"Rate limit exceeded while processing organization '{org_name}': {error}"
                        )
                        raise  # Re-raise rate limit errors as they need special handling
                    except Exception as error:
                        logger.error(
                            f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                        )
            elif not getattr(self.provider, "repositories", None):
                # Default behavior: get all organizations the user is a member of
                # Only when no repositories are specified
                if isinstance(self.provider.identity, GithubAppIdentityInfo):
                    # GitHub App: use the organizations it is installed in
                    for org_name in self.provider.identity.installations:
                        client = self._get_client_for_owner(org_name)
                        if not client:
                            continue
                        try:
                            org = client.get_organization(org_name)
                            self._process_organization(org, organizations)
                        except github.UnknownObjectException:
                            logger.info(
                                f"'{org_name}' is not an organization, skipping organization checks"
                            )
                        except Exception as error:
                            self._handle_github_api_error(
                                error,
                                "accessing organization",
                                org_name,
                                reraise_rate_limit=True,
                            )
                else:
                    # Default (personal access/OAuth): use user organizations
                    for client in self.clients:
                        orgs = client.get_user().get_orgs()
                        for org in orgs:
                            self._process_organization(org, organizations)

        except github.RateLimitExceededException as error:
            logger.error(f"GitHub API rate limit exceeded: {error}")
            raise  # Re-raise rate limit errors as they need special handling
        except github.GithubException as error:
            logger.error(f"GitHub API error while listing organizations: {error}")
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return organizations

    def _process_organization(self, org, organizations):
        """Process a single organization and extract its information."""
        try:
            require_mfa = org.two_factor_requirement_enabled
        except Exception as error:
            require_mfa = None
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        repo_creation_settings = {
            "members_can_create_repositories": None,
            "members_can_create_public_repositories": None,
            "members_can_create_private_repositories": None,
            "members_can_create_internal_repositories": None,
            "members_allowed_repository_creation_type": None,
        }

        def _extract_flag(attribute: str, expected_type: type):
            """Return attribute value if it matches expected type and is not a mock placeholder."""
            try:
                value = getattr(org, attribute, None)
                if hasattr(value, "_mock_parent"):
                    return None
                if expected_type is bool and isinstance(value, bool):
                    return value
                if expected_type is str and isinstance(value, str):
                    return value
                return None
            except Exception as error:
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
                return None

        repo_creation_settings["members_can_create_repositories"] = _extract_flag(
            "members_can_create_repositories", bool
        )
        repo_creation_settings["members_can_create_public_repositories"] = (
            _extract_flag("members_can_create_public_repositories", bool)
        )
        repo_creation_settings["members_can_create_private_repositories"] = (
            _extract_flag("members_can_create_private_repositories", bool)
        )
        repo_creation_settings["members_can_create_internal_repositories"] = (
            _extract_flag("members_can_create_internal_repositories", bool)
        )
        repo_creation_settings["members_allowed_repository_creation_type"] = (
            _extract_flag("members_allowed_repository_creation_type", str)
        )
        members_can_delete_repositories = _extract_flag(
            "members_can_delete_repositories", bool
        )

        base_permission_raw = _extract_flag("default_repository_permission", str)
        base_permission = (
            base_permission_raw.lower()
            if isinstance(base_permission_raw, str)
            else None
        )
        is_verified = _extract_flag("is_verified", bool)
        (
            default_workflow_permissions,
            can_approve_pull_request_reviews,
        ) = self._get_actions_workflow_permissions(org)
        organizations[org.id] = Org(
            id=org.id,
            name=org.login,
            mfa_required=require_mfa,
            members_can_delete_repositories=members_can_delete_repositories,
            members_can_create_repositories=repo_creation_settings[
                "members_can_create_repositories"
            ],
            members_can_create_public_repositories=repo_creation_settings[
                "members_can_create_public_repositories"
            ],
            members_can_create_private_repositories=repo_creation_settings[
                "members_can_create_private_repositories"
            ],
            members_can_create_internal_repositories=repo_creation_settings[
                "members_can_create_internal_repositories"
            ],
            members_allowed_repository_creation_type=repo_creation_settings[
                "members_allowed_repository_creation_type"
            ],
            base_permission=base_permission,
            is_verified=is_verified,
            default_workflow_permissions=default_workflow_permissions,
            can_approve_pull_request_reviews=can_approve_pull_request_reviews,
        )

    def _get_actions_workflow_permissions(
        self, org
    ) -> Tuple[Optional[str], Optional[bool]]:
        """Fetch the Actions workflow permissions settings of the organization.

        The API returns a response in the format:
        {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": false
        }

        Args:
            org: PyGithub Organization object.

        Returns:
            Tuple[Optional[str], Optional[bool]]: The default GITHUB_TOKEN permissions
                ("read" or "write") and whether workflows can approve pull requests.
                Each value is None when it cannot be read.

        Raises:
            github.RateLimitExceededException: When API rate limits are exceeded
        """
        default_workflow_permissions = None
        can_approve_pull_request_reviews = None
        try:
            _, response = org._requester.requestJsonAndCheck(  # type: ignore[attr-defined]
                "GET",
                f"/orgs/{org.login}/actions/permissions/workflow",
                headers={
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
            if isinstance(response, dict):
                permissions = response.get("default_workflow_permissions")
                if permissions in ("read", "write"):
                    default_workflow_permissions = permissions
                can_approve = response.get("can_approve_pull_request_reviews")
                if isinstance(can_approve, bool):
                    can_approve_pull_request_reviews = can_approve
        except github.RateLimitExceededException as error:
            logger.error(f"GitHub API rate limit exceeded: {error}")
            raise  # Re-raise rate limit errors as they need special handling
        except github.GithubException as error:
            status_code = getattr(error, "status", None)
            if status_code == 404:
                logger.info(
                    f"'{org.login}': Actions workflow permissions endpoint not available for this account."
                )
            elif status_code == 403:
                logger.warning(
                    f"Access denied reading Actions workflow permissions for '{org.login}' - insufficient permissions"
                )
            else:
                logger.error(
                    f"GitHub API error reading Actions workflow permissions for '{org.login}': {error}"
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return default_workflow_permissions, can_approve_pull_request_reviews


class Org(BaseModel):
    """Model for Github Organization"""

    id: int
    name: str
    mfa_required: Optional[bool] = False
    members_can_delete_repositories: Optional[bool] = None
    members_can_create_repositories: Optional[bool] = None
    members_can_create_public_repositories: Optional[bool] = None
    members_can_create_private_repositories: Optional[bool] = None
    members_can_create_internal_repositories: Optional[bool] = None
    members_allowed_repository_creation_type: Optional[str] = None
    base_permission: Optional[str] = None
    is_verified: Optional[bool] = None
    default_workflow_permissions: Optional[str] = None
    can_approve_pull_request_reviews: Optional[bool] = None
