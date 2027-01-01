import time
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
import requests
from github import GithubException, RateLimitExceededException
from pytest import raises

from prowler.providers.github.models import GithubAppIdentityInfo
from prowler.providers.github.services.repository.repository_service import (
    Branch,
    Repo,
    Repository,
    ruleset_pattern_matches,
)
from tests.providers.github.github_fixtures import set_mocked_github_provider


def mock_list_repositories(_):
    return {
        1: Repo(
            id=1,
            name="repo1",
            owner="account-name",
            full_name="account-name/repo1",
            immutable_releases_enabled=True,
            default_branch=Branch(
                name="main",
                protected=True,
                default_branch=True,
                require_pull_request=True,
                approval_count=2,
                required_linear_history=True,
                allow_force_pushes=True,
                branch_deletion=True,
                status_checks=True,
                enforce_admins=True,
                require_code_owner_reviews=True,
                require_signed_commits=True,
                conversation_resolution=True,
            ),
            private=False,
            securitymd=True,
            codeowners_exists=True,
            secret_scanning_enabled=True,
            archived=False,
            pushed_at=datetime.now(timezone.utc),
            delete_branch_on_merge=True,
            dependabot_alerts_enabled=True,
        ),
    }


@patch(
    "prowler.providers.github.services.repository.repository_service.Repository._list_repositories",
    new=mock_list_repositories,
)
class Test_Repository_Service:
    def test_get_client(self):
        repository_service = Repository(set_mocked_github_provider())
        assert repository_service.clients[0].__class__.__name__ == "Github"

    def test_get_service(self):
        repository_service = Repository(set_mocked_github_provider())
        assert repository_service.__class__.__name__ == "Repository"

    def test_list_repositories(self):
        repository_service = Repository(set_mocked_github_provider())
        assert len(repository_service.repositories) == 1
        assert repository_service.repositories[1].name == "repo1"
        assert repository_service.repositories[1].full_name == "account-name/repo1"
        assert repository_service.repositories[1].private is False
        assert repository_service.repositories[1].default_branch.name == "main"
        assert repository_service.repositories[1].securitymd
        assert repository_service.repositories[1].default_branch.required_linear_history
        assert repository_service.repositories[1].default_branch.require_pull_request
        assert repository_service.repositories[1].default_branch.allow_force_pushes
        assert repository_service.repositories[1].default_branch.branch_deletion
        assert repository_service.repositories[1].default_branch.status_checks
        assert repository_service.repositories[1].default_branch.enforce_admins
        assert repository_service.repositories[1].delete_branch_on_merge
        assert repository_service.repositories[1].default_branch.conversation_resolution
        assert repository_service.repositories[1].default_branch.approval_count == 2
        assert repository_service.repositories[1].codeowners_exists is True
        assert (
            repository_service.repositories[1].default_branch.require_code_owner_reviews
            is True
        )
        assert repository_service.repositories[1].secret_scanning_enabled is True
        assert (
            repository_service.repositories[1].default_branch.require_signed_commits
            is True
        )
        assert repository_service.repositories[1].archived is False
        assert repository_service.repositories[1].pushed_at is not None
        assert repository_service.repositories[1].immutable_releases_enabled is True


class Test_Repository_FileExists:
    def setup_method(self):
        self.repository = Repository(set_mocked_github_provider())
        self.mock_repo = MagicMock()

    def test_file_exists_returns_true(self):
        self.mock_repo.get_contents.return_value = object()
        assert self.repository._file_exists(self.mock_repo, "somefile.txt") is True

    def test_file_not_found_returns_false(self):
        self.mock_repo.get_contents.side_effect = Exception("404 Not Found")
        assert self.repository._file_exists(self.mock_repo, "nofile.txt") is False

    def test_directory_returns_false(self):
        self.mock_repo.get_contents.return_value = [object()]
        assert self.repository._file_exists(self.mock_repo, "somedir") is False

    def test_other_error_returns_none_and_logs(self):
        self.mock_repo.get_contents.side_effect = Exception("Some other error")
        with patch(
            "prowler.providers.github.services.repository.repository_service.logger"
        ) as mock_logger:
            assert self.repository._file_exists(self.mock_repo, "errorfile.txt") is None
            assert mock_logger.error.called

    def test_rate_limit_is_not_swallowed(self):
        self.mock_repo.get_contents.side_effect = RateLimitExceededException(
            403, "rate limit", None
        )
        with raises(RateLimitExceededException):
            self.repository._file_exists(self.mock_repo, "somefile.txt")


class Test_Repository_HasSecurityPolicy:
    """Security policy detection relies on GitHub and falls back to SECURITY.md lookups."""

    def setup_method(self):
        self.repository = Repository(set_mocked_github_provider())
        self.mock_repo = MagicMock()
        self.mock_repo.owner.login = "owner1"
        self.mock_repo.name = "repo1"

    def _set_github_answer(self, is_security_policy_enabled):
        """Make GitHub report the given security policy status for the repository."""
        self.mock_repo.requester.graphql_query.return_value = (
            {},
            {
                "data": {
                    "repository": {
                        "isSecurityPolicyEnabled": is_security_policy_enabled
                    }
                }
            },
        )

    def _set_files(self, contents):
        """Answer file lookups from ``contents`` (path -> True or exception), 404 otherwise."""

        def get_contents(path):
            answer = contents.get(path, Exception("404 Not Found"))
            if isinstance(answer, Exception):
                raise answer
            return object()

        self.mock_repo.get_contents.side_effect = get_contents

    def test_policy_reported_by_github(self):
        """A policy GitHub reports is found without looking for files."""
        self._set_github_answer(True)
        assert self.repository._has_security_policy(self.mock_repo) is True
        self.mock_repo.requester.graphql_query.assert_called_once()
        assert self.mock_repo.requester.graphql_query.call_args.args[1] == {
            "owner": "owner1",
            "name": "repo1",
        }
        self.mock_repo.get_contents.assert_not_called()

    def test_no_policy_reported_by_github(self):
        """A missing policy reported by GitHub is trusted without looking for files."""
        self._set_github_answer(False)
        assert self.repository._has_security_policy(self.mock_repo) is False
        self.mock_repo.get_contents.assert_not_called()

    @pytest.mark.parametrize(
        "path", ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"]
    )
    def test_fallback_finds_file_in_supported_location(self, path):
        """When GitHub cannot answer, SECURITY.md is found in any supported folder."""
        self.mock_repo.requester.graphql_query.side_effect = GithubException(
            502, "Bad Gateway", None
        )
        self._set_files({path: True})
        assert self.repository._has_security_policy(self.mock_repo) is True

    def test_fallback_on_unexpected_answer(self):
        """An answer without a boolean status falls back to the file lookup."""
        self._set_github_answer(None)
        self._set_files({".github/SECURITY.md": True})
        assert self.repository._has_security_policy(self.mock_repo) is True

    def test_fallback_file_missing_everywhere(self):
        """When GitHub cannot answer and no SECURITY.md exists, the status is unknown."""
        self.mock_repo.requester.graphql_query.side_effect = GithubException(
            502, "Bad Gateway", None
        )
        self._set_files({})
        assert self.repository._has_security_policy(self.mock_repo) is None

    def test_fallback_unknown_when_a_location_cannot_be_read(self):
        """An unreadable location with no SECURITY.md found leaves the status unknown."""
        self.mock_repo.requester.graphql_query.side_effect = GithubException(
            502, "Bad Gateway", None
        )
        self._set_files({".github/SECURITY.md": Exception("500 Server Error")})
        assert self.repository._has_security_policy(self.mock_repo) is None

    def test_fallback_found_despite_unreadable_location(self):
        """A SECURITY.md found in one folder wins over an unreadable one."""
        self.mock_repo.requester.graphql_query.side_effect = GithubException(
            502, "Bad Gateway", None
        )
        self._set_files(
            {
                ".github/SECURITY.md": Exception("500 Server Error"),
                "docs/SECURITY.md": True,
            }
        )
        assert self.repository._has_security_policy(self.mock_repo) is True

    @pytest.mark.parametrize(
        "error",
        [
            GithubException(
                400,
                {
                    "errors": [
                        {
                            "type": "RATE_LIMITED",
                            "message": "API rate limit exceeded for user ID 1.",
                        }
                    ]
                },
                {},
            ),
            GithubException(
                400,
                {
                    "errors": [
                        {
                            "type": "RATE_LIMIT",
                            "message": "API rate limit already exceeded for user ID 1.",
                        }
                    ]
                },
                {},
            ),
            GithubException(
                400,
                {
                    "errors": [
                        {
                            "message": "You have exceeded a secondary rate limit. Please wait a few minutes before you try again."
                        }
                    ]
                },
                {},
            ),
            GithubException(
                400,
                {
                    "errors": [
                        {
                            "type": "FORBIDDEN",
                            "message": "Resource not accessible by integration",
                        }
                    ]
                },
                {},
            ),
            RateLimitExceededException(403, "rate limit", None),
        ],
        ids=[
            "rate_limited",
            "rate_limit",
            "secondary_rate_limit",
            "forbidden",
            "http_403_rate_limit",
        ],
    )
    def test_fallback_on_graphql_error(self, error):
        """Any GraphQL error, rate limits included, falls back to the file lookup."""
        self.mock_repo.requester.graphql_query.side_effect = error
        self._set_files({".github/SECURITY.md": True})
        assert self.repository._has_security_policy(self.mock_repo) is True
        self._set_files({})
        assert self.repository._has_security_policy(self.mock_repo) is None

    def test_fallback_rate_limit_is_not_swallowed(self):
        """A rate limit while looking for SECURITY.md is raised instead of ignored."""
        self.mock_repo.requester.graphql_query.side_effect = GithubException(
            502, "Bad Gateway", None
        )
        self._set_files(
            {"SECURITY.md": RateLimitExceededException(403, "rate limit", None)}
        )
        with raises(RateLimitExceededException):
            self.repository._has_security_policy(self.mock_repo)

    def test_process_repository_stores_security_policy(self):
        """The detected security policy status ends up in the repository model."""
        self._set_github_answer(True)
        self.mock_repo.id = 1
        self.mock_repo.full_name = "owner1/repo1"
        self.mock_repo.default_branch = "main"
        self.mock_repo.private = False
        self.mock_repo.archived = False
        self.mock_repo.pushed_at = datetime.now(timezone.utc)
        self.mock_repo.delete_branch_on_merge = False
        self.mock_repo.security_and_analysis = None
        self.mock_repo.get_branch.side_effect = Exception("404 Not Found")
        self.mock_repo.get_dependabot_alerts.side_effect = Exception("404 Not Found")
        self._set_files({})
        repos = {}
        self.repository._process_repository(self.mock_repo, repos)
        assert repos[1].securitymd is True


class Test_Repository_GraphQL:
    def setup_method(self):
        self.mock_repo1 = MagicMock()
        self.mock_repo1.id = 1
        self.mock_repo1.name = "repo1"
        self.mock_repo1.owner.login = "owner1"
        self.mock_repo1.full_name = "owner1/repo1"
        self.mock_repo1.default_branch = "main"
        self.mock_repo1.private = False
        self.mock_repo1.archived = False
        self.mock_repo1.pushed_at = datetime.now(timezone.utc)
        self.mock_repo1.delete_branch_on_merge = False
        self.mock_repo1.security_and_analysis = None
        self.mock_repo1.get_contents.side_effect = [None, None, None]
        self.mock_repo1.get_branch.side_effect = Exception("404 Not Found")
        self.mock_repo1.get_dependabot_alerts.side_effect = Exception("403 Forbidden")

    def test_no_scoping_uses_graphql(self):
        """Test that no scoping triggers the GraphQL discovery method successfully"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []

        with patch.object(Repository, "__init__", lambda *_: None):
            repository_service = Repository(provider)
            mock_client = MagicMock()
            repository_service.clients = [mock_client]
            repository_service.provider = provider

            with patch.object(
                repository_service,
                "_get_accessible_repos_graphql",
                return_value=["owner1/repo1"],
            ) as mock_graphql_call:
                mock_client.get_repo.return_value = self.mock_repo1

                repos = repository_service._list_repositories()

                assert len(repos) == 1
                assert 1 in repos
                assert repos[1].name == "repo1"
                assert repos[1].secret_scanning_enabled is None

                mock_graphql_call.assert_called_once()
                mock_client.get_repo.assert_called_once_with("owner1/repo1")

    @pytest.mark.parametrize(
        ("status", "expected"), [("enabled", True), ("disabled", False)]
    )
    def test_secret_scanning_status(self, status, expected):
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []
        self.mock_repo1.security_and_analysis = MagicMock()
        self.mock_repo1.security_and_analysis.secret_scanning.status = status

        with patch.object(Repository, "__init__", lambda *_: None):
            repository_service = Repository(provider)
            mock_client = MagicMock()
            repository_service.clients = [mock_client]
            repository_service.provider = provider

            with patch.object(
                repository_service,
                "_get_accessible_repos_graphql",
                return_value=["owner1/repo1"],
            ):
                mock_client.get_repo.return_value = self.mock_repo1

                repos = repository_service._list_repositories()

                assert repos[1].secret_scanning_enabled is expected

    def test_graphql_call_api_error(self):
        """Test that an error during the GraphQL call is handled gracefully"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []

        with patch.object(Repository, "__init__", lambda *_: None):
            repository_service = Repository(provider)
            repository_service.clients = [MagicMock()]
            repository_service.provider = provider

            with patch(
                "requests.post",
                side_effect=requests.exceptions.RequestException("API Error"),
            ):
                with patch(
                    "prowler.providers.github.services.repository.repository_service.logger"
                ) as mock_logger:

                    repos = repository_service._list_repositories()

                    assert len(repos) == 0
                    mock_logger.error.assert_called_once()

                    log_output = str(mock_logger.error.call_args)
                    assert "RequestException" in log_output
                    assert "API Error" in log_output

    def test_graphql_returns_empty_list(self):
        """Test the case where GraphQL returns no repositories"""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []

        with patch.object(Repository, "__init__", lambda *_: None):
            repository_service = Repository(provider)
            repository_service.clients = [MagicMock()]
            repository_service.provider = provider

            with patch.object(
                repository_service, "_get_accessible_repos_graphql", return_value=[]
            ):
                with patch(
                    "prowler.providers.github.services.repository.repository_service.logger"
                ) as mock_logger:

                    repos = repository_service._list_repositories()

                    assert len(repos) == 0
                    mock_logger.warning.assert_called_with(
                        "Could not find any accessible repositories with the provided token."
                    )


class Test_Repository_Scoping:
    def setup_method(self):
        self.mock_repo1 = MagicMock()
        self.mock_repo1.id = 1
        self.mock_repo1.name = "repo1"
        self.mock_repo1.owner.login = "owner1"
        self.mock_repo1.full_name = "owner1/repo1"
        self.mock_repo1.default_branch = "main"
        self.mock_repo1.private = False
        self.mock_repo1.archived = False
        self.mock_repo1.pushed_at = datetime.now(timezone.utc)
        self.mock_repo1.delete_branch_on_merge = True
        self.mock_repo1.security_and_analysis = None
        self.mock_repo1.get_contents.side_effect = [None, None, None]
        self.mock_repo1.get_branch.side_effect = Exception("404 Not Found")
        self.mock_repo1.get_dependabot_alerts.side_effect = Exception("404 Not Found")

        self.mock_repo2 = MagicMock()
        self.mock_repo2.id = 2
        self.mock_repo2.name = "repo2"
        self.mock_repo2.owner.login = "owner2"
        self.mock_repo2.full_name = "owner2/repo2"
        self.mock_repo2.default_branch = "main"
        self.mock_repo2.private = False
        self.mock_repo2.archived = False
        self.mock_repo2.pushed_at = datetime.now(timezone.utc)
        self.mock_repo2.delete_branch_on_merge = True
        self.mock_repo2.security_and_analysis = None
        self.mock_repo2.get_contents.side_effect = [None, None, None]
        self.mock_repo2.get_branch.side_effect = Exception("404 Not Found")
        self.mock_repo2.get_dependabot_alerts.side_effect = Exception("404 Not Found")

    def test_qualified_repo_with_organization_skips_org_fetch(self):
        """Test that a fully qualified repo with --organization does not fetch all org repos"""
        provider = set_mocked_github_provider()
        provider.repositories = ["owner1/repo1"]
        provider.organizations = ["org2"]

        mock_client = MagicMock()
        mock_client.get_repo.return_value = self.mock_repo1

        with patch(
            "prowler.providers.github.services.repository.repository_service.GithubService.__init__"
        ):
            repository_service = Repository(provider)
            repository_service.clients = [mock_client]
            repository_service.provider = provider

            repos = repository_service._list_repositories()

            assert len(repos) == 1
            assert 1 in repos
            assert repos[1].name == "repo1"
            mock_client.get_repo.assert_called_once_with("owner1/repo1")
            mock_client.get_organization.assert_not_called()

    def test_unqualified_repo_qualified_with_organization(self):
        """Test that an unqualified repo name is qualified with the organization"""
        provider = set_mocked_github_provider()
        provider.repositories = ["repo1"]
        provider.organizations = ["owner1"]

        mock_client = MagicMock()
        mock_client.get_repo.return_value = self.mock_repo1

        with patch(
            "prowler.providers.github.services.repository.repository_service.GithubService.__init__"
        ):
            repository_service = Repository(provider)
            repository_service.clients = [mock_client]
            repository_service.provider = provider

            repos = repository_service._list_repositories()

            assert len(repos) == 1
            assert 1 in repos
            assert repos[1].name == "repo1"
            mock_client.get_repo.assert_called_once_with("owner1/repo1")

    def test_unqualified_repo_qualified_with_multiple_organizations(self):
        """Test that an unqualified repo is qualified with each organization"""
        provider = set_mocked_github_provider()
        provider.repositories = ["repo1"]
        provider.organizations = ["org1", "org2"]

        mock_client = MagicMock()
        mock_client.get_repo.side_effect = [self.mock_repo1, self.mock_repo2]

        with patch(
            "prowler.providers.github.services.repository.repository_service.GithubService.__init__"
        ):
            repository_service = Repository(provider)
            repository_service.clients = [mock_client]
            repository_service.provider = provider

            repos = repository_service._list_repositories()

            assert len(repos) == 2
            mock_client.get_repo.assert_any_call("org1/repo1")
            mock_client.get_repo.assert_any_call("org2/repo1")

    def test_unqualified_repo_without_organization_is_skipped(self):
        """Test that an unqualified repo without --organization is skipped with a warning"""
        provider = set_mocked_github_provider()
        provider.repositories = ["repo1"]
        provider.organizations = []

        mock_client = MagicMock()

        with patch(
            "prowler.providers.github.services.repository.repository_service.GithubService.__init__"
        ):
            repository_service = Repository(provider)
            repository_service.clients = [mock_client]
            repository_service.provider = provider

            with patch(
                "prowler.providers.github.services.repository.repository_service.logger"
            ) as mock_logger:
                repos = repository_service._list_repositories()

                assert len(repos) == 0
                mock_logger.warning.assert_called_with(
                    "Repository name 'repo1' should be in 'owner/repo-name' format. Skipping."
                )
                mock_client.get_repo.assert_not_called()

    def test_mixed_qualified_and_unqualified_repos_with_organization(self):
        """Test mix of qualified and unqualified repos with --organization"""
        provider = set_mocked_github_provider()
        provider.repositories = ["repo1", "owner2/repo2"]
        provider.organizations = ["org1"]

        mock_client = MagicMock()
        mock_client.get_repo.side_effect = [self.mock_repo1, self.mock_repo2]

        with patch(
            "prowler.providers.github.services.repository.repository_service.GithubService.__init__"
        ):
            repository_service = Repository(provider)
            repository_service.clients = [mock_client]
            repository_service.provider = provider

            repos = repository_service._list_repositories()

            assert len(repos) == 2
            mock_client.get_repo.assert_any_call("org1/repo1")
            mock_client.get_repo.assert_any_call("owner2/repo2")


class Test_Repository_Validation:
    def setup_method(self):
        self.repository = Repository(set_mocked_github_provider())

    def test_validate_repository_format_valid(self):
        """Test repository format validation with valid formats"""
        # Valid formats
        assert self.repository._validate_repository_format("owner/repo") is True
        assert self.repository._validate_repository_format("my-org/my-repo") is True
        assert (
            self.repository._validate_repository_format("user123/project_name") is True
        )
        assert self.repository._validate_repository_format("org/repo.name") is True

    def test_validate_repository_format_invalid(self):
        """Test repository format validation with invalid formats"""
        # Invalid formats
        assert self.repository._validate_repository_format("") is False
        assert self.repository._validate_repository_format("no-slash") is False
        assert self.repository._validate_repository_format("too/many/slashes") is False
        assert self.repository._validate_repository_format("/missing-owner") is False
        assert self.repository._validate_repository_format("missing-repo/") is False


class Test_Repository_ErrorHandling:
    def setup_method(self):
        self.mock_repo1 = MagicMock()
        self.mock_repo1.id = 1
        self.mock_repo1.name = "repo1"
        self.mock_repo1.owner.login = "owner1"
        self.mock_repo1.full_name = "owner1/repo1"
        self.mock_repo1.default_branch = "main"
        self.mock_repo1.private = False
        self.mock_repo1.archived = False
        self.mock_repo1.pushed_at = datetime.now(timezone.utc)
        self.mock_repo1.delete_branch_on_merge = True
        self.mock_repo1.security_and_analysis = None
        self.mock_repo1.get_contents.return_value = None
        self.mock_repo1.get_branch.side_effect = Exception("404 Not Found")
        self.mock_repo1.get_dependabot_alerts.side_effect = Exception("404 Not Found")

    def test_github_api_error_handling(self):
        """Test that GitHub API errors are handled properly"""
        provider = set_mocked_github_provider()
        provider.repositories = ["owner/repo1"]
        provider.organizations = []

        mock_client = MagicMock()
        mock_client.get_repo.side_effect = GithubException(403, "Forbidden", None)

        with patch(
            "prowler.providers.github.services.repository.repository_service.GithubService.__init__"
        ):
            repository_service = Repository(provider)
            repository_service.clients = [mock_client]
            repository_service.provider = provider

            with patch(
                "prowler.providers.github.lib.service.service.logger"
            ) as mock_logger:
                repos = repository_service._list_repositories()

                # Should be empty due to API error
                assert len(repos) == 0
                # Should log specific error message
                mock_logger.error.assert_called()
                # Check if Access denied message was logged
                log_messages = [str(call) for call in mock_logger.error.call_args_list]
                assert any("Access denied" in msg for msg in log_messages)

    def test_rate_limit_error_handling(self):
        """Test that rate limit errors propagate out of _list_repositories"""
        provider = set_mocked_github_provider()
        provider.repositories = ["owner/repo1"]
        provider.organizations = []

        mock_client = MagicMock()
        mock_client.get_repo.side_effect = RateLimitExceededException(
            429, "Rate limit exceeded", None
        )

        with patch(
            "prowler.providers.github.services.repository.repository_service.GithubService.__init__"
        ):
            repository_service = Repository(provider)
            repository_service.clients = [mock_client]
            repository_service.provider = provider

            # Rate limits are transient: the scan must abort rather than
            # continue with an incomplete repository set
            with pytest.raises(RateLimitExceededException):
                repository_service._list_repositories()


class Test_Ruleset_Pattern_Matches:
    @pytest.mark.parametrize(
        "pattern, ref, expected",
        [
            ("refs/heads/*", "refs/heads/main", True),
            ("refs/heads/*", "refs/heads/release/1.0", False),
            ("refs/heads/**/*", "refs/heads/main", True),
            ("refs/heads/**/*", "refs/heads/release/1.0", True),
            ("refs/heads/qa/*", "refs/heads/qa/foo", True),
            ("refs/heads/qa/*", "refs/heads/qa/foo/bar", False),
            ("refs/heads/qa/**/*", "refs/heads/qa/foo/bar/foobar/hello-world", True),
            ("refs/heads/qa**/**/*", "refs/heads/qa-1/x", True),
            ("refs/heads/release-[0-9]*", "refs/heads/release-1", True),
            ("refs/heads/release-[0-9]*", "refs/heads/release-x", False),
            ("refs/heads/v1.0", "refs/heads/v1x0", False),
            ("refs/heads/main", "refs/heads/main", True),
            ("refs/heads/[]a]", "refs/heads/a", False),
            ("refs/heads/release-[!-a]", "refs/heads/release-1", True),
            ("refs/heads/release-[!-a]", "refs/heads/release--", False),
            ("refs/heads/release-[0-9", "refs/heads/release-1", False),
        ],
    )
    def test_matches_like_github(self, pattern, ref, expected):
        assert ruleset_pattern_matches(pattern, ref) is expected

    def test_many_wildcards_do_not_backtrack_exponentially(self):
        pattern = "refs/heads/" + "*a" * 40 + "b"
        ref = "refs/heads/" + "a" * 80

        start = time.perf_counter()
        assert ruleset_pattern_matches(pattern, ref) is False
        assert time.perf_counter() - start < 1


class Test_Repository_BranchProtectionRulesets:
    def setup_method(self):
        self.repository_service = Repository.__new__(Repository)
        self.repository_service.provider = set_mocked_github_provider()
        self.repository_service.clients = []
        self.repository_service.audit_config = None
        self.repository_service.fixer_config = None

    def _build_repo(
        self,
        *,
        branch_protected: bool,
        dismiss_stale_reviews: bool = False,
        ruleset_details: list[dict] | None = None,
    ):
        repo = MagicMock()
        repo.id = 1
        repo.name = "repo1"
        repo.owner.login = "owner1"
        repo.full_name = "owner1/repo1"
        repo.default_branch = "main"
        repo.private = False
        repo.archived = False
        repo.pushed_at = datetime.now(timezone.utc)
        repo.delete_branch_on_merge = False
        repo.security_and_analysis = None
        repo.get_contents.side_effect = [None, None, None, None]
        repo.get_dependabot_alerts.side_effect = Exception(
            "403 Forbidden: Dependabot alerts are disabled for this repository."
        )

        branch = MagicMock()
        branch.protected = branch_protected
        branch.get_required_signatures.return_value = False

        protection = MagicMock()
        protection.required_linear_history = False
        protection.allow_force_pushes = False
        protection.allow_deletions = False
        protection.required_status_checks = None
        protection.enforce_admins = False
        protection.required_conversation_resolution = False

        if branch_protected:
            protection.required_pull_request_reviews = MagicMock(
                required_approving_review_count=1,
                require_code_owner_reviews=False,
                dismiss_stale_reviews=dismiss_stale_reviews,
            )
        else:
            protection.required_pull_request_reviews = None

        branch.get_protection.return_value = protection
        repo.get_branch.return_value = branch

        ruleset_details = ruleset_details or []
        repo._requester.requestJsonAndCheck.side_effect = [
            (None, [{"id": ruleset["id"]} for ruleset in ruleset_details]),
            *[(None, ruleset) for ruleset in ruleset_details],
        ]

        return repo

    def _build_pull_request_ruleset(self, *, enforcement: str, include: list[str]):
        return {
            "id": 101,
            "name": "Dismiss stale reviews",
            "target": "branch",
            "source_type": "Repository",
            "source": "owner1/repo1",
            "enforcement": enforcement,
            "conditions": {"ref_name": {"include": include, "exclude": []}},
            "rules": [
                {
                    "type": "pull_request",
                    "parameters": {
                        "dismiss_stale_reviews_on_push": True,
                        "require_code_owner_review": False,
                        "require_last_push_approval": False,
                        "required_approving_review_count": 1,
                        "required_review_thread_resolution": False,
                    },
                }
            ],
        }

    def _build_ruleset(
        self,
        *,
        enforcement,
        include,
        rules,
        bypass_actors=None,
        ruleset_id=201,
    ):
        return {
            "id": ruleset_id,
            "name": "Branch protection ruleset",
            "target": "branch",
            "source_type": "Repository",
            "source": "owner1/repo1",
            "enforcement": enforcement,
            "bypass_actors": bypass_actors or [],
            "conditions": {"ref_name": {"include": include, "exclude": []}},
            "rules": rules,
        }

    def test_process_repository_secret_scanning_push_protection_enabled(self):
        repo = self._build_repo(branch_protected=False)
        repo.security_and_analysis = MagicMock(
            secret_scanning=MagicMock(status="enabled"),
            secret_scanning_push_protection=MagicMock(status="enabled"),
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].secret_scanning_enabled is True
        assert repos[1].secret_scanning_push_protection_enabled is True

    def test_process_repository_secret_scanning_push_protection_disabled(self):
        repo = self._build_repo(branch_protected=False)
        repo.security_and_analysis = MagicMock(
            secret_scanning=MagicMock(status="enabled"),
            secret_scanning_push_protection=MagicMock(status="disabled"),
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].secret_scanning_enabled is True
        assert repos[1].secret_scanning_push_protection_enabled is False

    def test_process_repository_never_pushed_to(self):
        repo = self._build_repo(branch_protected=False)
        repo.pushed_at = None
        repo.created_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].pushed_at == repo.created_at

    def test_process_repository_without_security_settings(self):
        repo = self._build_repo(branch_protected=False)
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].secret_scanning_enabled is None
        assert repos[1].secret_scanning_push_protection_enabled is None

    def test_process_repository_push_protection_missing_from_settings(self):
        repo = self._build_repo(branch_protected=False)
        repo.security_and_analysis = MagicMock(
            secret_scanning=MagicMock(status="enabled"),
            secret_scanning_push_protection=None,
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].secret_scanning_push_protection_enabled is False

    def test_process_repository_uses_classic_branch_protection(self):
        repo = self._build_repo(branch_protected=True, dismiss_stale_reviews=True)
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.dismiss_stale_reviews is True
        assert repos[1].default_branch.dismiss_stale_reviews_source == "classic"

    @pytest.mark.parametrize(
        ("contexts", "checks", "expected", "expected_source"),
        [
            # "Require status checks to pass" enabled with nothing selected
            ([], [], False, None),
            (["ci/build"], [], True, "classic"),
            ([], [MagicMock(context="ci/build", app_id=None)], True, "classic"),
        ],
    )
    def test_process_repository_classic_status_checks_require_a_check(
        self, contexts, checks, expected, expected_source
    ):
        repo = self._build_repo(branch_protected=True)
        protection = repo.get_branch.return_value.get_protection.return_value
        protection.required_status_checks = MagicMock(
            strict=True, contexts=contexts, checks=checks
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.status_checks is expected
        assert repos[1].default_branch.status_checks_source == expected_source

    def test_process_repository_classic_status_checks_disabled(self):
        repo = self._build_repo(branch_protected=True)
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.status_checks is False
        assert repos[1].default_branch.status_checks_source is None

    def test_process_repository_unreadable_protection_on_protected_branch_is_unknown(
        self,
    ):
        """A 404 from the protection endpoint on a protected branch leaves every attribute unknown."""
        # GitHub reports ``protected: true`` to any token with Contents: read, but answers
        # 404 to GET /branches/{branch}/protection when the token lacks Administration: read.
        repo = self._build_repo(branch_protected=True)
        branch = repo.get_branch.return_value
        branch.get_protection.side_effect = GithubException(
            404, {"message": "Not Found", "status": "404"}, None
        )
        branch.get_required_signatures.side_effect = GithubException(
            404, {"message": "Not Found", "status": "404"}, None
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        for attribute in (
            "protected",
            "require_pull_request",
            "approval_count",
            "required_linear_history",
            "allow_force_pushes",
            "branch_deletion",
            "status_checks",
            "enforce_admins",
            "require_code_owner_reviews",
            "require_signed_commits",
            "conversation_resolution",
            "dismiss_stale_reviews",
        ):
            assert getattr(default_branch, attribute) is None, attribute

    def test_process_repository_signature_lookup_404_on_protected_branch_is_unknown(
        self,
    ):
        """A 404 from the required-signatures endpoint only makes the signature state unknown."""
        repo = self._build_repo(branch_protected=True, dismiss_stale_reviews=True)
        branch = repo.get_branch.return_value
        branch.get_required_signatures.side_effect = GithubException(
            404, {"message": "Not Found", "status": "404"}, None
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.require_signed_commits is None
        assert default_branch.require_signed_commits_source is None
        # The classic protection settings that were already read are preserved.
        assert default_branch.protected is True
        assert default_branch.require_pull_request is True
        assert default_branch.approval_count == 1
        assert default_branch.dismiss_stale_reviews is True
        assert default_branch.dismiss_stale_reviews_source == "classic"

    def test_process_repository_signature_lookup_404_merges_active_ruleset(self):
        """An active required-signatures ruleset still resolves the control when the lookup fails."""
        repo = self._build_repo(
            branch_protected=True,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "required_signatures"}],
                )
            ],
        )
        branch = repo.get_branch.return_value
        branch.get_required_signatures.side_effect = GithubException(
            404, {"message": "Not Found", "status": "404"}, None
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.require_signed_commits is True
        assert default_branch.require_signed_commits_source == "ruleset"
        assert default_branch.protected is True

    def _build_unreadable_protection_repo(
        self, *, enforcement: str, approval_count: int = 2
    ):
        """Build a protected branch with unreadable classic protection and a ruleset."""
        repo = self._build_repo(
            branch_protected=True,
            ruleset_details=[
                self._build_ruleset(
                    enforcement=enforcement,
                    include=["~DEFAULT_BRANCH"],
                    rules=[
                        {"type": "deletion"},
                        {"type": "non_fast_forward"},
                        {"type": "required_linear_history"},
                        {
                            "type": "required_status_checks",
                            "parameters": {
                                "required_status_checks": [{"context": "ci"}]
                            },
                        },
                        {
                            "type": "pull_request",
                            "parameters": {
                                "required_approving_review_count": approval_count,
                                "require_code_owner_review": False,
                                "required_review_thread_resolution": False,
                                "dismiss_stale_reviews_on_push": False,
                            },
                        },
                    ],
                    bypass_actors=[{"actor_id": 1, "actor_type": "Team"}],
                )
            ],
        )
        repo.get_branch.return_value.get_protection.side_effect = GithubException(
            404, {"message": "Not Found", "status": "404"}, None
        )
        return repo

    def test_process_repository_unreadable_protection_merges_active_ruleset(self):
        """An active ruleset still resolves the controls it enforces when classic protection is unreadable."""
        repo = self._build_unreadable_protection_repo(enforcement="active")
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.protected is True
        assert default_branch.protected_source == "ruleset"
        assert default_branch.branch_deletion is False
        assert default_branch.branch_deletion_source == "ruleset"
        assert default_branch.allow_force_pushes is False
        assert default_branch.allow_force_pushes_source == "ruleset"
        assert default_branch.required_linear_history is True
        assert default_branch.required_linear_history_source == "ruleset"
        assert default_branch.status_checks is True
        assert default_branch.status_checks_source == "ruleset"
        assert default_branch.require_pull_request is True
        assert default_branch.require_pull_request_source == "ruleset"
        assert default_branch.approval_count == 2
        assert default_branch.approval_count_source == "ruleset"
        # Controls the ruleset does not enforce stay unknown: classic protection may
        # still cover them and the token cannot tell.
        for attribute in (
            "require_signed_commits",
            "enforce_admins",
            "require_code_owner_reviews",
            "conversation_resolution",
            "dismiss_stale_reviews",
        ):
            assert getattr(default_branch, attribute) is None, attribute
            assert getattr(default_branch, f"{attribute}_source") is None, attribute

    def test_process_repository_unreadable_protection_low_ruleset_approvals_stay_unknown(
        self,
    ):
        """A ruleset approval count below the control is only a lower bound when classic protection is unknown."""
        repo = self._build_unreadable_protection_repo(
            enforcement="active", approval_count=1
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.approval_count is None
        assert default_branch.approval_count_source is None
        assert default_branch.require_pull_request is True

    def test_process_repository_unreadable_protection_ignores_inactive_ruleset(self):
        """An inactive ruleset cannot turn unknown classic protection into a FAIL signal."""
        repo = self._build_unreadable_protection_repo(enforcement="disabled")
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        for attribute in (
            "protected",
            "require_pull_request",
            "approval_count",
            "required_linear_history",
            "allow_force_pushes",
            "branch_deletion",
            "status_checks",
            "enforce_admins",
            "require_code_owner_reviews",
            "require_signed_commits",
            "conversation_resolution",
            "dismiss_stale_reviews",
        ):
            assert getattr(default_branch, attribute) is None, attribute
            assert getattr(default_branch, f"{attribute}_source") is None, attribute

    def test_merge_ruleset_bool_unknown_classic_value(self):
        """Only an active ruleset resolves an unknown classic value; anything else stays unknown."""
        merge = Repository._merge_ruleset_bool
        assert merge(None, "ruleset") == (True, "ruleset")
        assert merge(None, "ruleset", good=False) == (False, "ruleset")
        assert merge(None, "ruleset_not_active") == (None, None)
        assert merge(None, None) == (None, None)

    def test_merge_ruleset_bool_unknown_ruleset_coverage(self):
        """A ruleset whose coverage cannot be confirmed only lets a passing classic value stand."""
        merge = Repository._merge_ruleset_bool
        assert merge(True, "ruleset_unknown") == (True, "classic")
        assert merge(False, "ruleset_unknown") == (None, None)
        assert merge(None, "ruleset_unknown") == (None, None)

    def test_process_repository_branch_not_protected_404_keeps_defaults(self):
        repo = self._build_repo(branch_protected=True)
        branch = repo.get_branch.return_value
        branch.get_protection.side_effect = GithubException(
            404, {"message": "Branch not protected"}, None
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.protected is False
        assert default_branch.require_pull_request is False
        assert default_branch.allow_force_pushes is True
        assert default_branch.branch_deletion is True
        assert default_branch.require_signed_commits is False

    def test_process_repository_branch_not_protected_404_merges_active_ruleset(self):
        repo = self._build_repo(
            branch_protected=True,
            ruleset_details=[
                self._build_pull_request_ruleset(
                    enforcement="active", include=["~DEFAULT_BRANCH"]
                )
            ],
        )
        branch = repo.get_branch.return_value
        branch.get_protection.side_effect = GithubException(
            404, {"message": "Branch not protected"}, None
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.protected is True
        assert default_branch.protected_source == "ruleset"
        assert default_branch.dismiss_stale_reviews is True
        assert default_branch.dismiss_stale_reviews_source == "ruleset"
        assert default_branch.allow_force_pushes is True

    def test_process_repository_branch_not_found_404_keeps_defaults(self):
        repo = self._build_repo(branch_protected=True)
        repo.get_branch.side_effect = GithubException(
            404, {"message": "Branch not found"}, None
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.protected is False
        assert default_branch.allow_force_pushes is True
        assert default_branch.branch_deletion is True
        assert default_branch.require_signed_commits is False

    def test_process_repository_non_404_protection_error_is_unknown(self):
        """A non-404 error from the protection endpoint leaves every attribute unknown."""
        repo = self._build_repo(branch_protected=True)
        branch = repo.get_branch.return_value
        branch.get_protection.side_effect = GithubException(
            403, {"message": "Forbidden"}, None
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        for attribute in (
            "protected",
            "require_pull_request",
            "approval_count",
            "required_linear_history",
            "allow_force_pushes",
            "branch_deletion",
            "status_checks",
            "enforce_admins",
            "require_code_owner_reviews",
            "require_signed_commits",
            "conversation_resolution",
            "dismiss_stale_reviews",
        ):
            assert getattr(default_branch, attribute) is None, attribute

    def test_process_repository_uses_active_ruleset_for_default_branch(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_pull_request_ruleset(
                    enforcement="active", include=["~DEFAULT_BRANCH"]
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.dismiss_stale_reviews is True
        assert repos[1].default_branch.dismiss_stale_reviews_source == "ruleset"

    def test_process_repository_treats_all_branches_ruleset_as_default_branch(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_pull_request_ruleset(enforcement="active", include=["~ALL"])
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.dismiss_stale_reviews is True
        assert repos[1].default_branch.dismiss_stale_reviews_source == "ruleset"

    def test_process_repository_matches_default_branch_with_double_star(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_pull_request_ruleset(
                    enforcement="active", include=["refs/heads/**/*"]
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.dismiss_stale_reviews is True
        assert repos[1].default_branch.dismiss_stale_reviews_source == "ruleset"

    def test_process_repository_star_does_not_cover_nested_default_branch(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_pull_request_ruleset(
                    enforcement="active", include=["refs/heads/*"]
                )
            ],
        )
        repo.default_branch = "release/1.0"
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.dismiss_stale_reviews_source != "ruleset"

    def test_process_repository_marks_inactive_ruleset_as_fail_signal(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_pull_request_ruleset(
                    enforcement="disabled", include=["~DEFAULT_BRANCH"]
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.dismiss_stale_reviews is False
        assert (
            repos[1].default_branch.dismiss_stale_reviews_source == "ruleset_not_active"
        )

    def test_ruleset_non_fast_forward_disallows_force_push(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "non_fast_forward"}],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.allow_force_pushes is False
        assert repos[1].default_branch.allow_force_pushes_source == "ruleset"

    def test_ruleset_non_fast_forward_inactive_keeps_force_push_allowed(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="disabled",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "non_fast_forward"}],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.allow_force_pushes is True
        assert repos[1].default_branch.allow_force_pushes_source == "ruleset_not_active"

    def test_classic_protection_takes_precedence_over_inactive_ruleset(self):
        # Classic protection already disallows force pushes, so an inactive ruleset
        # must not downgrade the result.
        repo = self._build_repo(
            branch_protected=True,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="disabled",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "non_fast_forward"}],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.allow_force_pushes is False
        assert repos[1].default_branch.allow_force_pushes_source == "classic"

    def test_ruleset_required_signatures_requires_signed_commits(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "required_signatures"}],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.require_signed_commits is True
        assert repos[1].default_branch.require_signed_commits_source == "ruleset"

    def test_ruleset_required_linear_history(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "required_linear_history"}],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.required_linear_history is True
        assert repos[1].default_branch.required_linear_history_source == "ruleset"

    def test_ruleset_required_status_checks(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[
                        {
                            "type": "required_status_checks",
                            "parameters": {
                                "required_status_checks": [{"context": "ci/build"}],
                                "strict_required_status_checks_policy": True,
                            },
                        }
                    ],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.status_checks is True
        assert repos[1].default_branch.status_checks_source == "ruleset"

    def test_ruleset_required_status_checks_without_configured_checks(self):
        # A required_status_checks rule with an empty list enforces nothing, so it
        # must not be treated as a passing status-checks requirement.
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[
                        {
                            "type": "required_status_checks",
                            "parameters": {
                                "required_status_checks": [],
                                "strict_required_status_checks_policy": True,
                            },
                        }
                    ],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.status_checks is False
        assert repos[1].default_branch.status_checks_source is None

    def test_ruleset_deletion_disables_branch_deletion(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "deletion"}],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.branch_deletion is False
        assert repos[1].default_branch.branch_deletion_source == "ruleset"

    def test_active_ruleset_marks_default_branch_protected(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "non_fast_forward"}],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.protected is True
        assert repos[1].default_branch.protected_source == "ruleset"

    def test_ruleset_pull_request_parameters_map_to_attributes(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[
                        {
                            "type": "pull_request",
                            "parameters": {
                                "dismiss_stale_reviews_on_push": False,
                                "require_code_owner_review": True,
                                "require_last_push_approval": False,
                                "required_approving_review_count": 2,
                                "required_review_thread_resolution": True,
                            },
                        }
                    ],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        branch = repos[1].default_branch
        assert branch.require_pull_request is True
        assert branch.require_pull_request_source == "ruleset"
        assert branch.require_code_owner_reviews is True
        assert branch.require_code_owner_reviews_source == "ruleset"
        assert branch.conversation_resolution is True
        assert branch.conversation_resolution_source == "ruleset"
        assert branch.approval_count == 2
        assert branch.approval_count_source == "ruleset"

    def test_inactive_ruleset_approval_count_is_fail_signal(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="disabled",
                    include=["~DEFAULT_BRANCH"],
                    rules=[
                        {
                            "type": "pull_request",
                            "parameters": {
                                "required_approving_review_count": 2,
                            },
                        }
                    ],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.approval_count == 0
        assert repos[1].default_branch.approval_count_source == "ruleset_not_active"

    def test_active_ruleset_without_bypass_actors_applies_to_admins(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "non_fast_forward"}],
                    bypass_actors=[],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.enforce_admins is True
        assert repos[1].default_branch.enforce_admins_source == "ruleset"

    def test_active_ruleset_without_bypass_actors_key_keeps_admin_enforcement_unknown(
        self,
    ):
        """GitHub omits bypass_actors when the token cannot read them, so admin coverage is unknown."""
        ruleset = self._build_ruleset(
            enforcement="active",
            include=["~DEFAULT_BRANCH"],
            rules=[{"type": "non_fast_forward"}],
        )
        ruleset.pop("bypass_actors")
        repo = self._build_repo(branch_protected=False, ruleset_details=[ruleset])
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.enforce_admins is None
        assert default_branch.enforce_admins_source is None
        # The ruleset itself is still honoured for the controls it enforces.
        assert default_branch.allow_force_pushes is False
        assert default_branch.allow_force_pushes_source == "ruleset"

    def test_empty_active_ruleset_without_bypass_actors_key_keeps_known_admin_failure(
        self,
    ):
        """A ruleset with no rules enforces nothing, so it cannot hide a known admin-enforcement failure."""
        ruleset = self._build_ruleset(
            enforcement="active", include=["~DEFAULT_BRANCH"], rules=[]
        )
        ruleset.pop("bypass_actors")
        repo = self._build_repo(branch_protected=False, ruleset_details=[ruleset])
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.enforce_admins is False
        assert repos[1].default_branch.enforce_admins_source is None

    def test_empty_active_ruleset_without_bypass_actors_does_not_apply_to_admins(
        self,
    ):
        """A ruleset with no rules enforces nothing, even when nobody can bypass it."""
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[],
                    bypass_actors=[],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.enforce_admins is False
        assert default_branch.enforce_admins_source is None
        # An empty ruleset is not branch protection either.
        assert default_branch.protected is False
        assert default_branch.protected_source is None

    def test_empty_inactive_ruleset_is_not_a_fail_signal(self):
        """Activating a ruleset with no rules would enforce nothing, so it is no fail signal."""
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="disabled",
                    include=["~DEFAULT_BRANCH"],
                    rules=[],
                    bypass_actors=[],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.enforce_admins is False
        assert default_branch.enforce_admins_source is None
        assert default_branch.protected is False
        assert default_branch.protected_source is None

    def test_creation_only_ruleset_does_not_protect_existing_branch(self):
        """A creation rule cannot apply to a branch that already exists."""
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "creation"}],
                    bypass_actors=[],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.enforce_admins is False
        assert default_branch.enforce_admins_source is None
        assert default_branch.protected is False
        assert default_branch.protected_source is None

    def test_active_ruleset_without_rules_key_keeps_admin_enforcement_unknown(self):
        """Missing rule details are no evidence that any rule applies to administrators."""
        ruleset = self._build_ruleset(
            enforcement="active",
            include=["~DEFAULT_BRANCH"],
            rules=[{"type": "non_fast_forward"}],
            bypass_actors=[],
        )
        ruleset.pop("rules")
        repo = self._build_repo(branch_protected=False, ruleset_details=[ruleset])
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.enforce_admins is None
        assert default_branch.enforce_admins_source is None
        # Without rule details the ruleset is no evidence of branch protection either.
        assert default_branch.protected is None
        assert default_branch.protected_source is None

    def test_inactive_ruleset_without_rules_key_is_not_a_fail_signal(self):
        """Missing rule details are no evidence of what activating the ruleset would enforce."""
        ruleset = self._build_ruleset(
            enforcement="disabled",
            include=["~DEFAULT_BRANCH"],
            rules=[{"type": "non_fast_forward"}],
            bypass_actors=[],
        )
        ruleset.pop("rules")
        repo = self._build_repo(branch_protected=False, ruleset_details=[ruleset])
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.enforce_admins is False
        assert default_branch.enforce_admins_source is None
        assert default_branch.protected is False
        assert default_branch.protected_source is None

    def test_creation_rule_does_not_hide_other_ruleset_rules(self):
        """Ignoring creation rules keeps the coverage of the remaining rules."""
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "creation"}, {"type": "non_fast_forward"}],
                    bypass_actors=[],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.enforce_admins is True
        assert default_branch.enforce_admins_source == "ruleset"
        assert default_branch.allow_force_pushes is False
        assert default_branch.allow_force_pushes_source == "ruleset"
        assert default_branch.protected is True
        assert default_branch.protected_source == "ruleset"

    def test_active_ruleset_with_bypass_actors_does_not_apply_to_admins(self):
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "non_fast_forward"}],
                    bypass_actors=[
                        {
                            "actor_id": 1,
                            "actor_type": "RepositoryRole",
                            "bypass_mode": "always",
                        }
                    ],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        # Admins can bypass, so the rulesets do not enforce protection for them.
        assert repos[1].default_branch.enforce_admins is False
        assert repos[1].default_branch.enforce_admins_source is None

    def test_inactive_ruleset_with_bypass_actors_is_not_admin_fail_signal(self):
        # A disabled ruleset that has bypass actors would not apply to admins even if
        # activated, so it must not raise the enforce-admins ruleset_not_active signal.
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="disabled",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "non_fast_forward"}],
                    bypass_actors=[
                        {
                            "actor_id": 1,
                            "actor_type": "RepositoryRole",
                            "bypass_mode": "always",
                        }
                    ],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.enforce_admins is False
        assert repos[1].default_branch.enforce_admins_source is None
        # The branch is still reported as protected-but-inactive regardless of bypass.
        assert repos[1].default_branch.protected_source == "ruleset_not_active"

    def test_ruleset_with_only_empty_status_checks_rule_is_not_coverage(self):
        """A status-checks rule that requires no checks enforces nothing."""
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[
                        {
                            "type": "required_status_checks",
                            "parameters": {"required_status_checks": []},
                        }
                    ],
                    bypass_actors=[],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.protected is False
        assert default_branch.protected_source is None
        assert default_branch.enforce_admins is False
        assert default_branch.enforce_admins_source is None

    @pytest.mark.parametrize(
        "rule_type, list_parameter",
        [
            ("required_deployments", "required_deployment_environments"),
            ("workflows", "workflows"),
            ("code_scanning", "code_scanning_tools"),
            ("file_path_restriction", "restricted_file_paths"),
            ("file_extension_restriction", "restricted_file_extensions"),
        ],
    )
    def test_ruleset_with_only_empty_list_rule_is_not_coverage(
        self, rule_type, list_parameter
    ):
        """A rule configured with an empty list of requirements enforces nothing."""
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": rule_type, "parameters": {list_parameter: []}}],
                    bypass_actors=[],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        assert default_branch.protected is False
        assert default_branch.protected_source is None
        assert default_branch.enforce_admins is False
        assert default_branch.enforce_admins_source is None

    def test_ruleset_with_configured_list_rule_is_coverage(self):
        """A rule with configured requirements protects the branch and its admins."""
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[
                        {
                            "type": "required_deployments",
                            "parameters": {
                                "required_deployment_environments": ["production"]
                            },
                        }
                    ],
                    bypass_actors=[],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.protected is True
        assert repos[1].default_branch.protected_source == "ruleset"
        assert repos[1].default_branch.enforce_admins is True
        assert repos[1].default_branch.enforce_admins_source == "ruleset"

    @pytest.mark.parametrize("actor_type", ["Integration", "DeployKey"])
    def test_non_admin_bypass_actor_keeps_ruleset_applying_to_admins(self, actor_type):
        """Integrations and deploy keys that can bypass a ruleset are not administrators."""
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "non_fast_forward"}],
                    bypass_actors=[
                        {
                            "actor_id": 7,
                            "actor_type": actor_type,
                            "bypass_mode": "always",
                        }
                    ],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.enforce_admins is True
        assert repos[1].default_branch.enforce_admins_source == "ruleset"

    def test_admin_bypass_actor_next_to_integration_exempts_admins(self):
        """An administrator bypass actor exempts admins even next to an integration."""
        repo = self._build_repo(
            branch_protected=False,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[{"type": "non_fast_forward"}],
                    bypass_actors=[
                        {"actor_id": 7, "actor_type": "Integration"},
                        {"actor_id": None, "actor_type": "OrganizationAdmin"},
                    ],
                )
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.enforce_admins is False
        assert repos[1].default_branch.enforce_admins_source is None

    def test_active_ruleset_without_rules_key_keeps_failing_controls_unknown(self):
        """Missing rule details leave every non-passing control unknown, not FAIL."""
        ruleset = self._build_ruleset(
            enforcement="active",
            include=["~DEFAULT_BRANCH"],
            rules=[{"type": "non_fast_forward"}],
            bypass_actors=[],
        )
        ruleset.pop("rules")
        repo = self._build_repo(branch_protected=True, ruleset_details=[ruleset])
        repos = {}

        self.repository_service._process_repository(repo, repos)

        default_branch = repos[1].default_branch
        # Classic protection already fails these, but the ruleset may enforce them.
        assert default_branch.approval_count is None
        assert default_branch.approval_count_source is None
        assert default_branch.dismiss_stale_reviews is None
        assert default_branch.dismiss_stale_reviews_source is None
        assert default_branch.required_linear_history is None
        assert default_branch.require_signed_commits is None
        assert default_branch.status_checks is None
        assert default_branch.require_code_owner_reviews is None
        assert default_branch.conversation_resolution is None
        assert default_branch.enforce_admins is None
        # Controls classic protection already satisfies keep passing.
        assert default_branch.protected is True
        assert default_branch.protected_source == "classic"
        assert default_branch.require_pull_request is True
        assert default_branch.allow_force_pushes is False
        assert default_branch.allow_force_pushes_source == "classic"
        assert default_branch.branch_deletion is False

    def test_ruleset_without_rules_key_keeps_confirmed_ruleset_approvals(self):
        """A confirmed passing approval count survives another ruleset's missing rules."""
        unknown_ruleset = self._build_ruleset(
            enforcement="active",
            include=["~DEFAULT_BRANCH"],
            rules=[{"type": "non_fast_forward"}],
            bypass_actors=[],
            ruleset_id=202,
        )
        unknown_ruleset.pop("rules")
        repo = self._build_repo(
            branch_protected=True,
            ruleset_details=[
                self._build_ruleset(
                    enforcement="active",
                    include=["~DEFAULT_BRANCH"],
                    rules=[
                        {
                            "type": "pull_request",
                            "parameters": {"required_approving_review_count": 2},
                        }
                    ],
                    bypass_actors=[],
                ),
                unknown_ruleset,
            ],
        )
        repos = {}

        self.repository_service._process_repository(repo, repos)

        assert repos[1].default_branch.approval_count == 2
        assert repos[1].default_branch.approval_count_source == "ruleset"


class Test_Repository_Default_Workflow_Permissions:
    def setup_method(self):
        """Build a Repository service instance without contacting GitHub."""
        self.repository_service = Repository.__new__(Repository)
        self.repository_service.provider = set_mocked_github_provider()

    def _mock_repo(self):
        """Create a mocked PyGithub repository."""
        repo = MagicMock()
        repo.full_name = "account-name/repo1"
        return repo

    def test_default_workflow_permissions_read(self):
        """Test that the default workflow permissions value is read from the API response."""
        repo = self._mock_repo()
        repo._requester.requestJsonAndCheck.return_value = (
            {},
            {"default_workflow_permissions": "read"},
        )

        assert (
            self.repository_service._get_default_workflow_permissions(repo) == "read"
        ), "The repository default GITHUB_TOKEN permissions should be read from the Actions permissions endpoint"

    def test_default_workflow_permissions_missing_field(self):
        """Test that a response without the permissions field yields no value."""
        repo = self._mock_repo()
        repo._requester.requestJsonAndCheck.return_value = ({}, {})

        assert (
            self.repository_service._get_default_workflow_permissions(repo) is None
        ), "An unexpected response payload should not be reported as a permissions value"

    def test_default_workflow_permissions_unsupported_value(self):
        """Test that a value outside read/write is treated as unknown rather than a failure."""
        repo = self._mock_repo()
        repo._requester.requestJsonAndCheck.return_value = (
            {},
            {"default_workflow_permissions": "none"},
        )

        assert (
            self.repository_service._get_default_workflow_permissions(repo) is None
        ), "An unsupported permissions value should be left unknown instead of reported as write"

    def test_default_workflow_permissions_not_available(self):
        """Test that repositories without the setting yield no value."""
        repo = self._mock_repo()
        repo._requester.requestJsonAndCheck.side_effect = GithubException(
            404, "Not Found", None
        )

        assert (
            self.repository_service._get_default_workflow_permissions(repo) is None
        ), "A repository without Actions permissions settings should not produce a value"

    def test_default_workflow_permissions_access_denied(self):
        """Test that a token without repository administration access yields no value."""
        repo = self._mock_repo()
        repo._requester.requestJsonAndCheck.side_effect = GithubException(
            403, "Forbidden", None
        )

        with patch(
            "prowler.providers.github.services.repository.repository_service.logger"
        ) as mock_logger:
            assert (
                self.repository_service._get_default_workflow_permissions(repo) is None
            ), "Insufficient permissions should not produce a value"
            mock_logger.warning.assert_called()

    def test_default_workflow_permissions_rate_limit(self):
        """Test that rate limit errors are propagated instead of being reported as unavailable."""
        repo = self._mock_repo()
        repo._requester.requestJsonAndCheck.side_effect = RateLimitExceededException(
            403, "Rate limit exceeded", None
        )

        with raises(RateLimitExceededException):
            self.repository_service._get_default_workflow_permissions(repo)

    def test_default_workflow_permissions_unexpected_api_error(self):
        """Test that an unexpected GitHub API error is logged and yields no value."""
        repo = self._mock_repo()
        repo._requester.requestJsonAndCheck.side_effect = GithubException(
            500, "Internal Server Error", None
        )

        with patch(
            "prowler.providers.github.lib.service.service.logger"
        ) as mock_logger:
            assert (
                self.repository_service._get_default_workflow_permissions(repo) is None
            ), "An unexpected API error should not produce a value"
            mock_logger.error.assert_called()
            assert "Internal Server Error" in str(mock_logger.error.call_args)

    def test_default_workflow_permissions_unexpected_error(self):
        """Test that an unexpected non-GitHub error is logged and yields no value."""
        repo = self._mock_repo()
        repo._requester.requestJsonAndCheck.side_effect = Exception("unexpected")

        with patch(
            "prowler.providers.github.services.repository.repository_service.logger"
        ) as mock_logger:
            assert (
                self.repository_service._get_default_workflow_permissions(repo) is None
            ), "An unexpected error should not produce a value"
            mock_logger.error.assert_called()

    def test_process_repository_propagates_rate_limit(self):
        """Test that a rate limit while reading the setting aborts repository processing."""
        self.repository_service.clients = []
        self.repository_service.audit_config = None
        self.repository_service.fixer_config = None

        repo = MagicMock()
        repo.id = 1
        repo.name = "repo1"
        repo.owner.login = "account-name"
        repo.full_name = "account-name/repo1"
        repo.default_branch = "main"
        repo.private = False
        repo.archived = False
        repo.pushed_at = datetime.now(timezone.utc)
        repo.delete_branch_on_merge = False
        repo.security_and_analysis = None
        repo.get_contents.side_effect = [None, None, None, None]
        repo.get_dependabot_alerts.side_effect = Exception("403 Forbidden")
        repo._requester.requestJsonAndCheck.side_effect = RateLimitExceededException(
            403, "Rate limit exceeded", None
        )

        repos = {}
        with raises(RateLimitExceededException):
            self.repository_service._process_repository(repo, repos)

        assert repos == {}, "A rate limited repository should not be partially recorded"


class Test_Repository_List_Rate_Limit_Propagation:
    """Rate limits must abort _list_repositories instead of being swallowed."""

    def _service_with(self, provider, mock_client):
        with patch.object(Repository, "__init__", lambda *_: None):
            repository_service = Repository(provider)
            repository_service.clients = [mock_client]
            repository_service.provider = provider
            return repository_service

    def test_direct_repositories_branch_propagates_rate_limit(self):
        """A rate limit on a directly requested repository aborts the listing."""
        provider = set_mocked_github_provider()
        provider.repositories = ["owner/repo1"]
        provider.organizations = []

        mock_client = MagicMock()
        mock_client.get_repo.side_effect = RateLimitExceededException(
            429, "Rate limit exceeded", None
        )

        repository_service = self._service_with(provider, mock_client)

        with raises(RateLimitExceededException):
            repository_service._list_repositories()

    def test_organization_branch_propagates_rate_limit(self):
        """A rate limit while listing an organization's repositories aborts the listing."""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = ["org1"]

        mock_client = MagicMock()
        with patch.object(
            Repository,
            "_get_repositories_from_owner",
            side_effect=RateLimitExceededException(429, "Rate limit exceeded", None),
        ):
            repository_service = self._service_with(provider, mock_client)

            with raises(RateLimitExceededException):
                repository_service._list_repositories()

    def test_installations_branch_propagates_rate_limit(self):
        """A rate limit while listing a GitHub App installation's repositories aborts the listing."""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []
        provider.identity = GithubAppIdentityInfo(
            app_id="1", app_name="app", installations=["installed-org"]
        )

        mock_client = MagicMock()
        with patch.object(
            Repository,
            "_get_repositories_from_owner",
            side_effect=RateLimitExceededException(429, "Rate limit exceeded", None),
        ):
            repository_service = self._service_with(provider, mock_client)

            with raises(RateLimitExceededException):
                repository_service._list_repositories()

    def test_graphql_branch_propagates_rate_limit(self):
        """A rate limit on a repository discovered via GraphQL aborts the listing."""
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []

        mock_client = MagicMock()
        mock_client.get_repo.side_effect = RateLimitExceededException(
            429, "Rate limit exceeded", None
        )

        repository_service = self._service_with(provider, mock_client)

        with patch.object(
            repository_service,
            "_get_accessible_repos_graphql",
            return_value=["owner1/repo1"],
        ):
            with raises(RateLimitExceededException):
                repository_service._list_repositories()


class Test_Repository_GraphQL_Pagination:
    """Accessible repository discovery must follow GraphQL pagination."""

    def _repository_service(self):
        provider = set_mocked_github_provider()
        provider.repositories = []
        provider.organizations = []
        with patch.object(Repository, "__init__", lambda *_: None):
            repository_service = Repository(provider)
        repository_service.clients = [MagicMock()]
        repository_service.provider = provider
        return repository_service

    @staticmethod
    def _graphql_response(nodes, has_next_page=False, end_cursor=None, errors=None):
        response = MagicMock()
        payload = {
            "data": {
                "viewer": {
                    "repositories": {
                        "nodes": nodes,
                        "pageInfo": {
                            "hasNextPage": has_next_page,
                            "endCursor": end_cursor,
                        },
                    }
                }
            }
        }
        if errors is not None:
            payload["errors"] = errors
        response.json.return_value = payload
        return response

    def test_graphql_paginates_accessible_repositories(self):
        repository_service = self._repository_service()
        first_page_names = [f"owner/repo-{index}" for index in range(100)]
        second_page_names = ["owner/repo-100"]
        pages = [
            self._graphql_response(
                [{"nameWithOwner": name} for name in first_page_names],
                has_next_page=True,
                end_cursor="page-2",
            ),
            self._graphql_response(
                [{"nameWithOwner": name} for name in second_page_names]
            ),
        ]

        with patch("requests.post", side_effect=pages) as mock_post:
            repositories = repository_service._get_accessible_repos_graphql()

        assert repositories == first_page_names + second_page_names
        assert mock_post.call_count == 2
        first_request, second_request = mock_post.call_args_list
        assert "after: $cursor" in first_request.kwargs["json"]["query"]
        assert first_request.kwargs["json"]["variables"] == {"cursor": None}
        assert second_request.kwargs["json"]["variables"] == {"cursor": "page-2"}
        assert first_request.kwargs["timeout"] == (10, 60)

    def test_graphql_keeps_accessible_repositories_on_partial_errors(self):
        """Per-node errors (e.g. SAML-protected repositories) must not drop the page."""
        repository_service = self._repository_service()
        response = self._graphql_response(
            [{"nameWithOwner": "owner/visible"}, None],
            errors=[
                {
                    "type": "FORBIDDEN",
                    "path": ["viewer", "repositories", "nodes", 1],
                    "message": "Resource protected by organization SAML enforcement.",
                }
            ],
        )

        with (
            patch("requests.post", return_value=response),
            patch(
                "prowler.providers.github.services.repository.repository_service.logger"
            ) as mock_logger,
        ):
            repositories = repository_service._get_accessible_repos_graphql()

        assert repositories == ["owner/visible"]
        assert mock_logger.warning.call_count == 2
        assert "SAML" in str(mock_logger.warning.call_args_list[0])

    def test_graphql_later_page_failure_keeps_collected_repositories(self):
        repository_service = self._repository_service()
        first_page = self._graphql_response(
            [{"nameWithOwner": "owner/first"}], has_next_page=True, end_cursor="page-2"
        )

        with (
            patch(
                "requests.post",
                side_effect=[
                    first_page,
                    requests.exceptions.Timeout("second page timed out"),
                ],
            ) as mock_post,
            patch(
                "prowler.providers.github.services.repository.repository_service.logger"
            ) as mock_logger,
        ):
            repositories = repository_service._get_accessible_repos_graphql()

        assert repositories == ["owner/first"]
        assert mock_post.call_count == 2
        mock_logger.error.assert_called_once()
        assert "Timeout" in str(mock_logger.error.call_args)

    def test_graphql_errors_without_data_return_empty_list(self):
        repository_service = self._repository_service()
        response = MagicMock()
        response.json.return_value = {
            "data": None,
            "errors": [{"type": "RATE_LIMITED", "message": "API rate limit exceeded"}],
        }

        with (
            patch("requests.post", return_value=response),
            patch(
                "prowler.providers.github.services.repository.repository_service.logger"
            ) as mock_logger,
        ):
            repositories = repository_service._get_accessible_repos_graphql()

        assert repositories == []
        assert "RATE_LIMITED" in str(mock_logger.error.call_args)

    def test_graphql_stops_on_repeated_cursor(self):
        repository_service = self._repository_service()
        pages = [
            self._graphql_response(
                [{"nameWithOwner": "owner/a"}], has_next_page=True, end_cursor="same"
            ),
            self._graphql_response(
                [{"nameWithOwner": "owner/b"}], has_next_page=True, end_cursor="same"
            ),
        ]

        with (
            patch("requests.post", side_effect=pages) as mock_post,
            patch(
                "prowler.providers.github.services.repository.repository_service.logger"
            ) as mock_logger,
        ):
            repositories = repository_service._get_accessible_repos_graphql()

        assert repositories == ["owner/a", "owner/b"]
        assert mock_post.call_count == 2
        mock_logger.error.assert_called_once()

    @pytest.mark.parametrize(
        "nodes, page_info",
        [
            ("not-a-list", {"hasNextPage": False}),
            ({}, {"hasNextPage": False}),
            (None, {"hasNextPage": False}),
            ([{"nameWithOwner": "owner/b"}], ["invalid"]),
            ([{"nameWithOwner": "owner/b"}], "invalid"),
            ([{"nameWithOwner": "owner/b"}], []),
            ([{"nameWithOwner": "owner/b"}], None),
            ([{"nameWithOwner": "owner/b"}], {}),
            ([{"nameWithOwner": "owner/b"}], {"hasNextPage": "false"}),
        ],
    )
    def test_graphql_invalid_page_keeps_collected_repositories(self, nodes, page_info):
        repository_service = self._repository_service()
        first_page = self._graphql_response(
            [{"nameWithOwner": "owner/a"}], has_next_page=True, end_cursor="page-2"
        )
        invalid_page = MagicMock()
        invalid_page.json.return_value = {
            "data": {
                "viewer": {"repositories": {"nodes": nodes, "pageInfo": page_info}}
            }
        }

        with (
            patch("requests.post", side_effect=[first_page, invalid_page]),
            patch(
                "prowler.providers.github.services.repository.repository_service.logger"
            ) as mock_logger,
        ):
            repositories = repository_service._get_accessible_repos_graphql()

        assert repositories == ["owner/a"]
        mock_logger.error.assert_called_once()
