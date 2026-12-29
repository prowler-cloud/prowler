import argparse
import types

from prowler.providers.iac.lib.arguments import arguments as iac_arguments

Args = types.SimpleNamespace


def test_validate_arguments_mutual_exclusion():
    # Only scan_path (default)
    args = Args(scan_path=".", scan_repository_url=None)
    valid, msg = iac_arguments.validate_arguments(args)
    assert valid
    assert msg == ""

    # Only scan_repository_url
    args = Args(scan_path=".", scan_repository_url="https://github.com/test/repo")
    valid, msg = iac_arguments.validate_arguments(args)
    assert valid
    assert msg == ""

    # Both set, scan_path is not default
    args = Args(
        scan_path="/some/path", scan_repository_url="https://github.com/test/repo"
    )
    valid, msg = iac_arguments.validate_arguments(args)
    assert not valid
    assert "mutually exclusive" in msg

    # Both set, scan_path is default (should allow)
    args = Args(scan_path=".", scan_repository_url="https://github.com/test/repo")
    valid, msg = iac_arguments.validate_arguments(args)
    assert valid
    assert msg == ""


def test_validate_arguments_push_to_cloud_requires_provider_uid():
    # --push-to-cloud without provider_uid should fail
    args = Args(
        scan_path=".",
        scan_repository_url=None,
        push_to_cloud=True,
        provider_uid=None,
    )
    valid, msg = iac_arguments.validate_arguments(args)
    assert not valid
    assert "--provider-uid is required" in msg


def test_validate_arguments_push_to_cloud_with_provider_uid_passes():
    # --push-to-cloud with valid provider_uid should pass
    args = Args(
        scan_path=".",
        scan_repository_url=None,
        push_to_cloud=True,
        provider_uid="https://github.com/user/repo.git",
    )
    valid, msg = iac_arguments.validate_arguments(args)
    assert valid
    assert msg == ""


def test_validate_arguments_no_push_to_cloud_without_provider_uid_passes():
    # No --push-to-cloud, no provider_uid — should pass
    args = Args(
        scan_path=".",
        scan_repository_url=None,
        push_to_cloud=False,
        provider_uid=None,
    )
    valid, msg = iac_arguments.validate_arguments(args)
    assert valid
    assert msg == ""

    # No push_to_cloud attr at all — should pass
    args = Args(scan_path=".", scan_repository_url=None)
    valid, msg = iac_arguments.validate_arguments(args)
    assert valid
    assert msg == ""


def test_validate_arguments_provider_uid_must_be_valid_url():
    # Invalid provider_uid should fail
    args = Args(
        scan_path=".",
        scan_repository_url=None,
        provider_uid="not-a-url",
    )
    valid, msg = iac_arguments.validate_arguments(args)
    assert not valid
    assert "valid repository URL" in msg

    # HTTPS URL without .git should pass
    args = Args(
        scan_path=".",
        scan_repository_url=None,
        provider_uid="https://github.com/user/repo",
    )
    valid, msg = iac_arguments.validate_arguments(args)
    assert valid
    assert msg == ""

    # HTTPS URL with .git should pass
    args = Args(
        scan_path=".",
        scan_repository_url=None,
        provider_uid="https://github.com/user/repo.git",
    )
    valid, msg = iac_arguments.validate_arguments(args)
    assert valid
    assert msg == ""

    # SSH URL should pass
    args = Args(
        scan_path=".",
        scan_repository_url=None,
        provider_uid="git@github.com:user/repo.git",
    )
    valid, msg = iac_arguments.validate_arguments(args)
    assert valid
    assert msg == ""


def test_init_parser_registers_the_iac_arguments():
    parser = argparse.ArgumentParser()
    namespace = Args(
        subparsers=parser.add_subparsers(dest="provider"),
        common_providers_parser=argparse.ArgumentParser(add_help=False),
    )

    iac_arguments.init_parser(namespace)
    args = parser.parse_args(
        [
            "iac",
            "-R",
            "https://git.example.com/group/repo.git",
            "--scanners",
            "vuln",
            "--exclude-path",
            "vendor",
            "--github-username",
            "user",
            "--personal-access-token",
            "token",
            "--oauth-app-token",
            "oauth",
            "--provider-uid",
            "https://git.example.com/group/repo.git",
        ]
    )

    assert args.scan_path == "."
    assert args.scan_repository_url == "https://git.example.com/group/repo.git"
    assert args.scanners == ["vuln"]
    assert args.exclude_path == ["vendor"]
    assert (args.github_username, args.personal_access_token) == ("user", "token")
    assert args.oauth_app_token == "oauth"
    assert args.provider_uid == "https://git.example.com/group/repo.git"
