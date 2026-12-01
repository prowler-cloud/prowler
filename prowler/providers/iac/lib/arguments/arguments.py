import re

SENSITIVE_ARGUMENTS = frozenset({"--personal-access-token", "--oauth-app-token"})

SCANNERS_CHOICES = [
    "vuln",
    "misconfig",
    "secret",
    "license",
]


def init_parser(self):
    """Init the IAC Provider CLI parser"""
    iac_parser = self.subparsers.add_parser(
        "iac", parents=[self.common_providers_parser], help="IaC Provider"
    )

    # Scan Path
    iac_scan_subparser = iac_parser.add_argument_group("Scan Path")
    iac_scan_subparser.add_argument(
        "--scan-path",
        "-P",
        dest="scan_path",
        default=".",
        help="Path to the folder containing your infrastructure-as-code files. Default: current directory. Mutually exclusive with --scan-repository-url.",
    )

    iac_scan_subparser.add_argument(
        "--scan-repository-url",
        "-R",
        dest="scan_repository_url",
        default=None,
        help="URL to the repository containing your infrastructure-as-code files. Mutually exclusive with --scan-path.",
    )

    iac_scan_subparser.add_argument(
        "--scanners",
        "--scanner",
        dest="scanners",
        nargs="+",
        default=["misconfig", "secret"],
        choices=SCANNERS_CHOICES,
        help="Space-separated list of scanners to scan. Default: misconfig secret",
    )
    iac_scan_subparser.add_argument(
        "--exclude-path",
        dest="exclude_path",
        nargs="+",
        default=[],
        help="Space-separated list of paths to exclude from the scan. Default: none",
    )

    iac_scan_subparser.add_argument(
        "--github-username",
        dest="github_username",
        nargs="?",
        default=None,
        help="Username for authenticated repository cloning over HTTPS, on GitHub or any other Git host (used with --personal-access-token). For github.com, falls back to the GITHUB_USERNAME env var.",
    )
    iac_scan_subparser.add_argument(
        "--personal-access-token",
        dest="personal_access_token",
        nargs="?",
        default=None,
        help="Personal access token for authenticated repository cloning over HTTPS, on GitHub or any other Git host (used with --github-username). For github.com, falls back to the GITHUB_PERSONAL_ACCESS_TOKEN env var.",
    )
    iac_scan_subparser.add_argument(
        "--oauth-app-token",
        dest="oauth_app_token",
        nargs="?",
        default=None,
        help="Access token for authenticated repository cloning over HTTPS, on GitHub or any other Git host. For github.com, falls back to the GITHUB_OAUTH_APP_TOKEN env var.",
    )
    iac_scan_subparser.add_argument(
        "--provider-uid",
        dest="provider_uid",
        default=None,
        help="Unique identifier for the IaC provider. Required when using --push-to-cloud.",
    )


def validate_arguments(arguments):
    scan_path = getattr(arguments, "scan_path", None)
    scan_repository_url = getattr(arguments, "scan_repository_url", None)
    if scan_path and scan_repository_url:
        # If scan_path is set to default ("."), allow scan_repository_url
        if scan_path != ".":
            return (
                False,
                "--scan-path (-P) and --scan-repository-url (-R) are mutually exclusive. Please specify only one.",
            )
    push_to_cloud = getattr(arguments, "push_to_cloud", False)
    provider_uid = getattr(arguments, "provider_uid", None)
    if push_to_cloud and not provider_uid:
        return (
            False,
            "--provider-uid is required when using --push-to-cloud with the IAC provider.",
        )
    if provider_uid and not re.match(
        r"^(https?://|git@|ssh://)[^\s/]+[^\s]*\.git$|^(https?://)[^\s/]+[^\s]*$",
        provider_uid,
    ):
        return (
            False,
            "--provider-uid must be a valid repository URL (e.g., https://github.com/user/repo or https://github.com/user/repo.git).",
        )
    return (True, "")
