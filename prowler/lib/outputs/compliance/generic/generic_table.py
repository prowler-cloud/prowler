from colorama import Fore, Style
from tabulate import tabulate

from prowler.config.config import orange_color
from prowler.lib.check.compliance_config_eval import (
    get_effective_status,
    get_scan_audit_config,
    resolve_requirement_config_status,
)


def _is_requested_framework(compliance, compliance_framework: str) -> bool:
    """Check whether a check's compliance belongs to the requested framework.

    Args:
        compliance: The compliance model of the check.
        compliance_framework: The requested framework, the name of its JSON file.

    Returns:
        True if the compliance is the requested framework, False otherwise.
    """
    requested_framework = compliance_framework.upper()
    # Some file names do not carry the version, e.g. aws_ai_security_framework_aws
    if (
        requested_framework.replace("_", "-")
        == f"{compliance.Framework}-{compliance.Provider}".upper()
    ):
        return True
    return (
        compliance.Framework.upper() in requested_framework.replace("_", "-")
        and compliance.Version in requested_framework
        and compliance.Provider.upper() in requested_framework
    )


def get_generic_compliance_table(
    findings: list,
    bulk_checks_metadata: dict,
    compliance_framework: str,
    output_filename: str,
    output_directory: str,
    compliance_overview: bool,
):
    pass_count = []
    fail_count = []
    muted_count = []
    audit_config = get_scan_audit_config()
    config_status_cache = {}
    for index, finding in enumerate(findings):
        check = bulk_checks_metadata[finding.check_metadata.CheckID]
        check_compliances = check.Compliance
        for compliance in check_compliances:
            if _is_requested_framework(compliance, compliance_framework):
                for requirement in compliance.Requirements:
                    # A configurable check that passed with a too-loose config is
                    # forced to FAIL (source of truth: framework ConfigRequirements).
                    config_status = resolve_requirement_config_status(
                        requirement, audit_config, config_status_cache
                    )
                    effective_status = get_effective_status(
                        finding.status, config_status
                    )
                    if finding.muted:
                        if index not in muted_count:
                            muted_count.append(index)
                    elif effective_status == "FAIL" and index not in fail_count:
                        fail_count.append(index)
                    elif effective_status == "PASS" and index not in pass_count:
                        pass_count.append(index)
    if (
        len(fail_count) + len(pass_count) + len(muted_count) > 1
    ):  # If there are no resources, don't print the compliance table
        print(
            f"\nCompliance Status of {Fore.YELLOW}{compliance_framework.upper()}{Style.RESET_ALL} Framework:"
        )
        total_findings_count = len(fail_count) + len(pass_count) + len(muted_count)
        overview_table = [
            [
                f"{Fore.RED}{round(len(fail_count) / total_findings_count * 100, 2)}% ({len(fail_count)}) FAIL{Style.RESET_ALL}",
                f"{Fore.GREEN}{round(len(pass_count) / total_findings_count * 100, 2)}% ({len(pass_count)}) PASS{Style.RESET_ALL}",
                f"{orange_color}{round(len(muted_count) / total_findings_count * 100, 2)}% ({len(muted_count)}) MUTED{Style.RESET_ALL}",
            ]
        ]
        print(tabulate(overview_table, tablefmt="rounded_grid"))
        if not compliance_overview:
            print(f"\nDetailed results of {compliance_framework.upper()} are in:")
            print(
                f" - CSV: {output_directory}/compliance/{output_filename}_{compliance_framework}.csv\n"
            )
