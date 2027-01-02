from colorama import Fore, Style
from tabulate import tabulate

from prowler.config.config import orange_color
from prowler.lib.check.compliance_config_eval import (
    accumulate_overview_status,
    get_effective_status,
    get_scan_audit_config,
    resolve_requirement_config_status,
)


def _normalize_compliance_identifier(value: str) -> str:
    """Normalize a compliance identifier for separator- and case-insensitive matching.

    Args:
        value: Raw identifier such as a framework name, version, provider, or
            compliance framework key.

    Returns:
        Lowercase identifier with hyphens and whitespace replaced by underscores.
    """
    return "_".join(value.strip().lower().replace("-", "_").split())


def _is_requested_kisa_framework(compliance, compliance_framework: str) -> bool:
    """Check whether a check's compliance entry matches the requested KISA framework.

    Args:
        compliance: Compliance metadata entry attached to a check.
        compliance_framework: Requested compliance framework key (file stem),
            such as ``kisa_isms_p_2023_aws`` or ``kisa_isms_p_2023_korean_aws``.

    Returns:
        True if the compliance entry corresponds to the requested KISA
        framework, False otherwise.
    """
    framework = compliance.Framework or ""
    if not framework.upper().startswith("KISA"):
        return False

    normalized_requested = _normalize_compliance_identifier(compliance_framework)
    expected_parts = [
        part
        for part in (
            _normalize_compliance_identifier(framework),
            _normalize_compliance_identifier(compliance.Version or ""),
            _normalize_compliance_identifier(compliance.Provider or ""),
        )
        if part
    ]
    return normalized_requested == "_".join(expected_parts)


def get_kisa_ismsp_table(
    findings: list,
    bulk_checks_metadata: dict,
    compliance_framework: str,
    output_filename: str,
    output_directory: str,
    compliance_overview: bool,
):
    """Print the KISA ISMS-P compliance overview and section summary tables.

    Args:
        findings: Findings produced by the scan.
        bulk_checks_metadata: Check metadata mapping keyed by check ID.
        compliance_framework: Requested compliance framework key (file stem).
        output_filename: Base filename for generated compliance reports.
        output_directory: Output directory where compliance reports are saved.
        compliance_overview: When True, print only the aggregate status table.
    """
    sections = {}
    section_seen = {}
    sections_status = {}
    provider = ""
    kisa_ismsp_compliance_table = {
        "Provider": [],
        "Section": [],
        "Status": [],
        "Muted": [],
    }
    pass_count = set()
    fail_count = set()
    muted_count = set()
    audit_config = get_scan_audit_config()
    config_status_cache = {}
    for index, finding in enumerate(findings):
        check = bulk_checks_metadata[finding.check_metadata.CheckID]
        check_compliances = check.Compliance
        for compliance in check_compliances:
            if _is_requested_kisa_framework(compliance, compliance_framework):
                provider = compliance.Provider
                for requirement in compliance.Requirements:
                    config_status = resolve_requirement_config_status(
                        requirement, audit_config, config_status_cache
                    )
                    effective_status = get_effective_status(
                        finding.status, config_status
                    )
                    for attribute in requirement.Attributes:
                        section = attribute.Section
                        # Check if Section exists
                        if section not in sections:
                            sections[section] = {
                                "Status": {
                                    "PASS": 0,
                                    "FAIL": 0,
                                },
                                "Muted": 0,
                            }
                            section_seen[section] = {}

                        status = "Muted" if finding.muted else effective_status
                        accumulate_overview_status(
                            index, status, pass_count, fail_count, muted_count
                        )

                        # FAIL/PASS live under ["Status"], Muted at top level.
                        previous = section_seen[section].get(index)
                        if previous is None:
                            section_seen[section][index] = status
                            if status == "Muted":
                                sections[section]["Muted"] += 1
                            elif status == "FAIL":
                                sections[section]["Status"]["FAIL"] += 1
                            elif status == "PASS":
                                sections[section]["Status"]["PASS"] += 1
                        elif previous == "PASS" and status == "FAIL":
                            section_seen[section][index] = "FAIL"
                            sections[section]["Status"]["PASS"] -= 1
                            sections[section]["Status"]["FAIL"] += 1

    # Add results to table
    sections = dict(sorted(sections.items()))
    for section in sections:
        if sections[section]["Status"]["FAIL"] > 0:
            sections_status[section] = (
                f"{Fore.RED}FAIL({sections[section]['Status']['FAIL']}){Style.RESET_ALL}"
            )
        else:
            if sections[section]["Status"]["PASS"] > 0:
                sections_status[section] = (
                    f"{Fore.GREEN}PASS({sections[section]['Status']['PASS']}){Style.RESET_ALL}"
                )
            else:
                sections_status[section] = f"{Fore.GREEN}PASS{Style.RESET_ALL}"
    for section in sections:
        kisa_ismsp_compliance_table["Provider"].append(provider)
        kisa_ismsp_compliance_table["Section"].append(section)
        kisa_ismsp_compliance_table["Status"].append(sections_status[section])
        kisa_ismsp_compliance_table["Muted"].append(
            f"{orange_color}{sections[section]['Muted']}{Style.RESET_ALL}"
        )
    if len(fail_count) + len(pass_count) + len(muted_count) > 1:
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
            print(
                f"\nFramework {Fore.YELLOW}{compliance_framework.upper()}{Style.RESET_ALL} Results:"
            )
            print(
                tabulate(
                    kisa_ismsp_compliance_table,
                    headers="keys",
                    tablefmt="rounded_grid",
                )
            )
            print(
                f"{Style.BRIGHT}* Only sections containing results appear.{Style.RESET_ALL}"
            )
            print(f"\nDetailed results of {compliance_framework.upper()} are in:")
            print(
                f" - CSV: {output_directory}/compliance/{output_filename}_{compliance_framework}.csv\n"
            )
