from re import compile

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.vpc.vpc_client import vpc_client


class vpc_endpoint_services_allowed_principals_trust_boundaries(Check):
    def execute(self):
        findings = []
        # Get trusted account_ids from prowler.config.yaml
        trusted_account_ids = vpc_client.audit_config.get("trusted_account_ids", [])
        # Account ID can be an ARN or just a 12-digit string
        pattern = compile(r"^[0-9]{12}$")
        for service in vpc_client.vpc_endpoint_services:
            if service.allowed_principals is None:
                continue

            report = Check_Report_AWS(metadata=self.metadata(), resource=service)

            if not service.allowed_principals:
                report.status = "PASS"
                report.status_extended = (
                    f"VPC Endpoint Service {service.id} has no allowed principals."
                )
            else:
                # Every allowed principal is evaluated before reporting, so an
                # untrusted one is never hidden by a trusted one listed after it
                trusted_accounts = set()
                untrusted_accounts = set()
                for principal in service.allowed_principals:
                    match = pattern.match(principal)
                    if not match:
                        account_id = (
                            principal.split(":")[4] if principal != "*" else "*"
                        )
                    else:
                        account_id = match.string

                    if (
                        account_id in trusted_account_ids
                        or account_id in vpc_client.audited_account
                    ):
                        trusted_accounts.add(account_id)
                    else:
                        untrusted_accounts.add(account_id)

                if "*" in untrusted_accounts:
                    report.status = "FAIL"
                    report.status_extended = f"Wildcard principal found in VPC Endpoint Service {service.id}."
                elif untrusted_accounts:
                    report.status = "FAIL"
                    report.status_extended = f"Found untrusted account{'s' if len(untrusted_accounts) > 1 else ''} {', '.join(sorted(untrusted_accounts))} in VPC Endpoint Service {service.id}."
                else:
                    report.status = "PASS"
                    report.status_extended = f"Found trusted account{'s' if len(trusted_accounts) > 1 else ''} {', '.join(sorted(trusted_accounts))} in VPC Endpoint Service {service.id}."

            findings.append(report)

        return findings
