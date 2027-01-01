from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.glacier.glacier_client import glacier_client
from prowler.providers.aws.services.iam.lib.policy import has_public_principal


class glacier_vaults_policy_public_access(Check):
    def execute(self):
        findings = []
        for vault in glacier_client.vaults.values():
            if vault.access_policy is None:
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=vault)
            report.status = "PASS"
            report.status_extended = f"Vault {vault.name} has policy which does not allow access to everyone."

            public_access = False
            if vault.access_policy:
                for statement in vault.access_policy["Statement"]:
                    # Only check allow statements. An Allow statement with
                    # NotPrincipal grants access to every principal except
                    # the listed ones, so it counts as public.
                    if statement["Effect"] == "Allow":
                        if has_public_principal(statement) or (
                            "NotPrincipal" in statement
                        ):
                            public_access = True
                            break
            else:
                report.status_extended = f"Vault {vault.name} does not have a policy."
            if public_access:
                report.status = "FAIL"
                report.status_extended = (
                    f"Vault {vault.name} has policy which allows access to everyone."
                )

            findings.append(report)

        return findings
