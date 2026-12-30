from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.ec2.ec2_client import ec2_client


class ec2_launch_template_imdsv2_required(Check):
    """EC2 launch template requires IMDSv2 or has the metadata service disabled.

    Only the default version is evaluated. An option that it does not set takes the
    account default of the region.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check.

        Returns:
            One report for each launch template. A template is skipped when its default
            version, or an account default that decides its status, could not be read.
        """
        findings = []
        account_defaults = {
            account_default.region: account_default
            for account_default in ec2_client.instance_metadata_defaults
        }
        for template in ec2_client.launch_templates:
            default_version = next(
                (
                    version
                    for version in template.versions or []
                    if version.version_number == template.default_version_number
                ),
                None,
            )
            if default_version is None:
                continue

            options = default_version.template_data
            account_default = account_defaults.get(template.region)

            report = Check_Report_AWS(metadata=self.metadata(), resource=template)
            if options.http_endpoint == "disabled":
                report.status = "PASS"
                report.status_extended = f"EC2 Launch Template {template.name} has metadata service disabled in its default version {default_version.version_number}."
            elif options.http_tokens == "required":
                report.status = "PASS"
                report.status_extended = f"EC2 Launch Template {template.name} requires IMDSv2 in its default version {default_version.version_number}."
            elif not account_default and not (
                options.http_endpoint and options.http_tokens
            ):
                continue
            elif (
                not options.http_endpoint
                and account_default.http_endpoint == "disabled"
            ):
                report.status = "PASS"
                report.status_extended = f"EC2 Launch Template {template.name} does not set HttpEndpoint in its default version {default_version.version_number}, but the account default in {template.region} disables the metadata service."
            elif not options.http_tokens and account_default.http_tokens == "required":
                report.status = "PASS"
                report.status_extended = f"EC2 Launch Template {template.name} does not set HttpTokens in its default version {default_version.version_number}, but the account default in {template.region} requires IMDSv2."
            else:
                report.status = "FAIL"
                report.status_extended = f"EC2 Launch Template {template.name} does not require IMDSv2 in its default version {default_version.version_number}."

            findings.append(report)

        return findings
