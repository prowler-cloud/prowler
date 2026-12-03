from typing import List

from prowler.lib.check.models import Check, Check_Report_Azure
from prowler.providers.azure.services.app.app_client import app_client


class app_function_remote_debugging_disabled(Check):
    """Ensure that Azure Function apps have remote debugging disabled.

    - PASS: remote debugging is turned off for the function app.
    - FAIL: remote debugging is turned on for the function app.

    Function apps whose site configuration could not be retrieved produce no finding.
    """

    def execute(self) -> List[Check_Report_Azure]:
        findings = []

        for (
            subscription_id,
            functions,
        ) in app_client.functions.items():
            subscription_name = app_client.subscriptions.get(
                subscription_id, subscription_id
            )
            for function in functions.values():
                if function.remote_debugging_enabled is None:
                    # Configuration unavailable: emit no finding.
                    continue
                report = Check_Report_Azure(metadata=self.metadata(), resource=function)
                report.subscription = subscription_id
                if function.remote_debugging_enabled:
                    report.status = "FAIL"
                    report.status_extended = f"Function {function.name} from subscription {subscription_name} ({subscription_id}) has remote debugging enabled."
                else:
                    report.status = "PASS"
                    report.status_extended = f"Function {function.name} from subscription {subscription_name} ({subscription_id}) has remote debugging disabled."

                findings.append(report)

        return findings
