from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.elbv2.elbv2_client import elbv2_client


class elbv2_ssl_listeners(Check):
    def execute(self):
        findings = []
        for lb in elbv2_client.loadbalancersv2.values():
            if lb.type == "application":
                report = Check_Report_AWS(metadata=self.metadata(), resource=lb)
                report.status = "PASS"
                report.status_extended = (
                    f"ELBv2 ALB {lb.name} has HTTPS listeners only."
                )
                http_listeners = [
                    listener
                    for listener in lb.listeners.values()
                    if listener.protocol == "HTTP"
                ]
                if http_listeners:
                    # Every HTTP listener has to redirect to HTTPS, so one that
                    # redirects never hides another one that does not
                    if all(
                        self._redirects_to_https(listener)
                        for listener in http_listeners
                    ):
                        report.status_extended = f"ELBv2 ALB {lb.name} has HTTP listener but it redirects to HTTPS."
                    else:
                        report.status = "FAIL"
                        report.status_extended = (
                            f"ELBv2 ALB {lb.name} has non-encrypted listeners."
                        )

                findings.append(report)

        return findings

    @staticmethod
    def _redirects_to_https(listener) -> bool:
        """Check whether an HTTP listener redirects to HTTPS.

        Args:
            listener: The ELBv2 listener to evaluate.

        Returns:
            True if any action of any of the listener rules is a redirect to
            HTTPS, False otherwise.
        """
        return any(
            action["Type"] == "redirect"
            and action["RedirectConfig"]["Protocol"] == "HTTPS"
            for rule in listener.rules
            for action in rule.actions
        )
