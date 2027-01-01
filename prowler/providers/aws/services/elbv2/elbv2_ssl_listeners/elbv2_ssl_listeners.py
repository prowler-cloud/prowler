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
                    if not all(
                        self._redirects_to_https(listener)
                        for listener in http_listeners
                        if not listener.rule_discovery_failed
                    ):
                        report.status = "FAIL"
                        report.status_extended = (
                            f"ELBv2 ALB {lb.name} has non-encrypted listeners."
                        )
                    elif any(
                        listener.rule_discovery_failed for listener in http_listeners
                    ):
                        # The rules that could not be read may not redirect
                        continue
                    else:
                        report.status_extended = f"ELBv2 ALB {lb.name} has HTTP listener but it redirects to HTTPS."

                findings.append(report)

        return findings

    @staticmethod
    def _redirects_to_https(listener) -> bool:
        """Check whether an HTTP listener redirects every request to HTTPS.

        Args:
            listener: The ELBv2 listener to evaluate.

        Returns:
            True if every rule that a request can reach, the default one
            included, has a redirect to HTTPS among its actions, False otherwise.
        """
        # Rules are evaluated by priority, from the lowest number to the highest,
        # and the default one is always the last
        rules = sorted(
            listener.rules,
            key=lambda rule: (
                float("inf") if rule.priority == "default" else int(rule.priority)
            ),
        )
        for rule in rules:
            # A rule that forwards or returns a fixed response still answers over
            # plain HTTP, whatever the other rules of the listener do
            if not any(
                action["Type"] == "redirect"
                and action["RedirectConfig"]["Protocol"] == "HTTPS"
                for action in rule.actions
            ):
                return False
            # No request gets past a redirect that matches all of them
            if elbv2_ssl_listeners._matches_every_request(rule):
                return True
        return bool(rules)

    @staticmethod
    def _matches_every_request(rule) -> bool:
        """Check whether a listener rule applies to every request.

        Args:
            rule: The ELBv2 listener rule to evaluate.

        Returns:
            True if the rule has no conditions, or only path patterns that
            include /* or *, False otherwise.
        """
        return all(
            condition.get("Field") == "path-pattern"
            and any(
                pattern in ("/*", "*")
                for pattern in condition.get("Values", [])
                + condition.get("PathPatternConfig", {}).get("Values", [])
            )
            for condition in rule.conditions
        )
