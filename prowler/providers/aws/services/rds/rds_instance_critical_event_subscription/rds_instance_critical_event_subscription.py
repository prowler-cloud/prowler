from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.rds.rds_client import rds_client


class rds_instance_critical_event_subscription(Check):
    def execute(self):
        findings = []
        if rds_client.provider.scan_unused_services or rds_client.db_instances:
            subscriptions_by_region = {}
            for db_event in rds_client.db_event_subscriptions:
                subscriptions_by_region.setdefault(db_event.region, []).append(db_event)
            for region, subscriptions in subscriptions_by_region.items():
                # Only subscriptions for this check's source type say anything
                # about it; other subscriptions must not produce findings.
                matching_subscriptions = [
                    db_event
                    for db_event in subscriptions
                    if db_event.source_type == "db-instance" and db_event.enabled
                ]
                if matching_subscriptions:
                    for db_event in matching_subscriptions:
                        # Other subscribed categories are not relevant here
                        critical_events = {
                            "maintenance",
                            "configuration change",
                            "failure",
                        }.intersection(db_event.event_list)
                        report = Check_Report_AWS(
                            metadata=self.metadata(), resource=db_event
                        )
                        if db_event.event_list == [] or critical_events == {
                            "maintenance",
                            "configuration change",
                            "failure",
                        }:
                            report.status = "PASS"
                            report.status_extended = (
                                "RDS instance events are subscribed."
                            )
                        elif critical_events == {"maintenance"}:
                            report.status = "FAIL"
                            report.status_extended = "RDS instance event categories of configuration change and failure are not subscribed."
                        elif critical_events == {"configuration change"}:
                            report.status = "FAIL"
                            report.status_extended = "RDS instance event categories of maintenance and failure are not subscribed."
                        elif critical_events == {"failure"}:
                            report.status = "FAIL"
                            report.status_extended = "RDS instance event categories of maintenance and configuration change are not subscribed."
                        elif critical_events == {
                            "maintenance",
                            "configuration change",
                        }:
                            report.status = "FAIL"
                            report.status_extended = "RDS instance event category of failure is not subscribed."
                        elif critical_events == {
                            "maintenance",
                            "failure",
                        }:
                            report.status = "FAIL"
                            report.status_extended = "RDS instance event category of configuration change is not subscribed."
                        elif critical_events == {
                            "configuration change",
                            "failure",
                        }:
                            report.status = "FAIL"
                            report.status_extended = "RDS instance event category of maintenance is not subscribed."
                        else:
                            report.status = "FAIL"
                            report.status_extended = "RDS instance event categories of maintenance, configuration change, and failure are not subscribed."
                        findings.append(report)
                else:
                    findings.append(self._account_fail_report(region))

        return findings

    def _account_fail_report(self, region, db_event=None):
        # Without a matching subscription this finding is account-level:
        # build it from an empty resource so an unrelated subscription's
        # payload and tags cannot leak into it (a tag-based mutelist entry
        # on that subscription could otherwise mute this finding).
        report = Check_Report_AWS(
            metadata=self.metadata(),
            resource=db_event if db_event is not None else {},
        )
        report.status = "FAIL"
        report.status_extended = "RDS instance event categories of maintenance, configuration change, and failure are not subscribed."
        report.resource_id = rds_client.audited_account
        report.resource_arn = rds_client._get_rds_arn_template(region)
        report.region = region
        report.resource_tags = db_event.tags if db_event is not None else []
        return report
