from typing import List

from prowler.lib.check.models import Check, CheckReportM365
from prowler.providers.m365.services.exchange.exchange_client import exchange_client


class exchange_shared_mailbox_auditing_enabled(Check):
    """
    Check to ensure mailbox auditing is enabled for all shared mailboxes.

    This check cross-references shared mailboxes from Exchange Online with the
    retrieved mailbox audit properties to verify that ``AuditEnabled`` is true
    for each shared mailbox.
    """

    def execute(self) -> List[CheckReportM365]:
        """
        Execute the shared mailbox auditing check.

        Returns:
            List[CheckReportM365]: A list of findings, one per shared mailbox
                that has matching audit property data.
        """
        findings = []

        if (
            not exchange_client.shared_mailboxes
            or not exchange_client.mailbox_audit_properties
        ):
            return findings

        audit_by_key = {}
        for audit_prop in exchange_client.mailbox_audit_properties:
            if audit_prop.identity:
                audit_by_key[audit_prop.identity.lower()] = audit_prop
            if audit_prop.name:
                audit_by_key[audit_prop.name.lower()] = audit_prop

        for shared_mailbox in exchange_client.shared_mailboxes:
            audit_prop = audit_by_key.get(
                (shared_mailbox.identity or "").lower()
            ) or audit_by_key.get((shared_mailbox.user_principal_name or "").lower())
            if audit_prop is None:
                continue

            report = CheckReportM365(
                metadata=self.metadata(),
                resource=audit_prop,
                resource_name=shared_mailbox.name
                or shared_mailbox.user_principal_name
                or shared_mailbox.identity,
                resource_id=shared_mailbox.identity
                or shared_mailbox.user_principal_name,
            )

            if audit_prop.audit_enabled:
                report.status = "PASS"
                report.status_extended = f"Mailbox auditing is enabled for shared mailbox {report.resource_name}."
            else:
                report.status = "FAIL"
                report.status_extended = f"Mailbox auditing is not enabled for shared mailbox {report.resource_name}."

            findings.append(report)

        return findings
