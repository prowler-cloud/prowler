from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.sqs.sqs_client import sqs_client


class sqs_queues_dead_letter_queue_configured(Check):
    """SQS queues have a dead-letter queue configured through a redrive policy.

    Queues that already serve as the dead-letter queue of another queue pass,
    since the redrive chain ends there. Queues whose attributes could not be
    read produce no finding, and neither does a queue without a redrive policy
    when another queue's policy could not be read.
    """

    def execute(self) -> list[Check_Report_AWS]:
        findings = []
        # Built by the service from every listed queue, including queues left out
        # by resource filters, so a selected DLQ is recognised as one.
        dead_letter_arns = sqs_client.dead_letter_target_arns
        for queue in sqs_client.queues:
            if not queue.attributes_retrieved:
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=queue)
            target = (queue.redrive_policy or {}).get("deadLetterTargetArn")
            if target:
                report.status = "PASS"
                report.status_extended = f"SQS queue {queue.id} has a dead-letter queue configured at {target}."
            elif queue.arn in dead_letter_arns:
                report.status = "PASS"
                report.status_extended = f"SQS queue {queue.id} is used as a dead-letter queue by another queue."
            elif not sqs_client.dead_letter_targets_complete:
                # Another queue's redrive policy could not be read, so this queue may
                # be its DLQ: no finding rather than a FAIL built on missing data.
                continue
            else:
                report.status = "FAIL"
                report.status_extended = f"SQS queue {queue.id} does not have a dead-letter queue configured."
            findings.append(report)
        return findings
