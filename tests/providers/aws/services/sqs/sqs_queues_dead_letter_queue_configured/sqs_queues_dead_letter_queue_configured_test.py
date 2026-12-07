from json import dumps
from unittest import mock

from boto3 import client
from moto import mock_aws

from prowler.providers.aws.services.sqs.sqs_service import Queue
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

CHECK_MODULE = "prowler.providers.aws.services.sqs.sqs_queues_dead_letter_queue_configured.sqs_queues_dead_letter_queue_configured"


def _run(sqs_service):
    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(f"{CHECK_MODULE}.sqs_client", new=sqs_service),
    ):
        from prowler.providers.aws.services.sqs.sqs_queues_dead_letter_queue_configured.sqs_queues_dead_letter_queue_configured import (
            sqs_queues_dead_letter_queue_configured,
        )

        return sqs_queues_dead_letter_queue_configured().execute()


def _service(audit_resources=None):
    from prowler.providers.aws.services.sqs.sqs_service import SQS

    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
    if audit_resources:
        aws_provider._audit_resources = audit_resources
    return SQS(aws_provider)


class Test_sqs_queues_dead_letter_queue_configured:
    @mock_aws
    def test_no_queues(self):
        assert _run(_service()) == []

    @mock_aws
    def test_queue_without_dead_letter_queue(self):
        sqs = client("sqs", region_name=AWS_REGION_US_EAST_1)
        url = sqs.create_queue(QueueName="orders")["QueueUrl"]

        result = _run(_service())

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"SQS queue {url} does not have a dead-letter queue configured."
        )
        assert result[0].resource_id == url
        assert (
            result[0].resource_arn
            == f"arn:aws:sqs:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:orders"
        )
        assert result[0].region == AWS_REGION_US_EAST_1

    @mock_aws
    def test_queue_with_dead_letter_queue_and_the_dead_letter_queue_itself(self):
        sqs = client("sqs", region_name=AWS_REGION_US_EAST_1)
        dlq_url = sqs.create_queue(QueueName="orders-dlq")["QueueUrl"]
        dlq_arn = sqs.get_queue_attributes(
            QueueUrl=dlq_url, AttributeNames=["QueueArn"]
        )["Attributes"]["QueueArn"]
        url = sqs.create_queue(
            QueueName="orders",
            Attributes={
                "RedrivePolicy": dumps(
                    {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "3"}
                )
            },
        )["QueueUrl"]

        result = {r.resource_id: r for r in _run(_service())}

        assert len(result) == 2
        assert result[url].status == "PASS"
        assert (
            result[url].status_extended
            == f"SQS queue {url} has a dead-letter queue configured at {dlq_arn}."
        )
        assert result[dlq_url].status == "PASS"
        assert (
            result[dlq_url].status_extended
            == f"SQS queue {dlq_url} is used as a dead-letter queue by another queue."
        )

    def test_queue_with_unreadable_attributes_produces_no_finding(self):
        sqs_service = mock.MagicMock()
        sqs_service.dead_letter_target_arns = set()
        sqs_service.dead_letter_targets_complete = True
        sqs_service.queues = [
            Queue(
                id=f"https://sqs.{AWS_REGION_US_EAST_1}.amazonaws.com/{AWS_ACCOUNT_NUMBER}/hidden",
                name="hidden",
                arn=f"arn:aws:sqs:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:hidden",
                region=AWS_REGION_US_EAST_1,
                attributes_retrieved=False,
            )
        ]

        assert _run(sqs_service) == []

    @mock_aws
    def test_dead_letter_queue_selected_alone_by_resource_filter(self):
        # Review feedback: with --resource-arn selecting only the DLQ, its source
        # queue is filtered out but the DLQ must still be recognised as one.
        sqs = client("sqs", region_name=AWS_REGION_US_EAST_1)
        dlq_url = sqs.create_queue(QueueName="orders-dlq")["QueueUrl"]
        dlq_arn = sqs.get_queue_attributes(
            QueueUrl=dlq_url, AttributeNames=["QueueArn"]
        )["Attributes"]["QueueArn"]
        sqs.create_queue(
            QueueName="orders",
            Attributes={
                "RedrivePolicy": dumps(
                    {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "3"}
                )
            },
        )

        result = _run(_service(audit_resources=[dlq_arn]))

        assert len(result) == 1
        assert result[0].resource_id == dlq_url
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"SQS queue {dlq_url} is used as a dead-letter queue by another queue."
        )

    def test_no_fail_when_another_queue_redrive_policy_was_not_read(self):
        # Review feedback: if a source queue's policy could not be read, a queue
        # without its own redrive policy might be that queue's DLQ: no FAIL.
        base = f"https://sqs.{AWS_REGION_US_EAST_1}.amazonaws.com/{AWS_ACCOUNT_NUMBER}"
        arn = f"arn:aws:sqs:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}"
        sqs_service = mock.MagicMock()
        sqs_service.dead_letter_target_arns = {f"{arn}:other-dlq"}
        sqs_service.dead_letter_targets_complete = False
        sqs_service.queues = [
            Queue(
                id=f"{base}/maybe-dlq",
                name="maybe-dlq",
                arn=f"{arn}:maybe-dlq",
                region=AWS_REGION_US_EAST_1,
                attributes_retrieved=True,
            ),
            Queue(
                id=f"{base}/orders",
                name="orders",
                arn=f"{arn}:orders",
                region=AWS_REGION_US_EAST_1,
                attributes_retrieved=True,
                redrive_policy={"deadLetterTargetArn": f"{arn}:other-dlq"},
            ),
        ]

        result = _run(sqs_service)

        assert [r.resource_id for r in result] == [f"{base}/orders"]
        assert result[0].status == "PASS"
