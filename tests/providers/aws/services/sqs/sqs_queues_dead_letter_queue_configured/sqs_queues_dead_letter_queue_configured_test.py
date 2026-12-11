from json import dumps
from unittest import mock

import botocore
from boto3 import client
from botocore.exceptions import ClientError
from moto import mock_aws

from prowler.providers.aws.services.sqs.sqs_service import Queue
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

make_api_call = botocore.client.BaseClient._make_api_call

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

    @mock_aws
    def test_no_fail_when_a_selected_source_queue_cannot_be_read(self):
        # Review feedback: exercise the service with moto and a narrow stub. The
        # "orders" queue (which names "orders-dlq" as its DLQ) cannot be read, so
        # "orders-dlq" gets no finding while "billing" still passes.
        sqs = client("sqs", region_name=AWS_REGION_US_EAST_1)
        dlq_url = sqs.create_queue(QueueName="orders-dlq")["QueueUrl"]
        dlq_arn = sqs.get_queue_attributes(
            QueueUrl=dlq_url, AttributeNames=["QueueArn"]
        )["Attributes"]["QueueArn"]
        billing_dlq_url = sqs.create_queue(QueueName="billing-dlq")["QueueUrl"]
        billing_dlq_arn = sqs.get_queue_attributes(
            QueueUrl=billing_dlq_url, AttributeNames=["QueueArn"]
        )["Attributes"]["QueueArn"]
        policy = {"maxReceiveCount": "3"}
        orders_url = sqs.create_queue(
            QueueName="orders",
            Attributes={
                "RedrivePolicy": dumps({**policy, "deadLetterTargetArn": dlq_arn})
            },
        )["QueueUrl"]
        billing_url = sqs.create_queue(
            QueueName="billing",
            Attributes={
                "RedrivePolicy": dumps(
                    {**policy, "deadLetterTargetArn": billing_dlq_arn}
                )
            },
        )["QueueUrl"]

        def deny_orders_attributes(self, operation_name, kwarg):
            if (
                operation_name == "GetQueueAttributes"
                and kwarg.get("QueueUrl") == orders_url
            ):
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "denied"}},
                    operation_name,
                )
            return make_api_call(self, operation_name, kwarg)

        with mock.patch(
            "botocore.client.BaseClient._make_api_call", new=deny_orders_attributes
        ):
            sqs_service = _service()

        result = {r.resource_id: r for r in _run(sqs_service)}

        assert sqs_service.dead_letter_targets_complete is False
        assert orders_url not in result
        assert dlq_url not in result
        assert result[billing_url].status == "PASS"
        assert result[billing_dlq_url].status == "PASS"
