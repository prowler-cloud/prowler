from json import loads
from typing import Optional

from botocore.exceptions import ClientError
from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService


class SQS(AWSService):
    def __init__(self, provider):
        # Call AWSService's __init__
        super().__init__(__class__.__name__, provider)
        self.queues = []
        # Queues listed but excluded by --resource-arn/--resource-tag filters.
        # Kept only to discover which selected queues are another queue's DLQ.
        self._unselected_queues = []
        self.dead_letter_target_arns = set()
        self.dead_letter_targets_complete = True
        self.__threading_call__(self._list_queues)
        self._get_queue_attributes()
        self._get_dead_letter_targets()
        self._list_queue_tags()

    def _list_queues(self, regional_client):
        logger.info("SQS - describing queues...")
        try:
            list_queues_paginator = regional_client.get_paginator("list_queues")
            # The SQS API uses nonstandard pagination
            # you must specify a PageSize if there are more than 1000 queues
            for page in list_queues_paginator.paginate(
                PaginationConfig={"PageSize": 1000}
            ):
                if "QueueUrls" in page:
                    for queue in page["QueueUrls"]:
                        # the queue name is the last path segment of the url
                        queue_name = queue.split("/")[-1]
                        arn = f"arn:{self.audited_partition}:sqs:{regional_client.region}:{self.audited_account}:{queue_name}"
                        if not self.audit_resources or (
                            is_resource_filtered(arn, self.audit_resources)
                        ):
                            self.queues.append(
                                Queue(
                                    arn=arn,
                                    name=queue_name,
                                    id=queue,
                                    region=regional_client.region,
                                )
                            )
                        else:
                            self._unselected_queues.append(
                                (regional_client.region, queue)
                            )
        except Exception as error:
            # A partial inventory may hide the source queue that names a DLQ.
            self.dead_letter_targets_complete = False
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_queue_attributes(self):
        try:
            logger.info("SQS - describing queue attributes...")
            non_existing_queues = []
            for queue in self.queues:
                try:
                    regional_client = self.regional_clients[queue.region]
                    queue_attributes = regional_client.get_queue_attributes(
                        QueueUrl=queue.id, AttributeNames=["All"]
                    )
                    queue.attributes_retrieved = True
                    if "Attributes" in queue_attributes:
                        if "RedrivePolicy" in queue_attributes["Attributes"]:
                            try:
                                queue.redrive_policy = loads(
                                    queue_attributes["Attributes"]["RedrivePolicy"]
                                )
                            except ValueError as error:
                                logger.warning(
                                    f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                                )
                        if "Policy" in queue_attributes["Attributes"]:
                            queue.policy = loads(
                                queue_attributes["Attributes"]["Policy"]
                            )
                        if "KmsMasterKeyId" in queue_attributes["Attributes"]:
                            queue.kms_key_id = queue_attributes["Attributes"][
                                "KmsMasterKeyId"
                            ]
                        if "SqsManagedSseEnabled" in queue_attributes["Attributes"]:
                            if (
                                queue_attributes["Attributes"]["SqsManagedSseEnabled"]
                                == "true"
                            ):
                                queue.kms_key_id = "SqsManagedSseEnabled"
                except ClientError as error:
                    if (
                        error.response["Error"]["Code"]
                        == "AWS.SimpleQueueService.NonExistentQueue"
                    ):
                        logger.warning(
                            f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                        )
                        non_existing_queues.append(queue)
                    else:
                        logger.error(
                            f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                        )
                except Exception as error:
                    logger.error(
                        f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                    )
            self.queues = [q for q in self.queues if q not in non_existing_queues]
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_dead_letter_targets(self):
        """Collect the DLQ ARNs referenced by every listed queue.

        Selected queues already carry their parsed redrive policy. Queues left out
        by resource filters are read only for their RedrivePolicy, in parallel, so
        a selected queue that serves as their DLQ is still recognised as one. If any
        redrive policy could not be read, dead_letter_targets_complete is False.
        """
        logger.info("SQS - collecting dead-letter queue targets...")
        for queue in self.queues:
            if not queue.attributes_retrieved:
                self.dead_letter_targets_complete = False
            elif queue.redrive_policy and queue.redrive_policy.get(
                "deadLetterTargetArn"
            ):
                self.dead_letter_target_arns.add(
                    queue.redrive_policy["deadLetterTargetArn"]
                )
        if self._unselected_queues:
            self.__threading_call__(
                self._get_unselected_queue_redrive_target, self._unselected_queues
            )

    def _get_unselected_queue_redrive_target(self, unselected_queue):
        region, queue_url = unselected_queue
        try:
            attributes = (
                self.regional_clients[region]
                .get_queue_attributes(
                    QueueUrl=queue_url, AttributeNames=["RedrivePolicy"]
                )
                .get("Attributes", {})
            )
            if "RedrivePolicy" in attributes:
                target = loads(attributes["RedrivePolicy"]).get("deadLetterTargetArn")
                if target:
                    self.dead_letter_target_arns.add(target)
        except ClientError as error:
            if (
                error.response["Error"]["Code"]
                != "AWS.SimpleQueueService.NonExistentQueue"
            ):
                self.dead_letter_targets_complete = False
            logger.warning(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            self.dead_letter_targets_complete = False
            logger.warning(
                f"{region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_queue_tags(self):
        logger.info("SQS - List Tags...")
        try:
            for queue in self.queues:
                try:
                    regional_client = self.regional_clients[queue.region]
                    response = regional_client.list_queue_tags(QueueUrl=queue.id).get(
                        "Tags"
                    )
                    queue.tags = [response]
                except ClientError as error:
                    if (
                        error.response["Error"]["Code"]
                        == "AWS.SimpleQueueService.NonExistentQueue"
                    ):
                        logger.warning(
                            f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                        )
                    else:
                        logger.error(
                            f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                        )
                except Exception as error:
                    logger.error(
                        f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                    )

        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


class Queue(BaseModel):
    id: str
    name: str
    arn: str
    region: str
    policy: dict = None
    kms_key_id: str = None
    redrive_policy: Optional[dict] = None
    attributes_retrieved: bool = False
    tags: Optional[list] = []
